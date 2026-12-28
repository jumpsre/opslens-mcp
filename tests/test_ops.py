import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from opslens.collector import collect, read_json
from opslens.report import demo_gateway, render, snapshot
from opslens.server import build


def demo():
    return demo_gateway(json.loads(Path("examples/demo.json").read_text()))


class Collector(unittest.TestCase):
    def test_safe_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)/"config"
            target.write_text('{"database":{"server":"192.0.2.40:5432","password":"hidden"}}')
            cfg = json.loads(Path("examples/collector.json").read_text())
            cfg["services"]["orders"]["file"] = str(target)
            data = collect("get_service_config", {"service_id":"orders"}, cfg)
            self.assertEqual(data, {"upstreams":["db-vip"]})
            link = Path(tmp)/"link"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                read_json(str(link))
            with self.assertRaises(ValueError):
                read_json("/dev/null")

    def test_fixed_actions(self):
        for action, args in [("unknown", {}), ("get_host_info", {"extra":1})]:
            with self.assertRaises(ValueError):
                collect(action, args, {})
        for action in ["get_host_info","get_memory_info","get_cpu_info","get_disk_info",
                       "list_connections","list_listeners"]:
            self.assertTrue(collect(action, {}, {"endpoints":{}}))


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.gw = demo()

    async def asyncTearDown(self):
        self.gw.db.close()

    async def test_authorization(self):
        call = self.gw.call
        for who, action, args in [("other","list_hosts",{}), ("demo","get_host_info",{"host_id":"other"}),
                                  ("demo","unknown",{}), ("demo","get_service_config",dict(host_id="app-01",service_id="other"))]:
            self.assertEqual((await call(who, action, **args))["error"],"DENIED")
        self.gw.cfg["principals"]["demo"]["expires"] = 0
        self.assertEqual((await call("demo","list_hosts"))["error"], "DENIED")

    async def test_audit(self):
        await self.gw.call("demo","list_hosts")
        self.assertEqual(self.gw.db.execute("select status from audit").fetchall(),[("START",),("OK",)])
        self.gw.db.execute("drop table audit")
        self.assertEqual((await self.gw.call("demo","list_hosts"))["error"],"AUDIT_UNAVAILABLE")

    async def test_sensitive_results(self):
        async def bad(*args):
            return {"upstreams":["secret"],"password":"hidden"}
        self.gw.transport = bad
        result = await self.gw.call("demo","get_service_config",host_id="app-01",service_id="orders")
        self.assertEqual(result["error"],"REDACTION_FAILED")
        self.assertNotIn("hidden",str(result)+str(list(self.gw.db.iterdump())))

    async def test_timeout_rate(self):
        async def slow(*args):
            raise TimeoutError()
        self.gw.transport = slow
        self.gw.cfg["per_minute"] = 1
        self.assertEqual((await self.gw.call("demo","get_host_info",host_id="app-01"))["error"],"TIMEOUT")
        self.assertEqual((await self.gw.call("demo","list_hosts"))["error"],"RATE_LIMIT")

    async def test_drift(self):
        before = await snapshot(self.gw,"demo","orders")
        self.gw.cfg["hosts"]["app-02"]["fixture"]["upstreams"] = ["cache"]
        self.gw.cfg["hosts"]["app-02"]["domain"] = "center-a"
        text = render(await snapshot(self.gw,"demo","orders"), before)
        for phrase in ["共享故障域","上游配置发生变化","2/2","单个 VIP"]:
            self.assertIn(phrase,text)

    async def test_mcp_stdio(self):
        params = StdioServerParameters(command=sys.executable,
                                      args=["-m","opslens.cli","demo","examples/demo.json","--stdio"])
        async with stdio_client(params) as (reader,writer):
            async with ClientSession(reader,writer) as client:
                await client.initialize()
                tools = (await client.list_tools()).tools
                self.assertEqual(len(tools),10)
                self.assertTrue(all(t.annotations.readOnlyHint for t in tools))
                res = await client.call_tool("list_hosts",{})
                self.assertIn("app-01",str(res))
                bad = await client.call_tool("list_hosts",{"extra":"x"})
                self.assertIn("INVALID_ARGUMENT",str(bad))

    async def test_http(self):
        token = "a"*40
        self.gw.cfg["authority"] = "mcp.example"
        self.gw.cfg["principals"]["demo"].update(audience="mcp.example",
            sha256=hashlib.sha256(token.encode()).hexdigest(), hosts=["app-01"])
        app = build(self.gw)
        url = "https://mcp.example/mcp"
        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as http:
                self.assertEqual((await http.post(url)).status_code,401)
                http.headers["authorization"] = "Bearer "+token
                async with streamable_http_client(url,http_client=http) as (r,w,_):
                    async with ClientSession(r,w) as client:
                        await client.initialize()
                        res = await client.call_tool("list_hosts",{})
                        self.assertIn("app-01",str(res))
                        self.assertNotIn("app-02",str(res))
