"""M4 end to end: MCP client -> HTTPS (`opslens serve-http` in its own process) -> real SSH -> loopback sshd.

Needs the mcp package (uvicorn, httpx) and openssl in addition to sshd.
"""

import asyncio
import importlib.util
import json
import os
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import unittest
from pathlib import Path

from contracts.validate import check_result
from opslens import auth, config
from opslens.gateway import Gateway
from tests.sshd_fixture import sshd_fixture

ROOT = Path(__file__).resolve().parents[2]
REQUIRED = os.environ.get("OPSLENS_REQUIRE_SSHD") == "1"
MISSING = [name for name in ("mcp", "uvicorn", "httpx") if importlib.util.find_spec(name) is None]
if not shutil.which("openssl"):
    MISSING.append("openssl")
if MISSING and REQUIRED:
    raise RuntimeError("HTTP end-to-end tests need: " + ", ".join(MISSING))

GROUPS = ('["inventory", "resources", "processes", "services", "network", "files", "logs", "runtime", '
          '"cluster", "security"]')
ACCEPT = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


@unittest.skipIf(MISSING, "missing: " + ", ".join(MISSING))
class HttpEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        import httpx

        self.httpx = httpx
        self.sshd = await self.enterAsyncContext(sshd_fixture())
        self.root = self.sshd.state_dir
        (self.root / "etc").mkdir()
        self.secret = "-".join(("S3cr3t", "EXAMPLE", "QA004"))
        (self.root / "etc" / "app.conf").write_text(f"listen 8080\npassword = {self.secret}\n", encoding="utf-8")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        cert, key = self.root / "tls.crt", self.root / "tls.key"
        await asyncio.to_thread(
            subprocess.run,
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(key),
             "-out", str(cert), "-subj", "/CN=opslens.test", "-addext", "subjectAltName=IP:127.0.0.1"],
            check=True, capture_output=True)
        key.chmod(0o600)
        self.ca = ssl.create_default_context(cafile=str(cert))
        self.keys = {name: auth.new_token() for name in ("ops", "bot", "leaver")}
        self.config_path = self.root / "config.toml"
        self.write_config()
        self.proc = None
        await self.start()
        self.addAsyncCleanup(self.stop)

    def write_config(self, *, without: str | None = None) -> None:
        host = self.sshd.host
        principals = {
            "ops": 'hosts = ["*"]',
            "bot": 'select = [{ env = "test" }]\ntool_groups = ["inventory", "resources"]\n'
                   'min_sensitivity = "restricted"',
            "leaver": 'hosts = ["app"]',
        }
        text = f"""[opslens]
state_dir = "{self.root}"

[server]
listen = "127.0.0.1:{self.port}"
tls_cert = "{self.root / 'tls.crt'}"
tls_key = "{self.root / 'tls.key'}"
auth_fail_limit = 5

[defaults]
user = "{host.user}"
port = {host.port}
identity_file = "{host.identity_file}"
known_hosts = "{host.known_hosts}"
tool_groups = {GROUPS}
read_paths = ["{self.root / 'etc'}"]

[hosts.app]
address = "127.0.0.1"
labels = {{ env = "prod" }}

[hosts.lab]
address = "127.0.0.1"
labels = {{ env = "test" }}
"""
        for name, scope in principals.items():
            if name != without:
                text += f'\n[principals.{name}]\ndigest = "{auth.token_digest(self.keys[name])}"\n{scope}\n'
        self.config_path.write_text(text, encoding="utf-8")
        self.config_path.chmod(0o600)

    async def start(self) -> None:
        env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(ROOT), "HOME": str(self.root)}
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "opslens.cli", "serve-http", "--config", str(self.config_path),
            cwd=ROOT, env=env, stderr=asyncio.subprocess.PIPE)
        async with asyncio.timeout(20):
            while True:
                if self.proc.returncode is not None:
                    self.fail("service exited: " + (await self.proc.stderr.read()).decode())
                try:
                    async with self.client() as client:
                        if (await client.get("/healthz")).status_code == 200:
                            return
                except self.httpx.HTTPError:
                    await asyncio.sleep(0.1)

    async def stop(self) -> str:
        if self.proc is None or self.proc.returncode is not None:
            return ""
        self.proc.send_signal(signal.SIGTERM)
        async with asyncio.timeout(20):
            _, errors = await self.proc.communicate()
        return errors.decode()

    def client(self):
        return self.httpx.AsyncClient(base_url=f"https://127.0.0.1:{self.port}", verify=self.ca, timeout=30)

    async def post(self, who: str | None, method: str, params: dict | None = None):
        headers = dict(ACCEPT)
        if who:
            headers["Authorization"] = "Bearer " + self.keys[who]
        async with self.client() as client:
            return await client.post("/mcp", headers=headers,
                                     json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})

    async def call(self, who: str, tool: str, **arguments) -> dict:
        response = await self.post(who, "tools/call", {"name": tool, "arguments": arguments})
        self.assertEqual(response.status_code, 200)
        result = response.json()["result"]["structuredContent"]
        self.assertEqual(check_result(result), [], tool)
        return result

    def audit(self, query: str) -> list[tuple]:
        db = sqlite3.connect(str(self.root / "audit.sqlite"))
        try:
            return db.execute(query).fetchall()
        finally:
            db.close()

    async def test_sdk_client_runs_real_tools_over_tls(self) -> None:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client

        def factory(headers=None, timeout=None, auth=None):
            return self.httpx.AsyncClient(headers=headers, timeout=timeout or 30, auth=auth, verify=self.ca)

        url = f"https://127.0.0.1:{self.port}/mcp"
        headers = {"Authorization": "Bearer " + self.keys["ops"]}
        async with streamablehttp_client(url, headers=headers, httpx_client_factory=factory) as (reader, writer, _):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                tools = await session.list_tools()
                facts = await session.call_tool("get_host_facts", {"host_id": "app"})
                disks = await session.call_tool("get_disk_usage", {"host_id": "app"})
        self.assertEqual(len(tools.tools), 27)
        self.assertFalse(facts.isError)
        self.assertEqual(check_result(facts.structuredContent), [])
        self.assertEqual(facts.structuredContent["data"]["hostname"], socket.gethostname())
        self.assertTrue(disks.structuredContent["data"]["filesystems"])

    async def test_http_result_equals_the_direct_gateway_result(self) -> None:
        over_http = await self.call("ops", "get_kernel_params", host_id="app")
        gateway = Gateway(config.load(self.config_path), database=":memory:")
        try:
            direct = await gateway.call("ops", "get_kernel_params", {"host_id": "app"})
        finally:
            gateway.close()
        self.assertEqual(over_http["data"]["params"], direct["data"]["params"])    # the rest is live counters
        self.assertEqual(set(over_http["data"]), set(direct["data"]))
        self.assertEqual((over_http["partial"], over_http["gaps"]), (direct["partial"], direct["gaps"]))

    async def test_scope_tool_groups_and_sensitivity_per_caller(self) -> None:
        hosts = await self.call("bot", "list_hosts")
        self.assertEqual([(h["host_id"], h["sensitivity"], h["tool_groups"]) for h in hosts["data"]["hosts"]],
                         [("lab", "restricted", ["inventory", "resources"])])
        listed = (await self.post("bot", "tools/list")).json()["result"]["tools"]
        self.assertNotIn("read_config", [tool["name"] for tool in listed])

        outside = await self.call("bot", "get_disk_usage", host_id="app")
        unknown = await self.call("bot", "get_disk_usage", host_id="nope")
        outside.pop("request_id"), unknown.pop("request_id")
        self.assertEqual(outside, unknown)
        self.assertEqual(outside["error"]["code"], "DENIED")
        self.assertEqual((await self.call("bot", "list_listeners", host_id="lab"))["error"]["code"], "DENIED")
        self.assertIn("data", await self.call("bot", "get_disk_usage", host_id="lab"))

        # The same file through two callers: content for one, nothing readable for a caller that is out of scope.
        path = str(self.root / "etc" / "app.conf")
        content = await self.call("ops", "read_config", host_id="app", path=path)
        self.assertIn("listen 8080", content["data"]["content"])
        self.assertNotIn(self.secret, json.dumps(content))
        self.assertEqual(content["redactions"], 1)
        self.assertEqual((await self.call("bot", "read_config", host_id="lab", path=path))["error"]["code"], "DENIED")

        rows = self.audit("SELECT subject, source, host_id, status, commands FROM audit_event WHERE phase='END'")
        self.assertEqual({row[0] for row in rows}, {"ops", "bot"})
        self.assertEqual({row[1] for row in rows}, {"127.0.0.1"})
        for subject, _, host_id, status, commands in rows:
            if status == "DENIED":
                self.assertEqual(json.loads(commands or "[]"), [], "a denied call ran a remote command")
            if subject == "bot":
                self.assertIn(host_id, (None, "lab"))

    async def test_authentication_lockout_and_no_remote_commands(self) -> None:
        self.assertEqual((await self.post(None, "tools/list")).status_code, 401)
        for _ in range(4):
            headers = {**ACCEPT, "Authorization": "Bearer " + auth.new_token()}
            async with self.client() as client:
                response = await client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(response.status_code, 401)
        blocked = await self.post("ops", "tools/list")
        self.assertEqual((blocked.status_code, blocked.json()), (429, {"error": "blocked"}))
        self.assertEqual(self.audit("SELECT count(*) FROM audit_event"), [(0,)])
        reasons = {row[0] for row in self.audit("SELECT reason FROM auth_event")}
        self.assertEqual(reasons, {"missing", "invalid", "blocked"})

    async def test_revocation_takes_effect_after_restart_and_nothing_stores_the_keys(self) -> None:
        self.assertIn("data", await self.call("leaver", "get_disk_usage", host_id="app"))
        log = await self.stop()
        self.assertEqual(self.proc.returncode, 0, log)
        self.write_config(without="leaver")
        await self.start()
        self.assertEqual((await self.post("leaver", "tools/list")).status_code, 401)
        self.assertIn("data", await self.call("ops", "get_disk_usage", host_id="app"))
        log += await self.stop()

        stored = b""
        for path in self.root.rglob("*"):
            if path.is_file() and path.name not in ("tls.key", "client", "host", "wrong"):
                stored += path.read_bytes()
        for value in self.keys.values():
            self.assertNotIn(value.encode(), stored)
            self.assertNotIn(value, log)
        self.assertNotIn("Traceback", log)
        self.assertIn(" POST /mcp 200 leaver", log)
        self.assertIn(" POST /mcp 401 -", log)

    async def test_startup_refuses_a_group_readable_private_key(self) -> None:
        await self.stop()
        (self.root / "tls.key").chmod(0o640)
        env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(ROOT), "HOME": str(self.root)}
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "opslens.cli", "serve-http", "--config", str(self.config_path),
            cwd=ROOT, env=env, stderr=asyncio.subprocess.PIPE)
        _, errors = await asyncio.wait_for(proc.communicate(), 20)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("must not be readable by group or others", errors.decode())
        self.assertEqual(len(errors.decode().strip().splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
