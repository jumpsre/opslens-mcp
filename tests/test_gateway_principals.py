import asyncio
import json
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import AsyncMock, patch

from contracts.validate import check_result
from opslens.auth import AuthResult, new_token, token_digest
from opslens.config import Config, HostConfig, Principal, ServerConfig
from opslens.executor import ExecResult
from opslens.gateway import TOOLS, Gateway
from opslens.toolspec import TOOL_SPECS

SOURCE = "192.0.2.100"


class GatewayPrincipalTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Offline sandboxes may block asyncio thread wakeups through socketpair.
        loop = asyncio.get_running_loop()

        def tick():
            loop.call_later(0.01, tick)

        tick()

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        app = HostConfig("app", "192.0.2.1", 22, "reader", "/key", "/known", False, "standard",
                         ("inventory", "files", "logs"), {"env": "test"}, ("/etc/orders",), ())
        db = replace(app, host_id="db", address="192.0.2.2", labels={"env": "prod"},
                     sensitivity="metadata_only")
        self.credential = new_token()
        principals = {
            "bot": Principal("bot", token_digest(self.credential), select=({"env": "test"},),
                             tool_groups=("files", "inventory", "resources"),
                             min_sensitivity="restricted", calls_per_minute=2),
            "admin": Principal("admin", "ab" * 32, hosts=("db",)),
            "files": Principal("files", "cd" * 32, hosts=("*",), tool_groups=("files",)),
            "empty": Principal("empty", "ef" * 32),
        }
        server = ServerConfig("127.0.0.1", 8443, None, None, behind_proxy=True, auth_fail_limit=2)
        config = Config(directory.name, 30, 180, 3, 2, 5, {"app": app, "db": db}, "digest",
                        server=server, principals=principals)
        self.now = 0.0
        self.transport = AsyncMock()
        self.gateway = Gateway(config, self.transport, clock=lambda: self.now)
        self.addCleanup(self.gateway.close)

    async def call(self, name, tool="list_hosts", **args):
        result = await self.gateway.call(name, tool, args, principal=name, source=SOURCE)
        self.assertEqual(check_result(result), [])
        return result

    async def test_cross_scope_and_missing_are_indistinguishable(self):
        for caller, outside in (("bot", "db"), ("admin", "app")):
            with self.subTest(caller=caller):
                responses = []
                for target in (outside, "missing"):
                    result = await self.call(caller, "get_host_facts", host_id=target)
                    self.assertEqual(result["error"]["code"], "DENIED")
                    result.pop("request_id")
                    responses.append(json.dumps(result).encode())
                self.assertEqual(*responses)
        self.assertTrue(all(row["host_id"] is None for row in self.gateway.audit.list_events()))
        self.transport.assert_not_called()

    async def test_inventory_scope_and_effective_fields_are_local(self):
        hosts = (await self.call("bot"))["data"]["hosts"]
        self.assertEqual([h["host_id"] for h in hosts], ["app"])
        self.assertEqual(hosts[0]["sensitivity"], "restricted")
        self.assertEqual(hosts[0]["tool_groups"], ["inventory", "files"])
        self.assertEqual((await self.call("bot", label="env=prod"))["data"]["hosts"], [])
        self.assertEqual((await self.call("empty"))["data"]["hosts"], [])
        admin = (await self.call("admin"))["data"]["hosts"]
        self.assertEqual([(h["host_id"], h["sensitivity"]) for h in admin], [("db", "metadata_only")])
        local = await self.gateway.call("operator", "list_hosts", {})
        self.assertEqual([h["host_id"] for h in local["data"]["hosts"]], ["app", "db"])
        self.assertEqual(local["data"]["hosts"][0]["sensitivity"], "standard")
        self.assertIsNone(self.gateway.audit.list_events()[-1]["source"])
        self.transport.assert_not_called()

    async def test_restricted_config_only_reads_metadata(self):
        self.transport.side_effect = [
            ExecResult(0, output, b"", False, False, None)
            for output in (b"/etc/orders/app.conf\n", b"regular file:512:640:example:example:1704067200\n")
        ]
        result = await self.call("bot", "read_config", host_id="app", path="/etc/orders/app.conf")
        self.assertEqual(result["data"]["size_bytes"], 512)
        for key in ("content", "line_count", "encoding"):
            self.assertIsNone(result["data"][key])
        self.assertEqual(result["gaps"][0]["code"], "WITHHELD_BY_POLICY")
        self.assertEqual(self.transport.await_count, 2)
        for call in self.transport.await_args_list:
            host = call.args[0]
            self.assertEqual((host.sensitivity, host.tool_groups), ("restricted", ("inventory", "files")))

    async def test_visible_tools_and_direct_calls(self):
        self.assertEqual(self.gateway.visible_tools(None), TOOLS)
        self.assertEqual(self.gateway.visible_tools("admin"), TOOLS)
        self.assertEqual(self.gateway.visible_tools("unknown"), ())
        self.assertEqual(self.gateway.visible_tools("files"),
                         tuple(tool for tool in TOOLS if TOOL_SPECS[tool].group == "files"))
        for caller in ("files", "unknown"):
            self.assertEqual((await self.call(caller))["error"]["code"], "DENIED")
            denied = await self.call(caller, "get_host_facts", host_id="app")
            self.assertEqual(denied["error"]["code"], "DENIED")
        self.transport.assert_not_called()

    async def test_limits_and_audit_use_principal(self):
        for name, limit in (("bot", 2), ("admin", 3)):
            for _ in range(limit):
                self.assertIn("data", await self.call(name))
            limited = await self.gateway.call("other", "list_hosts", {}, principal=name, source=SOURCE)
            self.assertEqual(limited["error"]["code"], "RATE_LIMITED")
            for row in self.gateway.audit.list_events()[-2:]:
                self.assertEqual((row["subject"], row["source"]), (name, SOURCE))
                self.assertEqual(row["request_id"], limited["request_id"])
        self.now = 60
        self.assertIn("data", await self.call("bot"))

    def test_authentication_records_only_failures(self):
        authenticate = self.gateway.authenticate
        self.assertEqual(authenticate(self.credential, SOURCE), AuthResult("bot", None, 0))
        self.assertEqual(authenticate(None, SOURCE), AuthResult(None, "missing", 0))
        self.assertEqual(authenticate("EXAMPLE", SOURCE), AuthResult(None, "invalid", 0))
        self.assertEqual(authenticate(self.credential, SOURCE), AuthResult(None, "blocked", 300))
        events = self.gateway.audit.list_auth_events()
        self.assertEqual([(e["source"], e["reason"]) for e in events],
                         [(SOURCE, reason) for reason in ("missing", "invalid", "blocked")])
        self.assertNotIn(self.credential, str(events))
        self.assertEqual(self.gateway.audit.list_events(), [])
        self.transport.assert_not_called()

    def test_auth_failure_survives_audit_error(self):
        with patch.object(self.gateway.audit, "record_auth_failure", side_effect=OSError) as record:
            self.assertEqual(self.gateway.authenticate(None, SOURCE), AuthResult(None, "missing", 0))
            record.assert_called_once_with(SOURCE, "missing")
