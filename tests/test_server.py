"""MCP layer: what a client sees must match the frozen contract. Requires the mcp package."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.memory import create_connected_server_and_client_session

from opslens import config, server
from opslens.executor import ExecResult
from opslens.gateway import Gateway

ROOT = Path(__file__).resolve().parent.parent
CONFIG = """\
[opslens]
state_dir = "{state}"

[hosts.app-01]
address = "192.0.2.11"
labels = {{ env = "test", system = "orders" }}

[hosts.db-01]
address = "192.0.2.40"
sensitivity = "metadata_only"
"""


def contract():
    spec = importlib.util.spec_from_file_location("contract_validate", ROOT / "contracts" / "validate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def frozen_tools():
    tools = json.loads((ROOT / "contracts" / "tools.json").read_text(encoding="utf-8"))["tools"]
    return {tool["name"]: tool for tool in tools if tool["status"] == "frozen"}


class ServerTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "config.toml"
        self.path.write_text(CONFIG.format(state=Path(self.tmp.name) / "state"), encoding="utf-8")
        self.path.chmod(0o600)
        self.config = config.load(self.path)
        self.calls = []

        async def transport(host, argv, **kwargs):
            self.calls.append(tuple(argv))
            return ExecResult(127, b"", b"", False, False, None)

        self.gateway = Gateway(self.config, transport, database=":memory:")
        self.addCleanup(self.gateway.close)
        self.server = server.build(self.gateway, "tester")

    async def test_tools_match_contract(self):
        expected = frozen_tools()
        async with create_connected_server_and_client_session(self.server) as client:
            listed = {tool.name: tool for tool in (await client.list_tools()).tools}
        self.assertEqual(set(listed), set(expected))
        for name, tool in listed.items():
            self.assertEqual(tool.description, expected[name]["description"])
            self.assertEqual(tool.inputSchema, expected[name]["input_schema"])
            self.assertTrue(tool.annotations.readOnlyHint)
            self.assertFalse(tool.annotations.destructiveHint)
            self.assertFalse(tool.annotations.openWorldHint)

    def test_instructions_state_the_rules(self):
        for phrase in ("read-only", "untrusted data", "partial=true", "evidence_id"):
            self.assertIn(phrase, self.server.instructions)

    async def test_success_is_structured_and_valid(self):
        async with create_connected_server_and_client_session(self.server) as client:
            result = await client.call_tool("list_hosts", {"label": "system=orders"})
        self.assertFalse(result.isError)
        self.assertEqual(contract().check_result(result.structuredContent), [])
        self.assertEqual([h["host_id"] for h in result.structuredContent["data"]["hosts"]], ["app-01"])
        self.assertEqual(json.loads(result.content[0].text), result.structuredContent)

    async def test_raw_arguments_reach_the_gateway_unchanged(self):
        cases = [
            ("get_host_facts", {"host_id": "app-01", "command": "id"}),   # extra field must not be dropped
            ("get_host_facts", {"host_id": 7}),                           # wrong type must not be coerced
            ("list_processes", {"host_id": "app-01", "limit": "5"}),      # numeric string must not be coerced
            ("get_host_facts", {"host_id": "app-01\n"}),
            ("get_host_facts", {}),
            ("execute_command", {"command": "id"}),
        ]
        async with create_connected_server_and_client_session(self.server) as client:
            for name, arguments in cases:
                result = await client.call_tool(name, arguments)
                self.assertTrue(result.isError, (name, arguments))
                self.assertEqual(result.structuredContent["error"]["code"], "INVALID_ARGUMENT", (name, arguments))
                self.assertEqual(contract().check_result(result.structuredContent), [])
        self.assertEqual(self.calls, [])
        events = self.gateway.audit.list_events()
        self.assertEqual(len(events), 2 * len(cases))

    async def test_denied_and_tool_failure_are_errors(self):
        async with create_connected_server_and_client_session(self.server) as client:
            denied = await client.call_tool("get_host_facts", {"host_id": "unknown-host"})
            by_policy = await client.call_tool("list_listeners", {"host_id": "db-01"})
            failed = await client.call_tool("get_host_facts", {"host_id": "app-01"})
        self.assertEqual(denied.structuredContent["error"]["code"], "DENIED")
        self.assertEqual(by_policy.structuredContent["error"]["code"], "DENIED")
        # The fake transport reports every command as missing on the target.
        self.assertEqual(failed.structuredContent["error"]["code"], "UNSUPPORTED")
        self.assertTrue(denied.isError and by_policy.isError and failed.isError)
        self.assertTrue(self.calls)

    async def test_subject_comes_from_the_server_not_the_arguments(self):
        async with create_connected_server_and_client_session(self.server) as client:
            await client.call_tool("list_hosts", {})
        self.assertEqual({event["subject"] for event in self.gateway.audit.list_events()}, {"tester"})

    async def test_stdio_round_trip(self):
        """Start the real CLI as a subprocess, as an MCP client would."""
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT),
               "HOME": self.tmp.name}
        params = StdioServerParameters(command=sys.executable,
                                       args=["-m", "opslens.cli", "serve", "--config", str(self.path)], env=env)
        async with stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer) as client:
                init = await client.initialize()
                self.assertEqual(init.serverInfo.name, "opslens")
                self.assertIn("read-only", init.instructions)
                names = {tool.name for tool in (await client.list_tools()).tools}
                self.assertEqual(names, set(frozen_tools()))
                result = await client.call_tool("list_hosts", {})
                self.assertFalse(result.isError)
                self.assertEqual(contract().check_result(result.structuredContent), [])
        audit = Path(self.tmp.name) / "state" / "audit.sqlite"
        self.assertTrue(audit.exists())
        self.assertEqual(audit.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
