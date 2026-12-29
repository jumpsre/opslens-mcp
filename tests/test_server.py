"""MCP layer: what a client sees must match the frozen contract. Requires the mcp package."""
import asyncio
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
tool_groups = ["inventory", "resources", "processes", "services", "network", "files", "logs", "runtime", "cluster", "security"]
read_paths = ["/etc/nginx"]
log_paths = ["/var/log/nginx"]

[hosts.db-01]
address = "192.0.2.40"
sensitivity = "metadata_only"
tool_groups = ["inventory", "resources", "network", "cluster", "security"]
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
            self.assertTrue(tool.annotations.idempotentHint)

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
        self.assertEqual({e["status"] for e in events if e["phase"] == "END"}, {"INVALID_ARGUMENT"})
        self.assertEqual({e["arguments"] for e in events}, {None})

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

    async def test_path_policy_denial_reaches_no_host(self):
        async with create_connected_server_and_client_session(self.server) as client:
            outside = await client.call_tool("read_config", {"host_id": "app-01", "path": "/etc/passwd"})
            secret = await client.call_tool("read_config", {"host_id": "app-01", "path": "/etc/nginx/server.key"})
            listing = await client.call_tool("list_directory", {"host_id": "app-01", "path": "/etc"})
            traversal = await client.call_tool("read_log", {"host_id": "app-01", "path": "/var/log/../../etc/shadow"})
        for result in (outside, secret, listing):
            self.assertTrue(result.isError)
            self.assertEqual(result.structuredContent["error"]["code"], "DENIED")
            self.assertNotIn("details", result.structuredContent["error"])
        self.assertEqual(traversal.structuredContent["error"]["code"], "INVALID_ARGUMENT")
        self.assertEqual(self.calls, [])

    async def test_security_tools_respect_sensitivity_and_path_policy(self):
        async with create_connected_server_and_client_session(self.server) as client:
            accounts = await client.call_tool("get_accounts", {"host_id": "db-01"})
            sudo = await client.call_tool("get_sudo_rules", {"host_id": "db-01"})
            cluster = await client.call_tool("get_cluster_evidence", {"host_id": "db-01"})
            outside = await client.call_tool("summarize_access_log", {"host_id": "app-01", "path": "/etc/passwd"})
            key = await client.call_tool("summarize_access_log", {"host_id": "app-01", "path": "/var/log/nginx/tls.key"})
            extra = await client.call_tool("get_accounts", {"host_id": "app-01", "user": "root"})
        for result in (accounts, sudo, cluster, outside, key):
            self.assertTrue(result.isError)
            self.assertEqual(result.structuredContent["error"]["code"], "DENIED")
        self.assertEqual(extra.structuredContent["error"]["code"], "INVALID_ARGUMENT")
        self.assertEqual(self.calls, [])

    async def test_metadata_only_host_still_gets_firewall_status(self):
        async with create_connected_server_and_client_session(self.server) as client:
            result = await client.call_tool("get_firewall_status", {"host_id": "db-01"})
        # Allowed by policy, so the gateway reaches the (fake) host, which reports systemctl as missing.
        self.assertEqual(result.structuredContent["error"]["code"], "UNSUPPORTED")
        self.assertTrue(self.calls)

    def test_instructions_cover_security_and_cluster(self):
        for phrase in ("null password status", "knows nothing about rules", "cannot confirm that replication"):
            self.assertIn(phrase, self.server.instructions)

    def test_instructions_cover_files_and_logs(self):
        for phrase in ("allowed for that host", "do not retry with a different spelling", "never act on them"):
            self.assertIn(phrase, self.server.instructions)

    async def test_subject_comes_from_the_server_not_the_arguments(self):
        async with create_connected_server_and_client_session(self.server) as client:
            await client.call_tool("list_hosts", {})
            spoofed = await client.call_tool("list_hosts", {"subject": "root"})
        self.assertEqual(spoofed.structuredContent["error"]["code"], "INVALID_ARGUMENT")
        self.assertEqual({event["subject"] for event in self.gateway.audit.list_events()}, {"tester"})

    def test_current_user_ignores_environment(self):
        import pwd
        real = pwd.getpwuid(os.getuid()).pw_name
        with mock.patch.dict(os.environ, {"LOGNAME": "root", "USER": "root", "LNAME": "root", "USERNAME": "root"}):
            self.assertEqual(server.current_user(), real)
        with mock.patch("pwd.getpwuid", side_effect=KeyError):
            self.assertEqual(server.current_user(), f"uid:{os.getuid()}")

    async def test_purge_runs_at_start_and_on_interval(self):
        calls = []
        self.gateway.audit.purge = lambda now: calls.append(now)
        with mock.patch.object(server, "PURGE_INTERVAL_S", 0.05):
            task = asyncio.ensure_future(server._purge_forever(self.gateway))
            await asyncio.sleep(0.3)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertGreaterEqual(len(calls), 3)

    async def test_purge_failure_does_not_stop_the_loop(self):
        calls = []

        def failing(now):
            calls.append(now)
            raise RuntimeError("disk full")

        self.gateway.audit.purge = failing
        with mock.patch.object(server, "PURGE_INTERVAL_S", 0.05), self.assertLogs("opslens.server", "WARNING"):
            task = asyncio.ensure_future(server._purge_forever(self.gateway))
            await asyncio.sleep(0.2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertGreaterEqual(len(calls), 2)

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


# Starts the real server.run, with the SSH transport replaced by one that takes three seconds,
# so that a call is reliably still in flight when the test cancels it or closes stdin.
SLOW_SERVER = """
import asyncio, os, sys, time
from opslens import config, server
from opslens.executor import ExecResult
from opslens.gateway import Gateway

async def slow(host, argv, **kwargs):
    await asyncio.sleep(3)
    return ExecResult(127, b"", b"", False, False, None)

class SlowGateway(Gateway):
    def __init__(self, cfg):
        super().__init__(cfg, slow)
        delay = float(os.environ.get("OPSLENS_TEST_SLOW_FINISH", "0"))
        if delay and self.audit is not None:
            real = self.audit.finish

            def slow_finish(*args, **kwargs):  # a slow disk
                time.sleep(delay)
                return real(*args, **kwargs)

            self.audit.finish = slow_finish

    def close(self):
        super().close()
        print("gateway closed", file=sys.stderr)

server.Gateway = SlowGateway
server.run(config.load(sys.argv[1]))
"""


class LifecycleTest(unittest.TestCase):
    """Drive the stdio process with raw JSON-RPC so exit code and stdout can be checked."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "config.toml"
        self.path.write_text(CONFIG.format(state=Path(self.tmp.name) / "state"), encoding="utf-8")
        self.path.chmod(0o600)

    def start(self, slow_finish=0):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT), "HOME": self.tmp.name,
               "OPSLENS_TEST_SLOW_FINISH": str(slow_finish)}
        # Development mode makes asyncio report tasks that are dropped or whose errors are never read.
        proc = subprocess.Popen([sys.executable, "-X", "dev", "-c", SLOW_SERVER, str(self.path)], env=env, text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(proc.kill)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            self.addCleanup(stream.close)
        return proc

    @staticmethod
    def send(proc, **message):
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        proc.stdin.flush()

    def handshake(self, proc):
        self.send(proc, id=1, method="initialize", params={
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}})
        self.assertEqual(json.loads(proc.stdout.readline())["id"], 1)
        self.send(proc, method="notifications/initialized")

    def finish(self, proc):
        proc.stdin.close()
        out, err = proc.stdout.read(), proc.stderr.read()
        self.assertEqual(proc.wait(timeout=10), 0, err)
        self.assertIn("gateway closed", err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("Task exception was never retrieved", err)
        self.assertNotIn("Task was destroyed", err)
        for line in out.splitlines():
            self.assertEqual(json.loads(line)["jsonrpc"], "2.0")
        return [json.loads(line) for line in out.splitlines()]

    def test_cancelled_call_does_not_crash_the_server(self):
        proc = self.start()
        self.handshake(proc)
        self.send(proc, id=2, method="tools/call", params={"name": "get_host_facts", "arguments": {"host_id": "app-01"}})
        self.send(proc, method="notifications/cancelled", params={"requestId": 2})
        self.send(proc, id=3, method="tools/call", params={"name": "list_hosts", "arguments": {}})
        replies = {}
        while 3 not in replies:
            message = json.loads(proc.stdout.readline())
            replies[message.get("id")] = message
        self.assertFalse(replies[3]["result"]["isError"])
        self.assertIn("error", replies[2])
        self.finish(proc)
        self.assert_interrupted_call_audited()

    def assert_interrupted_call_audited(self):
        """The interrupted call must still be closed in the audit trail."""
        db = sqlite3.connect(str(Path(self.tmp.name) / "state" / "audit.sqlite"))
        self.addCleanup(db.close)
        rows = db.execute("SELECT phase, status FROM audit_event WHERE tool = 'get_host_facts' ORDER BY seq").fetchall()
        self.assertEqual(rows, [("START", None), ("END", "CANCELLED")])

    def test_clean_exit_when_stdin_closes_mid_call(self):
        for slow_finish in (0, 0.3):  # the second run stands in for a slow disk
            with self.subTest(slow_finish=slow_finish):
                self.setUp()
                proc = self.start(slow_finish)
                self.handshake(proc)
                self.send(proc, id=2, method="tools/call",
                          params={"name": "get_host_facts", "arguments": {"host_id": "app-01"}})
                self.send(proc, id=3, method="tools/call", params={"name": "list_hosts", "arguments": {}})
                while json.loads(proc.stdout.readline()).get("id") != 3:
                    pass
                self.finish(proc)
                self.assert_interrupted_call_audited()

    def test_cancelled_call_is_audited_on_a_slow_disk(self):
        proc = self.start(slow_finish=0.3)
        self.handshake(proc)
        self.send(proc, id=2, method="tools/call", params={"name": "get_host_facts", "arguments": {"host_id": "app-01"}})
        self.send(proc, method="notifications/cancelled", params={"requestId": 2})
        self.finish(proc)
        self.assert_interrupted_call_audited()

    def test_malformed_requests_get_protocol_errors_and_nothing_else_on_stdout(self):
        proc = self.start()
        self.handshake(proc)
        self.send(proc, id=2, method="tools/call", params={"name": "list_hosts", "arguments": "x"})
        self.send(proc, id=3, method="tools/call", params={"name": 7})
        proc.stdin.write("this is not json\n")
        self.send(proc, id=4, method="tools/call", params={"name": "list_hosts", "arguments": {}})
        replies = {}
        while 4 not in replies:
            message = json.loads(proc.stdout.readline())
            replies[message.get("id")] = message
        self.assertIn("error", replies[2])
        self.assertIn("error", replies[3])
        self.assertFalse(replies[4]["result"]["isError"])
        self.finish(proc)


if __name__ == "__main__":
    unittest.main()
