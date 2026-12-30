import asyncio
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, patch

from contracts.validate import check_result
from opslens.config import Config, HostConfig
from opslens.executor import ExecResult
from opslens.gateway import Gateway, TOOLS
from opslens.tools import HANDLERS, ToolContext, ToolError


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Offline sandboxes may block asyncio thread wakeups through socketpair.
        loop = asyncio.get_running_loop()

        def tick():
            loop.call_later(0.01, tick)

        tick()

    def setUp(self):
        node = HostConfig("node", "192.0.2.1", 22, "reader", "/key", "/known", False,
                          "standard", ("inventory", "services"), {}, (), ())
        hosts = {"node": node, "blocked": replace(node, host_id="blocked", tool_groups=())}
        self.config = Config(".", 30, 180, 10, 1, 5, hosts, "digest")
        self.now = 0.0
        self.transport = AsyncMock()
        self.gateway = Gateway(self.config, self.transport, ":memory:")
        self.addCleanup(self.gateway.close)

    async def error(self, code, args=None, tool="get_host_facts"):
        result = await self.gateway.call("operator", tool, {"host_id": "node"} if args is None else args)
        self.assertEqual(check_result(result), [])
        self.assertEqual(result["error"]["code"], code)
        self.assertNotIn("EXAMPLE", json.dumps(result))
        if code != "AUDIT_UNAVAILABLE":
            start, end = self.gateway.audit.list_events()[-2:]
            self.assertEqual((start["phase"], end["phase"]), ("START", "END"))
            self.assertEqual(start["request_id"], result["request_id"])
            self.assertEqual(end["status"], code)
            self.assertNotIn("EXAMPLE", str([start, end]))
        return result["error"]

    async def test_order_and_audit_privacy(self):
        self.assertIn("list_hosts", TOOLS)
        self.assertIn("get_host_facts", TOOLS)
        self.assertIn("list_block_devices", TOOLS)
        self.assertNotIn("summarize_middleware", TOOLS)
        await self.error("INVALID_ARGUMENT", {}, "EXAMPLE")
        await self.error("INVALID_ARGUMENT", {"host_id": "blocked", "subject": "EXAMPLE"})
        denied = await self.error("DENIED", {"host_id": "blocked"})
        self.assertEqual(denied, await self.error("DENIED", {"host_id": "missing"}))
        with patch("opslens.policy.tool_allowed", return_value=False):
            await self.error("DENIED")
        events = self.gateway.audit.list_events()
        self.assertTrue(all(row["host_id"] is None for row in events))
        self.assertTrue(all(row["arguments"] is None for row in events[:4]))
        self.assertTrue(all(row["tool"] is None for row in events[:2]))
        self.transport.assert_not_awaited()

    async def test_rate_before_authorization_after_validation(self):
        self.gateway = Gateway(replace(self.config, calls_per_minute=1), self.transport, ":memory:")
        self.addCleanup(self.gateway.close)
        await self.error("INVALID_ARGUMENT", {"host_id": 1})
        await self.error("DENIED", {"host_id": "missing"})
        await self.error("RATE_LIMITED", {"host_id": "missing"})
        await self.error("INVALID_ARGUMENT", [], "list_hosts")
        self.transport.assert_not_awaited()

    async def test_audit_unwritable(self):
        with tempfile.TemporaryDirectory() as directory:
            self.gateway = Gateway(replace(self.config, state_dir=directory), self.transport)
            try:
                (Path(directory) / "audit.sqlite").chmod(0o400)
                await self.error("AUDIT_UNAVAILABLE")
            finally:
                self.gateway.close()
            self.gateway = Gateway(self.config, self.transport, directory)
            self.addCleanup(self.gateway.close)
            await self.error("AUDIT_UNAVAILABLE")
        self.transport.assert_not_awaited()

    async def test_evidence_and_finish_failure(self):
        for method in ("put_evidence", "finish"):
            with patch.object(self.gateway.audit, method, side_effect=OSError("EXAMPLE")):
                await self.error("AUDIT_UNAVAILABLE", {}, "list_hosts")

    async def test_connection_failures(self):
        for reason in ("connect", "auth", "host_key"):
            self.transport.return_value = ExecResult(None, b"", b"EXAMPLE", False, False, reason)
            error = await self.error("UNAVAILABLE")
            self.assertEqual(error["message"], "Host unavailable.")
            self.assertEqual(error["details"], {"reason": reason})
        self.assertEqual(self.transport.await_count, 3)

    async def test_unexpected_failure(self):
        self.transport.side_effect = RuntimeError("EXAMPLE")
        await self.error("INTERNAL")

    async def test_redaction_failure(self):
        with patch("opslens.redact.redact_text", side_effect=ValueError("EXAMPLE")):
            self.transport.return_value = ExecResult(0, b"ID=example", b"", False, False, None)
            await self.error("REDACTION_FAILED")
        self.assertEqual(self.gateway.audit._db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)

    async def test_unsupported(self):
        self.transport.return_value = ExecResult(127, b"", b"EXAMPLE", False, False, None)
        error = await self.error("UNSUPPORTED")
        self.assertEqual(error, {"code": "UNSUPPORTED", "message": "Required command or data unavailable."})

    async def test_missing_service_unit(self):
        self.transport.return_value = ExecResult(4, b"LoadState=not-found\n", b"", False, False, None)
        args = {"host_id": "node", "unit": "missing.service"}
        error = await self.error("UNSUPPORTED", args, "get_service_detail")
        self.assertEqual(error, {
            "code": "UNSUPPORTED",
            "message": "Unit not found.",
            "details": {"reason": "unit_not_found"},
        })

    async def test_unsupported_reasons(self):
        cases = (
            ("UNSUPPORTED", "unit_not_found", "Unit not found."),
            ("UNSUPPORTED", "process_not_found", "Process not found."),
            ("UNSUPPORTED", "not_found", "Not found."),
            ("UNSUPPORTED", "not_regular_file", "Not a regular file."),
            ("UNSUPPORTED", "not_directory", "Not a directory."),
            ("UNSUPPORTED", "binary_file", "Binary or undecodable file."),
            ("UNSUPPORTED", "package_manager_unsupported", "Package manager not supported."),
            ("UNSUPPORTED", "log_format_unsupported", "Log format not recognised."),
        )
        await self.assert_handler_reasons(cases)

    async def test_permission_reasons(self):
        cases = (
            ("PERMISSION_DENIED", "sudo_rule", "Command permission denied."),
            ("PERMISSION_DENIED", "journal_group", "Command permission denied."),
            ("PERMISSION_DENIED", "file_mode", "Command permission denied."),
        )
        await self.assert_handler_reasons(cases)

    async def assert_handler_reasons(self, cases):
        for code, reason, message in cases:
            handler = AsyncMock(side_effect=ToolError(code, reason))
            with self.subTest(reason=reason), patch.dict(HANDLERS, {"get_host_facts": handler}):
                error = await self.error(code)
                self.assertEqual(error, {"code": code, "message": message, "details": {"reason": reason}})

    async def test_unknown_or_mismatched_reasons_are_private(self):
        cases = (
            ("UNSUPPORTED", "unit not found EXAMPLE", "Required command or data unavailable."),
            ("UNAVAILABLE", "file_mode", "Host unavailable."),
            ("PERMISSION_DENIED", "auth", "Command permission denied."),
            ("DENIED", "not_found", "Access denied."),
        )
        for code, reason, message in cases:
            handler = AsyncMock(side_effect=ToolError(code, reason))
            with self.subTest(code=code), patch.dict(HANDLERS, {"get_host_facts": handler}):
                self.assertEqual(await self.error(code), {"code": code, "message": message})

    async def cancel_running_call(self):
        running = asyncio.Event()

        async def handler(ctx):
            running.set()
            await asyncio.Event().wait()

        with patch.dict(HANDLERS, {"list_hosts": handler}):
            task = asyncio.create_task(self.gateway.call("operator", "list_hosts", {}))
            await asyncio.wait_for(running.wait(), 2)
            task.cancel("original")
            with self.assertRaisesRegex(asyncio.CancelledError, "original"):
                await task

    async def test_cancel_records_end_without_evidence(self):
        await self.cancel_running_call()
        start, end = self.gateway.audit.list_events()
        self.assertEqual(start["phase"], "START")
        self.assertEqual(end["request_id"], start["request_id"])
        self.assertEqual((end["phase"], end["status"], end["bytes_out"]), ("END", "CANCELLED", 0))
        self.assertEqual(self.gateway.audit._db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)

    async def test_cancel_preserves_start_on_finish_failure(self):
        for failure in (OSError, asyncio.CancelledError):
            with self.subTest(failure=failure), patch.object(
                self.gateway.audit, "finish", side_effect=failure
            ) as finish:
                await self.cancel_running_call()
                finish.assert_called_once()
                self.assertEqual(self.gateway.audit.list_events()[-1]["phase"], "START")

    async def test_cancel_cleanup_timeout_preserves_original_cancellation(self):
        to_thread = asyncio.to_thread
        attempted = asyncio.Event()

        async def stalled_finish(func, *args):
            if func == self.gateway.audit.finish:
                attempted.set()
                await asyncio.Event().wait()
            return await to_thread(func, *args)

        with patch("opslens.gateway.asyncio.to_thread", stalled_finish), patch(
            "opslens.gateway._CANCEL_AUDIT_TIMEOUT_S", 0
        ):
            await asyncio.wait_for(self.cancel_running_call(), 3)
        self.assertTrue(attempted.is_set())
        self.assertEqual([row["phase"] for row in self.gateway.audit.list_events()], ["START"])

    async def test_cancel_during_start_waits_for_registration(self):
        entered = asyncio.Event()
        release = asyncio.Event()
        to_thread = asyncio.to_thread

        async def delayed_start(func, *args):
            if func == self.gateway.audit.start:
                entered.set()
                await release.wait()
            return await to_thread(func, *args)

        with patch("opslens.gateway.asyncio.to_thread", delayed_start):
            task = asyncio.create_task(self.gateway.call("operator", "get_host_facts", {"host_id": "node"}))
            await asyncio.wait_for(entered.wait(), 2)
            task.cancel()
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.transport.assert_not_awaited()
        events = self.gateway.audit.list_events()
        self.assertEqual([(e["phase"], e["status"]) for e in events], [("START", None), ("END", "CANCELLED")])

    async def test_denied_log_filter_is_redacted_in_audit(self):
        args = {"host_id": "node", "path": "/var/log/example", "contains": "token=EXAMPLE"}
        with patch("opslens.gateway.TOOLS", ("read_log",)):
            await self.error("DENIED", args, "read_log")
        self.assertEqual(json.loads(self.gateway.audit.list_events()[0]["arguments"])["contains"],
                         "token=[REDACTED]")

    async def test_timeout(self):
        with patch("opslens.gateway.TOOL_TIMEOUT_S", 0):
            with patch.dict(HANDLERS, {"get_host_facts": lambda ctx: asyncio.Event().wait()}):
                await self.error("TIMEOUT")

    async def test_permission_and_context(self):
        async def privileged(ctx):
            result = await ctx.run("net.listen_sudo")
            if ctx.is_permission_denied(result):
                raise ToolError("PERMISSION_DENIED")
            return {}

        with patch.dict(HANDLERS, {"get_host_facts": privileged}):
            await self.error("PERMISSION_DENIED")
        self.transport.assert_not_awaited()
        for phrase in (b"a password is required", b"not allowed"):
            self.assertTrue(ToolContext.is_permission_denied(ExecResult(1, b"", phrase, False, False, None)))
        for code in (124, 137):
            self.assertTrue(ToolContext.timed_out(ExecResult(code, b"", b"", False, False, None)))

    def sudo_gateway(self) -> Gateway:
        node = replace(self.config.hosts["node"], sudo=True, tool_groups=("network", "security"))
        config = replace(self.config, hosts={"node": node, "other": replace(node, host_id="other")})
        gateway = Gateway(config, self.transport, ":memory:", clock=lambda: self.now)
        self.addCleanup(gateway.close)
        return gateway

    async def test_sudo_denial_expiry_and_audit(self):
        gateway = self.sudo_gateway()
        self.transport.return_value = ExecResult(1, b"", b"a password is required", False, False, None)
        for elapsed, attempts in ((0, 1), (599.9, 1), (600, 2), (1201, 3)):
            with self.subTest(elapsed=elapsed):
                self.now = 10.0 + elapsed
                result = await gateway.call("operator", "get_sudo_rules", {"host_id": "node"})
                self.assertEqual(result["error"]["code"], "PERMISSION_DENIED")
                self.assertEqual(result["error"]["details"], {"reason": "sudo_rule"})
                self.assertEqual(self.transport.await_count, attempts)
                end = gateway.audit.list_events()[-1]
                self.assertEqual(end["request_id"], result["request_id"])
                entries = [cmd["entry"] for cmd in json.loads(end["commands"])]
                self.assertEqual(entries, [] if elapsed == 599.9 else ["sudo.rules_sudo"])

    async def test_sudo_denial_isolation_and_fallback(self):
        gateway = self.sudo_gateway()
        denied = ExecResult(1, b"", b"not allowed", False, False, None)
        sockets = ExecResult(0, b"tcp LISTEN 0 128 0.0.0.0:80 *:*\n", b"", False, False, None)
        self.transport.side_effect = [denied, sockets, denied, denied, denied, sockets]
        args = {"host_id": "node"}
        first = await gateway.call("operator", "list_listeners", args)
        self.assertTrue(first["partial"])
        self.assertEqual(first["gaps"][0]["code"], "PERMISSION_DENIED")
        for instance, host in ((gateway, "node"), (gateway, "other"), (self.sudo_gateway(), "node")):
            result = await instance.call("operator", "get_sudo_rules", {"host_id": host})
            self.assertEqual(result["error"]["code"], "PERMISSION_DENIED")
        cached = await gateway.call("operator", "list_listeners", args)
        for field in ("data", "partial", "gaps"):
            self.assertEqual(cached[field], first[field])
        self.assertEqual([call.kwargs["sudo"] for call in self.transport.await_args_list],
                         [True, False, True, True, True, False])
        commands = json.loads(gateway.audit.list_events()[-1]["commands"])
        self.assertEqual([cmd["entry"] for cmd in commands], ["net.listen"])

    async def test_only_sudo_permission_denials_are_cached(self):
        gateway = self.sudo_gateway()
        for code in (0, 124, 127, 1, 0):
            self.transport.return_value = ExecResult(code, b"", b"", False, code == 124, None)
            result = await gateway.call("operator", "list_listeners", {"host_id": "node"})
            self.assertNotEqual(result.get("error", {}).get("code"), "INTERNAL")
            self.assertTrue(self.transport.await_args.kwargs["sudo"])
        self.assertEqual(self.transport.await_count, 5)

    async def test_global_concurrency(self):
        active = peak = 0

        async def handler(ctx):
            nonlocal active, peak
            active += 1
            peak = max(active, peak)
            await asyncio.sleep(0)
            active -= 1
            return {"hosts": []}

        with patch.dict(HANDLERS, {"list_hosts": handler}):
            calls = [self.gateway.call("operator", "list_hosts", {}) for _ in range(5)]
            results = await asyncio.gather(*calls)
        self.assertEqual(peak, 1)
        self.assertTrue(all(not check_result(result) and "data" in result for result in results))

    async def test_label_redacted_in_audit_and_evidence(self):
        node = replace(self.config.hosts["node"], labels={"token": "EXAMPLE"})
        config = replace(self.config, hosts={"node": node})
        gateway = Gateway(config, self.transport, ":memory:")
        self.addCleanup(gateway.close)
        result = await gateway.call("operator", "list_hosts", {"label": "token=EXAMPLE"})
        self.assertEqual(check_result(result), [])
        self.assertEqual(result["data"]["hosts"][0]["labels"]["token"], "[REDACTED]")
        self.assertNotIn("EXAMPLE", str(gateway.audit.list_events()))

    async def test_evidence_failure_finishes_audit(self):
        with patch.object(self.gateway.audit, "put_evidence", side_effect=OSError):
            await self.error("AUDIT_UNAVAILABLE", {}, "list_hosts")
        self.assertEqual(self.gateway.audit.list_events()[-1]["status"], "AUDIT_UNAVAILABLE")

    async def test_all_commands_denied(self):
        self.transport.return_value = ExecResult(1, b"", b"not allowed EXAMPLE", False, False, None)
        await self.error("PERMISSION_DENIED")
        self.assertEqual(self.transport.await_count, 10)

    async def test_context_redaction_count(self):
        ctx = ToolContext(self.config, self.transport, None, {}, ())
        self.assertEqual(ctx.redact_cmdline("app --password=EXAMPLE"), "app --password=[REDACTED]")
        self.assertEqual(ctx.redact_text("token=EXAMPLE"), "token=[REDACTED]")
        self.assertEqual(ctx.redactions, 2)
