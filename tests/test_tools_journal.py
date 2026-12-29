import json
from dataclasses import replace
from unittest.mock import patch

from test_tools_processes import EXAMPLES, ToolCase

TOOL = "read_journal"
UNIT = "orders.service"
ARGS = {"host_id": "app-01", "unit": UNIT}


class JournalTests(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        hosts = self.gateway.config.hosts
        for name, host in hosts.items():
            hosts[name] = replace(host, tool_groups=("logs",))

    def journal(self, output=b"", **kwargs):
        self.respond("log.journal_unit", output, unit=UNIT, priority="info", minutes=60, **kwargs)

    async def test_invalid_and_denied_before_transport(self):
        await self.invalid(TOOL)
        for args in ({}, {"source": "unit"}, {"source": "kernel", "unit": UNIT}):
            result = await self.checked(TOOL, {"host_id": "app-01", **args})
            self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
        result = await self.checked(TOOL, {**ARGS, "host_id": "restricted"})
        self.assertEqual(result["error"]["code"], "DENIED")
        self.assertEqual(self.calls, [])

    async def test_unit_defaults_and_storage(self):
        lines = json.loads((EXAMPLES / "read_journal.valid.json").read_text())["data"]["lines"]
        self.journal("\n".join(lines).encode() + b"\napp: password=S3cr3t-EXAMPLE\n")
        result = await self.success(TOOL, unit=UNIT)
        self.assertEqual(result["data"], {
            "source": "unit", "unit": UNIT, "priority": "info", "since_minutes": 60,
            "scanned_lines": 3, "matched_lines": 3, "truncated": False,
            "lines": [*lines, "app: password=[REDACTED]"],
        })
        self.assertNotIn("S3cr3t-EXAMPLE", str(result) + str(self.gateway.audit.list_events()))
        filtered = await self.success(TOOL, unit=UNIT, contains="[redacted]")
        self.assertEqual(filtered["data"]["matched_lines"], 1)

    async def test_kernel_filter_and_limit(self):
        self.respond("log.journal_kernel", b"OOM old\noom new\nother\nOOM last", minutes=1, priority="err")
        result = await self.success(TOOL, source="kernel", since_minutes=1, priority="err",
                                    contains="oom", max_lines=2)
        self.assertEqual(result["data"], {
            "source": "kernel", "unit": None, "since_minutes": 1, "priority": "err",
            "scanned_lines": 4, "matched_lines": 3, "lines": ["oom new", "OOM last"], "truncated": True,
        })

    async def test_empty_and_scan_limit(self):
        self.journal(code=1)
        data = (await self.success(TOOL, unit=UNIT))["data"]
        self.assertEqual(data["lines"], [])
        self.assertFalse(data["truncated"])
        self.journal(b"\n" * 4999 + b"match\n")
        data = (await self.success(TOOL, unit=UNIT, contains="match"))["data"]
        self.assertEqual(data["scanned_lines"], 5000)
        self.assertEqual(data["lines"], ["match"])
        self.assertTrue(data["truncated"])

    async def test_permission_overrides_exit_and_output(self):
        warnings = (b"not seeing messages from other users", b"insufficient permissions")
        for code, warning in enumerate(warnings):
            self.journal(b"partial text", code=code, stderr=warning)
            result = await self.checked(TOOL, ARGS)
            self.assertEqual(result["error"]["code"], "PERMISSION_DENIED")
            self.assertEqual(result["error"]["details"], {"reason": "journal_group"})
            self.assertNotIn("partial text", str(result))
        self.assertEqual(self.gateway.audit._db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)

    async def test_byte_truncation_and_binary(self):
        self.journal(b"complete\npartial\xe4", truncated=True)
        result = await self.success(TOOL, unit=UNIT)
        self.assertEqual(result["data"]["lines"], ["complete"])
        self.assertTrue(result["data"]["truncated"])
        self.assertEqual(result["gaps"][0]["code"], "TRUNCATED")
        self.journal(b"bad\0data")
        result = await self.checked(TOOL, ARGS)
        self.assertEqual(result["error"]["details"], {"reason": "binary_file"})

    async def test_failures(self):
        for code, expected in ((124, "TIMEOUT"), (127, "UNSUPPORTED")):
            self.journal(code=code)
            self.assertEqual((await self.checked(TOOL, ARGS))["error"]["code"], expected)
        self.journal(b"password=S3cr3t-EXAMPLE")
        with patch("opslens.redact.redact_text", side_effect=ValueError):
            result = await self.checked(TOOL, ARGS)
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
        self.assertNotIn("S3cr3t-EXAMPLE", str(result) + str(self.gateway.audit.list_events()))
