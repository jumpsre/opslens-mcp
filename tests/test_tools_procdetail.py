import json
from dataclasses import replace
from unittest.mock import patch

from opslens import catalog
from test_tools_processes import EXAMPLES, ToolCase, fixture

TOOL = "get_process_detail"
ARGS = {"host_id": "app-01", "pid": 2314}


class DetailToolCase(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        config = self.gateway.config
        hosts = {name: replace(host, tool_groups=("processes", "files", "resources"))
                 for name, host in config.hosts.items()}
        self.gateway.config = replace(config, hosts=hosts)

    async def check_invalid(self, tool):
        for args in json.loads((EXAMPLES / f"{tool}.args.json").read_text())["invalid"]:
            with self.subTest(args=args):
                result = await self.checked(tool, args)
                self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
                self.assertEqual(self.calls, [])

    def assert_secret_absent(self, result):
        self.assertNotIn("S3cr3t-EXAMPLE", str(result))
        db = self.gateway.audit._db
        for query in ("SELECT * FROM evidence", "SELECT * FROM audit_event"):
            rows = db.execute(query).fetchall()
            self.assertTrue(rows)
            self.assertNotIn("S3cr3t-EXAMPLE", str([tuple(row) for row in rows]))


class ProcessDetailTests(DetailToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        for name in ("detail", "status", "limits", "fds"):
            self.respond("proc." + name, fixture("procdetail", name), pid=2314)
        self.respond("proc.detail_comm", fixture("processes", "comm"), pid=2314)

    async def test_invalid_and_metadata(self):
        await self.check_invalid(TOOL)
        result = await self.checked(TOOL, {"host_id": "meta", "pid": 2314})
        self.assertEqual(result["error"]["code"], "DENIED")
        self.assertEqual(self.calls, [])

    async def test_detail(self):
        result = await self.success(TOOL, pid=2314)
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertEqual(data["comm"], "example worker")
        self.assertEqual(data["state"], "S (sleeping)")
        self.assertEqual(data["limits"]["open_files"], {"soft": 1024, "hard": 65536})
        self.assertEqual(data["open_fds"], 4)

    async def test_missing_and_timeout(self):
        self.respond("proc.detail", code=1, pid=2314)
        result = await self.checked(TOOL, ARGS)
        self.assertEqual(result["error"], {"code": "UNSUPPORTED", "message": "Process not found.",
                                           "details": {"reason": "process_not_found"}})
        self.respond("proc.detail", code=124, pid=2314)
        result = await self.checked(TOOL, ARGS)
        self.assertEqual(result["error"]["code"], "TIMEOUT")
        self.assertEqual(len(self.calls), 2)

    async def test_fallback_after_exit(self):
        for entry in ("proc.detail_comm", "proc.status", "proc.limits", "proc.fds"):
            self.respond(entry, code=1, pid=2314)
        result = await self.success(TOOL, pid=2314)
        self.assertEqual(result["data"]["comm"], "worker")
        for field in ("state", "threads", "swap_kib", "limits", "open_fds"):
            self.assertIsNone(result["data"][field])
        self.assertCountEqual([g["field"] for g in result["gaps"]], ["comm", "state", "limits", "open_fds"])

    async def test_supplement_connection_failure(self):
        for entry in ("proc.detail_comm", "proc.status", "proc.limits", "proc.fds"):
            key = catalog.render(entry, pid=2314), False
            self.outputs[key] = replace(self.outputs[key], failure="connect", stdout=b"", exit_code=None)
        result = await self.success(TOOL, pid=2314)
        self.assertEqual(result["data"]["comm"], "worker")
        self.assertIsNone(result["data"]["state"])
        self.assertIsNone(result["data"]["limits"])
        self.assertIsNone(result["data"]["open_fds"])
        self.assertEqual([g["code"] for g in result["gaps"]], ["PARSE_FAILED"] * 4)

    async def test_permission_denied(self):
        self.respond("proc.fds", code=2, stderr=b"ls: Permission denied", pid=2314)
        result = await self.success(TOOL, pid=2314)
        self.assertIsNone(result["data"]["open_fds"])
        self.assertEqual(result["gaps"], json.loads((EXAMPLES / f"{TOOL}.valid.json").read_text())["gaps"])

    async def test_cmdline(self):
        row = fixture("procdetail", "detail").rstrip() + b" --password=S3cr3t-EXAMPLE " + b"x" * 4100
        self.respond("proc.detail", row, pid=2314)
        result = await self.success(TOOL, pid=2314)
        self.assertEqual(len(result["data"]["cmdline"]), 4096)
        self.assertIn("[REDACTED]", result["data"]["cmdline"])
        self.assert_secret_absent(result)
        with patch("opslens.redact.redact_cmdline", side_effect=ValueError):
            hidden = await self.success(TOOL, host_id="restricted", pid=2314)
            self.assertIsNone(hidden["data"]["cmdline"])
            self.assertEqual(hidden["gaps"][0]["code"], "WITHHELD_BY_POLICY")
            error = await self.checked(TOOL, ARGS)
            self.assertEqual(error["error"]["code"], "REDACTION_FAILED")
            self.assert_secret_absent(error)
