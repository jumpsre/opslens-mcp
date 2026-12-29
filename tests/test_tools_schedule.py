from dataclasses import replace
from unittest.mock import patch

from test_tools_processes import ToolCase, fixture

TOOL = "get_scheduled_tasks"
PATH = "/etc/cron.d/0hourly"


class ScheduleTests(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        hosts = self.gateway.config.hosts
        for name, host in hosts.items():
            hosts[name] = replace(host, tool_groups=("files",))
        for entry in ("cron.files", "cron.users_sudo", "timer.units", "timer.list"):
            self.respond(entry, fixture("schedule", entry.replace(".", "-").replace("_", "-")))
        self.respond("cron.system", b"TOKEN=S3cr3t-EXAMPLE\n")
        self.respond("cron.read", b"password=S3cr3t-EXAMPLE\n", cron_file=PATH)

    async def test_invalid(self):
        await self.invalid(TOOL)

    async def test_complete_and_storage(self):
        result = await self.success(TOOL)
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertEqual(data["crontab"], {"path": "/etc/crontab", "content": "TOKEN=[REDACTED]\n"})
        self.assertEqual(data["cron_d"], [{"path": PATH, "content": "password=[REDACTED]\n"}])
        self.assertEqual(data["periodic"]["daily"], ["logrotate"])
        self.assertEqual(data["user_crontabs"], ["example", "example2"])
        self.assertEqual(data["timers"][1]["activates"], "fstrim.service")
        self.assertNotIn("S3cr3t-EXAMPLE", str(result) + str(self.gateway.audit.list_events()))

    async def test_sudo_disabled_or_denied(self):
        self.respond("cron.users_sudo", code=1, stderr=b"sudo: a password is required")
        for host in ("plain", "app-01"):
            self.calls.clear()
            result = await self.success(TOOL, host_id=host)
            self.assertEqual(any(sudo for _, sudo in self.calls), host == "app-01")
            self.assertIsNone(result["data"]["user_crontabs"])
            gap, = result["gaps"]
            self.assertEqual((gap["code"], gap["field"]), ("PERMISSION_DENIED", "user_crontabs"))

    async def test_restricted(self):
        result = await self.success(TOOL, host_id="restricted")
        self.assertEqual([argv[0] for argv, _ in self.calls], ["find", "find", "systemctl", "systemctl"])
        self.assertIsNone(result["data"]["cron_d"][0]["content"])
        self.assertIsNone((result["data"]["crontab"] or {}).get("content"))
        self.assertEqual([g["code"] for g in result["gaps"]], ["WITHHELD_BY_POLICY"])
        self.assertEqual(result["data"]["user_crontabs"], ["example", "example2"])

    async def test_limits(self):
        paths = [f"/etc/cron.d/job{i}" for i in range(51)]
        self.respond("cron.files", "\n".join(paths).encode())
        for path in paths[:50]:
            self.respond("cron.read", b"job", cron_file=path)
        result = await self.success(TOOL)
        self.assertEqual([row["path"] for row in result["data"]["cron_d"]], paths[:50])
        self.assertEqual([argv[-1] for argv, _ in self.calls if argv[-1] in paths], paths[:50])
        self.assertEqual(result["gaps"][0]["code"], "TRUNCATED")

    async def test_partial_find_missing_file_and_failed_timers(self):
        self.respond("cron.system", code=1)
        self.respond("cron.files", fixture("schedule", "cron-files"), code=1)
        self.respond("cron.read", code=1, stderr=b"Permission denied", cron_file=PATH)
        self.respond("timer.list", code=127)
        result = await self.success(TOOL)
        self.assertIsNone(result["data"]["crontab"])
        self.assertEqual(result["data"]["cron_d"], [{"path": PATH, "content": None}])
        self.assertEqual(result["data"]["timers"], [])
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["PERMISSION_DENIED", "UNSUPPORTED"])

    async def test_invalid_paths_and_timer_rows(self):
        self.respond("cron.files", b"/etc/cron.d/..\n/etc/cron.d/.\n/etc/cron.d/a/b\n/etc/cron.d/0hourly")
        self.respond("timer.units", b"malformed")
        result = await self.success(TOOL)
        self.assertEqual([argv[-1] for argv, _ in self.calls if argv[0] == "head"], ["/etc/crontab", PATH])
        self.assertEqual(result["data"]["timers"], [])
        self.assertEqual({g["code"] for g in result["gaps"]}, {"PARSE_FAILED"})

    async def test_byte_limit_and_binary(self):
        self.respond("cron.system", b"job\n" + b"x" * 65531 + b"\xe4")
        self.respond("cron.read", b"bad\0data", cron_file=PATH)
        result = await self.success(TOOL)
        self.assertEqual(result["data"]["crontab"]["content"], "job\n")
        self.assertIsNone(result["data"]["cron_d"][0]["content"])
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["TRUNCATED", "PARSE_FAILED"])

    async def test_redaction_failure(self):
        with patch("opslens.redact.redact_text", side_effect=ValueError):
            result = await self.checked(TOOL, {"host_id": "app-01"})
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
        self.assertEqual(self.gateway.audit._db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)
