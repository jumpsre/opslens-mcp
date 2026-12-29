from functools import partial
from unittest.mock import patch

from opslens.tools import HANDLERS
from opslens.tools.updates import get_pending_updates
from test_tools_firewall import SecurityCase
from test_tools_processes import fixture

TOOL = "get_pending_updates"


class UpdateTests(SecurityCase):
    async def test_invalid(self):
        await self.check_invalid(TOOL)

    async def test_ubuntu_cache_age(self):
        for entry in ("apt", "apt-cache", "reboot"):
            self.respond("upd." + entry.replace("-", "_"), fixture("updates", entry, "ubuntu2204"))
        handler = partial(get_pending_updates, clock=lambda: 1704067200 + 4501)
        with patch.dict(HANDLERS, {TOOL: handler}):
            result = await self.success(TOOL, host_id="plain")
        self.assertEqual([sudo for _, sudo in self.calls], [False] * 3)
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertEqual(data["cache_age_hours"], 1.3)
        self.assertTrue(data["reboot_required"])
        self.assertEqual((data["total_count"], data["security_count"]), (3, 1))
        self.assertEqual([row["name"] for row in data["packages"]], ["openssl", "libexample:amd64", "vim"])
        self.assertIsNone(data["packages"][1]["current"])

    async def test_missing_apt(self):
        self.respond("upd.apt", code=127)
        result = await self.checked(TOOL, {"host_id": "plain"})
        self.assertEqual(result["error"]["code"], "UNSUPPORTED")
        self.assertEqual(result["error"]["details"]["reason"], "package_manager_unsupported")
        self.assertEqual(len(self.calls), 1)

    async def test_optional_failures(self):
        self.respond("upd.apt", fixture("updates", "apt", "debian12"))
        self.respond("upd.apt_cache", b"invalid")
        self.respond("upd.reboot", code=1)
        result = await self.success(TOOL, host_id="meta")
        self.assertEqual(result["data"]["security_count"], 1)
        self.assertIsNone(result["data"]["cache_age_hours"])
        self.assertIsNone(result["data"]["reboot_required"])
        fields = [gap["field"] for gap in result["gaps"]]
        self.assertCountEqual(fields, ["cache_age_hours", "reboot_required"])

    async def test_counts_before_limit(self):
        rows = [f"Inst pkg{i:03} (2 stable-security [amd64])" for i in range(500, -1, -1)]
        rows.extend(["Inst aaa (1 stable [amd64])", "Inst broken"])
        self.respond("upd.apt", "\n".join(rows).encode())
        self.respond("upd.apt_cache", code=1)
        self.respond("upd.reboot", code=2)
        result = await self.success(TOOL)
        data = result["data"]
        self.assertIs(data["reboot_required"], False)
        self.assertEqual((data["total_count"], data["security_count"]), (502, 501))
        self.assertEqual([row["name"] for row in data["packages"]], [f"pkg{i:03}" for i in range(500)])
        self.assertCountEqual([gap["code"] for gap in result["gaps"]],
                              ["TRUNCATED", "PARSE_FAILED", "UNSUPPORTED"])
