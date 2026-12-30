import json
from unittest.mock import patch

from test_tools_accounts import SecurityToolCase
from test_tools_processes import fixture


class SudoTests(SecurityToolCase):
    async def test_invalid(self):
        await self.invalid("get_sudo_rules")

    async def test_rules(self):
        self.respond("sudo.rules_sudo", fixture("sudoers", "cvtsudoers"))
        result = await self.success("get_sudo_rules", host_id="restricted")
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertEqual(data["total_count"], 3)
        self.assertEqual(data["unrestricted"], ["root", "%wheel"])
        self.assertEqual(data["nopasswd_unrestricted"], ["%wheel"])
        self.assertIn("!/usr/sbin/sshd -T", data["rules"][1]["commands"])
        self.assertEqual(data["rules"][2]["run_as"], ["root"])
        self.assertEqual(data["rules"][2]["commands"], [
            "/sbin/sshd -T", "/usr/sbin/sshd -T",
            "/bin/lslogins -p -a --export --time-format=iso",
            "/usr/bin/lslogins -p -a --export --time-format=iso",
            "/bin/passwd -S -a", "/usr/bin/passwd -S -a",
        ])
        self.assertEqual([sudo for _, sudo in self.calls], [True])

    async def test_aliases(self):
        self.respond("sudo.rules_sudo", fixture("sudoers", "cvtsudoers", "ubuntu2204"))
        data = (await self.success("get_sudo_rules"))["data"]
        first, second = data["rules"]
        self.assertEqual(first["principals"], ["%sudo", "%:example", "+example2"])
        self.assertEqual(first["commands"], ["/usr/sbin/sshd -T"])
        self.assertEqual(second["commands"], ["UNKNOWN", "!ALL"])
        self.assertEqual(data["unrestricted"], [])

    async def test_permission(self):
        self.respond("sudo.rules_sudo", code=1, stderr=b"a password is required")
        for host in ("plain", "app-01"):
            result = await self.checked("get_sudo_rules", {"host_id": host})
            self.assertEqual(result["error"]["code"], "PERMISSION_DENIED")
            self.assertEqual(result["error"]["details"]["reason"], "sudo_rule")
            self.assertEqual(len(self.calls), int(host != "plain"))

    async def test_errors(self):
        for code in (127, 0, 124):
            self.respond("sudo.rules_sudo", b"bad", code=code)
            result = await self.checked("get_sudo_rules", {"host_id": "app-01"})
            self.assertEqual(result["error"]["code"], "TIMEOUT" if code == 124 else "UNSUPPORTED")

    async def test_limits_and_redaction(self):
        command = "example --password S3cr3t-EXAMPLE " + "x" * 501
        spec = {"User_List": ["first"], "Cmnd_Specs": [
            {"Commands": [command] + ["example"] * 199 + ["ALL"]},
            *[{"Commands": ["example"]}] * 499,
        ]}
        last = {"User_List": ["last"], "Cmnd_Specs": [
            {"Commands": ["ALL"], "Options": [{"authenticate": False}]}
        ]}
        self.respond("sudo.rules_sudo", json.dumps({"User_Specs": [spec, last]}).encode())
        result = await self.success("get_sudo_rules")
        data = result["data"]
        self.assertEqual(data["total_count"], 501)
        self.assertEqual(len(data["rules"]), 500)
        commands = data["rules"][0]["commands"]
        self.assertEqual(len(commands), 200)
        self.assertEqual(len(commands[0]), 500)
        self.assertNotIn("S3cr3t-EXAMPLE", str(result))
        self.assertEqual(data["unrestricted"], ["first", "last"])
        self.assertEqual(data["nopasswd_unrestricted"], ["last"])
        self.assertEqual(result["gaps"][0]["code"], "TRUNCATED")

    async def test_fail_closed(self):
        self.respond("sudo.rules_sudo", fixture("sudoers", "cvtsudoers"))
        with patch("opslens.redact.redact_cmdline", side_effect=ValueError):
            result = await self.checked("get_sudo_rules", {"host_id": "app-01"})
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
