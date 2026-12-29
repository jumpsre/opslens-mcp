import json
from dataclasses import replace

from test_tools_processes import EXAMPLES, ToolCase, fixture


class SecurityToolCase(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        config = self.gateway.config
        hosts = {name: replace(host, tool_groups=("security",)) for name, host in config.hosts.items()}
        self.gateway.config = replace(config, hosts=hosts)


class AccountTests(SecurityToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        for name in ("passwd", "group"):
            self.respond("acct." + name, fixture("accounts", name))
        self.respond("acct.lslogins_sudo", fixture("accounts", "lslogins"))

    async def test_invalid(self):
        await self.invalid("get_accounts")

    async def test_accounts(self):
        result = await self.success("get_accounts", host_id="restricted")
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertTrue(data["password_status_available"])
        self.assertEqual(data["privileged_groups"], {"root": ["root"], "wheel": ["example", "example2"]})
        root, service, user = data["accounts"]
        self.assertEqual(root["password_max_days"], 99999)
        self.assertTrue(service["system"] and service["password_locked"])
        self.assertFalse(service["can_login"])
        self.assertTrue(user["password_empty"])
        self.assertNotIn("Example service", str(result))

    async def test_unavailable_status(self):
        example = json.loads((EXAMPLES / "get_accounts.nosudo.valid.json").read_text())
        for host, code in (("plain", 0), ("app-01", 1), ("app-01", 127)):
            self.restart_gateway()
            self.respond("acct.lslogins_sudo", code=code, stderr=b"not allowed")
            result = await self.success("get_accounts", host_id=host)
            expected = [(("cat", "/etc/passwd"), False), (("cat", "/etc/group"), False)]
            if host != "plain":
                expected.append((("lslogins", "-p", "-a", "--export"), True))
            self.assertEqual(self.calls, expected)
            self.assertFalse(result["data"]["password_status_available"])
            for account in result["data"]["accounts"]:
                for key in ("password_empty", "password_locked", "password_last_change", "password_max_days"):
                    self.assertIsNone(account[key])
            if code == 127:
                self.assertEqual(result["gaps"][0]["code"], "UNSUPPORTED")
            else:
                self.assertEqual(result["gaps"], example["gaps"])

    async def test_group_failure_and_passwd_failure(self):
        self.respond("acct.group", code=1)
        result = await self.success("get_accounts")
        self.assertEqual(result["data"]["privileged_groups"], {"root": ["root"]})
        self.assertEqual(result["gaps"][0]["field"], "privileged_groups")
        self.respond("acct.passwd", code=124)
        result = await self.checked("get_accounts", {"host_id": "app-01"})
        self.assertEqual(result["error"]["code"], "TIMEOUT")

    async def test_partial_records(self):
        for name in ("passwd", "group", "lslogins"):
            entry = "acct.lslogins_sudo" if name == "lslogins" else "acct." + name
            self.respond(entry, fixture("accounts", name, "ubuntu2204") + b"\nbad\n")
        result = await self.success("get_accounts")
        self.assertEqual([g["code"] for g in result["gaps"]], ["PARSE_FAILED"] * 3)
        self.assertTrue(result["data"]["accounts"][0]["password_locked"])
        self.assertEqual(result["data"]["privileged_groups"]["sudo"], ["example"])

    async def test_limits_and_malformed_status(self):
        self.respond("acct.passwd", b"user:x:1:10::/password=S3cr3t-EXAMPLE:/bin/bash\n" * 2001)
        self.respond("acct.lslogins_sudo", b"bad")
        result = await self.success("get_accounts")
        self.assertEqual(result["data"]["total_count"], 2001)
        self.assertEqual(len(result["data"]["accounts"]), 2000)
        self.assertFalse(result["data"]["password_status_available"])
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["TRUNCATED", "PARSE_FAILED"])
        self.assertNotIn("S3cr3t-EXAMPLE", str(result))
