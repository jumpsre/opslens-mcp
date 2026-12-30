import json
from dataclasses import replace

from test_tools_processes import EXAMPLES, ToolCase, fixture


BASE_CALLS = [(("cat", "/etc/passwd"), False), (("cat", "/etc/group"), False)]
LOGINS = (("lslogins", "-p", "-a", "--export", "--time-format=iso"), True)
VERSION = (("lslogins", "--version"), False)
PWSTATUS = (("passwd", "-S", "-a"), True)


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
        self.respond("acct.lslogins_version", b"lslogins from util-linux 2.37.4")

    def modern_host(self):
        self.respond("acct.passwd", fixture("accounts", "passwd", "ubuntu2404"))
        self.respond("acct.lslogins_sudo", fixture("accounts", "lslogins", "ubuntu2404"))
        self.respond("acct.lslogins_version", b"lslogins from util-linux 2.39.3")
        self.respond("acct.pwstatus_sudo", fixture("accounts", "pwstatus", "ubuntu2404"))

    async def test_invalid(self):
        await self.invalid("get_accounts")

    async def test_accounts(self):
        result = await self.success("get_accounts", host_id="restricted")
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertTrue(data["password_status_available"])
        self.assertEqual(data["privileged_groups"], {"root": ["root"], "wheel": ["example", "example2"]})
        root, service, user = data["accounts"]
        self.assertEqual(self.calls, BASE_CALLS + [LOGINS, VERSION])
        self.assertEqual(data["password_empty_source"], "lslogins")
        self.assertIs(root["password_locked"], True)
        self.assertEqual(root["password_max_days"], 99999)
        self.assertTrue(service["system"] and service["password_locked"])
        self.assertFalse(service["can_login"])
        self.assertTrue(user["password_empty"])
        self.assertNotIn("Example service", str(result))

    async def test_lslogins_failures_preserve_gap_without_fallback(self):
        for options, expected in (
            ({"code": 124}, "TIMEOUT"),
            ({"stdout": fixture("accounts", "lslogins"), "truncated": True}, "TRUNCATED"),
            ({"stdout": b"invalid"}, "PARSE_FAILED"),
            ({"stdout": b""}, "PARSE_FAILED"),
        ):
            with self.subTest(expected=expected):
                self.restart_gateway()
                self.respond("acct.lslogins_sudo", **options)
                result = await self.success("get_accounts")
                self.assertEqual(self.calls, BASE_CALLS + [LOGINS])
                gap, = result["gaps"]
                self.assertEqual((gap["field"], gap["code"]), ("accounts[].password_empty", expected))
                self.assertFalse(result["data"]["password_status_available"])
                self.assertIsNone(result["data"]["password_empty_source"])

    async def test_unavailable_status(self):
        example = json.loads((EXAMPLES / "get_accounts.nosudo.valid.json").read_text())
        for host, code in (("plain", 0), ("app-01", 1), ("app-01", 2)):
            self.restart_gateway()
            self.respond("acct.lslogins_sudo", code=code, stderr=b"not allowed")
            result = await self.success("get_accounts", host_id=host)
            expected = BASE_CALLS.copy()
            if host != "plain":
                expected.append(LOGINS)
            self.assertEqual(self.calls, expected)
            self.assertFalse(result["data"]["password_status_available"])
            for account in result["data"]["accounts"]:
                for key in ("password_empty", "password_locked", "password_last_change", "password_max_days"):
                    self.assertIsNone(account[key])
            if code == 2:
                self.assertEqual(result["gaps"][0]["code"], "UNSUPPORTED")
            else:
                self.assertEqual(result["gaps"], example["gaps"])

    async def test_modern_or_unknown_version(self):
        for version in (b"2.39.3", b"2.38", b"unknown"):
            with self.subTest(version=version):
                self.restart_gateway()
                self.modern_host()
                self.respond("acct.lslogins_version", version)
                result = await self.success("get_accounts")
                self.assertEqual(self.calls, BASE_CALLS + [LOGINS, VERSION, PWSTATUS])
                self.assertEqual(result["gaps"], [])
                data = result["data"]
                self.assertEqual(data["password_empty_source"], "passwd")
                self.assertEqual(data["accounts"][0]["password_last_change"], "2026-02-10")
                self.assertEqual([(a["password_empty"], a["password_locked"]) for a in data["accounts"]],
                                 [(False, True), (False, True), (True, False), (False, False)])

    async def test_ambiguous_without_pwstatus(self):
        for code, err, expected in ((1, b"not allowed", "PERMISSION_DENIED"), (2, b"usage", "UNSUPPORTED"),
                                    (0, b"", "UNSUPPORTED")):
            with self.subTest(code=code):
                self.restart_gateway()
                self.modern_host()
                self.respond("acct.pwstatus_sudo", b"EXAMPLE X", code, err)
                result = await self.success("get_accounts")
                gap, = result["gaps"]
                self.assertEqual((gap["field"], gap["code"]), ("accounts[].password_empty", expected))
                self.assertNotIn("EXAMPLE", gap["detail"])
                data = result["data"]
                self.assertEqual(data["password_empty_source"], "lslogins")
                self.assertEqual([(a["password_empty"], a["password_locked"]) for a in data["accounts"]],
                                 [(None, None), (False, True), (None, None), (False, False)])

    async def test_missing_lslogins(self):
        self.modern_host()
        self.respond("acct.lslogins_sudo", code=127)
        result = await self.success("get_accounts")
        self.assertEqual(self.calls, BASE_CALLS + [LOGINS, PWSTATUS])
        data = result["data"]
        self.assertTrue(data["password_status_available"])
        self.assertEqual(data["password_empty_source"], "passwd")
        for row in data["accounts"]:
            self.assertIsNone(row["password_last_change"])
            self.assertIsNone(row["password_max_days"])
            self.assertIsNotNone(row["password_locked"])
            self.assertIsNotNone(row["password_empty"])

    async def test_both_programs_unavailable(self):
        self.respond("acct.lslogins_sudo", code=127)
        self.respond("acct.pwstatus_sudo", code=2)
        result = await self.success("get_accounts")
        self.assertFalse(result["data"]["password_status_available"])
        self.assertIsNone(result["data"]["password_empty_source"])
        gap, = result["gaps"]
        self.assertEqual((gap["field"], gap["code"]), ("accounts[].password_empty", "UNSUPPORTED"))

    async def test_no_gap_when_all_local_flags_known(self):
        self.modern_host()
        self.respond("acct.passwd", b"exampled:x:1:1::/:/bin/false")
        self.respond("acct.pwstatus_sudo", code=2)
        result = await self.success("get_accounts")
        self.assertEqual(self.calls, BASE_CALLS + [LOGINS, VERSION, PWSTATUS])
        self.assertEqual(result["gaps"], [])
        self.assertEqual(result["data"]["password_empty_source"], "lslogins")

    async def test_partial_override_and_bad_dates(self):
        self.modern_host()
        self.respond("acct.lslogins_version", code=1)
        self.respond("acct.pwstatus_sudo", b"root L\nexample NP\nexample2 L")
        text = fixture("accounts", "lslogins", "ubuntu2404")
        self.respond("acct.lslogins_sudo", text.replace(b"2026-02-10", b"Feb 10").replace(
            b"2026-02-11", b"1970-01-01"))
        result = await self.success("get_accounts")
        gap, = result["gaps"]
        self.assertEqual((gap["field"], gap["code"]), ("accounts[].password_last_change", "UNSUPPORTED"))
        rows = result["data"]["accounts"]
        self.assertTrue(all(row["password_last_change"] is None for row in rows))
        self.assertTrue(rows[1]["password_locked"])
        self.assertTrue(rows[3]["password_locked"])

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
