import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.accounts import (
    NON_LOGIN_SHELLS, PRIVILEGED_GROUPS, build_accounts, parse_group, parse_lslogins, parse_passwd,
)

FIXTURES = Path(__file__).parent / "fixtures" / "accounts"


class AccountsTests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(set(PRIVILEGED_GROUPS), {
            "root", "wheel", "sudo", "admin", "docker", "disk", "lxd", "shadow", "adm", "systemd-journal",
        })
        self.assertEqual(NON_LOGIN_SHELLS, {"nologin", "false", "sync", "shutdown", "halt"})

    def test_contract(self):
        schema = load(SCHEMAS / "tools/get_accounts.json")
        for distro in ("rocky8", "ubuntu2204"):
            with self.subTest(distro=distro):
                def fixture(command: str) -> str:
                    return (FIXTURES / f"{distro}-{command}.txt").read_text()

                passwd, a = parse_passwd(fixture("passwd"))
                groups, b = parse_group(fixture("group"))
                logins, c = parse_lslogins(fixture("lslogins"))
                self.assertEqual((a, b, c), (0, 0, 0))
                data = build_accounts(passwd, groups, logins)
                self.assertEqual(validate(data, schema), [])
                self.assertTrue(data["password_status_available"])
                self.assertEqual(data["total_count"], 3)
                self.assertEqual(data["uid0_accounts"], ["root"])
                root, service, example = data["accounts"]
                self.assertTrue(root["can_login"])
                self.assertFalse(service["can_login"])
                self.assertEqual([row["system"] for row in data["accounts"]], [False, True, False])
                self.assertTrue(service["password_locked"])
                self.assertEqual(root["password_max_days"], 99999)
                if distro == "rocky8":
                    self.assertEqual(root["password_last_change"], "Mar  1, 2026")
                    self.assertEqual(data["privileged_groups"], {"root": ["root"], "wheel": [
                        "example", "example2",
                    ]})
                    self.assertIs(example["password_empty"], True)
                    self.assertIs(example["password_locked"], False)
                    self.assertEqual(example["password_max_days"], 0)
                else:
                    self.assertEqual(data["privileged_groups"], {
                        "root": ["root"], "sudo": ["example"], "adm": ["example"],
                    })
                    self.assertEqual(logins["example"], dict.fromkeys(("empty", "locked", "last_change",
                                                                     "max_days")))

    def test_unavailable_and_login_shells(self):
        shells = ["", "/bin/false", "sync", "/sbin/shutdown", "halt", "nologin", "/bin/bash"]
        rows, _ = parse_passwd("\n".join(f"example{i}:x:0:0::/:{s}" for i, s in enumerate(shells)))
        data = build_accounts(rows, {}, None)
        self.assertFalse(data["password_status_available"])
        self.assertEqual(data["uid0_accounts"], [row["user"] for row in rows])
        self.assertEqual([a["can_login"] for a in data["accounts"]], [False] * 6 + [True])
        for account in data["accounts"]:
            for key in ("empty", "locked", "last_change", "max_days"):
                self.assertIsNone(account["password_" + key])

    def test_invalid_rows(self):
        login = 'USER="example" PWD-EMPTY="1" PWD-LOCK="0" PWD-CHANGE="" PWD-MAX=""'
        for parse, good, bad in (
            (parse_passwd, "example:x:1:2::/:", ["+::::::", "bad", "a:x:-1:0::/:", "a:x:1:2::::"]),
            (parse_group, "sudo:x:27:", ["bad", "a:x:-1:", "a:x:1::", "a:x:" + "9" * 5000 + ":"]),
            (parse_lslogins, login, [login[:-1], "USER=example", login.replace('="1"', '="2"')]),
        ):
            with self.subTest(parser=parse.__name__):
                self.assertEqual(parse("")[1], 0)
                with self.assertRaises(ParseError):
                    parse("\n".join(bad))
                rows, count = parse("\n".join([good, *bad]))
                self.assertEqual(count, len(bad))
                self.assertEqual(len(rows), 1)
        self.assertIs(parse_lslogins(login)[0]["example"]["empty"], True)
