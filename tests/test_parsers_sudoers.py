import json
import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.sudoers import parse_cvtsudoers

FIXTURES = Path(__file__).parent / "fixtures" / "sudoers"


class SudoersTests(unittest.TestCase):
    def fixture(self, distro: str) -> dict:
        data = parse_cvtsudoers((FIXTURES / f"{distro}-cvtsudoers.txt").read_text())
        schema = load(SCHEMAS / "tools/get_sudo_rules.json")
        self.assertEqual(validate({**data, "total_count": len(data["rules"])}, schema), [])
        return data

    def test_rocky(self):
        data = self.fixture("rocky8")
        root, wheel, readonly = data["rules"]
        self.assertEqual(root, {
            "principals": ["root"], "hosts": ["ALL"], "run_as": ["ALL"],
            "commands": ["ALL"], "nopasswd": False,
        })
        self.assertEqual(wheel["commands"], ["ALL", "!/usr/sbin/sshd -T"])
        self.assertTrue(wheel["nopasswd"])
        self.assertEqual(readonly["run_as"], ["root"])
        self.assertEqual(readonly["commands"], [
            "/sbin/sshd -T", "/usr/sbin/sshd -T",
            "/bin/lslogins -p -a --export --time-format=iso",
            "/usr/bin/lslogins -p -a --export --time-format=iso",
            "/bin/passwd -S -a", "/usr/bin/passwd -S -a",
        ])
        self.assertEqual(data["unrestricted"], ["root", "%wheel"])
        self.assertEqual(data["nopasswd_unrestricted"], ["%wheel"])
        self.assertEqual(data["defaults"], [
            "env_reset", "secure_path=/usr/sbin:/usr/bin", "opslens-ro: !requiretty", "opslens-ro: !lecture",
        ])

    def test_ubuntu(self):
        data = self.fixture("ubuntu2204")
        read, denied = data["rules"]
        self.assertEqual(read["principals"], ["%sudo", "%:example", "+example2"])
        self.assertEqual(read["hosts"], ["example.internal", "192.0.2.0/24"])
        self.assertEqual(read["run_as"], ["root", "!example"])
        self.assertEqual(read["commands"], ["/usr/sbin/sshd -T"])
        self.assertEqual(denied["commands"], ["UNKNOWN", "!ALL"])
        self.assertEqual(data["defaults"], ["example.internal, 192.0.2.0/24: use_pty"])
        self.assertEqual(data["unrestricted"], [])
        self.assertEqual(data["nopasswd_unrestricted"], [])

    def test_alias_cycle_and_full_summary(self):
        spec = {"Commands": [{"cmndalias": "LOOP", "negated": True}]}
        last = {"Commands": [{"command": "example"}] * 200 + [{"command": "ALL"}],
                "Options": [{"authenticate": False}]}
        data = parse_cvtsudoers(json.dumps({
            "Cmnd_Aliases": {"LOOP": [{"cmndalias": "LOOP"}]},
            "User_Specs": [{"User_List": [{"username": "example"}], "Host_List": [{"hostname": "ALL"}],
                            "Cmnd_Specs": [spec] * 500 + [last, last]}],
        }))
        self.assertEqual(len(data["rules"]), 502)
        self.assertEqual(data["rules"][0]["commands"], ["!LOOP"])
        self.assertEqual(len(data["rules"][-1]["commands"]), 201)
        self.assertEqual(data["nopasswd_unrestricted"], ["example"])

    def test_unresolvable_alias(self):
        data = parse_cvtsudoers(json.dumps({
            "User_Aliases": {"OPS": [{"unknown": "example"}]},
            "User_Specs": [{"User_List": [{"useralias": "OPS"}], "Host_List": [{"hostname": "ALL"}],
                            "Cmnd_Specs": [{"Commands": [{"command": "ALL"}]}]}],
        }))
        self.assertEqual(data["unrestricted"], ["OPS"])

    def test_invalid(self):
        self.assertEqual(parse_cvtsudoers("{}")["rules"], [])
        for text in ("", "{", "[]", "null", "42", "[" * 2000, '{"User_Specs":[null]}',
                     '{"Defaults":[{"Options":42}]}', '{"User_Specs":[{"User_List":[{"username":[]}]}]}'):
            with self.assertRaises(ParseError):
                parse_cvtsudoers(text)
