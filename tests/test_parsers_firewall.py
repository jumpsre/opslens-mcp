import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.firewall import parse_states

FIXTURES = Path(__file__).parent / "fixtures/firewall"


class FirewallTests(unittest.TestCase):
    def test_contract_and_order(self):
        schema = load(SCHEMAS / "tools/get_firewall_status.json")
        for distro, index in (("rocky8", 0), ("ubuntu2204", 1)):
            active = (FIXTURES / f"{distro}-active.txt").read_text()
            enabled = (FIXTURES / f"{distro}-enabled.txt").read_text()
            data = parse_states(active, enabled)
            self.assertEqual(validate(data, schema), [])
            self.assertTrue(data["any_active"])
            services = data["services"]
            self.assertEqual([row["name"] for row in services],
                             ["firewalld", "ufw", "nftables", "iptables", "ip6tables"])
            self.assertEqual([row["active"] for row in services], active.splitlines())
            self.assertEqual([row["enabled"] for row in services], enabled.splitlines())
            self.assertEqual(services[index]["active"], "active")

    def test_missing_enabled_and_no_active(self):
        data = parse_states("inactive\nactivating\nunknown\nfailed\ndeactivating", None)
        self.assertFalse(data["any_active"])
        self.assertEqual([row["enabled"] for row in data["services"]], [None] * 5)

    def test_misaligned(self):
        valid = "active\n" * 5
        for bad in ("", "active\n" * 4, valid + "active", "\n" + valid, "\n" + "active\n" * 4,
                    "extra column\n" + "active\n" * 4):
            with self.assertRaises(ParseError):
                parse_states(bad, None)
            with self.assertRaises(ParseError):
                parse_states(valid, bad)
