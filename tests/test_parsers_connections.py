import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.connections import aggregate, parse_established

FIXTURES = Path(__file__).parent / "fixtures/connections"


class ConnectionTests(unittest.TestCase):
    def test_contract_and_addresses(self):
        schema = load(SCHEMAS / "tools/list_connections.json")
        for distro, local, remote in (
            ("centos7", "192.0.2.11", "192.0.2.52"),
            ("rocky8", "fe80::12", "fe80::2"),
            ("ubuntu2204", "fe80::13", "fe80::2"),
        ):
            with self.subTest(distro=distro):
                rows, skipped = parse_established((FIXTURES / f"{distro}-ss.txt").read_text())
                self.assertEqual(skipped, 0)
                self.assertEqual(rows[0]["process"], "sshd")
                self.assertEqual((rows[1]["local_address"], rows[1]["remote_address"]), (local, remote))
                result = aggregate(rows, {22}, 1)
                self.assertFalse(result.pop("truncated"))
                self.assertEqual(result["inbound"][0]["local_port"], 22)
                self.assertEqual(result["outbound"][0]["remote_port"], 443)
                self.assertEqual(validate(dict(result, attribution="partial"), schema), [])

    def test_groups_direction_limits_and_ties(self):
        rows, skipped = parse_established(
            '0 0 192.0.2.1:80 192.0.2.5:1000 users:(("worker",pid=10,fd=5))\n'
            "0 0 192.0.2.1:80 192.0.2.5:1001\n"
            "0 0 192.0.2.1:22 192.0.2.6:1000\n"
            "0 0 192.0.2.1:22 192.0.2.6:1001\n"
            "0 0 192.0.2.1:5000 192.0.2.8:443\n"
            "0 0 192.0.2.1:5001 192.0.2.8:443\n"
            "0 0 192.0.2.1:5002 192.0.2.7:80\n"
            "0 0 192.0.2.1:5003 192.0.2.7:22"
        )
        self.assertEqual(skipped, 0)
        result = aggregate(rows, {22, 80}, 2)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["total_connections"], 8)
        self.assertEqual([(r["local_port"], r["count"]) for r in result["inbound"]], [(22, 2), (80, 1)])
        self.assertIsNone(result["inbound"][1]["pid"])
        self.assertIsNone(result["inbound"][1]["process"])
        self.assertEqual([(r["remote_port"], r["count"]) for r in result["outbound"]], [(443, 2), (22, 1)])
        self.assertEqual(aggregate(rows, set(), 0)["outbound"], [])

    def test_bad_rows(self):
        valid = "0 0 192.0.2.1:22 192.0.2.2:65535"
        bad = ["0", "0 0 bad:80 [::1]:1", valid + " extra", valid + " users:((", valid + "0"]
        self.assertEqual(parse_established(""), ([], 0))
        self.assertEqual(parse_established("\n".join([valid, *bad]))[1], len(bad))
        with self.assertRaises(ParseError):
            parse_established("\n".join(bad))
