import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers.network import parse_ss
from opslens.parsers.processes import ParseError, parse_pid_owners

FIXTURES = Path(__file__).parent / "fixtures"


def listeners(distro):
    return parse_ss((FIXTURES / "network" / f"{distro}-ss.txt").read_text())


class ListenerTests(unittest.TestCase):
    def test_contract_after_attribution(self):
        schema = load(SCHEMAS / "tools/list_listeners.json")
        for distro in ("centos7", "rocky8", "ubuntu2204"):
            with self.subTest(distro=distro):
                rows = listeners(distro)
                owners = parse_pid_owners((FIXTURES / "processes" / f"{distro}-pids.txt").read_text())
                for row in rows:
                    owner = owners.get(row["pid"], {})
                    row.update(user=owner.get("user"), unit=owner.get("unit"))
                self.assertEqual([r["unit"] for r in rows if r["pid"]], ["example.service"])
                self.assertEqual(validate({"attribution": "partial", "listeners": rows}, schema), [])

    def test_shared_socket_and_missing_owners(self):
        shared, unknown = listeners("centos7")
        self.assertEqual(shared, {
            "protocol": "tcp", "address": "192.0.2.1", "scope": "specific", "family": "ipv4",
            "port": 80, "process": "nginx", "pid": 2314,
        })
        self.assertEqual(unknown["address"], "::")
        self.assertIsNone(unknown["pid"])
        self.assertIsNone(unknown["process"])

    def test_scopes_and_interfaces(self):
        rows = listeners("rocky8") + listeners("ubuntu2204")
        self.assertEqual([(r["address"], r["family"], r["scope"]) for r in rows], [
            ("fe80::1", "ipv6", "specific"), ("::1", "ipv6", "loopback"),
            ("::", "ipv6", "all_interfaces"), ("127.0.0.53", "ipv4", "loopback"),
            ("*", "ipv6", "all_interfaces"), ("0.0.0.0", "ipv4", "all_interfaces"),
        ])
        self.assertEqual(rows[1]["process"], "example worker")

    def test_deduplication(self):
        line = "tcp LISTEN 0 0 *:65535 *:*"
        rows = parse_ss(f'{line}\n{line} users:(("example",pid=1,fd=6))\nudp UNCONN 0 0 *:65535 *:*')
        self.assertEqual([(r["protocol"], r["pid"]) for r in rows], [("tcp", 1), ("udp", None)])
        self.assertEqual(parse_ss(""), [])

    def test_malformed(self):
        prefix = "tcp LISTEN 0 0 *:80 *:* "
        users = 'users:(("example",pid=1,fd=6),("example",pid=2,fd=7))'
        for end in range(1, len(users)):
            with self.assertRaises(ParseError):
                parse_ss(prefix + users[:end])
        for tail in ("", "*:1", "*:0 *:*", "*:65536 *:*", "[::1:90 *:*", "bad:1 *:*",
                     "*:1 *:* extra", '*:1 *:* users:(("example",pid=1,fd=6),)', "*:1 *:* users:("):
            with self.assertRaises(ParseError):
                parse_ss("tcp LISTEN 0 128 " + tail)
