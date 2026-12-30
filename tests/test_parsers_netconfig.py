import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.host import parse_addresses
from opslens.parsers.netconfig import merge_interfaces, parse_hosts, parse_links, parse_resolv, parse_routes

FIXTURES = Path(__file__).parent / "fixtures"


class NetworkConfigTests(unittest.TestCase):
    def test_contract(self):
        schema = load(SCHEMAS / "tools/get_network_config.json")
        for distro in ("centos7", "rocky8", "ubuntu2204"):
            with self.subTest(distro=distro):
                def read(command):
                    return (FIXTURES / "netconfig" / f"{distro}-{command}.txt").read_text()

                addresses = parse_addresses((FIXTURES / "host" / f"{distro}-addresses.txt").read_text())
                interfaces = merge_interfaces(parse_links(read("links")), addresses)
                self.assertEqual(interfaces[0], {"name": "lo", "state": "UNKNOWN", "mtu": 65536,
                                                 "addresses": []})
                self.assertEqual(len(interfaces[1]["addresses"]), len(addresses))
                ipv4, bad4 = parse_routes(read("routes4"), "ipv4")
                ipv6, bad6 = parse_routes(read("routes6"), "ipv6")
                hosts, bad_hosts = parse_hosts(read("hosts"), 200)
                self.assertEqual((bad4, bad6, bad_hosts), (0, 0, 0))
                self.assertEqual(ipv4[0]["destination"], "default")
                self.assertEqual(ipv4[0]["gateway"], "192.0.2.1")
                self.assertEqual(ipv4[1]["source"], addresses[0]["address"])
                self.assertEqual(ipv6[-1]["metric"], 256)
                self.assertEqual(len(hosts[-1]["names"]), 2)
                dns = parse_resolv(read("resolv"))
                self.assertEqual(dns["search"][0], "example.internal")
                result = dict(interfaces=interfaces, routes=ipv4 + ipv6, hosts=hosts, dns=dns)
                self.assertEqual(validate(result, schema), [])

    def test_interfaces(self):
        links = parse_links("bad\n3: eth1@if2: <UP> mtu 1500 state UP\n4: dummy0: <DOWN> mtu 1400")
        rows = parse_addresses("3: eth1@if2 inet 192.0.2.1/24\n5: eth2 inet6 2001:db8::1/64")
        first, empty, last = merge_interfaces(links, rows)
        self.assertEqual(first["name"], "eth1")
        self.assertEqual(first["addresses"][0]["prefix_len"], 24)
        self.assertEqual(empty["addresses"], [])
        self.assertIsNone(last["mtu"])
        self.assertEqual(last["name"], "eth2")

    def test_routes_and_skips(self):
        kinds = ["unreachable", "blackhole", "prohibit", "local", "broadcast", "multicast"]
        lines = [f"{kind} 2001:db8::/64" for kind in kinds]
        lines.append("default via fe80::1 dev eth0 proto ra metric 1024 pref medium")
        routes, skipped = parse_routes("\n".join(lines + ["bad", "default via", "default metric -1"]), "ipv6")
        self.assertEqual(skipped, 3)
        self.assertEqual([row["destination"] for row in routes[:-1]], lines[:-1])
        self.assertIsNone(routes[0]["device"])
        self.assertEqual(routes[-1], {"family": "ipv6", "destination": "default", "gateway": "fe80::1",
                                      "device": "eth0", "source": None, "metric": 1024})

    def test_resolver_and_hosts(self):
        dns = parse_resolv("domain old.example.internal\nsearch example.internal ; old\n"
                           "nameserver 192.0.2.53 # dns\noptions rotate timeout:1\noptions edns0")
        self.assertEqual(dns, {"nameservers": ["192.0.2.53"], "search": ["example.internal"],
                               "options": ["rotate", "timeout:1", "edns0"]})
        text = "# comment\nbad name\n192.0.2.1 a b# c\n::1 local\n192.0.2.2"
        self.assertEqual(parse_hosts(text, 1), ([{"address": "192.0.2.1", "names": ["a", "b"]}], 2))
        self.assertEqual(parse_hosts(text, 0), ([], 2))

    def test_empty_and_invalid(self):
        self.assertEqual(parse_links(""), {})
        self.assertEqual(parse_routes("", "ipv4"), ([], 0))
        self.assertEqual(parse_hosts("# only"), ([], 0))
        self.assertEqual(parse_resolv("; only"), {"nameservers": [], "options": [], "search": []})
        for parser, args in ((parse_links, ("1: lo: mtu",)), (parse_hosts, ("::1",)),
                             (parse_resolv, ("nameserver",)), (parse_routes, ("blackhole", "ipv4")),
                             (parse_routes, ("default metric " + "9" * 5000, "ipv4"))):
            with self.assertRaises(ParseError):
                parser(*args)
