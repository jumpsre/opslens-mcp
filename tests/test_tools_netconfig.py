import json

from test_tools_processes import DISTROS, EXAMPLES, ToolCase, fixture


class NetconfigTests(ToolCase):
    def configure(self, distro="rocky8"):
        addresses = fixture("host", "addresses", distro).rstrip() + b"\n1: lo inet6 ::1/128 scope host\n"
        self.respond("host.addresses", addresses)
        for name in ("links", "routes4", "routes6", "resolv", "hosts"):
            self.respond("net." + name, fixture("netconfig", name, distro))

    async def test_invalid(self):
        for args in json.loads((EXAMPLES / "get_network_config.args.json").read_text())["invalid"]:
            result = await self.checked("get_network_config", args)
            self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
        self.assertEqual(self.calls, [])

    async def test_interfaces_and_routes(self):
        for distro in DISTROS:
            self.configure(distro)
            result = await self.success("get_network_config", host_id="meta")
            self.assertFalse(result["partial"])
            data = result["data"]
            loopback = next(row for row in data["interfaces"] if row["name"] == "lo")
            self.assertEqual(loopback["addresses"], [
                {"family": "ipv4", "address": "127.0.0.1", "prefix_len": 8},
                {"family": "ipv6", "address": "::1", "prefix_len": 128},
            ])
            interface = next(row for row in data["interfaces"] if row["name"] != "lo")
            self.assertTrue(interface["addresses"])
            self.assertEqual((interface["state"], interface["mtu"]), ("UP", 1500))
            self.assertEqual({row["family"] for row in data["routes"]}, {"ipv4", "ipv6"})
            self.assertTrue(data["dns"]["nameservers"])
            self.assertTrue(data["hosts"])
        self.assertFalse(any(sudo for _, sudo in self.calls))

    async def test_files_unavailable(self):
        self.configure()
        self.respond("net.resolv", code=1, stderr=b"Permission denied")
        self.respond("net.hosts", code=124)
        result = await self.success("get_network_config")
        self.assertIsNone(result["data"]["dns"])
        self.assertIsNone(result["data"]["hosts"])
        self.assertEqual({g["field"]: g["code"] for g in result["gaps"]},
                         {"dns": "PERMISSION_DENIED", "hosts": "TIMEOUT"})

    async def test_limits_and_redaction(self):
        self.configure()
        self.respond("net.routes4", b"default dev ens192\n" * 499)
        self.respond("net.hosts", b"192.0.2.1 password=S3cr3t-EXAMPLE\n" * 201 + b"bad\n")
        result = await self.success("get_network_config")
        self.assertEqual(len(result["data"]["routes"]), 500)
        self.assertEqual(result["data"]["routes"][-1]["family"], "ipv6")
        self.assertEqual(len(result["data"]["hosts"]), 200)
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["TRUNCATED", "PARSE_FAILED", "TRUNCATED"])
        self.assertGreater(result["redactions"], 0)
        self.assertNotIn("S3cr3t-EXAMPLE", str(result) + str(self.gateway.audit.list_events()))

    async def test_broken_supplements(self):
        self.configure()
        self.respond("net.routes6", code=127)
        self.respond("net.hosts", b"bad")
        result = await self.success("get_network_config")
        self.assertIsNone(result["data"]["hosts"])
        self.assertTrue(result["data"]["routes"])
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["UNSUPPORTED", "PARSE_FAILED"])

    async def test_all_commands_fail(self):
        for code, expected in ((124, "TIMEOUT"), (127, "UNSUPPORTED")):
            for entry in ("host.addresses", "net.links", "net.routes4", "net.routes6",
                          "net.resolv", "net.hosts"):
                self.respond(entry, code=code)
            result = await self.checked("get_network_config", {"host_id": "app-01"})
            self.assertEqual(result["error"]["code"], expected)
