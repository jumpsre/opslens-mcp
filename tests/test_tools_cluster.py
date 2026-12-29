from dataclasses import replace
from unittest.mock import patch

from opslens import catalog
from opslens.executor import ExecResult
from test_tools_processes import ToolCase, fixture

TOOL = "get_cluster_evidence"
PEERS = "components[].peers"


class ClusterTests(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        hosts = self.gateway.config.hosts
        for name, host in hosts.items():
            hosts[name] = replace(host, tool_groups=("cluster",))
        self.respond("proc.list", fixture("processes", "ps") +
                     b"99 1 redis 0 0 128 12 redis.service redis-server --cluster-enabled yes\n")
        self.respond("proc.comm", b"2314 nginx\n99 redis-server\n")
        self.respond("host.addresses", fixture("cluster", "addresses"))
        for suffix in ("", "_sudo"):
            self.respond("net.listen" + suffix, fixture("network", "ss"))
            self.respond("net.conn" + suffix, fixture("connections", "ss") +
                         b'0 0 192.0.2.1:41000 192.0.2.2:6379 users:(("nginx",pid=2314,fd=7))\n')

    async def test_invalid(self):
        await self.invalid(TOOL)

    async def test_full(self):
        result = await self.success(TOOL)
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertEqual(data["peer_attribution"], "full")
        addresses = [row["address"] for row in data["secondary_addresses"]]
        self.assertEqual(addresses, ["192.0.2.14", "192.0.2.21"])
        nginx, redis = data["components"]
        self.assertEqual([nginx["name"], redis["name"]], ["nginx", "redis"])
        self.assertEqual(nginx["listening_ports"], [6379])
        self.assertTrue(nginx["peers"][0]["same_service"])
        self.assertEqual(redis["hints"], ["command line contains --cluster-enabled"])
        self.assertEqual([argv for argv, sudo in self.calls if sudo],
                         [catalog.render("net.listen_sudo"), catalog.render("net.conn_sudo")])

    async def test_restricted(self):
        result = await self.success(TOOL, host_id="restricted")
        self.assertEqual([row["hints"] for row in result["data"]["components"]], [[], []])
        self.assertEqual(result["gaps"][0]["code"], "WITHHELD_BY_POLICY")

    async def test_plain(self):
        result = await self.success(TOOL, host_id="plain")
        self.assertFalse(any(sudo for _, sudo in self.calls))
        self.assertEqual(result["data"]["peer_attribution"], "partial")
        self.assertEqual([(g["code"], g["field"]) for g in result["gaps"]], [("PERMISSION_DENIED", PEERS)])

    async def test_sudo_denied(self):
        for entry in ("net.listen", "net.conn"):
            self.respond(entry + "_sudo", code=1, stderr=b"not allowed")
            self.respond(entry)
        result = await self.success(TOOL)
        self.assertEqual([sudo for _, sudo in self.calls], [False, False, True, False, True, False, False])
        self.assertEqual(result["data"]["peer_attribution"], "none")
        self.assertEqual(result["gaps"][0]["code"], "PERMISSION_DENIED")

    async def test_optional_failures(self):
        self.respond("net.listen_sudo", code=124)
        self.respond("host.addresses", b"bad")
        result = await self.success(TOOL)
        nginx = result["data"]["components"][0]
        self.assertEqual(nginx["listening_ports"], [])
        self.assertEqual(nginx["peers"][0]["address"], "192.0.2.2")
        self.assertEqual(result["data"]["secondary_addresses"], [])
        codes = {g["code"] for g in result["gaps"]}
        self.assertEqual(codes, {"TIMEOUT", "PARSE_FAILED", "PERMISSION_DENIED"})
        self.respond("net.listen_sudo", fixture("network", "ss"))
        self.respond("net.conn_sudo", code=127)
        result = await self.success(TOOL)
        self.assertEqual(result["data"]["peer_attribution"], "partial")
        self.assertEqual(result["data"]["components"][0]["peers"], [])
        self.assertIn("UNSUPPORTED", [g["code"] for g in result["gaps"]])

    async def test_connection_transport_failure(self):
        key = catalog.render("net.conn_sudo"), True
        self.outputs[key] = ExecResult(None, b"", b"", False, False, "connect")
        result = await self.success(TOOL)
        self.assertEqual(result["data"]["components"][0]["peers"], [])
        self.assertEqual(result["data"]["peer_attribution"], "partial")
        self.assertIn(PEERS, [gap["field"] for gap in result["gaps"]])

    async def test_process_fallback_and_failure(self):
        self.respond("proc.list", code=1)
        self.respond("proc.list_nounit", b"2314 1 example 0 0 1 123 nginx\n")
        self.respond("proc.comm", code=127)
        result = await self.success(TOOL)
        self.assertEqual(result["data"]["components"][0]["units"], [])
        self.assertEqual(result["gaps"][0]["code"], "UNSUPPORTED")
        self.respond("proc.list_nounit", code=137)
        result = await self.checked(TOOL, {"host_id": "app-01"})
        self.assertEqual(result["error"]["code"], "TIMEOUT")

    async def test_redaction_failure(self):
        with patch("opslens.redact.redact_cmdline", side_effect=ValueError):
            result = await self.checked(TOOL, {"host_id": "app-01"})
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
