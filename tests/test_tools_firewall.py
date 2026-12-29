import json
from dataclasses import replace
from unittest.mock import patch

from test_tools_processes import EXAMPLES, ToolCase, fixture


class SecurityCase(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        config = self.gateway.config
        hosts = {key: replace(host, tool_groups=("security",)) for key, host in config.hosts.items()}
        self.gateway.config = replace(config, hosts=hosts)

    async def check_invalid(self, tool):
        for args in json.loads((EXAMPLES / f"{tool}.args.json").read_text())["invalid"]:
            with self.subTest(args=args):
                result = await self.checked(tool, args)
                self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
                self.assertEqual(self.calls, [])


TOOL = "get_firewall_status"


class FirewallTests(SecurityCase):
    async def test_invalid(self):
        await self.check_invalid(TOOL)

    async def test_nonzero_complete_states(self):
        self.respond("fw.active", fixture("firewall", "active"), code=3)
        self.respond("fw.enabled", fixture("firewall", "enabled"), code=1)
        for host in ("plain", "meta"):
            result = await self.success(TOOL, host_id=host)
            self.assertFalse(result["partial"])
            self.assertTrue(result["data"]["any_active"])
            self.assertEqual(result["data"]["services"][3],
                             {"name": "iptables", "active": "failed", "enabled": "masked"})
        self.assertEqual([sudo for _, sudo in self.calls], [False] * 4)

    async def test_missing_enabled(self):
        self.respond("fw.active", b"inactive\n" * 5, code=3)
        self.respond("fw.enabled", b"disabled\n" * 4)
        result = await self.success(TOOL)
        self.assertFalse(result["data"]["any_active"])
        self.assertEqual([row["enabled"] for row in result["data"]["services"]], [None] * 5)
        self.assertEqual(result["gaps"][0]["field"], "services[].enabled")

    async def test_missing_active(self):
        for output in (b"", b"active\n" * 4, b"active\n" * 6):
            self.respond("fw.active", output, code=1)
            result = await self.checked(TOOL, {"host_id": "plain"})
            self.assertEqual(result["error"]["code"], "UNSUPPORTED")

    async def test_redaction_failure(self):
        self.respond("fw.active", fixture("firewall", "active"))
        self.respond("fw.enabled", fixture("firewall", "enabled"))
        with patch("opslens.redact.redact_text", side_effect=ValueError):
            result = await self.checked(TOOL, {"host_id": "plain"})
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
