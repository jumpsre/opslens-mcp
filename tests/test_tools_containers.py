import json
from dataclasses import replace
from unittest.mock import patch
from urllib.parse import urlunsplit

from test_tools_processes import ToolCase, fixture


class ContainerTests(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        config = self.gateway.config
        hosts = {name: replace(host, tool_groups=("runtime",)) for name, host in config.hosts.items()}
        self.gateway.config = replace(config, hosts=hosts)

    async def test_invalid(self):
        await self.invalid("list_containers")

    async def test_sudo_and_restricted(self):
        row = json.loads(fixture("containers", "docker"))
        row["Command"] = '"/bin/worker --password=S3cr3t-EXAMPLE ' + "x" * 2100 + '"'
        row["Status"] = "password=S3cr3t-EXAMPLE"
        self.respond("ctr.docker_sudo", json.dumps(row).encode())
        result = await self.success("list_containers")
        self.assertFalse(result["partial"])
        self.assertEqual(result["data"]["runtime"], "docker")
        container, = result["data"]["containers"]
        self.assertIn("[REDACTED]", container["command"])
        self.assertEqual(len(container["command"]), 2048)
        self.assertIn("[REDACTED]", container["status"])
        hidden = await self.success("list_containers", host_id="restricted")
        self.assertIsNone(hidden["data"]["containers"][0]["command"])
        self.assertEqual(hidden["gaps"][0]["code"], "WITHHELD_BY_POLICY")
        self.assertEqual([sudo for _, sudo in self.calls], [True, True])
        self.assertNotIn("S3cr3t-EXAMPLE", str(result) + str(hidden) + str(self.gateway.audit.list_events()))

    async def test_credentials_across_length_boundary(self):
        row = json.loads(fixture("containers", "docker"))
        placeholder = "S3cr3t-EXAMPLE"
        url = urlunsplit(("https", f"user:{placeholder}@host.example", "", "", ""))
        # Put the delimiter just outside the response's 2048-character window.
        padding = 2048 - len("run  ") - url.index("@")
        row["Command"] = "run " + "x" * padding + " " + url
        row["Ports"] = "x" * 2049
        self.assertTrue(row["Command"][:2048].endswith(placeholder))
        self.respond("ctr.docker", json.dumps(row).encode())
        result = await self.success("list_containers", host_id="plain")
        container, = result["data"]["containers"]
        self.assertIn("[REDACTED]", container["command"])
        self.assertEqual(len(container["command"]), 2048)
        self.assertEqual(container["ports"], "x" * 2048)
        self.assertNotIn(placeholder, str(result) + str(self.gateway.audit.list_events()))

    async def test_permission_denied(self):
        self.respond("ctr.docker_sudo", code=1, stderr=b"sudo: a password is required")
        self.respond("ctr.docker", code=1, stderr=b"Permission DENIED S3cr3t-EXAMPLE")
        for host in ("app-01", "plain"):
            result = await self.checked("list_containers", {"host_id": host})
            self.assertEqual(result["error"]["code"], "PERMISSION_DENIED")
            self.assertNotIn("S3cr3t-EXAMPLE", str(result) + str(self.gateway.audit.list_events()))
        self.assertEqual([sudo for _, sudo in self.calls], [True, False, False])

    async def test_errors(self):
        for code, output, expected in ((127, b"", "UNSUPPORTED"), (0, b"CONTAINER ID", "UNSUPPORTED"),
                                       (124, b"", "TIMEOUT")):
            self.respond("ctr.docker_sudo", output, code=code)
            result = await self.checked("list_containers", {"host_id": "app-01"})
            self.assertEqual(result["error"]["code"], expected)
        self.assertTrue(all(sudo for _, sudo in self.calls))

    async def test_fallback_sort_and_limit(self):
        self.respond("ctr.docker_sudo", code=1, stderr=b"not allowed")
        row = json.loads(fixture("containers", "docker", "ubuntu2204"))
        rows = [json.dumps(dict(row, Names=f"worker-{i:03}")) for i in range(500, -1, -1)]
        self.respond("ctr.docker", "\n".join(rows + ["bad row"]).encode())
        result = await self.success("list_containers")
        self.assertEqual([sudo for _, sudo in self.calls], [True, False])
        self.assertEqual(result["data"]["total_count"], 501)
        self.assertEqual([row["name"] for row in result["data"]["containers"]],
                         [f"worker-{i:03}" for i in range(500)])
        self.assertCountEqual([gap["code"] for gap in result["gaps"]], ["PARSE_FAILED", "TRUNCATED"])

    async def test_redaction_failure(self):
        self.respond("ctr.docker", fixture("containers", "docker", "centos7"))
        with patch("opslens.redact.redact_cmdline", side_effect=ValueError("S3cr3t-EXAMPLE")):
            result = await self.checked("list_containers", {"host_id": "plain"})
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
        self.assertNotIn("S3cr3t-EXAMPLE", str(result) + str(self.gateway.audit.list_events()))
