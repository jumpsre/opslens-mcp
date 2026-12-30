from opslens import catalog
from test_tools_processes import ToolCase, fixture


class ConnectionTests(ToolCase):
    async def test_invalid(self):
        await self.invalid("list_connections")

    async def test_sudo_and_direction(self):
        rows = fixture("connections", "ss").replace(b"sshd", b"password=S3cr3t-EXAMPLE")
        self.respond("net.conn_sudo", rows * 2 + b"0 0 192.0.2.1:53 192.0.2.2:80\n")
        self.respond("net.listen", fixture("network", "ss", "ubuntu2204"))
        result = await self.success("list_connections")
        self.assertEqual(self.calls, [(catalog.render("net.conn_sudo"), True),
                                      (catalog.render("net.listen"), False)])
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertEqual(data["attribution"], "full")
        self.assertEqual(data["total_connections"], 5)
        inbound, = data["inbound"]
        self.assertEqual((inbound["local_port"], inbound["count"]), (22, 2))
        self.assertEqual([row["remote_port"] for row in data["outbound"]], [443, 80])
        self.assertIn("[REDACTED]", inbound["process"])
        self.assertNotIn("S3cr3t-EXAMPLE", str(result) + str(self.gateway.audit.list_events()))

    async def test_fallback(self):
        self.respond("net.conn_sudo", code=1, stderr=b"sudo: not allowed")
        self.respond("net.conn", fixture("connections", "ss", "centos7"))
        self.respond("net.listen")
        result = await self.success("list_connections", limit=1)
        self.assertEqual([sudo for _, sudo in self.calls], [True, False, False])
        self.assertEqual(result["data"]["attribution"], "partial")
        self.assertEqual(len(result["data"]["outbound"]), 1)
        gaps = {gap["code"]: gap for gap in result["gaps"]}
        self.assertIn("TRUNCATED", gaps)
        self.assertEqual(gaps["PERMISSION_DENIED"]["field"], "outbound[].pid")
        self.assertIn("ss -H -tnp state established", gaps["PERMISSION_DENIED"]["detail"])

    async def test_plain_and_empty(self):
        self.respond("net.listen")
        for rows, expected in ((b"", "full"), (b"0 0 192.0.2.1:22 192.0.2.2:80", "none"),
                               (fixture("connections", "ss", "ubuntu2204"), "full")):
            self.respond("net.conn", rows)
            result = await self.success("list_connections", host_id="plain")
            self.assertEqual(result["data"]["attribution"], expected)
            self.assertEqual(result["partial"], expected == "none")
        self.assertFalse(any(sudo for _, sudo in self.calls))

    async def test_listener_failure_and_default_limit(self):
        rows = "".join(f"0 0 192.0.2.1:22 192.0.2.2:{i}\n" for i in range(1, 102))
        self.respond("net.conn_sudo", rows.encode() + b"bad row")
        self.respond("net.listen", code=124)
        result = await self.success("list_connections")
        self.assertEqual(result["data"]["total_connections"], 101)
        self.assertEqual(result["data"]["inbound"], [])
        self.assertEqual(len(result["data"]["outbound"]), 100)
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["TIMEOUT", "PARSE_FAILED", "TRUNCATED"])
