import json

from opslens import catalog
from test_tools_processes import DISTROS, EXAMPLES, ToolCase, fixture


def socket_rows(count: int) -> bytes:
    return "".join(
        f'tcp LISTEN 0 128 0.0.0.0:{i} *:* users:(("worker",pid={i},fd=3))\n'
        for i in range(count, 0, -1)
    ).encode()


class NetworkTests(ToolCase):
    async def test_invalid(self):
        await self.invalid("list_listeners")

    async def test_distros_and_sudo_fallback(self):
        gap, = json.loads((EXAMPLES / "list_listeners.partial.valid.json").read_text())["gaps"]
        for distro in DISTROS:
            self.restart_gateway()
            self.respond("net.listen_sudo", code=1, stderr=b"sudo: a password is required")
            self.respond("net.listen", fixture("network", "ss", distro))
            self.respond("net.pids", fixture("processes", "pids", distro), pids=[2314])
            result = await self.success("list_listeners")
            self.assertEqual([sudo for _, sudo in self.calls], [True, False, False])
            self.assertEqual(result["gaps"], [gap])
            self.assertEqual(result["data"]["attribution"], "partial")
            rows = result["data"]["listeners"]
            keys = [(r["protocol"], r["port"], r["address"]) for r in rows]
            self.assertEqual(keys, sorted(keys))
            owned, = [row for row in rows if row["pid"]]
            self.assertEqual((owned["user"], owned["unit"]), ("example", "example.service"))

    async def test_sudo_success_with_kernel_socket(self):
        self.respond("net.listen_sudo", fixture("network", "ss", "centos7"))
        self.respond("net.pids", fixture("processes", "pids", "centos7"), pids=[2314])
        result = await self.success("list_listeners")
        self.assertEqual(result["data"]["attribution"], "full")
        self.assertFalse(result["partial"])
        self.assertEqual(result["gaps"], [])
        unowned, owned = result["data"]["listeners"]
        for field in ("pid", "process", "user", "unit"):
            self.assertIsNone(unowned[field])
        self.assertEqual((owned["pid"], owned["user"]), (2314, "example"))

    async def test_no_sudo_and_protocol(self):
        self.respond("net.listen", fixture("network", "ss", "ubuntu2204"))
        result = await self.success("list_listeners", host_id="plain", protocol="tcp")
        self.assertEqual(result["data"]["attribution"], "none")
        self.assertEqual(result["gaps"][0]["code"], "PERMISSION_DENIED")
        self.assertEqual([r["port"] for r in result["data"]["listeners"]], [22, 80])
        self.assertEqual(self.calls, [(catalog.render("net.listen"), False)])

    async def test_empty(self):
        self.respond("net.listen_sudo")
        result = await self.success("list_listeners")
        self.assertEqual(result["data"], {"listeners": [], "attribution": "full"})
        self.assertFalse(result["partial"])

    async def test_full_and_batches(self):
        self.respond("net.listen_sudo", socket_rows(501))
        for batch in (list(range(1, 501)), [501]):
            owners = "".join(f"{pid} {'reader':32} {'example.service':64} worker\n" for pid in batch)
            self.respond("net.pids", owners.encode(), pids=batch)
        result = await self.success("list_listeners")
        self.assertEqual([sudo for _, sudo in self.calls], [True, False, False])
        self.assertFalse(result["partial"])
        self.assertEqual(result["data"]["attribution"], "full")
        self.assertEqual(len(result["data"]["listeners"]), 501)
        self.assertTrue(all(r["user"] == "reader" for r in result["data"]["listeners"]))

    async def test_owner_parse_failure(self):
        self.respond("net.listen_sudo", socket_rows(1))
        self.respond("net.pids", b"invalid", pids=[1])
        result = await self.success("list_listeners")
        self.assertEqual(result["data"]["attribution"], "full")
        self.assertIsNone(result["data"]["listeners"][0]["user"])
        self.assertEqual(result["gaps"][0]["code"], "PARSE_FAILED")
