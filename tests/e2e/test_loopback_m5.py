"""M5 contract checks through the real gateway and an ephemeral loopback sshd."""

import json
import sqlite3
import unittest
from contextlib import closing

from contracts.validate import check_result
from opslens import config
from opslens.gateway import Gateway
from tests.e2e.test_loopback_m3 import write_config
from tests.sshd_fixture import sshd_fixture


class LoopbackM5Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = await self.enterAsyncContext(sshd_fixture())
        self.root = self.server.state_dir
        (self.root / "logs").mkdir()
        self.gateway = Gateway(config.load(write_config(self.server)))
        self.addCleanup(self.gateway.close)

    async def call(self, tool: str, **args) -> dict:
        result = await self.gateway.call(self.server.host.user, tool, args)
        self.assertEqual(check_result(result), [], tool)
        return result

    async def test_block_devices(self) -> None:
        result = await self.call("list_block_devices", host_id="loopback")
        data = result["data"]
        self.assertGreaterEqual(data["total_count"], 1)
        mounted = [row for row in data["devices"] if row["state"] == "mounted"]
        self.assertTrue(mounted)
        by_name = {row["kname"]: row for row in data["devices"]}
        for name in data["unused_candidates"]:
            self.assertIn(by_name[name]["state"], ("formatted_unmounted", "unformatted"))
            self.assertNotIn(by_name[name]["type"], ("loop", "rom"))
        # Device metadata only: the tool stays available at every sensitivity level.
        await self.call("list_block_devices", host_id="metadata_only")

    async def test_path_lookup(self) -> None:
        result = await self.call("get_disk_usage", host_id="loopback", path=str(self.root))
        lookup = result["data"]["path_lookup"]
        self.assertEqual(lookup["path"], str(self.root))
        self.assertTrue(lookup["mount"].startswith("/"))
        self.assertNotIn("path_lookup", (await self.call("get_disk_usage", host_id="loopback"))["data"])

        missing = await self.call("get_disk_usage", host_id="loopback", path=str(self.root / "absent"))
        self.assertIsNone(missing["data"]["path_lookup"])
        self.assertTrue(missing["data"]["filesystems"])
        self.assertIn(("UNSUPPORTED", "Path not found or not accessible."),
                      [(gap["code"], gap["detail"]) for gap in missing["gaps"]])

        for path in ("/etc/shadow", "/proc/1"):
            denied = await self.call("get_disk_usage", host_id="loopback", path=path)
            self.assertEqual(denied["error"]["code"], "DENIED", path)

    async def test_summarize_middleware(self) -> None:
        result = await self.call("summarize_middleware", host_ids=["loopback", "restricted"])
        self.assertNotIn("host_id", result)
        data = result["data"]
        self.assertEqual([(row["host_id"], row["status"]) for row in data["hosts"]],
                         [("loopback", "ok"), ("restricted", "ok")])
        # Both ids are this machine, so every non-loopback address is claimed twice.
        self.assertIn("Addresses claimed by more than one host were ignored; deployments may be split.",
                      [gap["detail"] for gap in result["gaps"]])
        self.assertTrue(result["partial"])
        for deployment in data["deployments"]:
            self.assertEqual(deployment["node_count"], len(deployment["nodes"]))
            self.assertLessEqual({node["host_id"] for node in deployment["nodes"]}, {"loopback", "restricted"})

        with closing(sqlite3.connect(self.root / "audit.sqlite")) as database:
            host_id, commands = database.execute(
                "SELECT host_id, commands FROM audit_event WHERE request_id = ? AND phase = 'END'",
                (result["request_id"],),
            ).fetchone()
        self.assertIsNone(host_id)
        commands = json.loads(commands)
        self.assertEqual({row["host_id"] for row in commands}, {"loopback", "restricted"})

    async def test_summarize_middleware_is_all_or_nothing(self) -> None:
        bodies = set()
        for host_ids in (["loopback", "absent"], ["absent", "loopback"],
                         ["loopback", "metadata_only"], ["metadata_only", "loopback"]):
            result = await self.call("summarize_middleware", host_ids=host_ids)
            bodies.add(json.dumps(result["error"], sort_keys=True))
            with closing(sqlite3.connect(self.root / "audit.sqlite")) as database:
                commands = database.execute(
                    "SELECT commands FROM audit_event WHERE request_id = ? AND phase = 'END'",
                    (result["request_id"],),
                ).fetchone()[0]
            self.assertEqual(json.loads(commands or "[]"), [])
        self.assertEqual(len(bodies), 1)
        self.assertEqual(json.loads(bodies.pop())["code"], "DENIED")

        duplicate = await self.call("summarize_middleware", host_ids=["loopback", "loopback"])
        self.assertEqual(duplicate["error"]["code"], "INVALID_ARGUMENT")


if __name__ == "__main__":
    unittest.main()
