import asyncio
import json
import unittest
from dataclasses import replace
from pathlib import Path

from contracts.validate import check_result
from opslens import catalog
from opslens.config import Config, HostConfig
from opslens.executor import ExecResult
from opslens.gateway import Gateway


class InventoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Keep thread completions observable when the sandbox blocks socketpair writes.
        loop = asyncio.get_running_loop()

        def tick():
            loop.call_later(0.01, tick)

        tick()
        node = HostConfig("node", "192.0.2.1", 22, "reader", "/key", "/known", True,
                          "metadata_only", ("inventory",), {"system": "orders"}, (), ())
        other = replace(node, host_id="other", address="192.0.2.2", labels={}, tool_groups=())
        config = Config(".", 30, 180, 30, 2, 5, {"node": node, "other": other}, "digest")
        self.gateway = Gateway(config, self.transport, ":memory:")
        self.addCleanup(self.gateway.close)
        self.calls = []
        self.outputs = {}
        self.fixtures = Path(__file__).parent / "fixtures" / "host"
        for path in sorted(self.fixtures.glob("rocky8-*.txt")):
            name = "host." + path.stem.removeprefix("rocky8-")
            code = 1 if name == "host.timesync_files" else 0
            self.outputs[name] = ExecResult(code, path.read_bytes(), b"EXAMPLE", False, False, None)

    async def transport(self, host, argv, *, sudo, timeout_s, max_bytes, config):
        name = next(key for key in self.outputs if catalog.render(key) == tuple(argv))
        self.calls.append(name)
        self.assertEqual((host.host_id, sudo, timeout_s, max_bytes), ("node", False, 10, 1048576))
        self.assertEqual(self.gateway.audit.list_events()[-1]["phase"], "START")
        return self.outputs[name]

    async def success(self, tool="get_host_facts", **args):
        if tool == "get_host_facts":
            args["host_id"] = "node"
        result = await self.gateway.call("operator", tool, args)
        self.assertEqual(check_result(result), [])
        self.assertNotIn("error", result)
        self.assertEqual(result["partial"], bool(result["gaps"]))
        self.assertEqual(result.get("host_id"), args.get("host_id"))
        start, end = self.gateway.audit.list_events()[-2:]
        self.assertEqual([start["phase"], end["phase"]], ["START", "END"])
        self.assertEqual(start["request_id"], result["request_id"])
        self.assertEqual(end["request_id"], result["request_id"])
        self.assertEqual(end["status"], "PARTIAL" if result["partial"] else "OK")
        self.assertEqual(json.loads(start["arguments"]), args)
        self.assertEqual(end["redactions"], result["redactions"])
        payload, = self.gateway.audit._db.execute(
            "SELECT payload FROM evidence WHERE request_id=?", (result["request_id"],)
        ).fetchone()
        expected = json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        self.assertEqual(payload, expected)
        self.assertEqual(end["bytes_out"], len(payload.encode()))
        self.assertNotIn("EXAMPLE", payload + str(end))
        return result

    async def test_list_and_filter(self):
        result = await self.success("list_hosts")
        self.assertNotIn("host_id", result)
        self.assertEqual([h["host_id"] for h in result["data"]["hosts"]], ["node", "other"])
        filtered = await self.success("list_hosts", label="system=orders")
        self.assertEqual(filtered["data"]["hosts"], [{
            "host_id": "node", "address": "192.0.2.1", "labels": {"system": "orders"},
            "sensitivity": "metadata_only", "tool_groups": ["inventory"], "sudo": True,
        }])
        empty = await self.success("list_hosts", label="system=order")
        self.assertEqual(empty["data"]["hosts"], [])
        invalid = await self.gateway.call("operator", "list_hosts", {"label": "system=orders\n"})
        self.assertEqual(check_result(invalid), [])
        self.assertEqual(invalid["error"]["code"], "INVALID_ARGUMENT")
        self.assertEqual(self.calls, [])

    async def test_facts_and_command_audit(self):
        result = await self.success()
        self.assertFalse(result["partial"])
        self.assertEqual(result["data"]["os"]["id"], "rocky")
        self.assertEqual(result["data"]["uptime_s"], 8640000)
        self.assertEqual(result["data"]["virtualization"], "vmware")
        self.assertTrue(result["data"]["time_synchronized"])
        self.assertEqual(len(result["data"]["addresses"]), 2)
        self.assertEqual(len(self.calls), 10)
        self.assertCountEqual(self.calls, self.outputs)
        commands = json.loads(self.gateway.audit.list_events()[-1]["commands"])
        self.assertEqual([c["entry"] for c in commands], self.calls)
        for cmd in commands:
            self.assertGreaterEqual(cmd["duration_ms"], 0)
            self.assertFalse(cmd["sudo"])
            self.assertEqual(cmd["exit_code"], self.outputs[cmd["entry"]].exit_code)
            self.assertEqual(cmd["bytes_out"], len(self.outputs[cmd["entry"]].stdout))

    async def test_timesync_sources(self):
        files = "host.timesync_files"
        chrony = "host.timesync_chrony"
        synced = (self.fixtures / "ubuntu2204-timesync_files.txt").read_bytes()
        directory = (self.fixtures / "unsynced-timesync_files.txt").read_bytes()
        normal = self.outputs[chrony].stdout
        unsynced = (self.fixtures / "unsynced-timesync_chrony.txt").read_bytes()
        unavailable = (self.fixtures / "unavailable-timesync_chrony.txt").read_bytes()
        cases = [
            (0, synced, 127, b"", True, []),
            (1, directory, 127, b"", False, []),
            (1, b"", 0, normal, True, []),
            (1, b"", 0, unsynced, False, []),
            (1, b"", 1, unavailable, None, ["UNSUPPORTED"]),
            (1, directory, 0, normal, True, []),
            (0, synced, 0, unsynced, False, []),
            (1, directory, 1, normal, False, []),
            (0, synced, 1, unavailable, True, []),
            (0, synced, 0, b"Stratum : 3", True, []),
            (1, directory, 124, normal, False, ["TIMEOUT"]),
            (137, synced, 0, unsynced, False, ["TIMEOUT"]),
            (124, directory, 127, b"", None, ["TIMEOUT", "UNSUPPORTED"]),
        ]
        for fc, paths, cc, tracking, expected, gaps in cases:
            with self.subTest(files=fc, chrony=cc, expected=expected):
                self.calls.clear()
                self.outputs[files] = replace(self.outputs[files], exit_code=fc, stdout=paths,
                                              stderr=b"cannot statx" if fc == 1 else b"")
                self.outputs[chrony] = replace(self.outputs[chrony], exit_code=cc, stdout=tracking)
                result = await self.success()
                self.assertCountEqual(self.calls, self.outputs)
                self.assertIs(result["data"]["time_synchronized"], expected)
                self.assertCountEqual([(g["field"], g["code"]) for g in result["gaps"]],
                                      [("time_synchronized", code) for code in gaps])

    async def test_physical_and_no_timesync(self):
        self.outputs["host.virt"] = ExecResult(1, b"none\n", b"", False, False, None)
        self.outputs["host.timesync_chrony"] = ExecResult(127, b"", b"EXAMPLE", False, False, None)
        result = await self.success()
        self.assertIsNone(result["data"]["virtualization"])
        self.assertIsNone(result["data"]["time_synchronized"])
        self.assertEqual([(g["field"], g["code"]) for g in result["gaps"]],
                         [("time_synchronized", "UNSUPPORTED")])

    async def test_optional_failures(self):
        self.outputs["host.virt"] = replace(self.outputs["host.virt"], exit_code=127)
        self.outputs["host.timesync_files"] = replace(self.outputs["host.timesync_files"], exit_code=124)
        self.outputs["host.os_release"] = replace(self.outputs["host.os_release"], stdout=b"invalid")
        self.outputs["host.addresses"] = replace(self.outputs["host.addresses"], truncated=True)
        result = await self.success()
        self.assertEqual(result["data"]["addresses"], [])
        self.assertIsNone(result["data"]["os"]["pretty_name"])
        self.assertCountEqual([g["code"] for g in result["gaps"]],
                              ["UNSUPPORTED", "TIMEOUT", "PARSE_FAILED", "TRUNCATED"])

    async def test_required_failures(self):
        for name in ("host.hostname", "host.uname", "host.uptime", "host.nproc", "host.meminfo"):
            original = self.outputs[name]
            self.outputs[name] = replace(original, stdout=b"")
            result = await self.gateway.call("operator", "get_host_facts", {"host_id": "node"})
            self.assertEqual(check_result(result), [])
            self.assertEqual(result["error"]["code"], "UNSUPPORTED")
            self.outputs[name] = original

    async def test_redacted_evidence(self):
        self.outputs["host.os_release"] = replace(
            self.outputs["host.os_release"], stdout=b'ID=test\nPRETTY_NAME="password=EXAMPLE token=EXAMPLE"'
        )
        result = await self.success()
        self.assertEqual(result["redactions"], 2)
        self.assertIn("[REDACTED]", result["data"]["os"]["pretty_name"])
