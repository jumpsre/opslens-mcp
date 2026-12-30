import asyncio
import json
import unittest
from dataclasses import replace
from functools import partial
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from contracts.validate import check_result
from opslens import catalog
from opslens.config import Config, HostConfig
from opslens.executor import ExecResult
from opslens.gateway import Gateway
from opslens.tools import HANDLERS

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLES = FIXTURES.parents[1] / "contracts" / "examples"
RESOURCE = "get_resource_usage"
DISK = "get_disk_usage"
ENTRIES = ("res.loadavg", "host.nproc", "host.meminfo", "res.stat", "disk.df", "disk.inodes", "disk.mounts")
PERCENTAGES = ("busy_pct", "user_pct", "system_pct", "iowait_pct", "steal_pct")


class ResourceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Keep audit thread completions observable when sandboxed socketpair writes are blocked.
        loop = asyncio.get_running_loop()

        def tick():
            loop.call_later(0.01, tick)

        tick()
        node = HostConfig("app-01", "192.0.2.1", 22, "reader", "/key", "/known", False,
                          "metadata_only", ("resources",), {}, (), ())
        config = Config(".", 30, 180, 30, 2, 5, {node.host_id: node}, "digest")
        self.gateway = Gateway(config, self.transport, ":memory:")
        self.addCleanup(self.gateway.close)
        self.entries = {catalog.render(entry): entry for entry in ENTRIES}
        self.load("rocky8")

    def load(self, distro):
        self.calls = []
        self.outputs = {}
        for entry in (*ENTRIES, "res.stat-after"):
            group, name = entry.split(".")
            folder = "resources" if group == "res" else group
            data = (FIXTURES / folder / f"{distro}-{name}.txt").read_bytes()
            self.outputs[entry] = ExecResult(0, data, b"stderr-EXAMPLE", False, False, None)

    async def transport(self, host, argv, **kwargs):
        self.calls.append(tuple(argv))
        entry = self.entries[tuple(argv)]
        if entry == "res.stat" and self.calls.count(tuple(argv)) == 2:
            entry = "res.stat-after"
        return self.outputs[entry]

    async def call(self, tool, args=None):
        async def wait_between_samples(delay):
            self.assertEqual(self.calls.count(catalog.render("res.stat")), 1)

        sleep = AsyncMock(side_effect=wait_between_samples)
        clock = Mock(side_effect=[10.0, 11.237])
        handler = partial(HANDLERS[RESOURCE], sleep=sleep, clock=clock)
        with patch.dict(HANDLERS, {RESOURCE: handler}):
            arguments = {"host_id": "app-01"} if args is None else args
            result = await self.gateway.call("operator", tool, arguments)
        self.assertEqual(check_result(result), [])
        self.assertNotIn("stderr-EXAMPLE", str(result))
        if "error" not in result:
            self.assertEqual(result["partial"], bool(result["gaps"]))
            if tool == RESOURCE:
                sleep.assert_awaited_once_with(1.0)
                self.assertEqual(result["data"]["cpu"]["sample_interval_s"], 1.24)
        return result

    async def test_resources(self):
        for distro, count, load, available in (
            ("centos7", 2, 0.02, 1311000), ("rocky8", 4, 1.42, 6120044), ("ubuntu2204", 1, 0, 2300000),
        ):
            with self.subTest(distro=distro):
                self.load(distro)
                result = await self.call(RESOURCE)
                self.assertFalse(result["partial"])
                cpu = result["data"]["cpu"]
                self.assertEqual((cpu["count"], cpu["load1"]), (count, load))
                self.assertEqual([cpu[key] for key in PERCENTAGES], [16, 10, 5, 2, 1])
                self.assertEqual(result["data"]["memory"]["available_kib"], available)
                self.assertEqual(self.calls, [catalog.render(key) for key in (*ENTRIES[:4], "res.stat")])

    async def test_unusable_cpu_samples(self):
        first = self.outputs["res.stat"]
        for sample, code in (
            (replace(first, exit_code=124), "TIMEOUT"),
            (replace(first, exit_code=1, stdout=b""), "UNSUPPORTED"),
            (replace(first, stdout=b"invalid"), "PARSE_FAILED"),
            (first, "PARSE_FAILED"),
            (replace(first, failure="connect"), "PARSE_FAILED"),
        ):
            with self.subTest(sample=sample):
                self.load("rocky8")
                self.outputs["res.stat-after"] = sample
                result = await self.call(RESOURCE)
                self.assertTrue(result["partial"])
                self.assertEqual([gap["code"] for gap in result["gaps"]], [code])
                cpu = result["data"]["cpu"]
                self.assertTrue(all(cpu[key] is None for key in PERCENTAGES))
                self.assertEqual(cpu["load5"], 1.1)
                self.assertEqual(result["data"]["memory"]["used_pct"], 62.4)

    async def test_disk(self):
        for distro, mount, total, ro in (
            ("centos7", "/var/lib/app data", 131072, True), ("rocky8", "/data", 1048576, False),
            ("ubuntu2204", "/media/shared files", None, False),
        ):
            with self.subTest(distro=distro):
                self.load(distro)
                df = self.outputs["disk.df"]
                header, *rows = df.stdout.splitlines()
                self.outputs["disk.df"] = replace(df, stdout=b"\n".join([header, *reversed(rows)]))
                result = await self.call(DISK)
                self.assertFalse(result["partial"])
                self.assertEqual(list(result["data"]), ["filesystems"])
                root, other = result["data"]["filesystems"]
                self.assertEqual((root["mount"], root["used_pct"]), ("/", 25))
                self.assertEqual((other["mount"], other["inodes_total"], other["read_only"]),
                                 (mount, total, ro))
                self.assertEqual(self.calls, [catalog.render(key) for key in ENTRIES[4:]])

    async def test_missing_optional_disk_data(self):
        for entry, fields, keep in (
            ("disk.inodes", ("inodes_total", "inodes_used_pct"), "read_only"),
            ("disk.mounts", ("read_only",), "inodes_total"),
        ):
            with self.subTest(entry=entry):
                self.load("rocky8")
                self.outputs[entry] = replace(self.outputs[entry], exit_code=127, stdout=b"")
                result = await self.call(DISK)
                self.assertTrue(result["partial"])
                self.assertEqual(result["gaps"][0]["code"], "UNSUPPORTED")
                self.assertEqual(len(result["data"]["filesystems"]), 2)
                for row in result["data"]["filesystems"]:
                    self.assertTrue(all(row[key] is None for key in fields))
                    self.assertIsNotNone(row[keep])

    async def test_nonzero_df_with_output(self):
        for entry in ("disk.df", "disk.inodes"):
            with self.subTest(entry=entry):
                self.load("rocky8")
                self.outputs[entry] = replace(self.outputs[entry], exit_code=1)
                result = await self.call(DISK)
                self.assertTrue(result["partial"])
                gap, = result["gaps"]
                self.assertEqual(gap["code"], "PARSE_FAILED")
                self.assertIn("non-zero", gap["detail"])
                self.assertIn("incomplete", gap["detail"])
                self.assertEqual(result["data"]["filesystems"][1]["inodes_used_pct"], 1)

    async def test_missing_mount_row(self):
        mounts = self.outputs["disk.mounts"]
        self.outputs["disk.mounts"] = replace(mounts, stdout=b"\n".join(mounts.stdout.splitlines()[:-1]))
        result = await self.call(DISK)
        self.assertTrue(result["partial"])
        self.assertEqual(result["gaps"][0]["field"], "filesystems[].read_only")
        root, other = result["data"]["filesystems"]
        self.assertIs(root["read_only"], False)
        self.assertIsNone(other["read_only"])

    async def test_required_data_failure(self):
        for tool, entry, status, code in (
            (DISK, "disk.df", 1, "UNSUPPORTED"), (DISK, "disk.df", 124, "TIMEOUT"),
            (DISK, "disk.df", 0, "UNSUPPORTED"), (RESOURCE, "host.meminfo", 0, "UNSUPPORTED"),
        ):
            with self.subTest(entry=entry, status=status):
                self.load("rocky8")
                self.outputs[entry] = replace(self.outputs[entry], exit_code=status, stdout=b"")
                result = await self.call(tool)
                self.assertEqual(result["error"]["code"], code)

    async def test_disk_redaction(self):
        df = self.outputs["disk.df"]
        data = df.stdout.replace(b"/dev/vdb1", b"password=S3cr3t-EXAMPLE")
        self.outputs["disk.df"] = replace(df, stdout=data)
        result = await self.call(DISK)
        self.assertNotIn("S3cr3t-EXAMPLE", str(result))
        self.assertGreater(result["redactions"], 0)
        with patch("opslens.redact.redact_text", side_effect=ValueError):
            result = await self.call(DISK)
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")

    async def test_invalid_arguments(self):
        for tool in (RESOURCE, DISK):
            examples = json.loads((EXAMPLES / f"{tool}.args.json").read_text())
            for args in examples["invalid"]:
                with self.subTest(tool=tool, args=args):
                    result = await self.call(tool, args)
                    self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
                    self.assertEqual(self.calls, [])

    async def test_denied_path_never_connects(self):
        for path in ("/etc/shadow", "/root/.ssh/id_rsa", "/proc/self"):
            result = await self.call(DISK, {"host_id": "app-01", "path": path})
            self.assertEqual(result["error"]["code"], "DENIED")
            self.assertEqual(self.calls, [])

    async def test_path_lookup(self):
        path = "/var//lib/mysql"
        argv = ("df", "-PT", "-B1", "--", path)
        self.entries[argv] = "disk.path_fs"
        for fixture, mount in (("ubuntu2404", "/"), ("proc", "/proc")):
            self.load("rocky8")
            raw = (FIXTURES / "disk" / f"{fixture}-path_fs.txt").read_bytes()
            self.outputs["disk.path_fs"] = replace(self.outputs["disk.df"], stdout=raw)
            result = await self.call(DISK, {"host_id": "app-01", "path": path})
            self.assertFalse(result["partial"])
            lookup = result["data"]["path_lookup"]
            self.assertEqual((lookup["path"], lookup["mount"]), (path, mount))
            self.assertEqual(lookup["on_root_filesystem"], mount == "/")
            self.assertEqual(self.calls, [*(catalog.render(key) for key in ENTRIES[4:]), argv])

    async def test_path_lookup_failure(self):
        path = "/nonexistent/x"
        self.entries[catalog.render("disk.path_fs", path=path)] = "disk.path_fs"
        baseline = (await self.call(DISK))["data"]["filesystems"]
        df = self.outputs["disk.df"]
        for failure in (replace(df, exit_code=1, stdout=b""), replace(df, stdout=b"bad"),
                        replace(df, failure="connect"), replace(df, truncated=True)):
            self.outputs["disk.path_fs"] = failure
            result = await self.call(DISK, {"host_id": "app-01", "path": path})
            self.assertEqual(result["data"], {"filesystems": baseline, "path_lookup": None})
            self.assertEqual(result["gaps"], [{
                "code": "UNSUPPORTED", "field": "path_lookup", "detail": "Path not found or not accessible.",
            }])

    async def test_block_devices(self):
        argv = catalog.render("disk.blockdev")
        self.entries[argv] = "disk.blockdev"
        raw = (FIXTURES / "disk/ubuntu2404-blockdev.txt").read_bytes()
        self.outputs["disk.blockdev"] = replace(self.outputs["disk.df"], stdout=raw)
        result = await self.call("list_block_devices")
        self.assertEqual(self.calls, [argv])
        self.assertEqual(result["gaps"], [])
        self.assertEqual(result["data"]["unused_candidates"], [])
        self.assertEqual(result["data"]["total_count"], 5)
        for status in (0, 1, 127):
            self.outputs["disk.blockdev"] = replace(self.outputs["disk.df"], stdout=b"bad", exit_code=status)
            result = await self.call("list_block_devices")
            self.assertEqual(result["error"]["code"], "UNSUPPORTED")

    async def test_truncated_devices_and_skipped_rows(self):
        self.entries[catalog.render("disk.blockdev")] = "disk.blockdev"
        row = (FIXTURES / "disk/ubuntu2404-blockdev.txt").read_text().splitlines()[0]
        rows = [row.replace("sda", f"d{i}") for i in range(501)]
        rows[-1] = rows[-1].replace('PKNAME=""', 'PKNAME="d0"')
        raw = "\n".join(["invalid", *rows]).encode()
        self.outputs["disk.blockdev"] = replace(self.outputs["disk.df"], stdout=raw)
        result = await self.call("list_block_devices")
        self.assertEqual({gap["code"] for gap in result["gaps"]}, {"PARSE_FAILED", "TRUNCATED"})
        data = result["data"]
        self.assertEqual(data["total_count"], 501)
        self.assertEqual(len(data["devices"]), 500)
        self.assertEqual(data["devices"][0]["state"], "has_children")
        self.assertEqual(data["unused_candidates"], [f"d{i}" for i in range(1, 500)])

    async def test_disk_path_redaction(self):
        path = "/data/password=S3cr3t-EXAMPLE"
        self.entries[catalog.render("disk.path_fs", path=path)] = "disk.path_fs"
        self.outputs["disk.path_fs"] = self.outputs["disk.df"]
        result = await self.call(DISK, {"host_id": "app-01", "path": path})
        self.assertIn("[REDACTED]", result["data"]["path_lookup"]["path"])
        self.assertNotIn("S3cr3t-EXAMPLE", str(self.gateway.audit.list_events()))
        self.assertEqual(self.calls[-1][-1], path)

    async def test_block_device_redaction(self):
        self.entries[catalog.render("disk.blockdev")] = "disk.blockdev"
        raw = (FIXTURES / "disk/ubuntu2404-blockdev.txt").read_bytes()
        raw = raw.replace(b"/snap/bare/5", b"/password=S3cr3t-EXAMPLE")
        self.outputs["disk.blockdev"] = replace(self.outputs["disk.df"], stdout=raw)
        result = await self.call("list_block_devices")
        self.assertIn("[REDACTED]", result["data"]["devices"][-1]["mountpoint"])
        with patch("opslens.redact.redact_text", side_effect=ValueError):
            result = await self.call("list_block_devices")
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
