import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from contracts.validate import check_result
from opslens import catalog
from opslens.config import Config, HostConfig
from opslens.executor import ExecResult
from opslens.gateway import Gateway

DISTROS = ("centos7", "rocky8", "ubuntu2204")
EXAMPLES = Path(__file__).resolve().parents[1] / "contracts" / "examples"


def fixture(group: str, name: str, distro: str = "rocky8") -> bytes:
    return (Path(__file__).parent / "fixtures" / group / f"{distro}-{name}.txt").read_bytes()


class ToolCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Keep SQLite thread completions observable in sandboxes blocking socketpair writes.
        loop = asyncio.get_running_loop()

        def tick():
            loop.call_later(0.01, tick)

        tick()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        groups = ("processes", "services", "network")
        hosts = {
            name: HostConfig(name, "192.0.2.1", 22, "reader", "/key", "/known", name != "plain",
                             sensitivity, groups, {}, (), ())
            for name, sensitivity in (("app-01", "standard"), ("plain", "standard"),
                                      ("restricted", "restricted"), ("meta", "metadata_only"))
        }
        config = Config(directory.name, 30, 180, 60, 2, 5, hosts, "digest")
        self.calls = []
        self.outputs = {}
        self.gateway = Gateway(config, self.transport)
        self.addCleanup(lambda: self.gateway.close())

    def restart_gateway(self) -> None:
        config = self.gateway.config
        self.gateway.close()
        self.gateway = Gateway(config, self.transport)
        self.calls.clear()

    def respond(self, entry, stdout=b"", code=0, stderr=b"", truncated=False, **params):
        key = catalog.render(entry, **params), catalog.ENTRIES[entry].sudo
        self.outputs[key] = ExecResult(code, stdout, stderr, truncated, False, None)

    async def transport(self, host, argv, *, sudo, **kwargs):
        key = tuple(argv), sudo
        self.calls.append(key)
        return self.outputs[key]

    async def checked(self, tool, args):
        result = await self.gateway.call("operator", tool, args)
        self.assertEqual(check_result(result), [])
        return result

    async def success(self, tool, **args):
        result = await self.checked(tool, {"host_id": "app-01", **args})
        self.assertNotIn("error", result)
        self.assertEqual(result["partial"], bool(result["gaps"]))
        payload, = self.gateway.audit._db.execute(
            "SELECT payload FROM evidence WHERE request_id=?", (result["request_id"],)
        ).fetchone()
        self.assertEqual(json.loads(payload), result)
        return result

    async def invalid(self, tool):
        for args in json.loads((EXAMPLES / f"{tool}.args.json").read_text())["invalid"]:
            with self.subTest(tool=tool, args=args):
                result = await self.checked(tool, args)
                self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
        args = {"host_id": "meta"}
        if tool == "get_service_detail":
            args["unit"] = "example.service"
        self.assertEqual((await self.checked(tool, args))["error"]["code"], "DENIED")
        self.assertEqual(self.calls, [])


class ProcessTests(ToolCase):
    async def test_invalid(self):
        await self.invalid("list_processes")

    async def test_distros(self):
        for distro in DISTROS:
            self.respond("proc.list", fixture("processes", "ps", distro))
            self.respond("proc.comm", fixture("processes", "comm", distro))
            result = await self.success("list_processes")
            self.assertFalse(result["partial"])
            self.assertEqual([p["pid"] for p in result["data"]["processes"]], [2314, 2])
            self.assertEqual(result["data"]["processes"][0]["comm"], "example worker")

    async def test_redaction_filter_and_policy(self):
        rows = fixture("processes", "ps").rstrip() + b" --password=S3cr3t-EXAMPLE " + b"x" * 2100
        self.respond("proc.list", rows)
        self.respond("proc.comm", fixture("processes", "comm"))
        result = await self.success("list_processes", name="s3CR3t")
        self.assertEqual(result["data"]["total_count"], 1)
        self.assertGreater(result["redactions"], 0)
        self.assertNotIn("S3cr3t-EXAMPLE", str(result))
        self.assertEqual(len(result["data"]["processes"][0]["cmdline"]), 2048)
        hidden = await self.success("list_processes", host_id="restricted", name="internal")
        self.assertEqual(hidden["data"]["total_count"], 0)
        visible = await self.success("list_processes", host_id="restricted", name="WoRKER")
        self.assertIsNone(visible["data"]["processes"][0]["cmdline"])
        self.assertIn("WITHHELD_BY_POLICY", [gap["code"] for gap in visible["gaps"]])
        with patch("opslens.redact.redact_cmdline", side_effect=ValueError("S3cr3t-EXAMPLE")):
            error = await self.checked("list_processes", {"host_id": "app-01"})
            self.assertEqual(error["error"]["code"], "REDACTION_FAILED")
            self.assertNotIn("S3cr3t-EXAMPLE", str(error))

    async def test_fallbacks(self):
        self.respond("proc.list", code=1, stderr=b"unknown format specifier: unit")
        self.respond("proc.list_nounit", fixture("processes", "ps-nounit") + b"\nbad row")
        self.respond("proc.comm", code=124)
        result = await self.success("list_processes")
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["UNSUPPORTED", "PARSE_FAILED", "TIMEOUT"])
        self.assertEqual(result["data"]["processes"][0]["comm"], "worker")
        self.assertTrue(all(p["unit"] is None for p in result["data"]["processes"]))

    async def test_limits_and_ties(self):
        rows = "".join(f"{i} 1 user 0 {i % 2} 0 0 - app\n" for i in range(31, 0, -1))
        self.respond("proc.list", rows.encode())
        self.respond("proc.comm")
        result = await self.success("list_processes")
        self.assertEqual(len(result["data"]["processes"]), 30)
        result = await self.success("list_processes", sort="mem", limit=2)
        self.assertFalse(result["partial"])
        self.assertEqual(result["data"]["total_count"], 31)
        self.assertEqual([p["pid"] for p in result["data"]["processes"]], [1, 3])

    async def test_truncated_snapshot_and_invalid_comm(self):
        self.respond("proc.list", fixture("processes", "ps").rstrip() + b"\n3 1 user 0 0 0 0 - cut",
                     truncated=True)
        self.respond("proc.comm", b"invalid")
        result = await self.success("list_processes")
        self.assertEqual(result["data"]["total_count"], 2)
        self.assertEqual(result["data"]["processes"][0]["comm"], "worker")
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["TRUNCATED", "PARSE_FAILED"])

    async def test_timeout_no_retry(self):
        self.respond("proc.list", code=124)
        result = await self.checked("list_processes", {"host_id": "app-01"})
        self.assertEqual(result["error"]["code"], "TIMEOUT")
        self.assertEqual(len(self.calls), 1)
