"""Exercise M1 against the current user's temporary loopback sshd."""

import asyncio
import hashlib
import io
import json
import os
import re
import runpy
import sqlite3
import sys
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from contracts.validate import check_arguments, check_result
from opslens import catalog, config
from opslens.gateway import Gateway
from tests.sshd_fixture import Loopback, sshd_fixture


def write_config(server: Loopback) -> Path:
    path = server.state_dir / "config.toml"
    host = server.host
    path.write_text(f"""[opslens]
state_dir = "{server.state_dir}"

[defaults]
user = "{host.user}"
port = {host.port}
identity_file = "{host.identity_file}"
known_hosts = "{host.known_hosts}"
sudo = true
sensitivity = "standard"
tool_groups = ["inventory", "resources", "processes", "services", "network",
               "files", "logs", "runtime", "cluster", "security"]

[hosts.local-01]
address = "127.0.0.1"

[hosts.bad-key]
address = "127.0.0.1"
known_hosts = "{server.wrong_known_hosts}"
""", encoding="utf-8")
    path.chmod(0o600)
    return path


def snapshot(directory: Path) -> dict[str, tuple[str, int]]:
    return {
        path.name: (hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns)
        for path in directory.iterdir()
    }


class FixtureTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_required_sshd(self) -> None:
        with patch.dict(os.environ, OPSLENS_REQUIRE_SSHD="1"), patch("shutil.which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "sshd is required"):
                async with sshd_fixture():
                    self.fail("Started fixture without sshd")


class LoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = await self.enterAsyncContext(sshd_fixture())
        self.path = write_config(self.server)
        self.gateway = Gateway(config.load(self.path))
        self.addCleanup(self.gateway.close)
        self.calls: list[tuple[str, str, str | None]] = []

    async def call(self, tool: str, *, expected_error: str | None = None, **args: str) -> dict:
        if tool != "list_hosts":
            args.setdefault("host_id", "local-01")
        result = await self.gateway.call(self.server.host.user, tool, args)
        errors = check_result(result)
        self.assertFalse(bool(errors), f"{tool} failed {len(errors)} contract checks")
        self.calls.append((result["request_id"], tool, args.get("host_id")))
        self.assertEqual(result.get("error", {}).get("code"), expected_error, tool)
        if expected_error:
            return result["error"]
        self.assertEqual(result["tool"], tool)
        self.assertEqual(result.get("host_id"), args.get("host_id"))
        self.assertEqual(result["partial"], bool(result["gaps"]), tool)
        return result["data"]

    def assert_audit(self) -> None:
        document = Path(__file__).resolve().parents[2] / "contracts/catalog.md"
        table = document.read_text(encoding="utf-8").split("## M1 命令表", 1)[1].split("\n## ", 1)[0]
        allowed = set(re.findall(r"^\| `([a-z_.]+)` \|", table, re.MULTILINE))
        database = self.server.state_dir / "audit.sqlite"
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute(
                "SELECT request_id, tool, host_id, phase, commands FROM audit_event ORDER BY seq"
            ).fetchall()
        expected = [(*call, phase) for call in self.calls for phase in ("START", "END")]
        self.assertEqual([row[:4] for row in rows], expected)
        for _, tool, _, phase, raw in rows:
            commands = json.loads(raw) if raw is not None else []
            self.assertEqual(bool(commands), phase == "END" and tool != "list_hosts", tool)
            for command in commands:
                entry = command["entry"]
                self.assertIn(entry, catalog.ENTRIES)
                self.assertIn(entry, allowed)

    async def test_m1_read_only(self) -> None:
        directory = self.server.state_dir / "controlled"
        directory.mkdir()
        for name, content in (("empty", b""), ("sample.txt", b"sample\n"), ("binary", b"\x00\xff")):
            (directory / name).write_bytes(content)
        before = snapshot(directory)

        with self.subTest(tool="list_hosts"):
            inventory = await self.call("list_hosts")
            self.assertCountEqual([h["host_id"] for h in inventory["hosts"]], ["local-01", "bad-key"])
        for tool in ("get_host_facts", "get_resource_usage", "get_disk_usage"):
            with self.subTest(tool=tool):
                await self.call(tool)
        with self.subTest(tool="list_processes"):
            processes = await self.call("list_processes", name="sshd")
            self.assertGreaterEqual(processes["total_count"], 1)
        with self.subTest(tool="list_services and get_service_detail"):
            listing = await self.call("list_services", scope="all")
            unit = next((
                row["unit"] for row in listing["services"]
                if row["load_state"] == "loaded" and not check_arguments(
                    "get_service_detail", {"host_id": "local-01", "unit": row["unit"]}
                )
            ), None)
            self.assertIsNotNone(unit, "No loaded service with a valid unit name")
            detail = await self.call("get_service_detail", unit=unit)
            self.assertTrue(detail["unit"] == unit, "Service identity changed")
        with self.subTest(tool="get_service_detail", case="missing"):
            await self.call("get_service_detail", unit="opslens-qa001-missing.service",
                            expected_error="UNSUPPORTED")
        with self.subTest(tool="list_listeners"):
            network = await self.call("list_listeners")
            self.assertIn(network["attribution"], ("full", "partial", "none"))
            self.assertTrue(any(
                row["protocol"] == "tcp" and row["address"] == "127.0.0.1"
                and row["port"] == self.server.host.port and row["process"] == "sshd"
                for row in network["listeners"]
            ), "Fixture TCP listener missing or unattributed")
        with self.subTest(case="read-only"):
            self.assertEqual(snapshot(directory), before)
        self.assert_audit()

    async def test_wrong_host_key(self) -> None:
        # A fresh fixture prevents reuse of an already authenticated control socket.
        error = await self.call("get_host_facts", host_id="bad-key", expected_error="UNAVAILABLE")
        self.assertEqual(error["details"]["reason"], "host_key")
        self.assert_audit()

    async def test_check_host_json(self) -> None:
        # Run the -m entry point off the fixture loop because the CLI uses asyncio.run.
        def invoke() -> tuple[int, str]:
            argv = ["opslens.cli", "check-host", "local-01", "--config", str(self.path), "--json"]
            output = io.StringIO()
            with patch.object(sys, "argv", argv), redirect_stdout(output), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exit_context:
                    runpy.run_module("opslens.cli", run_name="__main__")
            return exit_context.exception.code, output.getvalue()

        status, output = await asyncio.to_thread(invoke)
        self.assertIn(status, (0, 1))
        checks = json.loads(output)
        self.assertIsInstance(checks, list)
        self.assertTrue(any(c["name"] == "connect" and c["status"] == "PASS" for c in checks))
        self.assertEqual(status, int(any(check["status"] == "FAIL" for check in checks)))
