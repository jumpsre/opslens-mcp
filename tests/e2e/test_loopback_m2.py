"""M2 contract checks over the current user's ephemeral loopback SSH server."""

import hashlib
import json
import os
import re
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path

from contracts.validate import check_result
from opslens import config
from opslens.gateway import Gateway
from tests.sshd_fixture import Loopback, sshd_fixture


def write_config(server: Loopback) -> Path:
    root = server.state_dir
    host = server.host
    path = root / "config.toml"
    path.touch(mode=0o600)
    path.write_text(f"""[opslens]
state_dir = "{root}"

[defaults]
user = "{host.user}"
port = {host.port}
identity_file = "{host.identity_file}"
known_hosts = "{host.known_hosts}"
sudo = true
sensitivity = "standard"
tool_groups = ["inventory", "resources", "processes", "services", "network",
               "files", "logs", "runtime", "cluster", "security"]

[hosts.loopback]
address = "127.0.0.1"
read_paths = ["{root / 'conf'}"]
log_paths = ["{root / 'logs'}"]
""", encoding="utf-8")
    return path


def snapshot(*directories: Path) -> dict[Path, tuple[bool, str, int]]:
    files = {}
    for directory in directories:
        for path in directory.iterdir():
            # Hash the link itself without reading anything outside the fixture.
            link = path.is_symlink()
            content = os.fsencode(os.readlink(path)) if link else path.read_bytes()
            files[path] = (link, hashlib.sha256(content).hexdigest(), path.lstat().st_mtime_ns)
    return files


def catalog_entries() -> set[str]:
    document = Path(__file__).resolve().parents[2] / "contracts/catalog.md"
    sections = document.read_text(encoding="utf-8").split("\n## ")
    return {
        entry
        for section in sections if section.startswith(("M1 命令表\n", "M2 命令表\n"))
        for entry in re.findall(r"^\| `([a-z0-9_.]+)` \|", section, re.MULTILINE)
    }


class LoopbackM2Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = await self.enterAsyncContext(sshd_fixture())
        self.root = self.server.state_dir
        self.conf = self.root / "conf"
        self.logs = self.root / "logs"
        self.conf.mkdir()
        self.logs.mkdir()
        self.secret = "-".join(("S3cr3t", "EXAMPLE", "QA002"))
        self.properties = self.conf / "app.properties"
        self.properties.write_text(f"mode=test\npassword={self.secret}\n", encoding="utf-8")
        self.properties.chmod(0o600)
        (self.conf / "escape").symlink_to("/etc/hostname")
        (self.conf / "server.key").write_bytes(b"placeholder\n")
        (self.conf / "binary").write_bytes(b"before\x00after")
        self.log = self.logs / "app.log"
        lines = [f"event {i}" for i in range(40)]
        lines[12] = "WARN early"
        lines[38] = f"WARN password={self.secret}"
        self.log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.before = snapshot(self.conf, self.logs)
        self.gateway = Gateway(config.load(write_config(self.server)))
        self.addCleanup(self.gateway.close)
        self.calls: list[tuple[str, str, str]] = []
        self.escape_request_id: str | None = None

    async def call(self, tool: str, *, outcomes: tuple[str | None, ...] = (None,),
                   reason: str | None = None, **args: str | int) -> dict:
        result = await self.gateway.call(self.server.host.user, tool, {"host_id": "loopback", **args})
        errors = check_result(result)
        self.assertFalse(self.secret in json.dumps(result), f"{tool} leaked the synthetic secret")
        self.assertFalse(bool(errors), f"{tool} failed {len(errors)} contract checks")
        code = result.get("error", {}).get("code")
        status = code or ("PARTIAL" if result["partial"] else "OK")
        self.calls.append((result["request_id"], tool, status))
        self.assertIn(code, outcomes, tool)
        if code:
            if reason:
                self.assertEqual(result["error"]["details"]["reason"], reason)
        else:
            self.assertEqual(result["tool"], tool)
            self.assertEqual(result["host_id"], "loopback")
            self.assertEqual(result["partial"], bool(result["gaps"]))
        return result

    async def asyncTearDown(self) -> None:
        with self.subTest(case="read-only"):
            self.assertEqual(snapshot(self.conf, self.logs), self.before)
        database = self.root / "audit.sqlite"
        with self.subTest(case="audit redaction"):
            for path in self.root.glob("audit.sqlite*"):
                self.assertFalse(self.secret.encode() in path.read_bytes(), "Audit leaked synthetic secret")
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute(
                "SELECT request_id, tool, phase, status, commands FROM audit_event ORDER BY seq"
            ).fetchall()
        expected = []
        for request_id, tool, status in self.calls:
            expected.extend([(request_id, tool, "START", None), (request_id, tool, "END", status)])
        self.assertEqual([row[:4] for row in rows], expected)
        allowed = catalog_entries()
        for index, (request_id, tool, phase, status, raw) in enumerate(rows):
            with self.subTest(call=index // 2, tool=tool, phase=phase):
                commands = json.loads(raw) if raw is not None else []
                entries = [command["entry"] for command in commands]
                for entry in entries:
                    self.assertIn(entry, allowed)
                if phase == "END" and request_id == self.escape_request_id:
                    # Catalog path checks 3–4 require resolution before rejecting an escaping link.
                    self.assertEqual(entries, ["file.realpath"])
                elif phase == "START" or status in ("DENIED", "INVALID_ARGUMENT"):
                    self.assertEqual(entries, [])
                else:
                    self.assertTrue(entries)

    async def test_read_config(self) -> None:
        result = await self.call("read_config", path=str(self.properties))
        self.assertGreater(result["redactions"], 0)
        self.assertTrue(result["data"]["content"].splitlines() == ["mode=test", "password=[REDACTED]"])

    async def test_config_errors(self) -> None:
        with self.subTest(case="escape"):
            result = await self.call("read_config", path=str(self.conf / "escape"), outcomes=("DENIED",))
            self.escape_request_id = result["request_id"]
        for path, code, reason in (
            (self.conf / "server.key", "DENIED", None),
            (self.conf / "binary", "UNSUPPORTED", "binary_file"),
            (self.conf / "missing", "UNSUPPORTED", "not_found"),
            (Path("/etc/passwd"), "DENIED", None),
        ):
            with self.subTest(case=path.name):
                await self.call("read_config", path=str(path), outcomes=(code,), reason=reason)

    async def test_list_directory(self) -> None:
        result = await self.call("list_directory", path=str(self.conf))
        self.assertTrue(any(
            row["name"] == "server.key" and row["type"] == "file"
            and row["size_bytes"] == (self.conf / "server.key").stat().st_size
            for row in result["data"]["entries"]
        ), "Missing server.key metadata")
        await self.call("list_directory", path="/", outcomes=("INVALID_ARGUMENT",))
        await self.call("list_directory", path="/etc", outcomes=("DENIED",))

    async def test_read_log(self) -> None:
        masked = "WARN password=[REDACTED]"
        for contains, expected, matches in (
            ("", ["event 37", masked, "event 39"], 40),
            ("warn", ["WARN early", masked], 2),
        ):
            with self.subTest(contains=contains):
                filters = {"contains": contains} if contains else {}
                result = await self.call("read_log", path=str(self.log), max_lines=3, **filters)
                self.assertGreater(result["redactions"], 0)
                data = result["data"]
                self.assertTrue(data["lines"] == expected, "Unexpected log tail or masking")
                self.assertEqual(data["matched_lines"], matches)
                self.assertEqual(data["truncated"], matches > 3)

    async def test_process_detail(self) -> None:
        listeners = (await self.call("list_listeners", protocol="tcp"))["data"]["listeners"]
        pid = next((row["pid"] for row in listeners if row["address"] == "127.0.0.1"
                    and row["port"] == self.server.host.port and row["process"] == "sshd"), None)
        self.assertEqual(pid, int((self.root / "sshd.pid").read_text()))
        data = (await self.call("get_process_detail", pid=pid))["data"]
        self.assertEqual(data["pid"], pid)
        self.assertTrue(data["user"] == self.server.host.user)
        self.assertIs(type(data["open_fds"]), int)
        self.assertTrue("open_files" in data["limits"])

    async def test_missing_process(self) -> None:
        # Linux assigns PIDs strictly below pid_max, whose upper bound is 2**22.
        await self.call("get_process_detail", pid=4194304, outcomes=("UNSUPPORTED",),
                        reason="process_not_found")

    async def test_host_metrics(self) -> None:
        for tool in ("get_kernel_params", "get_io_stats", "get_network_config"):
            with self.subTest(tool=tool):
                result = await self.call(tool)
                if tool == "get_network_config":
                    self.assertTrue(any(row["name"] == "lo" for row in result["data"]["interfaces"]))

    async def test_connections(self) -> None:
        result = await self.call("list_connections", limit=500)
        data = result["data"]
        self.assertTrue(any(
            row["local_port"] == self.server.host.port and row["remote_address"] == "127.0.0.1"
            and row["count"] > 0 for row in data["inbound"]
        ), "Missing inbound loopback SSH connection")
        missing_pid = any(gap["code"] == "PERMISSION_DENIED" and gap.get("field") == "outbound[].pid"
                          for gap in result["gaps"])
        self.assertEqual(data["attribution"] != "full", missing_pid)

    async def test_scheduled_tasks(self) -> None:
        result = await self.call("get_scheduled_tasks")
        if result["data"]["user_crontabs"] is None:
            self.assertTrue(any(gap.get("field") == "user_crontabs" for gap in result["gaps"]))

    async def test_journal(self) -> None:
        await self.call("read_journal", source="kernel", since_minutes=1, max_lines=1,
                        outcomes=(None, "PERMISSION_DENIED"), reason="journal_group")

    async def test_containers(self) -> None:
        await self.call("list_containers", outcomes=(None, "PERMISSION_DENIED", "UNSUPPORTED"))
