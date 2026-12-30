"""M3 contract checks through the real gateway and an ephemeral loopback sshd."""

import io
import json
import re
import sqlite3
import stat
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path

from contracts.validate import check_result
from opslens import config
from opslens.gateway import Gateway
from opslens.parsers.cluster import KNOWN_SOFTWARE
from tests.sshd_fixture import Loopback, sshd_fixture


SUDO_ENTRIES = {
    "net.listen_sudo", "net.conn_sudo", "cron.users_sudo", "ctr.docker_sudo",
    "acct.lslogins_sudo", "acct.pwstatus_sudo", "sudo.rules_sudo", "ssh.effective_sudo",
}

# contracts/python-api.md restricts the keys beyond the JSON schema's value checks.
SSHD_KEYS = set("""
    port listenaddress addressfamily permitrootlogin passwordauthentication permitemptypasswords
    pubkeyauthentication kbdinteractiveauthentication challengeresponseauthentication
    hostbasedauthentication gssapiauthentication usepam authenticationmethods authorizedkeysfile
    allowusers allowgroups denyusers denygroups maxauthtries maxsessions maxstartups logingracetime
    clientaliveinterval clientalivecountmax x11forwarding allowtcpforwarding allowagentforwarding
    gatewayports permittunnel permituserenvironment strictmodes ignorerhosts usedns loglevel banner
    ciphers macs kexalgorithms hostkeyalgorithms pubkeyacceptedalgorithms subsystem protocol
""".split())


def catalog_entries() -> set[str]:
    document = Path(__file__).resolve().parents[2] / "contracts/catalog.md"
    return {
        entry
        for section in document.read_text(encoding="utf-8").split("\n## ")
        if section.startswith(("M1 命令表\n", "M2 命令表\n", "M3 命令表\n"))
        for entry in re.findall(r"^\| `([a-z0-9_.]+)` \|", section, re.MULTILINE)
    }


def write_config(server: Loopback) -> Path:
    root, host = server.state_dir, server.host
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
log_paths = ["{root / 'logs'}"]
tool_groups = ["inventory", "resources", "processes", "services", "network",
               "files", "logs", "runtime", "cluster", "security"]

[hosts.loopback]
address = "127.0.0.1"
sensitivity = "standard"

[hosts.restricted]
address = "127.0.0.1"
sensitivity = "restricted"

[hosts.metadata_only]
address = "127.0.0.1"
sensitivity = "metadata_only"
""", encoding="utf-8")
    return path


def write_access_log(path: Path, secret: str) -> None:
    # Ten requests per second over five minutes, all within the 1 MiB tail.
    with path.open("w", encoding="utf-8") as stream:
        requests = [("/items", 200)] * 6 + [("/missing", 404)] * 3 + [("/api", 503)]
        for i in range(3000):
            minute, second = divmod(i // 10, 60)
            target, status = requests[i % 10]
            query = f"password={secret}" if i == 1234 else f"page={i}"
            stream.write(
                f'192.0.2.1 - - [01/Jan/2026:12:{minute:02}:{second:02} +0000] '
                f'"GET {target}?{query} HTTP/1.1" {status} 42 "-" "ExampleClient/1.0"\n'
            )


class LoopbackM3Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = await self.enterAsyncContext(sshd_fixture())
        self.root = self.server.state_dir
        logs = self.root / "logs"
        logs.mkdir()
        self.secret = "-".join(("S3cr3t", "EXAMPLE", "QA003"))
        self.access = logs / "access.log"
        write_access_log(self.access, self.secret)
        self.plain = logs / "app.log"
        self.plain.write_text("Application started\nApplication ready\n", encoding="utf-8")
        self.config_path = write_config(self.server)
        self.gateway = Gateway(config.load(self.config_path))
        self.addCleanup(self.gateway.close)
        self.calls: list[tuple[str, str, str]] = []

    async def call(self, tool: str, *, host_id: str = "loopback",
                   outcomes: tuple[str | None, ...] = (None,), **args: str | int) -> dict:
        result = await self.gateway.call(self.server.host.user, tool, {"host_id": host_id, **args})
        errors = check_result(result)
        self.assertFalse(bool(errors), f"{tool} failed {len(errors)} contract checks")
        self.assertFalse(self.secret in json.dumps(result), "Synthetic password leaked")
        code = result.get("error", {}).get("code")
        status = code or ("PARTIAL" if result["partial"] else "OK")
        self.calls.append((result["request_id"], tool, status))
        self.assertIn(code, outcomes, tool)
        if code is None:
            self.assertEqual(result["tool"], tool)
            self.assertEqual(result["host_id"], host_id)
            self.assertEqual(result["partial"], bool(result["gaps"]))
        return result

    async def asyncTearDown(self) -> None:
        database = self.root / "audit.sqlite"
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute(
                "SELECT request_id, tool, phase, status, commands FROM audit_event ORDER BY seq"
            ).fetchall()
        expected = []
        for request_id, tool, status in self.calls:
            expected.extend([(request_id, tool, "START", None), (request_id, tool, "END", status)])
        self.assertEqual([row[:4] for row in rows], expected)
        allowed = catalog_entries()
        for _, tool, phase, status, raw in rows:
            with self.subTest(tool=tool, phase=phase):
                commands = json.loads(raw) if raw is not None else []
                if phase == "START" or status == "DENIED":
                    self.assertEqual(commands, [])
                else:
                    self.assertTrue(commands)
                for command in commands:
                    entry = command["entry"]
                    self.assertIn(entry, allowed)
                    self.assertIs(command["sudo"], entry in SUDO_ENTRIES, entry)
        for path in self.root.glob("audit.sqlite*"):
            self.assertFalse(self.secret.encode() in path.read_bytes(), "Password leaked to audit storage")

    async def test_accounts(self) -> None:
        result = await self.call("get_accounts")
        data = result["data"]
        accounts = data["accounts"]
        self.assertTrue(any(row["user"] == self.server.host.user for row in accounts))
        if not data["password_status_available"]:
            self.assertTrue(any(gap.get("field") == "accounts[].password_empty" for gap in result["gaps"]))
            fields = ("password_empty", "password_locked", "password_last_change", "password_max_days")
            for row in accounts:
                for field in fields:
                    self.assertIsNone(row[field], field)

    async def test_sudo_rules(self) -> None:
        result = await self.call("get_sudo_rules", outcomes=(None, "PERMISSION_DENIED", "UNSUPPORTED"))
        if result.get("error", {}).get("code") == "PERMISSION_DENIED":
            self.assertEqual(result["error"]["details"]["reason"], "sudo_rule")

    async def test_sshd_config(self) -> None:
        result = await self.call("get_sshd_config", outcomes=(None, "PERMISSION_DENIED"))
        if "data" in result:
            data = result["data"]
            self.assertIn(data["source"], ("effective", "file"))
            self.assertTrue(data["settings"].keys() <= SSHD_KEYS)
            if data["source"] == "file":
                self.assertTrue(any(gap.get("field") == "settings" and gap["code"] == "UNSUPPORTED"
                                    for gap in result["gaps"]))

    async def test_firewall_status(self) -> None:
        result = await self.call("get_firewall_status")
        self.assertCountEqual([row["name"] for row in result["data"]["services"]],
                              ["firewalld", "ufw", "nftables", "iptables", "ip6tables"])

    async def test_privileged_files(self) -> None:
        entries = (await self.call("list_privileged_files"))["data"]["setid"]
        self.assertTrue(any(row["common"] for row in entries))
        for row in entries:
            self.assertRegex(row["mode"], r"^[0-7]{4}\Z")
            self.assertTrue(row["setuid"] or row["setgid"])

    async def test_pending_updates(self) -> None:
        result = await self.call("get_pending_updates", outcomes=(None, "UNSUPPORTED"))
        if "error" in result:
            self.assertEqual(result["error"]["details"]["reason"], "package_manager_unsupported")

    async def test_cluster_evidence(self) -> None:
        result = await self.call("get_cluster_evidence")
        known = {software.name for software in KNOWN_SOFTWARE}
        self.assertTrue(all(row["name"] in known for row in result["data"]["components"]))

    async def test_access_log(self) -> None:
        result = await self.call("summarize_access_log", path=str(self.access))
        self.assertFalse("?" in json.dumps(result), "Query string leaked")
        data = result["data"]
        self.assertEqual(data["format"], "combined")
        self.assertEqual(data["parsed_lines"], 3000)
        self.assertEqual(data["unparsed_lines"], 0)
        self.assertEqual(data["window_seconds"], 299)
        self.assertEqual(data["status_classes"], {"2xx": 1800, "3xx": 0, "4xx": 900, "5xx": 300, "other": 0})
        self.assertEqual(data["top_paths"], [
            {"path": "/items", "count": 1800, "errors_5xx": 0},
            {"path": "/missing", "count": 900, "errors_5xx": 0},
            {"path": "/api", "count": 300, "errors_5xx": 300},
        ])

    async def test_access_log_errors(self) -> None:
        result = await self.call("summarize_access_log", path=str(self.plain), outcomes=("UNSUPPORTED",))
        self.assertEqual(result["error"]["details"]["reason"], "log_format_unsupported")
        await self.call("summarize_access_log", path="/etc/passwd", outcomes=("DENIED",))

    async def test_sensitivity(self) -> None:
        await self.call("summarize_access_log", host_id="restricted", path=str(self.access),
                        outcomes=("DENIED",))
        await self.call("get_accounts", host_id="metadata_only", outcomes=("DENIED",))
        await self.call("get_firewall_status", host_id="metadata_only")

    def evidence_cli(self, *args: str) -> str:
        from opslens.cli import main

        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            status = main(["evidence", *args, "--config", str(self.config_path)])
        self.assertEqual(status, 0)
        self.assertFalse(self.secret in output.getvalue(), "Password leaked to CLI")
        return output.getvalue()

    async def test_evidence_cli(self) -> None:
        result = await self.call("summarize_access_log", path=str(self.access))
        evidence_id = result["evidence_id"]
        output = self.evidence_cli("show", evidence_id)
        self.assertTrue("digest: OK" in output)
        destination = self.root / "export.json"
        self.evidence_cli("export", "--out", str(destination))
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        content = destination.read_text(encoding="utf-8")
        self.assertFalse(self.secret in content, "Password leaked to export")
        self.assertEqual([row["evidence_id"] for row in json.loads(content)], [evidence_id])
