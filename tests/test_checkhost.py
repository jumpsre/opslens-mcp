import json
import tempfile
import unittest
from contextlib import redirect_stdout
from functools import partial
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from opslens import catalog, cli
from opslens.checkhost import check_host
from opslens.config import Config, HostConfig
from opslens.executor import ExecResult


def result(out: str = "", code: int = 0, err: str = "") -> ExecResult:
    return ExecResult(code, out.encode(), err.encode(), False, False, None)


def inventory(case: unittest.TestCase, sudo: bool = True) -> Config:
    state_dir = case.enterContext(tempfile.TemporaryDirectory())
    host = HostConfig("node", "127.0.0.1", 22, "reader", "/example", "/known", sudo,
                      "standard", (), {}, (), ())
    return Config(state_dir, 30, 180, 120, 5, 5, {"node": host}, "digest")


class FakeTransport:
    def __init__(self) -> None:
        template = Path(__file__).resolve().parents[1] / "deploy" / "sudoers.d" / "opslens-ro"
        lines = template.read_text(encoding="utf-8").splitlines()
        aliases = {line.split()[1]: line.split(" = ")[1] for line in lines if line.startswith("Cmnd_Alias ")}
        rule = next(line for line in lines if line.startswith("opslens-ro ALL="))
        names = rule.partition("=")[2].removeprefix(sudo_rule("")).strip().split(", ")
        commands = ", ".join(aliases[name] for name in names).replace("=", r"\=")
        wrapped = sudo_rule(commands).replace(", ", ",\n        ")
        self.responses = {
            "host.uname": result("Linux EXAMPLE"),
            "check.passwd": result("reader:x:123:123::/home/reader:/bin/bash\n"),
            "check.groups": result("reader adm systemd-journal"),
            "check.home": result("2750:reader:adm"),
            "check.sudo_list": result(
                "Matching Defaults entries for reader on node:\n    !requiretty, !lecture\n\n"
                "User reader may run the following commands on node:\n"
                f"    {wrapped}\n"
            ),
            "net.listen_sudo": result("EXAMPLE"),
            "net.conn_sudo": result("EXAMPLE"),
            "cron.users_sudo": result("EXAMPLE"),
            "ctr.docker_sudo": result("EXAMPLE"),
            "acct.lslogins_sudo": result("EXAMPLE"),
            "acct.pwstatus_sudo": result("EXAMPLE"),
            "sudo.rules_sudo": result("EXAMPLE"),
            "ssh.effective_sudo": result("EXAMPLE"),
        }
        params = {"check.passwd": {"user": "reader"}, "check.home": {"home": "/home/reader"}}
        self.ids = {catalog.render(key, **params.get(key, {})): key for key in self.responses}
        self.calls = []
        self.argv = []

    async def __call__(self, host, argv, **kwargs) -> ExecResult:
        self.argv.append(tuple(argv))
        key = self.ids[tuple(argv)]
        self.calls.append((key, host, kwargs))
        return self.responses[key]


class HostTests(unittest.IsolatedAsyncioTestCase):
    async def test_catalog_and_limits(self):
        fake = FakeTransport()
        config = inventory(self)
        checks = await check_host(config, "node", fake)
        self.assertEqual([item.name for item in checks],
                         ["connect", "account", "groups", "home", "sudo-rules", "sudo-listeners",
                          "sudo-connections", "sudo-crontabs", "sudo-docker", "sudo-logins",
                          "sudo-pwstatus", "sudo-sudoers", "sudo-sshd", "log-groups"])
        self.assertEqual([item.status for item in checks], ["PASS"] * 14)
        self.assertNotIn("EXAMPLE", repr(checks))
        self.assertEqual([call[0] for call in fake.calls], list(fake.responses))
        for key, host, kwargs in fake.calls:
            entry = catalog.ENTRIES[key]
            self.assertIs(host, config.hosts["node"])
            self.assertEqual(kwargs, dict(config=config, sudo=entry.sudo, timeout_s=entry.timeout_s,
                                          max_bytes=entry.max_bytes))

    async def test_expanded_single_rule(self):
        fake = FakeTransport()
        listing = fake.responses["check.sudo_list"].stdout.decode().replace(",\n        ", ", ")
        header = sudo_rule("")
        self.assertEqual(listing.count(header), 1)
        commands = listing.partition(header)[2].strip()
        self.assertEqual(len(commands.splitlines()), 1)
        self.assertEqual(len(commands.split(", ")), 21)
        self.assertEqual(commands.count(r"--time-format\=iso"), 2)
        fake.responses["check.sudo_list"] = result(listing)
        checks = await check_host(inventory(self), "node", fake)
        self.assertEqual(next(c.status for c in checks if c.name == "sudo-rules"), "PASS")

    async def test_unescaped_lslogins_rule(self):
        fake = FakeTransport()
        rule = sudo_rule("/bin/lslogins -p -a --export --time-format=iso")
        fake.responses["check.sudo_list"] = result(rule)
        checks = await check_host(inventory(self), "node", fake)
        self.assertEqual(next(c.status for c in checks if c.name == "sudo-rules"), "PASS")

    async def test_connection_failures_stop(self):
        for reason in ("auth", "connect", "host_key"):
            fake = FakeTransport()
            fake.responses["host.uname"] = ExecResult(None, b"", b"EXAMPLE", False, False, reason)
            checks = await check_host(inventory(self), "node", fake)
            self.assertEqual(len(fake.calls), 1)
            self.assertEqual(checks[0].status, "FAIL")
            self.assertIn(reason, checks[0].detail)
            self.assertNotIn("EXAMPLE", repr(checks))

    async def test_unsafe_home_never_sent(self):
        fake = FakeTransport()
        fake.responses["check.passwd"] = result("reader:x:123:123::/home/$EXAMPLE:/bin/bash")
        checks = await check_host(inventory(self), "node", fake)
        self.assertEqual(checks[1].status, "FAIL")
        self.assertNotIn("check.home", [call[0] for call in fake.calls])
        self.assertNotIn("EXAMPLE", repr(checks))

    async def test_incomplete_results_fail(self):
        for key, output in (("check.groups", result()), ("check.home", result("888:reader:adm")),
                            ("check.sudo_list", ExecResult(0, b"", b"", True, False, None)),
                            ("check.passwd", ExecResult(124, b"", b"", False, True, None))):
            with self.subTest(key=key):
                fake = FakeTransport()
                fake.responses[key] = output
                checks = await check_host(inventory(self), "node", fake)
                self.assertIn("FAIL", [item.status for item in checks])

    async def test_missing_sudo(self):
        for listing in (result(), result("", 1, "sudo: a password is required"),
                        result("User reader is not allowed to run sudo on node.", 1)):
            for enabled, expected in ((True, "WARN"), (False, "PASS")):
                fake = FakeTransport()
                fake.responses["check.sudo_list"] = listing
                checks = await check_host(inventory(self, enabled), "node", fake)
                rules = next(c for c in checks if c.name == "sudo-rules")
                self.assertEqual(rules.status, expected)
                self.assertEqual(rules.detail, (
                    "Sudo not configured. Set sudo = false for this host to avoid failed sudo records "
                    "in the target's auth log."
                ) if enabled else "Sudo not configured")

    async def test_disabled_sudo(self):
        fake = FakeTransport()
        checks = await check_host(inventory(self, False), "node", fake)
        self.assertEqual(fake.argv, [catalog.render("host.uname"),
                                     catalog.render("check.passwd", user="reader"),
                                     catalog.render("check.groups"),
                                     catalog.render("check.home", home="/home/reader"),
                                     catalog.render("check.sudo_list")])
        self.assertFalse(any(kwargs["sudo"] for _, _, kwargs in fake.calls))
        self.assertEqual([c.name for c in checks if c.name.startswith("sudo-")], ["sudo-rules"])
        self.assertEqual(next(c.status for c in checks if c.name == "sudo-rules"), "PASS")

    async def test_independent_sudo_denials(self):
        for key, name, tool in (
            ("net.listen_sudo", "sudo-listeners", "list_listeners"),
            ("net.conn_sudo", "sudo-connections", "list_connections"),
            ("cron.users_sudo", "sudo-crontabs", "get_scheduled_tasks"),
            ("ctr.docker_sudo", "sudo-docker", "list_containers"),
            ("acct.lslogins_sudo", "sudo-logins", "get_accounts"),
            ("acct.pwstatus_sudo", "sudo-pwstatus", "get_accounts"),
            ("sudo.rules_sudo", "sudo-sudoers", "get_sudo_rules"),
            ("ssh.effective_sudo", "sudo-sshd", "get_sshd_config"),
        ):
            with self.subTest(key=key):
                fake = FakeTransport()
                fake.responses[key] = result("", 1, "EXAMPLE not allowed")
                checks = await check_host(inventory(self), "node", fake)
                self.assertEqual([(c.name, c.status) for c in checks if c.status != "PASS"],
                                 [(name, "WARN")])
                expected = f"Sudo denied, {tool} will use reduced access"
                if name == "sudo-docker":
                    expected = "Sudo denied or Docker not installed, list_containers will use reduced access"
                self.assertEqual(next(c.detail for c in checks if c.name == name), expected)
                self.assertNotIn("EXAMPLE", repr(checks))

    async def test_check_host_retries_denied_sudo(self):
        fake = FakeTransport()
        config = inventory(self)
        fake.responses["net.listen_sudo"] = result("", 1, "not allowed")
        for expected in ("WARN", "PASS"):
            checks = await check_host(config, "node", fake)
            self.assertEqual(next(c.status for c in checks if c.name == "sudo-listeners"), expected)
            fake.responses["net.listen_sudo"] = result()
        self.assertEqual(fake.argv.count(catalog.render("net.listen_sudo")), 2)

    async def test_passwd_usage_error(self):
        fake = FakeTransport()
        fake.responses["acct.pwstatus_sudo"] = result("", 2, "EXAMPLE")
        checks = await check_host(inventory(self), "node", fake)
        check = next(c for c in checks if c.name == "sudo-pwstatus")
        self.assertEqual((check.status, check.detail), ("PASS", "passwd -S -a not supported on this host"))
        fake.responses["acct.pwstatus_sudo"] = result("", 127)
        checks = await check_host(inventory(self), "node", fake)
        self.assertEqual(next(c.status for c in checks if c.name == "sudo-pwstatus"), "FAIL")

    async def test_missing_security_programs(self):
        fake = FakeTransport()
        for key in ("acct.lslogins_sudo", "sudo.rules_sudo", "ssh.effective_sudo"):
            fake.responses[key] = result("", 127, "EXAMPLE")
        checks = {c.name: c for c in await check_host(inventory(self), "node", fake)}
        for name in ("sudo-logins", "sudo-sudoers", "sudo-sshd"):
            self.assertEqual(checks[name].status, "PASS")
            self.assertIn("not installed", checks[name].detail)
        self.assertNotIn("EXAMPLE", repr(checks))

    async def test_docker_missing_and_incomplete(self):
        for truncated, expected in ((False, "PASS"), (True, "FAIL")):
            fake = FakeTransport()
            fake.responses["ctr.docker_sudo"] = ExecResult(127, b"", b"EXAMPLE", truncated, False, None)
            checks = await check_host(inventory(self), "node", fake)
            docker = next(c for c in checks if c.name == "sudo-docker")
            self.assertEqual(docker.status, expected)
            if not truncated:
                self.assertIn("not installed", docker.detail)
            self.assertNotIn("EXAMPLE", repr(checks))

    async def test_log_groups(self):
        for groups, journal, adm in (("adm systemd-journal", True, True), ("adm", False, True),
                                     ("systemd-journal", True, False), ("adm2 journal", False, False)):
            with self.subTest(groups=groups):
                fake = FakeTransport()
                fake.responses["check.groups"] = result("EXAMPLE " + groups)
                checks = {c.name: c for c in await check_host(inventory(self), "node", fake)}
                self.assertEqual(checks["groups"].status, "PASS")
                logs = checks["log-groups"]
                self.assertEqual(logs.status, "PASS" if adm else "WARN")
                self.assertEqual("read_journal" in logs.detail, not (journal or adm))
                self.assertEqual("/var/log" in logs.detail, not adm)
                self.assertEqual("RHEL" in logs.detail, not adm)
                self.assertNotIn("EXAMPLE", repr(checks))
                self.assertEqual(fake.argv.count(catalog.render("check.groups")), 1)


def sudo_rule(commands: str, run_as: str = "(root)") -> str:
    return f"{run_as} NOPASSWD: {commands}".strip()


class CheckExitTests(unittest.TestCase):
    def test_risk_returns_one(self):
        cases = [("check.groups", "groups", "reader " + group)
                 for group in "root wheel sudo admin docker disk lxd shadow".split()]
        cases += [("check.home", "home", mode + ":reader:adm") for mode in ("770", "707")]
        cases += [("check.sudo_list", "sudo-rules", rule) for rule in (
            "(ALL) ALL\nUser reader may run the following commands on node:\n"
            + sudo_rule("/bin/ss -H -lntup"),
            sudo_rule("ALL"),
            sudo_rule(r"/sbin/lslogins -p -a --export --time-format\=iso"),
            sudo_rule(r"/bin/lslogins -p -a --export --time-format\=short"),
            sudo_rule(r"/bin/ss -H -lntup\, /sbin/sshd -T"),
            sudo_rule("/usr/sbin/cvtsudoers -f json /etc/sudoers"),
            sudo_rule("/bin/sshd -T"), sudo_rule("/sbin/sshd -T -o EXAMPLE"),
            "(ALL) ALL", "(ALL : ALL) ALL", sudo_rule("ALL", run_as=""), sudo_rule("/bin/EXAMPLE"),
            "(root) /bin/ss -H -lntup", "(root) NOPASSWD", sudo_rule(""),
            sudo_rule("/bin/ss -H -lntup") + "\n    " + sudo_rule("/usr/bin/docker inspect x"),
            sudo_rule("/usr/bin/find / -name x"), sudo_rule("/sbin/find /var/spool/cron -type f"),
            sudo_rule("/usr/sbin/docker ps -a --no-trunc --format json"),
            sudo_rule("/usr/local/bin/ss -H -tnp state established"),
            sudo_rule("/bin/ss -H -lntup, /bin/EXAMPLE"), sudo_rule("/bin/ss *"),
        )]
        for key, name, value in cases:
            for enabled in (True, False):
                with self.subTest(value=value, sudo=enabled):
                    fake = FakeTransport()
                    fake.responses[key] = result(value)
                    out = StringIO()
                    config = inventory(self, enabled)
                    with patch.object(cli, "load", return_value=config), redirect_stdout(out), \
                            patch.object(cli, "check_host", partial(check_host, transport=fake)):
                        self.assertEqual(cli.main(["check-host", "node", "--json"]), 1)
                    self.assertNotIn("EXAMPLE", out.getvalue())
                    self.assertEqual([c["name"] for c in json.loads(out.getvalue()) if c["status"] == "FAIL"],
                                     [name])
