import json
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


def inventory(sudo: bool = True) -> Config:
    host = HostConfig("node", "127.0.0.1", 22, "reader", "/example", "/known", sudo,
                      "standard", (), {}, (), ())
    return Config("/example", 30, 180, 120, 5, 5, {"node": host}, "digest")


class FakeTransport:
    def __init__(self) -> None:
        template = Path(__file__).resolve().parents[1] / "deploy" / "sudoers.d" / "opslens-ro"
        lines = template.read_text(encoding="utf-8").splitlines()
        grant = next(line for line in lines if line.startswith("opslens-ro ALL="))
        wrapped = grant.partition("=")[2].replace(", ", ",\n        ")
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
        }
        params = {"check.passwd": {"user": "reader"}, "check.home": {"home": "/home/reader"}}
        self.ids = {catalog.render(key, **params.get(key, {})): key for key in self.responses}
        self.calls = []

    async def __call__(self, host, argv, **kwargs) -> ExecResult:
        key = self.ids[tuple(argv)]
        self.calls.append((key, host, kwargs))
        return self.responses[key]


class HostTests(unittest.IsolatedAsyncioTestCase):
    async def test_catalog_and_limits(self):
        fake = FakeTransport()
        config = inventory()
        checks = await check_host(config, "node", fake)
        self.assertEqual([item.name for item in checks],
                         ["connect", "account", "groups", "home", "sudo-rules", "sudo-ss"])
        self.assertEqual([item.status for item in checks], ["PASS"] * 6)
        self.assertNotIn("EXAMPLE", repr(checks))
        self.assertEqual([call[0] for call in fake.calls], list(fake.responses))
        for key, host, kwargs in fake.calls:
            entry = catalog.ENTRIES[key]
            self.assertIs(host, config.hosts["node"])
            self.assertEqual(kwargs, dict(config=config, sudo=entry.sudo, timeout_s=entry.timeout_s,
                                          max_bytes=entry.max_bytes))

    async def test_connection_failures_stop(self):
        for reason in ("auth", "connect", "host_key"):
            fake = FakeTransport()
            fake.responses["host.uname"] = ExecResult(None, b"", b"EXAMPLE", False, False, reason)
            checks = await check_host(inventory(), "node", fake)
            self.assertEqual(len(fake.calls), 1)
            self.assertEqual(checks[0].status, "FAIL")
            self.assertIn(reason, checks[0].detail)
            self.assertNotIn("EXAMPLE", repr(checks))

    async def test_unsafe_home_never_sent(self):
        fake = FakeTransport()
        fake.responses["check.passwd"] = result("reader:x:123:123::/home/$EXAMPLE:/bin/bash")
        checks = await check_host(inventory(), "node", fake)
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
                checks = await check_host(inventory(), "node", fake)
                self.assertIn("FAIL", [item.status for item in checks])

    async def test_missing_sudo(self):
        for enabled in (True, False):
            for listing in (result(), result("", 1, "sudo: a password is required"),
                            result("User reader is not allowed to run sudo on node.", 1)):
                fake = FakeTransport()
                fake.responses["check.sudo_list"] = listing
                fake.responses["net.listen_sudo"] = result("", 1, "not allowed")
                checks = await check_host(inventory(enabled), "node", fake)
                statuses = {item.name: item.status for item in checks}
                self.assertEqual(statuses["sudo-rules"], "WARN" if enabled else "PASS")
                self.assertEqual(statuses.get("sudo-ss"), "WARN" if enabled else None)
                self.assertEqual(len(fake.calls), 6 if enabled else 5)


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
            "(ALL) ALL", "(ALL : ALL) ALL", sudo_rule("ALL", run_as=""), sudo_rule("/bin/EXAMPLE"),
            "(root) /bin/ss -H -lntup", "(root) NOPASSWD", sudo_rule(""),
            sudo_rule("/bin/ss -H -lntup, /bin/EXAMPLE"), sudo_rule("/bin/ss *"),
        )]
        for key, name, value in cases:
            with self.subTest(value=value):
                fake = FakeTransport()
                fake.responses[key] = result(value)
                out = StringIO()
                with patch.object(cli, "load", return_value=inventory()), redirect_stdout(out), \
                        patch.object(cli, "check_host", partial(check_host, transport=fake)):
                    self.assertEqual(cli.main(["check-host", "node", "--json"]), 1)
                self.assertNotIn("EXAMPLE", out.getvalue())
                self.assertEqual([c["name"] for c in json.loads(out.getvalue()) if c["status"] == "FAIL"],
                                 [name])
