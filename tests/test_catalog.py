"""Command inventory and rendering boundaries."""

import unittest
from pathlib import Path

from opslens.catalog import ENTRIES, Entry, render

CATALOG = Path(__file__).resolve().parents[1] / "contracts" / "catalog.md"


class CatalogTests(unittest.TestCase):
    def test_command_tables(self) -> None:
        expected = []
        in_commands = False
        for line in CATALOG.read_text(encoding="utf-8").splitlines():
            if line.startswith("## "):
                in_commands = line.startswith(("## M1 命令表", "## 接入检查命令"))
            if in_commands and line.startswith("| `"):
                entry_id, command, privilege = [cell.strip() for cell in line.split("|")[1:4]]
                self.assertIn(privilege, ("普通", "**sudo**"))
                expected.append((entry_id.strip("`"), command.strip("`"), privilege == "**sudo**"))

        actual = []
        for key, entry in ENTRIES.items():
            self.assertEqual(key, entry.id)
            self.assertEqual((entry.timeout_s, entry.max_bytes), (10, 1048576))
            self.assertIs(type(entry.sudo), bool)
            self.assertEqual(entry.argv, tuple(" ".join(entry.argv).split()))
            actual.append((key, " ".join(entry.argv), entry.sudo))
        self.assertCountEqual(actual, expected)

    def test_template_checks(self) -> None:
        for char in "|><;&`$\n\r":
            with self.subTest(char=char), self.assertRaises(ValueError):
                Entry("invalid", ("example", "a" + char + "b"), False)
        with self.assertRaises(ValueError):
            Entry("invalid", ("example", "--option={unit}"), False, params={"unit": str})

    def test_static_and_parameter_names(self) -> None:
        for key, entry in ENTRIES.items():
            if not entry.params:
                self.assertEqual(render(key), entry.argv)
            else:
                with self.subTest(key=key), self.assertRaises(ValueError):
                    render(key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                render(key, command="extra")
        with self.assertRaises(ValueError):
            render("svc.show", unit="a.service", extra=True)
        with self.assertRaises(ValueError):
            render("unknown")

    def test_unit(self) -> None:
        for unit in ("a.service", "getty@tty1.service", "a" * 120 + ".service"):
            self.assertEqual(render("svc.show", unit=unit)[-2:], ("--", unit))
        for unit in (
            "a.service;reboot", "--help.service", "../x.service", "a b.service", "a\nb.service",
            "a.service\n", "a" * 121 + ".service", "a", "", None, 1,
        ):
            with self.subTest(unit=unit), self.assertRaises(ValueError):
                render("svc.show", unit=unit)

    def test_pids(self) -> None:
        for pids in ([1], (7, 3, 7), range(1, 501)):
            self.assertEqual(render("net.pids", pids=pids)[-2:], ("-p", ",".join(map(str, pids))))
        for pids in (
            [], [1, "2"], [True], [1.0], [0], [-1], range(1, 502), "1", b"1", {1}, None, 1,
        ):
            with self.subTest(pids=pids), self.assertRaises(ValueError):
                render("net.pids", pids=pids)

    def test_check_host(self) -> None:
        for home in ("/home/opslens-ro", "/" + "a" * 200):
            self.assertEqual(render("check.home", home=home), ("stat", "-c", "%a:%U:%G", "--", home))
        for home in ("/", "relative", "/a b", "/a\n", "/a;id", "/" + "a" * 201, None):
            with self.subTest(home=home), self.assertRaises(ValueError):
                render("check.home", home=home)
        for user in ("opslens-ro", "_", "a" * 32):
            self.assertEqual(render("check.passwd", user=user), ("getent", "passwd", user))
        for user in ("", "--help", "a b", "a\n", "a;id", "a" * 33, 1):
            with self.subTest(user=user), self.assertRaises(ValueError):
                render("check.passwd", user=user)
