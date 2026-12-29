import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers.processes import ParseError, parse_pid_owners, parse_ps

FIXTURES = Path(__file__).parent / "fixtures" / "processes"


class ProcessTests(unittest.TestCase):
    def test_fixed_columns_and_fallback(self):
        schema = load(SCHEMAS / "tools/list_processes.json")
        for distro in ("centos7", "rocky8", "ubuntu2204"):
            for command, with_unit in (("ps", True), ("ps-nounit", False)):
                with self.subTest(distro=distro, command=command):
                    rows = parse_ps((FIXTURES / f"{distro}-{command}.txt").read_text(), with_unit)
                    self.assertEqual(validate({"total_count": len(rows), "processes": rows}, schema), [])
                    kernel, worker = rows
                    self.assertIsNone(kernel["unit"])
                    self.assertEqual(kernel["cmdline"], "[kthreadd]")
                    self.assertEqual(worker, {
                        "pid": 2314, "ppid": 1, "user": "example", "cpu_pct": 123.4, "mem_pct": 1.2,
                        "rss_kib": 32004, "elapsed_s": 600, "comm": "example worker",
                        "cmdline": "/opt/example/bin/worker  --name   example.internal",
                        "unit": "example.service" if with_unit else None,
                    })

    def test_owners(self):
        for distro in ("centos7", "rocky8", "ubuntu2204"):
            owners = parse_pid_owners((FIXTURES / f"{distro}-pids.txt").read_text())
            self.assertEqual(owners[2314], {
                "comm": "example worker", "unit": "example.service", "user": "example",
            })
            self.assertIsNone(owners[2]["unit"])
        self.assertEqual(parse_pid_owners(""), {})

    def test_exact_width_and_argument_spaces(self):
        line = f"1 0 {'a'*32} 0 0 0 0 {'b'*64} {'c'*32}   arg  "
        row, = parse_ps(line, True)
        self.assertEqual(row["cmdline"], "  arg  ")
        self.assertEqual(row["comm"], "c" * 32)

    def test_malformed(self):
        line = (FIXTURES / "rocky8-ps.txt").read_text().splitlines()[0]
        for text in ("", "1 2", line[:-15], line.replace("0.0", "nan"), line.replace("2", "-2", 1)):
            with self.assertRaises(ParseError):
                parse_ps(text, True)
        for text in ("0", "1 example", "9" * 5000, f"1 {'example':32} {'-':64} "):
            with self.assertRaises(ParseError):
                parse_pid_owners(text)
