import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers.processes import ParseError, attach_comm, parse_comm, parse_pid_owners, parse_ps

FIXTURES = Path(__file__).parent / "fixtures" / "processes"


class ProcessTests(unittest.TestCase):
    def test_joined_snapshots_and_nounit(self):
        schema = load(SCHEMAS / "tools/list_processes.json")
        for distro in ("centos7", "rocky8", "ubuntu2204"):
            for command, with_unit in (("ps", True), ("ps-nounit", False)):
                with self.subTest(distro=distro, command=command):
                    raw, skipped = parse_ps((FIXTURES / f"{distro}-{command}.txt").read_text(), with_unit)
                    self.assertEqual(skipped, 0)
                    names = parse_comm((FIXTURES / f"{distro}-comm.txt").read_text())
                    rows = attach_comm(raw, names)
                    self.assertNotIn("comm", raw[1])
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

    def test_overflow_and_skipped_rows(self):
        line = (FIXTURES / "rocky8-ps-overflow.txt").read_text()
        rows, skipped = parse_ps("truncated\n" + line + line.replace("1.0", "nan"), True)
        self.assertEqual(skipped, 2)
        row, = rows
        self.assertEqual(row["rss_kib"], 123456)
        self.assertEqual(row["unit"], "example.service")
        self.assertEqual(row["cmdline"], "/opt/example/bin/job   --verbose")

    def test_missing_names_and_new_pid(self):
        text = ("1 0 example 0 0 0 0    /bin/job   --arg  \n"
                "2 0 example 0 0 0 0 [kworker/0:1]")
        rows, skipped = parse_ps(text, False)
        self.assertEqual(skipped, 0)
        self.assertEqual(rows[0]["cmdline"], "/bin/job   --arg  ")
        joined = attach_comm(rows, parse_comm("3 new process"))
        self.assertEqual([row["comm"] for row in joined], ["job", "kworker/0:1"])

    def test_comm(self):
        self.assertEqual(parse_comm("  17   two  words"), {17: "two  words"})
        self.assertEqual(parse_comm(""), {})
        for line in ("0 invalid", "no pid", "1  ", "9" * 5000 + " name"):
            with self.assertRaises(ParseError):
                parse_comm(line)

    def test_malformed(self):
        line = (FIXTURES / "rocky8-ps.txt").read_text().splitlines()[0]
        for text in ("", "1 2", line[:-15], line.replace("0.0", "nan"), line.replace("2", "-2", 1)):
            with self.assertRaises(ParseError):
                parse_ps(text, True)
        for text in ("0", "1 example", "9" * 5000, f"1 {'example':32} {'-':64} "):
            with self.assertRaises(ParseError):
                parse_pid_owners(text)
