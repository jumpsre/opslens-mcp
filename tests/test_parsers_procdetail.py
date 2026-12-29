import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.processes import attach_comm
from opslens.parsers.procdetail import ProcessNotFound, count_fds, parse_detail, parse_limits, parse_status

FIXTURES = Path(__file__).parent / "fixtures" / "procdetail"


class ProcessDetailTests(unittest.TestCase):
    def test_contract(self):
        schema = load(SCHEMAS / "tools/get_process_detail.json")
        for i, distro in enumerate(("centos7", "rocky8", "ubuntu2204")):
            with self.subTest(distro=distro):
                detail = parse_detail((FIXTURES / f"{distro}-detail.txt").read_text())
                status = parse_status((FIXTURES / f"{distro}-status.txt").read_text())
                limits = parse_limits((FIXTURES / f"{distro}-limits.txt").read_text())
                fds = count_fds((FIXTURES / f"{distro}-fds.txt").read_text())
                row, = attach_comm([detail], {})
                row.update(status, limits=limits, open_fds=fds)
                self.assertEqual(validate(row, schema), [])
                self.assertEqual(detail["threads"], status["threads"])
                self.assertEqual(status, {
                    "state": "S (sleeping)", "threads": i + 1, "swap_kib": (None, 0, 128)[i],
                })
                self.assertEqual(fds, (0, 4, 5)[i])
                self.assertEqual(detail["unit"], "example.service" if i else None)
                self.assertEqual(detail["cmdline"], (
                    "/opt/example/bin/worker  --host   example.internal" if i else "[kthreadd]"
                ))
                self.assertEqual(set(limits), {
                    "open_files", "processes", "core_file_size", "stack_size",
                    "locked_memory", "address_space",
                })
                self.assertEqual(limits["address_space"], {"soft": "unlimited", "hard": "unlimited"})
                self.assertEqual(limits["core_file_size"], {"soft": 0, "hard": "unlimited"})
                self.assertEqual(limits["open_files"], {"soft": 1024, "hard": (4096, 65536, 524288)[i]})

    def test_wide_ps_columns(self):
        self.assertEqual(parse_detail((FIXTURES / "ubuntu2204-detail.txt").read_text()), {
            "pid": 123456, "ppid": 1, "user": "example", "cpu_pct": 123.4, "mem_pct": 2.1,
            "rss_kib": 1234567, "vsz_kib": 8765432, "elapsed_s": 12345, "threads": 3,
            "unit": "example.service", "cmdline": "/opt/example/bin/worker  --host   example.internal",
        })

    def test_partial_limits_and_fds(self):
        text = "Max processes  bad  2\nMax open files  10  20\nMax stack size  1"
        self.assertEqual(parse_limits(text), {"open_files": {"soft": 10, "hard": 20}})
        self.assertEqual(count_fds("0\n1\n9"), 3)
        self.assertEqual(count_fds(""), 0)

    def test_invalid(self):
        with self.assertRaises(ProcessNotFound):
            parse_detail(" \n")
        valid = "1 0 example 0.0 0 0 0 0 1 - worker"
        for text in ("1 0", valid.replace("0.0", "nan"), "9" * 5000 + valid, valid + "\n" + valid):
            with self.assertRaises(ParseError):
                parse_detail(text)
        for text in ("", "State: S", "Threads: 2", "State: R\nThreads: -1", "State: S\nThreads: 1\nVmSwap:"):
            with self.assertRaises(ParseError):
                parse_status(text)
        for text in ("", "Max open files  1", "Max open files  -1  2", "Max processes  1  2  n  extra"):
            with self.assertRaises(ParseError):
                parse_limits(text)
