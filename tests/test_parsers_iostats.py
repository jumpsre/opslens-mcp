import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.iostats import parse_diskstats, rates

FIXTURES = Path(__file__).parent / "fixtures" / "iostats"


class IOStatsTests(unittest.TestCase):
    def test_contract(self):
        schema = load(SCHEMAS / "tools/get_io_stats.json")
        cases = (("centos7", 14, "sda", "dm-0"), ("rocky8", 18, "vda", "dm-1"),
                 ("ubuntu2204", 20, "nvme0n1", "md0"))
        for distro, width, disk, idle in cases:
            with self.subTest(distro=distro):
                text = (FIXTURES / f"{distro}-diskstats.txt").read_text()
                self.assertEqual({len(row.split()) for row in text.splitlines()}, {width})
                before, skipped = parse_diskstats(text)
                after, missed = parse_diskstats((FIXTURES / f"{distro}-diskstats-after.txt").read_text())
                self.assertEqual((skipped, missed), (0, 0))
                self.assertEqual(len(before), 4)
                devices = rates(before, after, 2)
                self.assertEqual(validate({"sample_interval_s": 2, "devices": devices}, schema), [])
                self.assertEqual(devices, [{
                    "device": disk, "reads_per_s": 2, "writes_per_s": 1, "read_kib_per_s": 4,
                    "write_kib_per_s": 2, "await_ms": (308 + 104) / 6, "util_pct": 16.8,
                }, {
                    "device": idle, "reads_per_s": 0, "writes_per_s": 0, "read_kib_per_s": 0,
                    "write_kib_per_s": 0, "await_ms": None, "util_pct": 0,
                }])

    def test_filter_wrap_and_hotplug(self):
        sample, _ = parse_diskstats("8 0 sda 1 0 1 0 1 0 1 0 0 1 0")
        names = ("xvdaa", "sda", "sdb", "vda", "nvme2n11", "nvme2n11p1", "md1p1", "dm-1", "loop0")
        before = dict.fromkeys(names, sample["sda"])
        after = {name: dict(values, io_ms=2000) for name, values in before.items()}
        del before["sda"]
        del after["sdb"]
        after["vda"]["sectors_written"] = 0
        devices = rates(before, after, 1)
        self.assertEqual([row["device"] for row in devices], ["xvdaa", "nvme2n11", "dm-1"])
        self.assertEqual(devices[0]["util_pct"], 100)

    def test_bad_rows(self):
        self.assertEqual(parse_diskstats(""), ({}, 0))
        row = "8 0 sda 1 0 1 0 1 0 1 0 0 1 0"
        bad = ["8 0 sda", row[:-1], row.replace("8", "-1"), row + "x", "9" * 5000 + row]
        text = "\n".join(bad)
        with self.assertRaises(ParseError):
            parse_diskstats(text)
        sample, skipped = parse_diskstats(text + "\n\n" + row + " extra")
        self.assertEqual(skipped, len(bad))
        self.assertEqual(set(sample), {"sda"})

    def test_bad_samples(self):
        for interval in (0, -1, float("nan"), float("inf")):
            with self.assertRaises(ParseError):
                rates({}, {}, interval)
        with self.assertRaises(ParseError):
            rates({"sda": {}}, {"sda": {}}, 1)
