import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import host, resources

FIXTURES = Path(__file__).parent / "fixtures"


class ResourceTests(unittest.TestCase):
    def test_resource_usage(self):
        schema = load(SCHEMAS / "tools/get_resource_usage.json")
        for distro, count, load1 in [("centos7", 2, 0.02), ("rocky8", 4, 1.42), ("ubuntu2204", 1, 0.0)]:
            with self.subTest(distro=distro):
                def read(command, domain="resources"):
                    return (FIXTURES / domain / f"{distro}-{command}.txt").read_text()

                before = resources.parse_cpu_times(read("stat"))
                after = resources.parse_cpu_times(read("stat-after"))
                cpu = {
                    "count": host.parse_nproc(read("nproc", "host")),
                    **resources.parse_loadavg(read("loadavg")),
                    "sample_interval_s": 1.0,
                    **resources.cpu_percentages(before, after),
                }
                memory = resources.memory_summary(host.parse_meminfo(read("meminfo", "host")))
                self.assertEqual(validate({"cpu": cpu, "memory": memory}, schema), [])
                self.assertEqual(cpu["count"], count)
                self.assertEqual(cpu["load1"], load1)
                self.assertEqual(cpu["busy_pct"], 16.0)
                if distro == "rocky8":
                    self.assertEqual(memory, {"total_kib": 16265212, "available_kib": 6120044,
                                              "used_pct": 62.4, "swap_total_kib": 0, "swap_free_kib": 0})

    def test_cpu_deltas(self):
        before = resources.parse_cpu_times("cpu 1 1 1 1 1 1 1 1 0 0")
        after = resources.parse_cpu_times("cpu 4 2 2 7 2 2 2 2 2 1")
        usage = resources.cpu_percentages(before, after)
        self.assertEqual(usage, {"busy_pct": 53.3, "user_pct": 26.7, "system_pct": 20.0,
                                 "iowait_pct": 6.7, "steal_pct": 6.7})
        self.assertEqual(resources.cpu_percentages(before, before), dict.fromkeys(usage))
        for field in before:
            single = resources.cpu_percentages(before, {**before, field: 2})
            self.assertTrue(all(0 <= value <= 100 for value in single.values()))
        with self.assertRaises(host.ParseError):
            resources.cpu_percentages(after, before)

    def test_invalid(self):
        for value in ["", "0 1 2", "1 2 nan 1/2 3", "1 2 3 4/5 6 7", "-1 0 0 1/2 1"]:
            with self.subTest(value=value), self.assertRaises(host.ParseError):
                resources.parse_loadavg(value)
        for value in ["", "cpu 0 1", "cpu0 1 2 3 4 5 6 7 8", "cpu 1 2 3 4 5 6 7 -1", "cpu " + "1 " * 11]:
            with self.subTest(value=value), self.assertRaises(host.ParseError):
                resources.parse_cpu_times(value)
        mem = {"MemTotal": 10, "MemAvailable": 4, "SwapTotal": 0, "SwapFree": 0}
        for changes in [{"MemTotal": 0}, {"MemAvailable": 11}, {"SwapFree": 1}]:
            with self.assertRaises(host.ParseError):
                resources.memory_summary({**mem, **changes})
