import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import host

FIXTURES = Path(__file__).parent / "fixtures" / "host"


class HostTests(unittest.TestCase):
    def test_host_facts(self):
        schema = load(SCHEMAS / "tools/get_host_facts.json")
        cases = [
            ("centos7", "centos", "7", 198888, None, None, "eth0"),
            ("rocky8", "rocky", "8.9", 8640000, "vmware", True, "ens192"),
            ("ubuntu2204", "ubuntu", "22.04", 14500, "kvm", True, "enp1s0"),
        ]
        for distro, os_id, version, uptime, virt, synced, nic in cases:
            with self.subTest(distro=distro):
                def read(command):
                    return (FIXTURES / f"{distro}-{command}.txt").read_text()

                time_sync = None
                if distro == "rocky8":
                    time_sync = host.parse_timesync_chrony(read("timesync_chrony"))
                elif distro == "ubuntu2204":
                    time_sync = host.parse_timesync_files(read("timesync_files"))
                facts = {
                    "hostname": host.parse_hostname(read("hostname")),
                    "os": host.parse_os_release(read("os_release")),
                    **host.parse_uname(read("uname")),
                    "uptime_s": host.parse_uptime(read("uptime")),
                    "virtualization": host.parse_virt(read("virt")),
                    "cpu_count": host.parse_nproc(read("nproc")),
                    "mem_total_kib": host.parse_meminfo(read("meminfo"))["MemTotal"],
                    "time_synchronized": time_sync,
                    "addresses": host.parse_addresses(read("addresses")),
                }
                self.assertEqual(validate(facts, schema), [])
                self.assertEqual(facts["os"]["id"], os_id)
                self.assertEqual(facts["os"]["version"], version)
                self.assertEqual(facts["uptime_s"], uptime)
                self.assertEqual(facts["virtualization"], virt)
                self.assertIs(facts["time_synchronized"], synced)
                addresses = facts["addresses"]
                expected = [nic] if distro == "centos7" else [nic, nic]
                self.assertEqual([a["interface"] for a in addresses], expected)
                self.assertEqual(addresses[0]["family"], "ipv4")
                self.assertEqual(addresses[0]["prefix_len"], 24)
                if distro == "rocky8":
                    self.assertEqual(facts["kernel"], "Linux 4.18.0-513.el8.x86_64")
                    self.assertEqual(addresses[1], {"interface": nic, "family": "ipv6",
                                                    "address": "2001:db8::12", "prefix_len": 64})

    def test_timesync_files(self):
        directory = (FIXTURES / "unsynced-timesync_files.txt").read_text()
        self.assertIs(host.parse_timesync_files(directory), False)
        self.assertIsNone(host.parse_timesync_files(""))
        self.assertIsNone(host.parse_timesync_files("/run/systemd/timesync/synchronized"))
        self.assertIs(host.parse_timesync_files("/run/systemd/timesync\n/run/systemd/timesync/other"), False)

    def test_timesync_chrony(self):
        unsynced = (FIXTURES / "unsynced-timesync_chrony.txt").read_text()
        self.assertIs(host.parse_timesync_chrony(unsynced), False)
        for status in ("Insert second", "Delete second"):
            self.assertIs(host.parse_timesync_chrony(f"Leap status : {status}"), True)
        for text in ("", "Leap status :", "Other Leap status : Normal", "506 Cannot talk to daemon"):
            self.assertIsNone(host.parse_timesync_chrony(text))

    def test_missing_fields(self):
        self.assertEqual(host.parse_os_release('ID=ubuntu'),
                         {"id": "ubuntu", "version": None, "pretty_name": None})
        self.assertEqual(host.parse_addresses("1: lo inet 127.0.0.1/8 scope host lo"), [])
        mem = host.parse_meminfo((FIXTURES / "centos7-meminfo.txt").read_text())
        self.assertEqual(mem, {"MemTotal": 3880224, "MemAvailable": 1311000,
                               "SwapTotal": 2097148, "SwapFree": 2000000})

    def test_invalid(self):
        cases = {
            host.parse_os_release: ['ID="ubuntu', "ID", "# comment"],
            host.parse_uname: ["Linux 4.18", "Linux 4.18 x86_64 extra"],
            host.parse_hostname: ["a b", "a" * 256],
            host.parse_uptime: ["1.2", "-1 0", "1 2 3"],
            host.parse_nproc: ["0", "-2", "8 cores", "1" * 5000],
            host.parse_meminfo: ["MemTotal: 1 kB", "MemTotal: 1 MB", "MemTotal: 1 kB\nMemTotal: 2 kB"],
            host.parse_virt: ["kvm extra"],
            host.parse_addresses: ["1: eth0 inet", "1: eth0 inet 192.0.2.2/33", "2: eth0 inet6 192.0.2.1/8",
                                   "2: eth0 inet6 invalid/64"],
        }
        for parser, invalid in cases.items():
            for value in ["", *invalid]:
                with self.subTest(name=parser.__name__, text=value[:40]), self.assertRaises(host.ParseError):
                    parser(value)
