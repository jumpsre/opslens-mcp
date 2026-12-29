import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import disk
from opslens.parsers.host import ParseError

FIXTURES = Path(__file__).parent / "fixtures" / "disk"


class DiskTests(unittest.TestCase):
    def test_disk_usage(self):
        schema = load(SCHEMAS / "tools/get_disk_usage.json")
        cases = [
            ("centos7", "/var/lib/app data", True, 131072, 50),
            ("rocky8", "/data", False, 1048576, 1),
            ("ubuntu2204", "/media/shared files", False, None, None),
        ]
        for distro, mount, ro, total, pct in cases:
            with self.subTest(distro=distro):
                def read(command):
                    return (FIXTURES / f"{distro}-{command}.txt").read_text()

                df = disk.parse_df(read("df"))
                inodes = disk.parse_df_inodes(read("inodes"))
                mounts = disk.parse_mounts(read("mounts"))
                filesystems = disk.merge_filesystems(df, inodes, mounts)
                self.assertEqual(validate({"filesystems": filesystems}, schema), [])
                self.assertEqual([fs["mount"] for fs in filesystems], ["/", mount])
                root, extra = filesystems
                self.assertIs(root["read_only"], False)
                self.assertEqual(root["size_bytes"], 42949672960)
                self.assertEqual(root["used_pct"], 25)
                self.assertEqual(extra["inodes_total"], total)
                self.assertEqual(extra["inodes_used_pct"], pct)
                self.assertIs(extra["read_only"], ro)

    def test_missing_and_zero_inodes(self):
        df = disk.parse_df((FIXTURES / "centos7-df.txt").read_text())
        inode = disk.parse_df_inodes("Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/vda 0 0 0 - /")
        self.assertEqual(inode["/"], {"inodes_total": None, "inodes_used_pct": None})
        for fs in disk.merge_filesystems(df, inode, {}):
            self.assertIsNone(fs["read_only"])
            self.assertIsNone(fs["inodes_total"])

    def test_pseudo_filesystems(self):
        types = "tmpfs devtmpfs proc sysfs cgroup cgroup2 overlay squashfs efivarfs autofs debugfs"
        rows = [{"mount": "/" + name, "fstype": name} for name in types.split()]
        self.assertEqual(disk.merge_filesystems(rows, {}, {}), [])

    def test_invalid(self):
        cases = {
            disk.parse_df: ["sda xfs 1 0 1 0%", "sda xfs 1 0 1 101% /", "sda xfs 1 0 1 0% extra /"],
            disk.parse_df_inodes: ["sda 1 0 1 0%", "sda x 0 1 0% /", "sda 1 0 1 - /"],
            disk.parse_mounts: ["sda / xfs", "sda / xfs ro,rw 0 0", "sda / xfs rw 0 0 extra"],
        }
        for parser, rows in cases.items():
            header = "" if parser is disk.parse_mounts else "Filesystem\n"
            for value in ["", *(header + row for row in rows)]:
                with self.subTest(parser=parser.__name__, value=value), self.assertRaises(ParseError):
                    parser(value)
