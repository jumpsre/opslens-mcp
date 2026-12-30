import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.files import parse_dir_list, parse_stat

FIXTURES = Path(__file__).parent / "fixtures" / "files"


class FileTests(unittest.TestCase):
    def test_contracts(self):
        config = load(SCHEMAS / "tools/read_config.json")
        directory = load(SCHEMAS / "tools/list_directory.json")
        for distro, size, mode, year in (
            ("centos7", 124, "644", 2021), ("rocky8", 0, "600", 2023), ("ubuntu2204", 512, "640", 2024),
        ):
            with self.subTest(distro=distro):
                metadata = parse_stat((FIXTURES / f"{distro}-stat.txt").read_text())
                self.assertEqual(metadata.pop("type"), "file")
                self.assertEqual(metadata, {
                    "size_bytes": size, "mode": mode, "owner": "example", "group": "example",
                    "mtime": f"{year}-01-01T00:00:00Z",
                })
                response = dict(metadata, path="/etc/app.conf", resolved_path="/etc/app.conf",
                                encoding=None, truncated=False, line_count=None, content=None)
                self.assertEqual(validate(response, config), [])
                entries, skipped = parse_dir_list((FIXTURES / f"{distro}-dir-list.txt").read_text())
                self.assertEqual((len(entries), skipped), (2, 0))
                entry = next(row for row in entries if row["type"] == "file")
                self.assertIsNone(entry["link_target"])
                self.assertEqual({key: entry[key] for key in metadata}, metadata)
                self.assertEqual(validate({
                    "path": "/etc", "resolved_path": "/etc", "total_count": 2, "entries": entries,
                }, directory), [])

    def test_stat_types_and_modes(self):
        for kind, expected in (("directory", "directory"), ("symbolic link", "symlink"),
                               ("socket", "other"), ("character special file", "other")):
            row = parse_stat(f"{kind}:10:4755:example:staff:-1")
            self.assertEqual(row["type"], expected)
            self.assertEqual(row["mode"], "4755")
            self.assertEqual(row["group"], "staff")
            self.assertEqual(row["mtime"], "1969-12-31T23:59:59Z")
        self.assertEqual(parse_stat("regular file:1:0:example:staff:0")["mode"], "000")

    def test_stat_malformed(self):
        valid = "regular file:1:644:example:staff:0"
        for text in ("", "directory:1", valid + ":extra", valid + "\n" + valid, valid + ".5",
                     valid + "9" * 19, valid.replace("644", "888"), valid.replace(":1:", ":-1:")):
            with self.assertRaises(ParseError):
                parse_stat(text)

    def test_directory_mixed(self):
        text = (FIXTURES / "centos7-dir-list.txt").read_text()
        prefix = "f\t1\t644\texample\tstaff\t0.5\t"
        bad = [prefix + "tab\tname\t", prefix + "truncated", prefix.replace("0.5", "nan") + "x\t",
               prefix.replace("644", "888") + "x\t", prefix + "x" * 256 + "\t", "broken"]
        entries, skipped = parse_dir_list(text + "\n".join(bad))
        self.assertEqual(skipped, len(bad))
        regular, link = entries
        self.assertEqual(regular["name"], "example config")
        self.assertEqual((link["type"], link["link_target"]), ("symlink", "example config"))
        with self.assertRaises(ParseError):
            parse_dir_list("\n".join(bad))

    def test_directory_line_separators(self):
        prefix = "f\t0\t644\texample\tstaff\t0\t"
        rows, skipped = parse_dir_list(prefix + "a\u2028b\t\n" + prefix + "broken\nname\t\n")
        self.assertEqual([row["name"] for row in rows], ["a\u2028b"])
        self.assertEqual(skipped, 2)

    def test_directory_empty_and_special(self):
        self.assertEqual(parse_dir_list(""), ([], 0))
        rows, skipped = parse_dir_list("p\t0\t640\texample\tstaff\t-0.1\t pipe \t")
        self.assertEqual(skipped, 0)
        self.assertEqual((rows[0]["type"], rows[0]["name"]), ("other", " pipe "))
        self.assertEqual(rows[0]["mtime"], "1969-12-31T23:59:59Z")
        rows, _ = parse_dir_list((FIXTURES / "rocky8-dir-list.txt").read_text())
        self.assertEqual((rows[0]["type"], rows[0]["mode"]), ("directory", "2750"))
