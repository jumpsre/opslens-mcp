import re
import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.privfiles import COMMON_SETID, parse_setid, parse_world_writable

FIXTURES = Path(__file__).parent / "fixtures/privfiles"


class PrivFilesTests(unittest.TestCase):
    def test_common_table(self):
        contract = (SCHEMAS.parent / "python-api.md").read_text()
        rule = next(line for line in contract.splitlines() if line.startswith("- `common`"))
        names = re.findall(r"`([^`]+)`", rule)
        self.assertEqual(COMMON_SETID, set(names[1:]))

    def test_contract(self):
        schema = load(SCHEMAS / "tools/list_privileged_files.json")
        for distro, types in (("rocky8", ["file", "directory"]), ("ubuntu2204", ["directory", "other"])):
            with self.subTest(distro=distro):
                files, skipped = parse_setid((FIXTURES / f"{distro}-setid.txt").read_text())
                self.assertEqual((len(files), skipped), (3, 0))
                writable, skipped = parse_world_writable(
                    (FIXTURES / f"{distro}-world-writable.txt").read_text()
                )
                self.assertEqual(skipped, 0)
                self.assertEqual([row["type"] for row in writable], types)
                self.assertEqual([row["common"] for row in files], [False, True, True])
                for rows in (files, writable):
                    paths = [row["path"] for row in rows]
                    self.assertEqual(paths, sorted(paths))
                    self.assertTrue(all(len(row["mode"]) == 4 for row in rows))
                self.assertEqual(validate({
                    "setid": files, "setid_count": len(files),
                    "world_writable": writable, "world_writable_count": len(writable),
                }, schema), [])

    def test_bits_and_fractional_seconds(self):
        rows, _ = parse_setid((FIXTURES / "rocky8-setid.txt").read_text())
        self.assertEqual([(r["setuid"], r["setgid"]) for r in rows],
                         [(True, True), (True, False), (False, True)])
        self.assertEqual(rows[1]["mtime"], "2023-01-01T00:00:00Z")
        self.assertEqual(rows[1]["size_bytes"], 33544)
        rows, _ = parse_setid("4755\troot\troot\t0\t-0.1\t/opt/a b")
        self.assertEqual(rows[0]["mtime"], "1969-12-31T23:59:59Z")
        self.assertEqual(rows[0]["path"], "/opt/a b")

    def test_invalid_rows(self):
        for parser, valid, invalid in (
            (parse_setid, "4755\troot\troot\t1\t0\t/a", [
                "4755\troot\troot\t-1\t0\t/a", "4755\troot\troot\t1\t0.bad\t/a",
                "4755\troot\troot\t1\t999999999999999999\t/a",
            ]),
            (parse_world_writable, "f\t666\troot\troot\t/a", ["ff\t666\troot\troot\t/a"]),
        ):
            bad = invalid + ["short", valid + "\textra", valid.replace("root", ""),
                             valid.replace("666", "999").replace("4755", "4955"), valid[:-2]]
            self.assertEqual(parser(""), ([], 0))
            for line in bad:
                with self.subTest(line=line), self.assertRaises(ParseError):
                    parser(line)
            rows, skipped = parser("\n".join([valid, *bad, valid]))
            self.assertEqual((len(rows), skipped), (2, len(bad)))
