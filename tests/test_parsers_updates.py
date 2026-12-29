import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.updates import cache_age_hours, parse_apt_simulation, parse_reboot

FIXTURES = Path(__file__).parent / "fixtures/updates"


class UpdatesTests(unittest.TestCase):
    def test_contract(self):
        packages, skipped = parse_apt_simulation((FIXTURES / "ubuntu2204-apt.txt").read_text())
        self.assertEqual(skipped, 0)
        self.assertEqual([p["security"] for p in packages], [True, False, False])
        self.assertEqual(packages[1], {
            "name": "libexample:amd64", "current": None, "candidate": "1.0", "security": False,
        })
        self.assertEqual(packages[2]["current"], "2:8.2.3995-1")
        age = cache_age_hours((FIXTURES / "ubuntu2204-apt-cache.txt").read_text(), 1704071600)
        self.assertEqual(age, 1.2)
        reboot = parse_reboot((FIXTURES / "ubuntu2204-reboot.txt").read_text())
        self.assertIs(reboot, True)
        self.assertEqual(validate({
            "package_manager": "apt", "cache_age_hours": age, "total_count": len(packages),
            "security_count": sum(p["security"] for p in packages), "packages": packages,
            "reboot_required": reboot,
        }, load(SCHEMAS / "tools/get_pending_updates.json")), [])

    def test_security_source_only(self):
        rows, skipped = parse_apt_simulation((FIXTURES / "debian12-apt.txt").read_text())
        self.assertEqual((len(rows), skipped), (1, 0))
        self.assertTrue(rows[0]["security"])
        rows, _ = parse_apt_simulation("Inst example-security [1] (2-security Debian:12/stable [all])")
        self.assertFalse(rows[0]["security"])

    def test_empty_and_malformed(self):
        summary = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."
        self.assertEqual(parse_apt_simulation(""), ([], 0))
        self.assertEqual(parse_apt_simulation("Reading package lists...\n" + summary), ([], 0))
        valid = "Inst example [1] (2 Ubuntu:22.04/jammy [amd64])"
        bad = ["Inst broken", valid[:-1], valid + " extra", "Inst example (2 [amd64])"]
        bad.append("Inst example (2 Ubuntu" + " " * 100_000 + "[")
        rows, skipped = parse_apt_simulation("\n".join([valid, "Conf example", *bad]))
        self.assertEqual((len(rows), skipped), (1, len(bad)))
        for text in [*bad, "10 upgraded", "Reading package lists...", summary + "\nInst bad"]:
            with self.assertRaises(ParseError):
                parse_apt_simulation(text)

    def test_cache_and_reboot_boundaries(self):
        for stamp in ("", "NaN", "0\n1", "9" * 5000):
            self.assertIsNone(cache_age_hours(stamp, 0))
        self.assertEqual(cache_age_hours("3601", 3600), 0.0)
        self.assertEqual(cache_age_hours("0", 3600), 1.0)
        self.assertIs(parse_reboot("", 2), False)
        for code in (0, 1, None):
            self.assertIsNone(parse_reboot("", code))
