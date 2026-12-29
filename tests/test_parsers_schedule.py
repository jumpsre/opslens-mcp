import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.schedule import (
    merge_timers, parse_cron_files, parse_timer_list, parse_timer_units, parse_user_crontabs,
)

FIXTURES = Path(__file__).parent / "fixtures" / "schedule"


class ScheduleTests(unittest.TestCase):
    def test_contract(self):
        schema = load(SCHEMAS / "tools/get_scheduled_tasks.json")
        for distro, first, count in (("centos7", "systemd-tmpfiles-clean", 1),
                                     ("rocky8", "dnf-makecache", 2), ("ubuntu2204", "apt-daily", 2)):
            with self.subTest(distro=distro):
                def fixture(command: str) -> str:
                    return (FIXTURES / f"{distro}-{command}.txt").read_text()

                cron, a = parse_cron_files(fixture("cron-files"))
                users, b = parse_user_crontabs(fixture("cron-users-sudo"))
                units, c = parse_timer_units(fixture("timer-units"))
                targets, d = parse_timer_list(fixture("timer-list"))
                self.assertEqual((a, b, c, d), (0, 0, 0, 0))
                self.assertEqual(users, ["example", "example2"] if distro == "rocky8" else ["example"])
                self.assertEqual(cron["periodic"]["daily"],
                                 ["apt-compat"] if distro == "ubuntu2204" else ["logrotate"])
                timers = merge_timers(units, targets)
                self.assertEqual(len(timers), count)
                self.assertEqual(timers[0]["timer"], first + ".timer")
                self.assertEqual(timers[0]["activates"], first + ".service")
                self.assertEqual(validate({
                    "crontab": None, "periodic": cron["periodic"], "user_crontabs": users,
                    "cron_d": [{"path": path, "content": None} for path in cron["cron_d"]],
                    "timers": timers,
                }, schema), [])

    def test_cron_paths(self):
        valid = "/etc/cron.d/" + "x" * 100
        cron, skipped = parse_cron_files("\n".join([
            valid, valid + "x", "/etc/cron.d/bad name", "/etc/cron.d/nested/file", "/etc/other",
            "/etc/cron.hourly/a", "/etc/cron.daily/.placeholder", "/etc/cron.weekly/b",
            "/etc/cron.monthly/c", "/etc/cron.d/invalid\u2028suffix",
        ]))
        self.assertEqual(skipped, 5)
        self.assertEqual(cron["cron_d"], [valid])
        self.assertEqual(cron["periodic"], {"hourly": ["a"], "daily": [], "weekly": ["b"], "monthly": ["c"]})
        self.assertEqual(parse_cron_files("/etc/cron.daily/.placeholder"), parse_cron_files(""))

    def test_user_paths(self):
        self.assertEqual(parse_user_crontabs(
            "/var/spool/cron/example2\n/var/spool/cron/crontabs/example\n/var/spool/cron/example\n"
            "/var/spool/cron/other/example\n/tmp/example\n"
        ), (["example", "example2"], 2))

    def test_timer_merge(self):
        units, skipped = parse_timer_units(
            "● a.timer loaded failed failed Example task\nb.timer loaded inactive dead " + "x" * 301 +
            "\na.service loaded active running Task\ntruncated.timer loaded"
        )
        self.assertEqual(skipped, 2)
        targets, skipped = parse_timer_list(
            "n/a n/a a.timer example.target\nc.timer -\nd.timer n/a\nn/a n/a e.timer\nbad row"
        )
        self.assertEqual(skipped, 1)
        self.assertEqual(targets, {"a.timer": "example.target", "c.timer": None,
                                   "d.timer": None, "e.timer": None})
        self.assertEqual(merge_timers(units, targets), [
            {"timer": "a.timer", "active_state": "failed", "description": "Example task",
             "activates": "example.target"},
            {"timer": "b.timer", "active_state": "inactive", "description": "x" * 300, "activates": None},
        ])

    def test_empty_and_invalid(self):
        for parser in (parse_cron_files, parse_user_crontabs, parse_timer_units, parse_timer_list):
            with self.subTest(parser=parser.__name__):
                self.assertEqual(parser("")[1], 0)
                with self.assertRaises(ParseError):
                    parser("broken\ntruncated")
