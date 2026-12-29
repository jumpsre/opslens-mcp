import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers.processes import ParseError
from opslens.parsers.services import UnitNotFound, parse_list_units, parse_show, parse_unit_files

FIXTURES = Path(__file__).parent / "fixtures" / "services"
DISTROS = ("centos7", "rocky8", "ubuntu2204")


def fixture(distro, command="show"):
    return (FIXTURES / f"{distro}-{command}.txt").read_text()


class ServiceTests(unittest.TestCase):
    def test_list_contract(self):
        schema = load(SCHEMAS / "tools/list_services.json")
        for distro in DISTROS:
            with self.subTest(distro=distro):
                rows = parse_list_units(fixture(distro, "list-units"))
                states = parse_unit_files(fixture(distro, "list-unit-files"))
                for row in rows:
                    row["unit_file_state"] = states[row["unit"]]
                self.assertEqual(validate({"total_count": len(rows), "services": rows}, schema), [])
                active, failed = rows
                self.assertEqual(active["description"], "Example application server")
                self.assertEqual(active["unit_file_state"], "enabled")
                self.assertEqual(failed["active_state"], "failed")
                self.assertEqual(failed["unit_file_state"], "static")

    def test_show_contract_and_secret_exclusion(self):
        schema = load(SCHEMAS / "tools/get_service_detail.json")
        for distro in DISTROS:
            with self.subTest(distro=distro):
                detail = parse_show(fixture(distro))
                self.assertEqual(validate(detail, schema), [])
                self.assertEqual(detail["environment_keys"], ["MODE", "EXAMPLE_SECRET", "LABEL"])
                self.assertNotIn("S3cr3t-EXAMPLE", repr(detail))
                self.assertNotIn("with spaces", repr(detail))
                self.assertEqual(detail["environment_files"], ["/etc/example.env"])
                self.assertEqual(detail["exec_start"], "/opt/example/bin/worker --name example.internal")
                self.assertEqual(detail["active_since"], "2026-12-19T09:00:00Z")
                self.assertEqual(detail["requires"], ["system.slice", "example.mount"])
                self.assertEqual(detail["after"], ["network.target", "system.slice"])
                self.assertEqual(detail["main_pid"], 2314)
                self.assertEqual(detail["restart_count"], None if distro == "centos7" else 0)
                self.assertEqual(detail["limit_nofile"], None if distro == "centos7" else 1024)
                self.assertEqual(detail["tasks_current"], 4 if distro == "ubuntu2204" else None)
                self.assertEqual(detail["memory_current_bytes"], 123456 if distro == "ubuntu2204" else None)

    def test_oneshot_commands_in_order(self):
        schema = load(SCHEMAS / "tools/get_service_detail.json")
        for distro, count in (("rocky8", 2), ("ubuntu2204", 3)):
            with self.subTest(distro=distro):
                detail = parse_show(fixture(distro, "show-oneshot"))
                self.assertEqual(validate(detail, schema), [])
                commands = ["/opt/example/job prepare", "/opt/example/job run", "/opt/example/job clean"]
                self.assertEqual(detail["exec_start"], " ; ".join(commands[:count]))

    def test_malformed_repeated_command(self):
        with self.assertRaises(ParseError):
            parse_show(fixture("rocky8", "show-oneshot") + "\nExecStart={ path=/opt/example/job }")

    def test_optional_properties_and_last_value(self):
        text = ("Id=example.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                "MainPID=123\nEnvironment=OLD=S3cr3t-EXAMPLE\n"
                "MainPID=0\nActiveEnterTimestamp=\nTasksCurrent=18446744073709551615\n"
                "EnvironmentFiles=/etc/one (ignore_errors=no)\n"
                "EnvironmentFiles=-/etc/two (ignore_errors=yes) /etc/three (ignore_errors=no)\n"
                "Environment=A= B='two words' \"C=x=y\"")
        detail = parse_show(text)
        for key in ("main_pid", "tasks_current", "active_since", "exec_start"):
            self.assertIsNone(detail[key])
        self.assertEqual(detail["environment_keys"], ["A", "B", "C"])
        self.assertNotIn("S3cr3t-EXAMPLE", repr(detail))
        self.assertEqual(detail["environment_files"], ["/etc/two", "/etc/three"])

    def test_timezone_rollover(self):
        text = fixture("centos7").replace("09:00:00 UTC", "01:00:00 +0900")
        self.assertEqual(parse_show(text)["active_since"], "2026-12-18T16:00:00Z")

    def test_local_time_for_zone_abbreviations(self):
        for zone in ("CST", "JST", "EDT"):
            with self.subTest(zone=zone):
                text = fixture("rocky8").replace("09:00:00 UTC", f"15:32:19 {zone}")
                self.assertEqual(parse_show(text)["active_since"], "2026-12-19T15:32:19")

    def test_unusable_timestamp_preserves_detail(self):
        for timestamp in ("bad", "25:00:00 JST", "00:00:00 +2500"):
            detail = parse_show(fixture("centos7").replace("09:00:00 UTC", timestamp))
            self.assertIsNone(detail["active_since"])
            self.assertEqual(detail["main_pid"], 2314)

    def test_missing_service(self):
        with self.assertRaises(UnitNotFound):
            parse_show("LoadState=not-found")

    def test_malformed(self):
        for parser, text in [(parse_unit_files, "example.service enabled - extra"),
                             (parse_list_units, "example.service loaded active"),
                             (parse_show, ""), (parse_show, "Id=example.service")]:
            with self.assertRaises(ParseError):
                parser(text)
        for replacement in ("MainPID=-1", "Environment='unterminated", "Environment=not_an_assignment",
                            "ExecStart={ path=/bin/example ; argv[]=example",
                            "TasksCurrent=" + "9" * 5000):
            key = replacement.partition("=")[0]
            lines = fixture("ubuntu2204").splitlines()
            with self.assertRaises(ParseError):
                parse_show("\n".join(replacement if s.startswith(key + "=") else s for s in lines))
