from unittest.mock import patch

from opslens.parsers.host import ParseError
from opslens.tools import ToolContext, ToolError
from opslens.tools.services import get_service_detail
from test_tools_processes import DISTROS, ToolCase, fixture

UNIT = "example.service"


class ServiceTests(ToolCase):
    async def test_invalid(self):
        await self.invalid("list_services")
        await self.invalid("get_service_detail")

    async def test_distros_and_scopes(self):
        for distro in DISTROS:
            self.respond("svc.units", fixture("services", "list-units", distro))
            self.respond("svc.unit_files", fixture("services", "list-unit-files", distro))
            result = await self.success("list_services")
            service, = result["data"]["services"]
            self.assertEqual((service["unit"], service["unit_file_state"]), (UNIT, "enabled"))
            failed = await self.success("list_services", scope="failed")
            job, = failed["data"]["services"]
            self.assertEqual((job["active_state"], job["unit_file_state"]), ("failed", "static"))
            self.assertEqual((await self.success("list_services", scope="all"))["data"]["total_count"], 2)

    async def test_service_limit_and_missing_states(self):
        rows = "".join(f"s{i}.service loaded active running Test\n" for i in range(1001))
        self.respond("svc.units", rows.encode())
        self.respond("svc.unit_files", code=127)
        result = await self.success("list_services")
        self.assertEqual(result["data"]["total_count"], 1001)
        self.assertEqual(len(result["data"]["services"]), 1000)
        self.assertTrue(all(s["unit_file_state"] is None for s in result["data"]["services"]))
        self.assertCountEqual([g["code"] for g in result["gaps"]], ["TRUNCATED", "UNSUPPORTED"])

    async def test_details_and_storage(self):
        for distro in DISTROS:
            show = fixture("services", "show", distro)
            self.respond("svc.show", show, unit=UNIT)
            result = await self.success("get_service_detail", unit=UNIT)
            self.assertEqual(result["data"]["environment_keys"], ["MODE", "EXAMPLE_SECRET", "LABEL"])
            self.assertEqual(result["data"]["main_pid"], 2314)
            self.assertNotIn("S3cr3t-EXAMPLE", str(result))
            self.assertNotIn("example server", str(result))
        events = str(self.gateway.audit.list_events())
        self.assertNotIn("S3cr3t-EXAMPLE", events)
        self.assertNotIn("example server", events)

    async def test_restricted_and_command_redaction(self):
        show = fixture("services", "show").replace(b"--name", b"--password=EXAMPLE " + b"x" * 2100)
        self.respond("svc.show", show, unit=UNIT)
        result = await self.success("get_service_detail", unit=UNIT)
        self.assertEqual(len(result["data"]["exec_start"]), 2048)
        self.assertNotIn("EXAMPLE", result["data"]["exec_start"])
        self.assertGreater(result["redactions"], 0)
        result = await self.success("get_service_detail", host_id="restricted", unit=UNIT)
        self.assertIsNone(result["data"]["exec_start"])
        self.assertEqual(result["data"]["environment_keys"], [])
        self.assertIn("WITHHELD_BY_POLICY", [g["code"] for g in result["gaps"]])

    async def test_missing_unit_reason(self):
        config = self.gateway.config
        ctx = ToolContext(config, self.transport, config.hosts["app-01"], {"unit": UNIT}, ())
        self.respond("svc.show", b"LoadState=not-found\n", code=4, unit=UNIT)
        with self.assertRaises(ToolError) as raised:
            await get_service_detail(ctx)
        self.assertEqual((raised.exception.code, raised.exception.reason), ("UNSUPPORTED", "unit not found"))

    async def test_missing_and_malformed(self):
        args = {"host_id": "app-01", "unit": UNIT}
        self.respond("svc.show", b"LoadState=not-found\n", unit=UNIT)
        result = await self.checked("get_service_detail", args)
        self.assertEqual(result["error"]["code"], "UNSUPPORTED")
        with patch("opslens.parsers.services.parse_show", side_effect=ParseError("EXAMPLE")):
            result = await self.checked("get_service_detail", args)
            self.assertEqual(result["error"]["code"], "UNSUPPORTED")
            self.assertNotIn("EXAMPLE", str(result))

    async def test_environment_parse_failure_is_private(self):
        show = fixture("services", "show").replace(b"MODE=example", b'MODE="EXAMPLE-UNCLOSED')
        self.respond("svc.show", show, unit=UNIT)
        result = await self.checked("get_service_detail", {"host_id": "app-01", "unit": UNIT})
        self.assertEqual(result["error"]["code"], "UNSUPPORTED")
        self.assertNotIn("EXAMPLE-UNCLOSED", str(result) + str(self.gateway.audit.list_events()))
        self.assertEqual(self.gateway.audit._db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)

    async def test_description_and_timeout(self):
        self.respond("svc.units", b"a.service loaded active running password=EXAMPLE " + b"x" * 500)
        self.respond("svc.unit_files", code=137)
        result = await self.success("list_services")
        self.assertEqual(result["gaps"][0]["code"], "TIMEOUT")
        self.assertNotIn("EXAMPLE", str(result))
        self.assertEqual(len(result["data"]["services"][0]["description"]), 300)
