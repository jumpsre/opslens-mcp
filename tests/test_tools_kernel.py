from test_tools_procdetail import DetailToolCase
from test_tools_processes import fixture

TOOL = "get_kernel_params"


class KernelTests(DetailToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        for name in ("sysctl", "thp", "file_nr"):
            self.respond("kern." + name, fixture("kernel", name))

    async def test_invalid(self):
        await self.check_invalid(TOOL)

    async def test_kernel(self):
        result = await self.success(TOOL, host_id="meta")
        self.assertFalse(result["partial"])
        data = result["data"]
        self.assertEqual(len(data["params"]), 31)
        self.assertEqual(data["params"]["kernel.sem"], "32000 1024000000 500 32000")
        self.assertEqual(data["transparent_hugepage"], "never")
        self.assertEqual(data["open_files"], {"allocated": 4224, "max": 9223372036854775807})

    async def test_missing_keys_and_redaction(self):
        self.respond("kern.sysctl", b"kernel.core_pattern = password=S3cr3t-EXAMPLE " + b"x" * 400, code=1)
        result = await self.success(TOOL)
        self.assertFalse(result["partial"])
        params = result["data"]["params"]
        self.assertIsNone(params["vm.swappiness"])
        self.assertEqual(len(params["kernel.core_pattern"]), 300)
        self.assertIn("[REDACTED]", params["kernel.core_pattern"])
        self.assert_secret_absent(result)

    async def test_missing_snapshots(self):
        self.respond("kern.thp", code=1)
        self.respond("kern.file_nr", b"bad counters")
        result = await self.success(TOOL)
        self.assertIsNone(result["data"]["transparent_hugepage"])
        self.assertEqual(result["data"]["open_files"], {"allocated": None, "max": None})
        self.assertCountEqual([g["field"] for g in result["gaps"]], ["transparent_hugepage", "open_files"])

    async def test_no_sysctl(self):
        for code in (0, 1):
            self.respond("kern.sysctl", code=code)
            result = await self.checked(TOOL, {"host_id": "app-01"})
            self.assertEqual(result["error"]["code"], "UNSUPPORTED")
        self.assertEqual(len(self.calls), 2)
