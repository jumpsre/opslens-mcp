from test_tools_firewall import SecurityCase
from test_tools_processes import fixture

TOOL = "list_privileged_files"


class PrivilegedFileTests(SecurityCase):
    async def test_invalid_and_metadata_only(self):
        await self.invalid(TOOL)

    async def test_nonzero_with_rows(self):
        self.respond("priv.setid", fixture("privfiles", "setid"), code=1)
        self.respond("priv.world_writable", fixture("privfiles", "world-writable"), code=1)
        result = await self.success(TOOL, host_id="plain")
        self.assertFalse(result["partial"])
        self.assertEqual([sudo for _, sudo in self.calls], [False, False])
        data = result["data"]
        self.assertEqual(data["setid_count"], 3)
        self.assertEqual(data["world_writable_count"], 2)
        helper, passwd, wall = data["setid"]
        self.assertTrue(helper["setuid"] and helper["setgid"])
        self.assertFalse(helper["common"])
        self.assertTrue(passwd["common"] and wall["common"])
        self.assertEqual([row["mode"] for row in data["world_writable"]], ["0666", "0777"])

    async def test_partial_records(self):
        self.respond("priv.setid", fixture("privfiles", "setid") + b"4755\troot\troot\t1\t1\t/opt/cut",
                     code=124)
        self.respond("priv.world_writable", fixture("privfiles", "world-writable") +
                     b"bad\nf\t666\troot\troot\t/etc/cut", truncated=True)
        result = await self.success(TOOL, host_id="restricted")
        self.assertEqual(result["data"]["setid_count"], 3)
        self.assertEqual(result["data"]["world_writable_count"], 2)
        self.assertCountEqual([(gap["field"], gap["code"]) for gap in result["gaps"]],
                              [("setid", "TIMEOUT"), ("world_writable", "TRUNCATED"),
                               ("world_writable", "PARSE_FAILED")])

    async def test_bad_encoding_and_redaction(self):
        self.respond("priv.setid")
        self.respond("priv.world_writable", b"f\t666\troot\troot\t/etc/\xff\n"
                     b"f\t666\troot\troot\t/etc/password=S3cr3t-EXAMPLE\n")
        result = await self.success(TOOL)
        self.assertEqual(result["data"]["world_writable_count"], 1)
        self.assertEqual(result["gaps"][0]["code"], "PARSE_FAILED")
        self.assertNotIn("S3cr3t-EXAMPLE", str(result))

    async def test_limits(self):
        for field, prefix in (("setid", "4755\troot\troot\t1\t1"), ("world_writable", "f\t666\troot\troot")):
            rows = [f"{prefix}\t/opt/{i:04}\n" for i in range(1000, -1, -1)]
            self.respond("priv." + field, "".join(rows).encode())
        result = await self.success(TOOL)
        self.assertEqual([gap["code"] for gap in result["gaps"]], ["TRUNCATED"] * 2)
        for field in ("setid", "world_writable"):
            self.assertEqual(result["data"][field + "_count"], 1001)
            self.assertEqual([row["path"] for row in result["data"][field]],
                             [f"/opt/{i:04}" for i in range(1000)])

    async def test_empty_and_failed_searches(self):
        self.respond("priv.setid", code=127)
        self.respond("priv.world_writable", code=127)
        result = await self.checked(TOOL, {"host_id": "plain"})
        self.assertEqual(result["error"]["code"], "UNSUPPORTED")
        self.respond("priv.world_writable")
        partial = await self.success(TOOL)
        self.assertEqual(partial["gaps"][0]["field"], "setid")
        self.respond("priv.setid")
        empty = await self.success(TOOL)
        self.assertFalse(empty["partial"])
        self.assertEqual(empty["data"]["setid_count"], 0)
