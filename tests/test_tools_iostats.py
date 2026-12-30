from functools import partial
from unittest.mock import AsyncMock, Mock, patch

from opslens.tools import HANDLERS
from test_tools_procdetail import DetailToolCase
from test_tools_processes import fixture

TOOL = "get_io_stats"


class IOStatsTests(DetailToolCase):
    async def test_invalid(self):
        await self.check_invalid(TOOL)

    async def sample(self, before, after, code=0):
        self.respond("io.diskstats", before)

        async def advance(delay):
            self.assertEqual(len(self.calls), 1)
            self.respond("io.diskstats", after, code=code)

        sleep = AsyncMock(side_effect=advance)
        handler = partial(HANDLERS[TOOL], sleep=sleep, clock=Mock(side_effect=[10.0, 11.25]))
        with patch.dict(HANDLERS, {TOOL: handler}):
            result = await self.checked(TOOL, {"host_id": "app-01"})
        sleep.assert_awaited_once_with(1.0)
        self.assertEqual(len(self.calls), 2)
        return result

    async def test_rates(self):
        result = await self.sample(fixture("iostats", "diskstats"), fixture("iostats", "diskstats-after"))
        self.assertFalse(result["partial"])
        self.assertEqual(result["data"]["sample_interval_s"], 1.25)
        rows = result["data"]["devices"]
        self.assertEqual([row["device"] for row in rows], ["dm-1", "vda"])
        self.assertIsNone(rows[0]["await_ms"])
        self.assertEqual(rows[1]["reads_per_s"], 3.2)
        self.assertEqual(rows[1]["write_kib_per_s"], 3.2)

    async def test_second_failure(self):
        result = await self.sample(fixture("iostats", "diskstats"), b"", code=124)
        self.assertEqual(result["error"]["code"], "TIMEOUT")

    async def test_empty_second_sample(self):
        result = await self.sample(fixture("iostats", "diskstats"), b"")
        self.assertEqual(result["error"]["code"], "UNSUPPORTED")

    async def test_device_limit(self):
        sample = b"".join(f"253 {i} dm-{i} 1 2 3 4 5 6 7 8 9 10 11\n".encode() for i in range(257))
        result = await self.sample(sample, sample)
        self.assertEqual(len(result["data"]["devices"]), 256)
        self.assertEqual(result["gaps"][0]["code"], "TRUNCATED")
