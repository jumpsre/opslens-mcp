"""Sample disk counters and report rates over the measured interval."""

import asyncio
import time
from collections.abc import Awaitable, Callable

from ..parsers import ParseError, iostats
from . import ToolContext, ToolError
from .inventory import _redact
from .processes import parse_listing


async def _snapshot(ctx: ToolContext) -> iostats.Snapshot:
    result = await ctx.run("io.diskstats")
    devices, skipped = parse_listing(ctx, "io.diskstats", result, "devices", iostats.parse_diskstats)
    if not devices:
        raise ToolError("UNSUPPORTED")
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed disk statistics skipped.", "devices")
    return devices


async def get_io_stats(
    ctx: ToolContext, *, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict:
    before = await _snapshot(ctx)
    started = clock()
    await sleep(1.0)
    after = await _snapshot(ctx)
    interval = clock() - started
    try:
        rows = iostats.rates(before, after, interval)
    except ParseError:
        raise ToolError("UNSUPPORTED") from None
    rows.sort(key=lambda row: row["device"])
    if len(rows) > 256:
        ctx.gap("TRUNCATED", "Device list limited to 256 entries.", "devices")
    return {"sample_interval_s": round(interval, 2), "devices": _redact(ctx, rows[:256])}


HANDLERS = {"get_io_stats": get_io_stats}
