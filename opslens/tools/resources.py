"""Collect resource and filesystem snapshots from catalog commands."""

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

from .. import pathpolicy
from ..parsers import disk, host, resources
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import parse_listing

_T = TypeVar("_T")
_PERCENTAGES = ("busy_pct", "user_pct", "system_pct", "iowait_pct", "steal_pct")


async def _read(
    ctx: ToolContext, entry: str, parse: Callable[[str], _T], field: str | None = None,
) -> _T | None:
    """Return parsed data or record a gap for a nullable field."""
    try:
        result = await ctx.run(entry)
    except ToolError as exc:
        if field is None or exc.code != "UNAVAILABLE":
            raise
        ctx.gap("PARSE_FAILED", "No output available after connection failure.", field)
        return None

    if ctx.timed_out(result):
        code = "TIMEOUT"
    elif result.truncated:
        code = "TRUNCATED"
    elif ctx.is_unsupported(result):
        code = "UNSUPPORTED"
    elif result.exit_code and entry not in ("disk.df", "disk.inodes"):
        code = "PERMISSION_DENIED" if ctx.is_permission_denied(result) else "UNSUPPORTED"
    else:
        try:
            value = parse(result.stdout.decode())
        except (UnicodeDecodeError, host.ParseError):
            code = "PERMISSION_DENIED" if ctx.is_permission_denied(result) else "PARSE_FAILED"
        else:
            if result.exit_code:
                ctx.gap("PARSE_FAILED", "df exited with a non-zero status. Results may be incomplete.",
                        field or "filesystems")
            return value

    if field is not None:
        ctx.gap(code, "Snapshot unavailable.", field)
    elif code in ("TIMEOUT", "PERMISSION_DENIED"):
        raise ToolError(code)
    return None


async def _required(ctx: ToolContext, entry: str, parse: Callable[[str], _T]) -> _T:
    value = await _read(ctx, entry, parse)
    if value is None:
        raise ToolError("UNSUPPORTED")
    return value


async def get_resource_usage(
    ctx: ToolContext, *, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    loads = await _required(ctx, "res.loadavg", resources.parse_loadavg)
    count = await _required(ctx, "host.nproc", host.parse_nproc)
    memory = await _required(
        ctx, "host.meminfo", lambda text: resources.memory_summary(host.parse_meminfo(text))
    )

    before = await _read(ctx, "res.stat", resources.parse_cpu_times, "cpu")
    started = clock()
    await sleep(1.0)
    after = await _read(ctx, "res.stat", resources.parse_cpu_times, "cpu")
    interval = round(clock() - started, 2)
    percentages: dict[str, float | None] = dict.fromkeys(_PERCENTAGES)
    if before is not None and after is not None:
        try:
            percentages = resources.cpu_percentages(before, after)
        except host.ParseError:
            ctx.gap("PARSE_FAILED", "Invalid CPU counter delta.", "cpu")
        else:
            if percentages["busy_pct"] is None:
                ctx.gap("PARSE_FAILED", "CPU counters did not advance.", "cpu")

    return {
        "cpu": {"count": count, **loads, "sample_interval_s": interval, **percentages},
        "memory": memory,
    }


async def get_disk_usage(ctx: ToolContext) -> dict[str, Any]:
    path = ctx.arguments.get("path")
    if path is not None and pathpolicy.is_secret_path(path):
        raise ToolError("DENIED")

    df = await _required(ctx, "disk.df", disk.parse_df)
    inodes = await _read(ctx, "disk.inodes", disk.parse_df_inodes, "filesystems[].inodes_total")
    mounts = await _read(ctx, "disk.mounts", disk.parse_mounts, "filesystems[].read_only")
    rows = disk.merge_filesystems(df, inodes or {}, mounts or {})
    for snapshot, field in ((inodes, "inodes_total"), (mounts, "read_only")):
        if snapshot is not None and any(row["mount"] not in snapshot for row in rows):
            ctx.gap("PARSE_FAILED", "Missing data for some mounts.", f"filesystems[].{field}")
    for row in rows:
        for key in ("source", "mount", "fstype"):
            row[key] = ctx.redact_text(row[key])
    rows.sort(key=lambda row: row["mount"])
    data: dict[str, Any] = {"filesystems": rows}
    if path is not None:
        data["path_lookup"] = await _path_lookup(ctx, path)
    return data


async def _path_lookup(ctx: ToolContext, path: str) -> dict[str, Any] | None:
    entry = "disk.path_fs"
    try:
        result = await ctx.run(entry, path=path)
        if _failure(ctx, entry, result) is None:
            row = disk.parse_path_fs(result.stdout.decode(), path)
            return _redact(ctx, row)
    except ToolError as exc:
        if exc.code != "UNAVAILABLE":
            raise
    except (UnicodeDecodeError, host.ParseError):
        pass
    ctx.gap("UNSUPPORTED", "Path not found or not accessible.", "path_lookup")
    return None


async def list_block_devices(ctx: ToolContext) -> dict[str, Any]:
    entry = "disk.blockdev"
    snapshot = parse_listing(ctx, entry, await ctx.run(entry), "devices", disk.parse_lsblk)
    if snapshot.skipped:
        ctx.gap("PARSE_FAILED", "Malformed block device rows skipped.", "devices")
    truncated = snapshot.truncated
    for device in snapshot.data["devices"]:
        for field, limit in (("name", 128), ("type", 16), ("fstype", 32), ("mountpoint", 256)):
            if device[field] is not None:
                value = ctx.redact_text(device[field])
                device[field] = value[:limit]
                truncated |= len(value) > limit
    if truncated:
        ctx.gap("TRUNCATED", "Block device inventory truncated.", "devices")
    return snapshot.data


HANDLERS = {
    "get_resource_usage": get_resource_usage,
    "get_disk_usage": get_disk_usage,
    "list_block_devices": list_block_devices,
}
