"""Collect one process and its supplementary procfs data."""

from collections.abc import Awaitable, Callable
from typing import TypeVar

from ..parsers import procdetail, processes
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import optional_mapping, parse_listing

T = TypeVar("T")


async def _supplement(ctx: ToolContext, field: str, read: Awaitable[T]) -> T | None:
    try:
        return await read
    except ToolError as exc:
        if exc.code != "UNAVAILABLE":
            raise
        ctx.gap("PARSE_FAILED", "No output available after connection failure.", field)
        return None


async def _open_fds(ctx: ToolContext, pid: int) -> int | None:
    result = await _supplement(ctx, "open_fds", ctx.run("proc.fds", pid=pid))
    if result is None:
        return None
    code = _failure(ctx, "proc.fds", result)
    if result.exit_code in (1, 2) and b"Permission denied" in result.stderr and code == "UNSUPPORTED":
        code = "PERMISSION_DENIED"
    if code is None:
        try:
            return procdetail.count_fds(result.stdout.decode())
        except UnicodeDecodeError:
            code = "PARSE_FAILED"
    detail = ("open file descriptors of another user's process cannot be counted without root"
              if code == "PERMISSION_DENIED" else "File descriptor count unavailable.")
    ctx.gap(code, detail, "open_fds")
    return None


async def get_process_detail(ctx: ToolContext) -> dict:
    pid = ctx.arguments["pid"]
    result = await ctx.run("proc.detail", pid=pid)
    if result.exit_code in (0, 1) and not result.stdout.strip() and not ctx.timed_out(result):
        raise ToolError("UNSUPPORTED", "process_not_found")
    row = parse_listing(ctx, "proc.detail", result, "pid", procdetail.parse_detail)
    if row["pid"] != pid:
        raise ToolError("UNSUPPORTED")

    async def mapping(entry: str, field: str, parse: Callable[[str], dict]) -> dict:
        read = optional_mapping(ctx, entry, field, parse, pid=pid)
        return await _supplement(ctx, field, read) or {}

    comms = await mapping("proc.detail_comm", "comm", processes.parse_comm)
    data = processes.attach_comm([row], comms)[0]
    command = data.pop("cmdline")
    status = await mapping("proc.status", "state", procdetail.parse_status)
    data.update(status or dict.fromkeys(("state", "swap_kib", "threads")))
    data["limits"] = await mapping("proc.limits", "limits", procdetail.parse_limits) or None
    data["open_fds"] = await _open_fds(ctx, pid)
    data = _redact(ctx, data)
    if "cmdline" in ctx.withheld:
        ctx.gap("WITHHELD_BY_POLICY", "Command line withheld.", "cmdline")
        data["cmdline"] = None
    else:
        data["cmdline"] = ctx.redact_cmdline(command)[:4096]
    return data


HANDLERS = {"get_process_detail": get_process_detail}
