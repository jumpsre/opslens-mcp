"""Process snapshots and PID metadata from procps."""

from collections.abc import Callable
from typing import TypeVar

from ..executor import ExecResult
from ..parsers import host, processes
from . import ToolContext, ToolError
from .inventory import _failure, _redact

T = TypeVar("T")
PARSE_ERRORS = (host.ParseError, processes.ParseError, UnicodeDecodeError)


def parse_listing(ctx: ToolContext, entry: str, result: ExecResult, field: str,
                  parse: Callable[[str], T]) -> T:
    """Keep only complete records when the executor stopped at its byte limit."""
    code = _failure(ctx, entry, result)
    output = result.stdout
    if code == "TRUNCATED":
        ctx.gap(code, "Command output truncated.", field)
        output = output.rpartition(b"\n")[0]
        if not output:
            raise ToolError("UNSUPPORTED")
    elif code:
        raise ToolError(code)
    try:
        return parse(output.decode())
    except PARSE_ERRORS:
        raise ToolError("UNSUPPORTED") from None


async def optional_mapping(ctx: ToolContext, entry: str, field: str, parse: Callable[[str], dict],
                           **params: list[int]) -> dict:
    result = await ctx.run(entry, **params)
    code = _failure(ctx, entry, result)
    if code is None:
        try:
            return parse(result.stdout.decode())
        except PARSE_ERRORS:
            code = "PARSE_FAILED"
    ctx.gap(code, "Supplementary data unavailable.", field)
    return {}


async def list_processes(ctx: ToolContext) -> dict:
    entry = "proc.list"
    result = await ctx.run(entry)
    if result.exit_code == 1 and _failure(ctx, entry, result) == "UNSUPPORTED":
        entry = "proc.list_nounit"
        ctx.gap("UNSUPPORTED", "Process unit column unavailable.", "processes[].unit")
        result = await ctx.run(entry)

    rows, skipped = parse_listing(
        ctx, entry, result, "processes", lambda text: processes.parse_ps(text, with_unit=entry == "proc.list")
    )
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed process rows skipped.", "processes")
    comms = await optional_mapping(ctx, "proc.comm", "processes[].comm", processes.parse_comm)
    rows = processes.attach_comm(rows, comms)
    hidden = "cmdline" in ctx.withheld
    if hidden:
        ctx.gap("WITHHELD_BY_POLICY", "Command lines withheld.", "processes[].cmdline")
    name = ctx.arguments.get("name", "").casefold()
    if name:
        rows = [row for row in rows if name in row["comm"].casefold()
                or (not hidden and name in row["cmdline"].casefold())]
    metric = ctx.arguments.get("sort", "cpu") + "_pct"
    rows.sort(key=lambda row: (-row[metric], row["pid"]))
    selected = rows[:ctx.arguments.get("limit", 30)]
    for row in selected:
        command = row.pop("cmdline")
        row.update(_redact(ctx, row))
        row["cmdline"] = None if hidden else ctx.redact_cmdline(command)[:2048]
    return {"total_count": len(rows), "processes": selected}


HANDLERS = {"list_processes": list_processes}
