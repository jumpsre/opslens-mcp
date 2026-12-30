"""Collect cron schedules and systemd timer metadata."""

from collections.abc import Callable
from dataclasses import replace
from typing import TypeVar

from .. import textio
from ..executor import ExecResult
from ..parsers import schedule
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import parse_listing

T = TypeVar("T")


def _limit(ctx: ToolContext, field: str, rows: list[T], limit: int) -> list[T]:
    if len(rows) > limit:
        ctx.gap("TRUNCATED", "Schedule entry limit reached.", field)
    return rows[:limit]


async def _listing(ctx: ToolContext, entry: str, field: str,
                   parse: Callable[[str], tuple[T, int]]) -> T | None:
    result = await ctx.run(entry)
    # find still lists the remaining directories when some are missing.
    if entry == "cron.files" and result.exit_code == 1:
        if b"Permission denied" in result.stderr:
            ctx.gap("PERMISSION_DENIED", "Some cron directories unavailable.", field)
        result = replace(result, exit_code=0)
    try:
        rows, skipped = parse_listing(ctx, entry, result, field, parse)
    except ToolError:
        code = _failure(ctx, entry, result) or "PARSE_FAILED"
        if code != "TRUNCATED":
            ctx.gap(code, "Schedule listing unavailable.", field)
        return None
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed schedule rows skipped.", field)
    return rows


def _content(ctx: ToolContext, entry: str, result: ExecResult, field: str) -> str | None:
    code = _failure(ctx, entry, result)
    if code:
        if result.exit_code == 1 and b"Permission denied" in result.stderr:
            code = "PERMISSION_DENIED"
        ctx.gap(code, "Cron file unavailable.", field)
        return None
    output = result.stdout
    if len(output) >= 65536:
        ctx.gap("TRUNCATED", "Cron file reached the byte limit.", field)
        output = textio.strip_partial_lines(output[:65536], first=False, last=True)
    try:
        text, _ = textio.decode(output)
    except textio.BinaryData:
        ctx.gap("PARSE_FAILED", "Cron file could not be decoded.", field)
        return None
    content = ctx.redact_text(text)
    if len(content) > 100000:
        ctx.gap("TRUNCATED", "Cron content limited after redaction.", field)
    return content[:100000]


async def get_scheduled_tasks(ctx: ToolContext) -> dict:
    hidden = "content" in ctx.withheld
    crontab = None
    if hidden:
        ctx.gap("WITHHELD_BY_POLICY", "Cron contents withheld.", "content")
    else:
        result = await ctx.run("cron.system")
        if result.exit_code != 1 or b"Permission denied" in result.stderr:
            crontab = {"path": "/etc/crontab",
                       "content": _content(ctx, "cron.system", result, "crontab.content")}

    files = await _listing(ctx, "cron.files", "cron_d", schedule.parse_cron_files)
    if files is None:
        files, _ = schedule.parse_cron_files("")
    cron_d = []
    paths = [path for path in files["cron_d"] if path.rsplit("/", 1)[1] not in (".", "..")]
    if len(paths) != len(files["cron_d"]):
        ctx.gap("PARSE_FAILED", "Invalid cron paths skipped.", "cron_d")
    for path in _limit(ctx, "cron_d", paths, 50):
        content = None
        if not hidden:
            result = await ctx.run("cron.read", cron_file=path)
            content = _content(ctx, "cron.read", result, "cron_d[].content")
        cron_d.append({"path": ctx.redact_text(path), "content": content})
    periodic = {period: _limit(ctx, f"periodic.{period}", names, 200)
                for period, names in files["periodic"].items()}

    users = await _listing(ctx, "cron.users_sudo", "user_crontabs", schedule.parse_user_crontabs)
    if users is not None:
        users = _limit(ctx, "user_crontabs", users, 500)

    units = await _listing(ctx, "timer.units", "timers", schedule.parse_timer_units)
    activates = await _listing(ctx, "timer.list", "timers", schedule.parse_timer_list)
    timers = []
    if units is not None and activates is not None:
        timers = schedule.merge_timers(_limit(ctx, "timers", units, 500), activates)
        timers = _redact(ctx, timers)
        for timer in timers:
            timer["description"] = timer["description"][:300]
    return {"crontab": crontab, "cron_d": cron_d, "periodic": _redact(ctx, periodic),
            "user_crontabs": _redact(ctx, users), "timers": timers}


HANDLERS = {"get_scheduled_tasks": get_scheduled_tasks}
