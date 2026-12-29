"""Pending packages from the existing apt cache."""

import time
from collections.abc import Callable

from ..parsers import updates
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import optional_mapping, parse_listing


async def _reboot_required(ctx: ToolContext) -> bool | None:
    result = await ctx.run("upd.reboot")
    code = _failure(ctx, "upd.reboot", result)
    if code is None:
        return True
    if result.exit_code == 2 and code == "UNSUPPORTED":
        return False
    ctx.gap(code, "Reboot status unavailable.", "reboot_required")
    return None


async def get_pending_updates(ctx: ToolContext, *, clock: Callable[[], float] = time.time) -> dict:
    result = await ctx.run("upd.apt")
    if ctx.is_unsupported(result):
        raise ToolError("UNSUPPORTED", "package_manager_unsupported")
    packages, skipped = parse_listing(ctx, "upd.apt", result, "packages", updates.parse_apt_simulation)
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed package entries skipped.", "packages")
    packages.sort(key=lambda row: (not row["security"], row["name"]))
    if len(packages) > 500:
        ctx.gap("TRUNCATED", "Package list limited to 500 entries.", "packages")

    def parse_cache(text: str) -> dict:
        age = updates.cache_age_hours(text, clock())
        if age is None:
            raise updates.ParseError("Invalid cache timestamp")
        return {"cache_age_hours": age}

    cache = await optional_mapping(ctx, "upd.apt_cache", "cache_age_hours", parse_cache)
    return _redact(ctx, {
        "package_manager": "apt", "cache_age_hours": cache.get("cache_age_hours"),
        "total_count": len(packages), "security_count": sum(row["security"] for row in packages),
        "reboot_required": await _reboot_required(ctx), "packages": packages[:500],
    })


HANDLERS = {"get_pending_updates": get_pending_updates}
