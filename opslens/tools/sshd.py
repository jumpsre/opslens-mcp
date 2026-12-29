"""Read effective sshd settings or the global section of its main file."""

from dataclasses import replace

from ..parsers import sshd
from . import ToolContext, ToolError
from .inventory import _failure
from .processes import parse_listing


async def _effective(ctx: ToolContext) -> dict:
    if not ctx.host or not ctx.host.sudo:
        return {}
    entry = "ssh.effective_sudo"
    result = await ctx.run(entry)
    if ctx.is_permission_denied(result) or ctx.is_unsupported(result):
        return {}
    if ctx.timed_out(result):
        raise ToolError("TIMEOUT")
    # sshd may emit usable settings before reporting a configuration error.
    try:
        settings = parse_listing(ctx, entry, replace(result, exit_code=0), "settings", sshd.parse_effective)
    except ToolError as exc:
        if exc.code != "UNSUPPORTED":
            raise
        return {}
    if settings and result.exit_code != 0:
        ctx.gap("PARSE_FAILED", "sshd reported a configuration error.", "settings")
    return settings


async def get_sshd_config(ctx: ToolContext) -> dict:
    settings = await _effective(ctx)
    source = "effective"
    if not settings:
        source = "file"
        entry = "ssh.config_file"
        result = await ctx.run(entry)
        code = _failure(ctx, entry, result)
        if code in ("PERMISSION_DENIED", "UNSUPPORTED") and not ctx.is_unsupported(result):
            raise ToolError("PERMISSION_DENIED", "file_mode")
        settings = parse_listing(ctx, entry, result, "settings", sshd.parse_config_file)
        ctx.gap("UNSUPPORTED", "Defaults and Include files are not resolved.", "settings")

    truncated = False
    for key, value in settings.items():
        if isinstance(value, list):
            redact = ctx.redact_cmdline if key == "subsystem" else ctx.redact_text
            items = [redact(item) for item in value[:100]]
            if len(value) > 100 or any(len(item) > 500 for item in items):
                truncated = True
            settings[key] = [item[:500] for item in items]
        else:
            safe = ctx.redact_text(value)
            if len(safe) > 2000:
                truncated = True
            settings[key] = safe[:2000]
    if truncated:
        ctx.gap("TRUNCATED", "Setting values truncated.", "settings")
    return {"source": source, "settings": settings}


HANDLERS = {"get_sshd_config": get_sshd_config}
