"""Firewall service states in catalog order."""

from ..parsers import firewall
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import PARSE_ERRORS


async def get_firewall_status(ctx: ToolContext) -> dict:
    # systemctl reports nonzero status even for complete per-unit results.
    active = await ctx.run("fw.active")
    try:
        text = active.stdout.decode()
        data = firewall.parse_states(text, None)
    except PARSE_ERRORS:
        raise ToolError("UNSUPPORTED") from None

    enabled = await ctx.run("fw.enabled")
    try:
        data = firewall.parse_states(text, enabled.stdout.decode())
    except PARSE_ERRORS:
        code = _failure(ctx, "fw.enabled", enabled) or "PARSE_FAILED"
        ctx.gap(code, "Firewall startup states unavailable.", "services[].enabled")
    return _redact(ctx, data)


HANDLERS = {"get_firewall_status": get_firewall_status}
