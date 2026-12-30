"""Aggregate established TCP connections by direction and process."""

from ..parsers import connections, network
from . import ToolContext
from .inventory import _redact
from .processes import optional_mapping, parse_listing


def _tcp_listeners(text: str) -> dict[int, dict]:
    return {row["port"]: row for row in network.parse_ss(text) if row["protocol"] == "tcp"}


async def list_connections(ctx: ToolContext) -> dict:
    entry = "net.conn_sudo" if ctx.host and ctx.host.sudo else "net.conn"
    result = await ctx.run(entry)
    if entry == "net.conn_sudo" and ctx.is_permission_denied(result):
        entry = "net.conn"
        result = await ctx.run(entry)

    rows, skipped = parse_listing(ctx, entry, result, "outbound", connections.parse_established)
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed connection rows skipped.", "total_connections")
    listeners = await optional_mapping(ctx, "net.listen", "inbound", _tcp_listeners)
    data = connections.aggregate(rows, set(listeners), ctx.arguments.get("limit", 100))
    if data.pop("truncated"):
        ctx.gap("TRUNCATED", "Connection groups limited per direction.")

    data["attribution"] = "full"
    if entry == "net.conn" and any(row["pid"] is None for row in rows):
        data["attribution"] = "partial" if any(row["pid"] is not None for row in rows) else "none"
        ctx.gap("PERMISSION_DENIED",
                "sudo rule for 'ss -H -tnp state established' is not available.",
                "outbound[].pid")
    return _redact(ctx, data)


HANDLERS = {"list_connections": list_connections}
