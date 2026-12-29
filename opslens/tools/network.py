"""Listening sockets and their process owners."""

from ..parsers import network, processes
from . import ToolContext
from .inventory import _redact
from .processes import optional_mapping, parse_listing


async def list_listeners(ctx: ToolContext) -> dict:
    entry = "net.listen_sudo" if ctx.host and ctx.host.sudo else "net.listen"
    result = await ctx.run(entry)
    if entry == "net.listen_sudo" and ctx.is_permission_denied(result):
        entry = "net.listen"
        result = await ctx.run(entry)
    rows = parse_listing(ctx, entry, result, "listeners", network.parse_ss)
    protocol = ctx.arguments.get("protocol", "all")
    if protocol != "all":
        rows = [row for row in rows if row["protocol"] == protocol]
    rows.sort(key=lambda row: (row["protocol"], row["port"], row["address"]))
    if len(rows) > 5000:
        ctx.gap("TRUNCATED", "Listener list limited to 5000 entries.", "listeners")
        rows = rows[:5000]

    pids = sorted({row["pid"] for row in rows if row["pid"] is not None})
    owners = {}
    for start in range(0, len(pids), 500):
        owners.update(await optional_mapping(
            ctx, "net.pids", "listeners[].user", processes.parse_pid_owners, pids=pids[start:start + 500]
        ))
    for row in rows:
        owner = owners.get(row["pid"], {})
        row["user"] = owner.get("user")
        row["unit"] = owner.get("unit")

    attribution = "full"
    # Kernel sockets can lack a users field even when privileged ss succeeds.
    if entry == "net.listen" and any(row["pid"] is None for row in rows):
        attribution = "partial" if pids else "none"
        ctx.gap("PERMISSION_DENIED",
                "sudo rule for 'ss -H -lntup' is not available; "
                "sockets owned by other users cannot be attributed",
                "listeners[].pid")
    return {"attribution": attribution, "listeners": _redact(ctx, rows)}


HANDLERS = {"list_listeners": list_listeners}
