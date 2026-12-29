"""Docker container inventory with policy-controlled start commands."""

from ..parsers import containers
from . import ToolContext, ToolError
from .inventory import _redact
from .processes import parse_listing


async def list_containers(ctx: ToolContext) -> dict:
    entry = "ctr.docker_sudo" if ctx.host and ctx.host.sudo else "ctr.docker"
    result = await ctx.run(entry)
    if entry == "ctr.docker_sudo" and ctx.is_permission_denied(result):
        entry = "ctr.docker"
        result = await ctx.run(entry)
    if (entry == "ctr.docker" and result.exit_code not in (0, 127) and not ctx.timed_out(result)
            and b"permission denied" in result.stderr.lower()):
        raise ToolError("PERMISSION_DENIED")

    rows, skipped = parse_listing(ctx, entry, result, "containers", containers.parse_docker_ps)
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed container rows skipped.", "containers")
    if len(rows) > 500:
        ctx.gap("TRUNCATED", "Container list limited to 500 entries.", "containers")
    hidden = "command" in ctx.withheld
    if hidden:
        ctx.gap("WITHHELD_BY_POLICY", "Start commands withheld.", "containers[].command")

    rows.sort(key=lambda row: row["name"])
    selected = rows[:500]
    for row in selected:
        command = row.pop("command")
        row.update(_redact(ctx, row))
        row["ports"] = row["ports"][:2048]
        row["command"] = None if hidden else ctx.redact_cmdline(command)[:2048]
    return {"runtime": "docker", "total_count": len(rows), "containers": selected}


HANDLERS = {"list_containers": list_containers}
