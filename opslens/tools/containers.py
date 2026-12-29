"""Docker container inventory with policy-controlled start commands."""

import json

from ..parsers import ParseError, containers
from . import ToolContext, ToolError
from .inventory import _redact
from .processes import parse_listing


def _at_limit(row: dict) -> bool:
    return len(row["command"]) == 2048 or len(row["ports"]) == 2048


def _parse_inventory(text: str) -> tuple[list[dict], int]:
    rows, skipped = containers.parse_docker_ps(text)
    # The parser caps both fields before redaction. Recover complete values in
    # input order so a cut through a URL cannot hide its credential delimiter.
    capped = [row for row in rows if _at_limit(row)]
    if not capped:
        return rows, skipped
    pending = iter(capped)
    for line in text.split("\n"):
        if len(line) < 2048:
            continue
        try:
            valid, _ = containers.parse_docker_ps(line)
        except ParseError:
            continue
        if valid and _at_limit(valid[0]):
            raw = json.loads(line)
            command = raw["Command"]
            if len(command) >= 2 and command[0] == command[-1] == '"':
                command = command[1:-1]
            next(pending).update(command=command, ports=raw["Ports"])
    return rows, skipped


async def list_containers(ctx: ToolContext) -> dict:
    entry = "ctr.docker_sudo" if ctx.host and ctx.host.sudo else "ctr.docker"
    result = await ctx.run(entry)
    if entry == "ctr.docker_sudo" and ctx.is_permission_denied(result):
        entry = "ctr.docker"
        result = await ctx.run(entry)
    if (entry == "ctr.docker" and result.exit_code not in (0, 127) and not ctx.timed_out(result)
            and b"permission denied" in result.stderr.lower()):
        raise ToolError("PERMISSION_DENIED")

    rows, skipped = parse_listing(ctx, entry, result, "containers", _parse_inventory)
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
