"""Read systemd service states and selected unit properties."""

from ..parsers import services
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import PARSE_ERRORS, optional_mapping, parse_listing


async def list_services(ctx: ToolContext) -> dict:
    rows = parse_listing(ctx, "svc.units", await ctx.run("svc.units"), "services", services.parse_list_units)
    states = await optional_mapping(ctx, "svc.unit_files", "services[].unit_file_state",
                                    services.parse_unit_files)
    scope = ctx.arguments.get("scope", "running")
    if scope != "all":
        state = "active" if scope == "running" else "failed"
        rows = [row for row in rows if row["active_state"] == state]
    if len(rows) > 1000:
        ctx.gap("TRUNCATED", "Service list limited to 1000 entries.", "services")
    selected = rows[:1000]
    for row in selected:
        row["unit_file_state"] = states.get(row["unit"])
    selected = _redact(ctx, selected)
    for row in selected:
        row["description"] = row["description"][:300]
    return {"total_count": len(rows), "services": selected}


async def get_service_detail(ctx: ToolContext) -> dict:
    result = await ctx.run("svc.show", unit=ctx.arguments["unit"])
    code = _failure(ctx, "svc.show", result)
    if code in ("TIMEOUT", "PERMISSION_DENIED"):
        raise ToolError(code)
    # systemctl can return a nonzero status alongside LoadState=not-found.
    try:
        data = services.parse_show(result.stdout.decode())
    except services.UnitNotFound:
        raise ToolError("UNSUPPORTED", "unit not found") from None
    except PARSE_ERRORS:
        raise ToolError("UNSUPPORTED") from None
    if code:
        raise ToolError("UNSUPPORTED")
    command = data.pop("exec_start")
    if "exec_start" in ctx.withheld:
        command = None
        ctx.gap("WITHHELD_BY_POLICY", "Start command withheld.", "exec_start")
    if "environment_keys" in ctx.withheld:
        data["environment_keys"] = []
        ctx.gap("WITHHELD_BY_POLICY", "Environment keys withheld.", "environment_keys")
    data = _redact(ctx, data)
    data["description"] = data["description"][:300]
    data["exec_start"] = ctx.redact_cmdline(command)[:2048] if command else None
    return data


HANDLERS = {"list_services": list_services, "get_service_detail": get_service_detail}
