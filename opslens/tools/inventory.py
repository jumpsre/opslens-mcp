"""Local inventory and host facts."""

from typing import Any

from ..executor import ExecResult
from ..parsers import host
from . import ToolContext, ToolError


async def list_hosts(ctx: ToolContext) -> dict:
    label = ctx.arguments.get("label")
    key, _, value = (label or "").partition("=")
    hosts = []
    for item in ctx.config.hosts.values():
        if label and item.labels.get(key) != value:
            continue
        labels = {}
        for name, text in item.labels.items():
            safe = ctx.redact_text(f"{name}={text}")
            labels[ctx.redact_text(name)] = safe.rpartition("=")[2]
        hosts.append({
            "host_id": item.host_id, "address": item.address,
            "labels": labels,
            "sensitivity": item.sensitivity, "tool_groups": list(item.tool_groups), "sudo": item.sudo,
        })
    return {"hosts": hosts}


_FACTS = (
    ("host.os_release", "os", host.parse_os_release),
    ("host.uname", "kernel", host.parse_uname),
    ("host.hostname", "hostname", host.parse_hostname),
    ("host.uptime", "uptime_s", host.parse_uptime),
    ("host.nproc", "cpu_count", host.parse_nproc),
    ("host.meminfo", "mem_total_kib", host.parse_meminfo),
    ("host.virt", "virtualization", host.parse_virt),
    ("host.addresses", "addresses", host.parse_addresses),
)


def _failure(ctx: ToolContext, entry: str, result: ExecResult) -> str | None:
    if ctx.timed_out(result):
        return "TIMEOUT"
    if result.truncated:
        return "TRUNCATED"
    if ctx.is_permission_denied(result):
        return "PERMISSION_DENIED"
    if entry == "host.virt" and result.exit_code == 1 and result.stdout.strip() == b"none":
        return None
    if ctx.is_unsupported(result) or result.exit_code != 0:
        return "UNSUPPORTED"
    return None


def _redact(ctx: ToolContext, value: Any) -> Any:
    if isinstance(value, str):
        return ctx.redact_text(value)
    if isinstance(value, dict):
        return {key: _redact(ctx, item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact(ctx, item) for item in value]
    return value


async def _time_synchronized(ctx: ToolContext) -> bool | None:
    chrony = await ctx.run("host.timesync_chrony")
    files = await ctx.run("host.timesync_files")
    synced = None
    for result, parse, valid_codes in (
        (chrony, host.parse_timesync_chrony, (0,)),
        (files, host.parse_timesync_files, (0, 1)),
    ):
        if ctx.timed_out(result):
            ctx.gap("TIMEOUT", "Host fact unavailable.", "time_synchronized")
        elif result.truncated:
            ctx.gap("TRUNCATED", "Host fact unavailable.", "time_synchronized")
        elif synced is None and result.exit_code in valid_codes:
            synced = parse(result.stdout.decode(errors="replace"))
    if synced is None:
        ctx.gap("UNSUPPORTED", "Host fact unavailable.", "time_synchronized")
    return synced


async def get_host_facts(ctx: ToolContext) -> dict:
    data: dict[str, Any] = {
        "os": dict.fromkeys(("id", "version", "pretty_name")),
        "virtualization": None, "addresses": [],
    }
    for entry, field, parse in _FACTS:
        result = await ctx.run(entry)
        code = _failure(ctx, entry, result)
        if code is None:
            try:
                value = parse(result.stdout.decode())
            except (host.ParseError, UnicodeDecodeError):
                code = "PARSE_FAILED"
        if code:
            ctx.gap(code, "Host fact unavailable.", field)
            continue
        value = _redact(ctx, value)
        if entry == "host.uname":
            data.update(value)
        elif entry == "host.meminfo":
            data[field] = value["MemTotal"]
        else:
            data[field] = value

    denied = len(ctx.gaps) == len(_FACTS) and all(g["code"] == "PERMISSION_DENIED" for g in ctx.gaps)
    data["time_synchronized"] = await _time_synchronized(ctx)
    if not {"hostname", "kernel", "arch", "uptime_s", "cpu_count", "mem_total_kib"} <= data.keys():
        if denied:
            raise ToolError("PERMISSION_DENIED")
        raise ToolError("UNSUPPORTED")
    return data


HANDLERS = {"list_hosts": list_hosts, "get_host_facts": get_host_facts}
