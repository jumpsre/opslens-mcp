"""Collect cluster evidence from unpaginated process and socket snapshots."""

import asyncio
from collections.abc import Callable
from dataclasses import replace

from ..parsers import cluster, connections, network, processes
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import optional_mapping, parse_listing


async def _processes(ctx: ToolContext) -> list[dict]:
    entry = "proc.list"
    result = await ctx.run(entry)
    if result.exit_code == 1 and _failure(ctx, entry, result) == "UNSUPPORTED":
        entry = "proc.list_nounit"
        ctx.gap("UNSUPPORTED", "Process unit column unavailable.", "components[].units")
        result = await ctx.run(entry)
    rows, skipped = parse_listing(
        ctx, entry, result, "components",
        lambda text: processes.parse_ps(text, with_unit=entry == "proc.list")
    )
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed process rows skipped.", "components")
    comms = await optional_mapping(ctx, "proc.comm", "components", processes.parse_comm)
    return processes.attach_comm(rows, comms)


async def _snapshot(ctx: ToolContext, entry: str, field: str, parse: Callable[[str], tuple[list[dict], int]],
                    sudo_entry: str | None = None) -> tuple[list[dict], bool]:
    selected = sudo_entry if sudo_entry and ctx.host and ctx.host.sudo else entry
    try:
        result = await ctx.run(selected)
        if selected == sudo_entry and ctx.is_permission_denied(result):
            selected = entry
            result = await ctx.run(entry)
    except ToolError as exc:
        if exc.code != "UNAVAILABLE":
            raise
        # The envelope has no UNAVAILABLE gap code.
        ctx.gap("UNSUPPORTED", "Host unavailable during supplementary collection.", field)
        return [], False

    try:
        rows, skipped = parse_listing(ctx, selected, result, field, parse)
    except ToolError:
        code = _failure(ctx, selected, result)
        if code != "TRUNCATED":
            ctx.gap(code or "PARSE_FAILED", "Supplementary data unavailable.", field)
        return [], False
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed rows skipped.", field)
    return rows, selected == sudo_entry


async def _collect(ctx: ToolContext, *, inventory: bool = False) -> cluster.Snapshot:
    rows = await _processes(ctx)
    listeners, listen_sudo = await _snapshot(
        ctx, "net.listen", "components[].listening_ports", lambda text: (network.parse_ss(text), 0),
        "net.listen_sudo",
    )
    peers, conn_sudo = await _snapshot(
        ctx, "net.conn", "components[].peers", connections.parse_established, "net.conn_sudo"
    )
    addresses, _ = await _snapshot(
        ctx, "host.addresses", "secondary_addresses",
        cluster.parse_host_addresses if inventory else cluster.parse_secondary_addresses,
    )
    attribution = "full"
    if not (listen_sudo and conn_sudo):
        attributed = any(row["pid"] is not None for group in (listeners, peers) for row in group)
        attribution = "partial" if attributed else "none"
        if not inventory:
            ctx.gap("PERMISSION_DENIED", "Full socket ownership unavailable.", "components[].peers")
    return cluster.Snapshot(rows, listeners, peers, addresses, attribution)


async def get_cluster_evidence(ctx: ToolContext) -> dict:
    snapshot = await _collect(ctx)

    include_hints = "hints" not in ctx.withheld
    if not include_hints:
        ctx.gap("WITHHELD_BY_POLICY", "Command line hints withheld.", "components[].hints")
    components = cluster.build_components(
        snapshot.processes, snapshot.listeners, snapshot.peers,
        cmdline_redactor=ctx.redact_cmdline, include_hints=include_hints,
    )
    components.sort(key=lambda row: row["name"])
    if len(components) > 100:
        ctx.gap("TRUNCATED", "Component list limited to 100 entries.", "components")
    return _redact(ctx, {
        "components": components[:100], "secondary_addresses": snapshot.addresses,
        "peer_attribution": snapshot.attribution,
    })


MIDDLEWARE_TIMEOUT_S = 120


async def summarize_middleware(ctx: ToolContext) -> dict:
    slot = ctx.host_slot
    if slot is None:
        raise ToolError("DENIED")
    parallel = asyncio.Semaphore(4)
    statuses = dict.fromkeys(ctx.config.hosts, "timeout")
    snapshots = {}
    gaps = set()

    async def inspect(host_id: str) -> None:
        child = replace(ctx, host=ctx.config.hosts[host_id], gaps=[])
        try:
            async with parallel, slot(host_id):
                snapshot = await _collect(child, inventory=True)
        except TimeoutError:
            return
        except ToolError as exc:
            statuses[host_id] = {"TIMEOUT": "timeout", "UNAVAILABLE": "unavailable"}.get(exc.code, "failed")
        except Exception:
            statuses[host_id] = "failed"
        else:
            snapshots[host_id] = snapshot
            statuses[host_id] = "ok"
            gaps.update((gap["code"], gap["detail"]) for gap in child.gaps)

    try:
        async with asyncio.timeout(MIDDLEWARE_TIMEOUT_S), asyncio.TaskGroup() as tasks:
            for host_id in statuses:
                tasks.create_task(inspect(host_id))
    except TimeoutError:
        # Pending hosts retain their initial status after the task group drains.
        pass

    if not snapshots:
        raise ToolError("TIMEOUT" if set(statuses.values()) == {"timeout"} else "UNAVAILABLE")
    failed = len(statuses) - len(snapshots)
    if failed:
        ctx.gap("UNSUPPORTED", f"{failed} of {len(statuses)} hosts could not be inspected; "
                "software on them is not counted.", "hosts")
    if any(snapshot.attribution != "full" for snapshot in snapshots.values()):
        ctx.gap("PERMISSION_DENIED", "Incomplete socket ownership may inflate deployment counts.",
                "deployments")
    data, truncated = cluster.summarize(snapshots, statuses)
    if truncated:
        ctx.gap("TRUNCATED", "Deployment or node details truncated.", "deployments")
    for code, detail in sorted(gaps):
        ctx.gap(code, detail, "deployments")
    for deployment in data["deployments"]:
        for node in deployment["nodes"]:
            node["units"] = _redact(ctx, node["units"])
    return data


HANDLERS = {"get_cluster_evidence": get_cluster_evidence, "summarize_middleware": summarize_middleware}
