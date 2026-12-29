"""Collect interface, routing and local name resolution settings."""

from collections.abc import Callable
from typing import TypeVar

from ..parsers import host, netconfig
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import PARSE_ERRORS

T = TypeVar("T")


async def _read(ctx: ToolContext, entry: str, field: str, parse: Callable[[str], T]) -> T | None:
    result = await ctx.run(entry)
    code = _failure(ctx, entry, result)
    if code == "UNSUPPORTED" and result.exit_code == 1 and b"permission denied" in result.stderr.lower():
        code = "PERMISSION_DENIED"
    if code is None:
        try:
            return parse(result.stdout.decode())
        except PARSE_ERRORS:
            code = "PARSE_FAILED"
    ctx.gap(code, "Network configuration unavailable.", field)
    return None


def _hosts(ctx: ToolContext, text: str) -> list[dict]:
    rows, skipped = netconfig.parse_hosts(text)
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed hosts entries skipped.", "hosts")
    # The parser already caps valid rows, excluding comments and malformed lines.
    if len(rows) < 200:
        return rows
    entries = sum(bool(line.partition("#")[0].strip()) for line in text.splitlines())
    if entries > 200 + skipped:
        ctx.gap("TRUNCATED", "Hosts list limited to 200 entries.", "hosts")
    return rows


async def get_network_config(ctx: ToolContext) -> dict:
    addresses = await _read(ctx, "host.addresses", "interfaces",
                            lambda text: host.parse_addresses(text, include_loopback=True))
    links = await _read(ctx, "net.links", "interfaces", netconfig.parse_links)
    # Older ip -o output can put the line separator immediately after the state.
    for link in (links or {}).values():
        if link["state"]:
            link["state"] = link["state"].removesuffix("\\")
    interfaces = netconfig.merge_interfaces(links or {}, addresses or [])
    if len(links or {}) > 256 or sum(len(row["addresses"]) for row in interfaces) < len(addresses or []):
        ctx.gap("TRUNCATED", "Interface or address list limited.", "interfaces")

    routes = []
    routes_available = False
    for version in ("4", "6"):
        parsed = await _read(ctx, "net.routes" + version, "routes",
                             lambda text: netconfig.parse_routes(text, "ipv" + version))
        if parsed is not None:
            routes_available = True
            rows, skipped = parsed
            routes.extend(rows)
            if skipped:
                ctx.gap("PARSE_FAILED", "Malformed routes skipped.", "routes")
    if len(routes) > 500:
        ctx.gap("TRUNCATED", "Route list limited to 500 entries.", "routes")

    dns = await _read(ctx, "net.resolv", "dns", netconfig.parse_resolv)
    hosts = await _read(ctx, "net.hosts", "hosts", lambda text: _hosts(ctx, text))
    if not routes_available and all(value is None for value in (addresses, links, dns, hosts)):
        codes = {gap["code"] for gap in ctx.gaps}
        if codes == {"TIMEOUT"} or codes == {"PERMISSION_DENIED"}:
            raise ToolError(codes.pop())
        raise ToolError("UNSUPPORTED")
    return _redact(ctx, {"interfaces": interfaces, "routes": routes[:500], "dns": dns, "hosts": hosts})


HANDLERS = {"get_network_config": get_network_config}
