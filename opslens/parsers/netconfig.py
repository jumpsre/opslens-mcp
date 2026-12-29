"""Parse iproute2 and resolver configuration output."""

from ipaddress import ip_address, ip_network
import re

from . import ParseError

_ROUTE_TYPES = {"unreachable", "blackhole", "prohibit", "local", "broadcast", "multicast"}


def _uint(value: str) -> int:
    if not re.fullmatch("[0-9]{1,10}", value):
        raise ParseError("Invalid network parameter")
    return int(value)


def parse_links(text: str) -> dict[str, dict]:
    links = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or not re.fullmatch("[0-9]+:", parts[0]) or not parts[1].endswith(":"):
            continue
        name = parts[1][:-1].partition("@")[0]
        attrs = parts[2:]
        if not name or ("mtu" not in attrs and "state" not in attrs):
            continue
        try:
            mtu = _uint(attrs[attrs.index("mtu") + 1]) if "mtu" in attrs else None
            state = attrs[attrs.index("state") + 1] if "state" in attrs else None
        except (ParseError, IndexError):
            continue
        links[name] = {"state": state, "mtu": mtu}
    if text.strip() and not links:
        raise ParseError("No valid network links")
    return links


def merge_interfaces(links: dict[str, dict], addresses: list[dict]) -> list[dict]:
    interfaces = {name: {"name": name, **attrs, "addresses": []} for name, attrs in links.items()}
    for row in addresses:
        name = row["interface"].partition("@")[0]
        interface = interfaces.setdefault(name, {"name": name, "state": None, "mtu": None, "addresses": []})
        if len(interface["addresses"]) < 64:
            interface["addresses"].append({key: row[key] for key in ("family", "address", "prefix_len")})
    return list(interfaces.values())[:256]


def _route(parts: list[str], family: str) -> dict:
    start = 1 if parts[0] in _ROUTE_TYPES else 0
    if len(parts) <= start:
        raise ParseError("Missing route destination")
    destination = parts[start]
    if destination != "default" and f"ipv{ip_network(destination, strict=False).version}" != family:
        raise ParseError("Wrong route family")
    row = {
        "family": family, "destination": " ".join(parts[:start + 1]),
        "gateway": None, "device": None, "source": None, "metric": None,
    }
    tokens = iter(parts[start + 1:])
    for token in tokens:
        if token not in ("via", "dev", "src", "metric"):
            continue
        value = next(tokens, None)
        if value is None:
            raise ParseError("Missing route parameter")
        if token == "metric":
            row["metric"] = _uint(value)
        elif token == "dev":
            row["device"] = value
        else:
            ip_address(value)
            row["gateway" if token == "via" else "source"] = value
    return row


def parse_routes(text: str, family: str) -> tuple[list[dict], int]:
    if family not in ("ipv4", "ipv6"):
        raise ParseError("Invalid route family")
    rows = []
    skipped = 0
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        try:
            rows.append(_route(parts, family))
        except ValueError:
            skipped += 1
    if skipped and not rows:
        raise ParseError("No valid routes")
    return rows, skipped


def parse_resolv(text: str) -> dict[str, list[str]]:
    dns = {"nameservers": [], "search": [], "options": []}
    has_content = False
    for line in text.splitlines():
        parts = line.partition("#")[0].partition(";")[0].split()
        if not parts:
            continue
        has_content = True
        directive, *values = parts
        if not values:
            continue
        if directive == "nameserver":
            try:
                ip_address(values[0])
            except ValueError:
                continue
            if len(dns["nameservers"]) < 16:
                dns["nameservers"].append(values[0])
        elif directive in ("search", "domain"):
            # The last search or domain directive replaces the previous search list.
            dns["search"] = values[:1] if directive == "domain" else values[:32]
        elif directive == "options":
            dns["options"].extend(values[:32 - len(dns["options"])])
    if has_content and not any(dns.values()):
        raise ParseError("No valid resolver settings")
    return dns


def parse_hosts(text: str, limit: int = 200) -> tuple[list[dict], int]:
    rows = []
    skipped = 0
    valid = 0
    for line in text.splitlines():
        parts = line.partition("#")[0].split()
        if not parts:
            continue
        try:
            ip_address(parts[0])
            if len(parts) < 2:
                raise ParseError("Missing host name")
        except ValueError:
            skipped += 1
            continue
        valid += 1
        if len(rows) < min(limit, 200):
            rows.append({"address": parts[0], "names": parts[1:33]})
    if skipped and not valid:
        raise ParseError("No valid hosts")
    return rows, skipped
