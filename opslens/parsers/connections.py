"""Parse and group established TCP sockets."""

from collections import Counter
from ipaddress import IPv6Address
import re

from . import ParseError
from .network import _endpoint, _owner


def _socket(value: str) -> tuple[str, int]:
    address, port, family, _ = _endpoint(value)
    if address == "*":
        raise ParseError("Missing established address")
    if family == "ipv6":
        mapped = IPv6Address(address).ipv4_mapped
        if mapped is not None:
            address = str(mapped)
    return address, port


def parse_established(text: str) -> tuple[list[dict], int]:
    rows = []
    skipped = 0
    for line in text.splitlines():
        columns = line.rstrip().split(None, 4)
        if not columns:
            continue
        try:
            if len(columns) < 4 or not all(re.fullmatch("[0-9]+", q) for q in columns[:2]):
                raise ParseError("Invalid socket row")
            local, local_port = _socket(columns[2])
            remote, remote_port = _socket(columns[3])
            pid, process = _owner(columns[4]) if len(columns) == 5 else (None, None)
        except ParseError:
            skipped += 1
            continue
        rows.append({
            "local_address": local, "local_port": local_port,
            "remote_address": remote, "remote_port": remote_port,
            "pid": pid, "process": process,
        })
    if skipped and not rows:
        raise ParseError("No valid established sockets")
    return rows, skipped


def aggregate(connections: list[dict], listening_ports: set[int], limit: int) -> dict:
    fields = {
        "inbound": ("local_port", "remote_address", "pid", "process"),
        "outbound": ("remote_address", "remote_port", "pid", "process"),
    }
    groups = {direction: Counter() for direction in fields}
    for row in connections:
        direction = "inbound" if row["local_port"] in listening_ports else "outbound"
        groups[direction][tuple(row[field] for field in fields[direction])] += 1

    def rank(item: tuple[tuple, int]) -> tuple:
        (first, second, pid, process), count = item
        return -count, first, second, pid or 0, process or ""

    limit = max(0, min(limit, 500))
    result = {"total_connections": len(connections), "truncated": False}
    for direction, counts in groups.items():
        if len(counts) > limit:
            result["truncated"] = True
        result[direction] = [
            {**dict(zip(fields[direction], key)), "count": count}
            for key, count in sorted(counts.items(), key=rank)[:limit]
        ]
    return result
