"""Parse numeric listening sockets from iproute2 ss."""

import re
from ipaddress import ip_address

from .processes import ParseError


def _endpoint(value: str, *, peer: bool = False) -> tuple[str, int, str, str]:
    host, separator, port = value.rpartition(":")
    if not separator:
        raise ParseError("Missing socket port")
    if peer and port == "*":
        number = 0
    elif re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535:
        number = int(port)
    else:
        raise ParseError("Invalid socket port")

    # ss versions put the interface either inside or outside the brackets.
    host = re.sub(r"%[^%\[\]]+(?=\]?$)", "", host)
    if host == "*":
        return host, number, "ipv6", "all_interfaces"
    bracketed = host.startswith("[") and host.endswith("]")
    if bracketed:
        host = host[1:-1]
    if "%" in host or (bracketed and ":" not in host):
        raise ParseError("Invalid socket address")
    try:
        ip = ip_address(host)
    except ValueError:
        raise ParseError("Invalid socket address") from None
    scope = "all_interfaces" if ip.is_unspecified else "loopback" if ip.is_loopback else "specific"
    return str(ip), number, f"ipv{ip.version}", scope


_OWNER = re.compile(r'\("([^"]+)",(?:pid=)?([0-9]{1,10}),(?:fd=)?[0-9]+\)')


def _owner(value: str) -> tuple[int, str]:
    if not value.startswith("users:(") or not value.endswith(")"):
        raise ParseError("Invalid socket ownership")
    pos = len("users:(")
    first = None
    while True:
        match = _OWNER.match(value, pos)
        if not match or not int(match[2]):
            raise ParseError("Invalid socket process")
        if first is None:
            first = int(match[2]), match[1]
        pos = match.end()
        if pos == len(value) - 1:
            return first
        if value[pos:pos + 1] != ",":
            raise ParseError("Invalid socket process list")
        pos += 1


def parse_ss(text: str) -> list[dict]:
    sockets = {}
    for line in text.splitlines():
        columns = line.rstrip().split(None, 6)
        if not columns:
            continue
        if len(columns) < 6:
            raise ParseError("Incomplete socket row")
        protocol, state, recv, send, local, peer, *users = columns
        if (protocol, state) not in {("tcp", "LISTEN"), ("udp", "UNCONN")}:
            raise ParseError("Invalid socket state")
        if not re.fullmatch("[0-9]+", recv) or not re.fullmatch("[0-9]+", send):
            raise ParseError("Invalid socket queue")
        address, port, family, scope = _endpoint(local)
        _endpoint(peer, peer=True)
        pid, process = _owner(users[0]) if users else (None, None)
        key = protocol, address, port
        if key not in sockets or sockets[key]["pid"] is None:
            sockets[key] = {
                "protocol": protocol, "family": family, "address": address, "port": port,
                "scope": scope, "pid": pid, "process": process,
            }
    return list(sockets.values())
