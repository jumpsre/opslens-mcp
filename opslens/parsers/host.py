"""Pure parsers for the host catalog entries."""

import ipaddress
import re
import shlex

from . import ParseError


def uint(token: str) -> int:
    if not re.fullmatch(r"[0-9]{1,20}", token):
        raise ParseError("Invalid counter")
    return int(token)


def lines(text: str) -> list[str]:
    rows = [row for row in text.splitlines() if row.strip()]
    if not rows or "\0" in text:
        raise ParseError("Invalid output")
    return rows


def parse_os_release(text: str) -> dict[str, str | None]:
    fields = {"ID": "id", "VERSION_ID": "version", "PRETTY_NAME": "pretty_name"}
    result: dict[str, str | None] = dict.fromkeys(fields.values())
    found = False
    for row in lines(text):
        if row.lstrip().startswith("#"):
            continue
        key, sep, raw = row.strip().partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ParseError("Invalid release field")
        try:
            values = shlex.split(raw)
        except ValueError:
            raise ParseError("Invalid release quoting") from None
        if len(values) > 1:
            raise ParseError("Invalid release value")
        found = True
        if key in fields:
            result[fields[key]] = values[0] if values else None
    if not found:
        raise ParseError("Missing release fields")
    return result


def parse_uname(text: str) -> dict[str, str]:
    parts = text.strip().split()
    if len(parts) != 3 or parts[0] != "Linux" or len(lines(text)) != 1:
        raise ParseError("Invalid uname")
    return {"kernel": " ".join(parts[:2]), "arch": parts[2]}


def parse_hostname(text: str) -> str:
    name = text.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", name):
        raise ParseError("Invalid hostname")
    return name


def parse_uptime(text: str) -> int:
    match = re.fullmatch(r"([0-9]+)(?:\.[0-9]+)?[ \t]+[0-9]+(?:\.[0-9]+)?", text.strip())
    if not match:
        raise ParseError("Invalid uptime")
    return uint(match[1])


def parse_nproc(text: str) -> int:
    count = uint(text.strip())
    if not count:
        raise ParseError("Invalid CPU count")
    return count


def parse_meminfo(text: str) -> dict[str, int]:
    keys = ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")
    fallback = ("MemFree", "Buffers", "Cached")
    values = {}
    for row in lines(text):
        key, sep, raw = row.partition(":")
        if not sep or not raw.strip():
            raise ParseError("Incomplete memory field")
        if key not in keys + fallback:
            continue
        parts = raw.split()
        if key in values or len(parts) != 2 or parts[1] != "kB":
            raise ParseError("Invalid memory field")
        values[key] = uint(parts[0])
    try:
        if "MemAvailable" not in values:
            values["MemAvailable"] = sum(values[key] for key in fallback)
        return {key: values[key] for key in keys}
    except KeyError:
        raise ParseError("Missing memory field") from None


def parse_virt(text: str) -> str | None:
    value = text.strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", value):
        raise ParseError("Invalid virtualization")
    return None if value == "none" else value


def parse_timesync_files(text: str) -> bool | None:
    paths = text.splitlines()
    if "/run/systemd/timesync" not in paths:
        return None
    return "/run/systemd/timesync/synchronized" in paths


def parse_timesync_chrony(text: str) -> bool | None:
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "Leap status" and value.strip():
            return value.strip() != "Not synchronised"
    return None


def parse_addresses(text: str, *, include_loopback: bool = False) -> list[dict[str, str | int]]:
    result = []
    for row in lines(text):
        parts = row.split()
        if len(parts) < 4 or not re.fullmatch(r"[0-9]+:", parts[0]):
            raise ParseError("Invalid address row")
        interface, family, cidr = parts[1:4]
        address, _, prefix = cidr.partition("/")
        try:
            version = ipaddress.ip_address(address).version
        except ValueError:
            raise ParseError("Invalid address") from None
        length = uint(prefix)
        expected, limit = ("inet", 32) if version == 4 else ("inet6", 128)
        if family != expected or length > limit:
            raise ParseError("Invalid address family or prefix")
        if include_loopback or interface != "lo":
            result.append({"interface": interface, "family": f"ipv{version}",
                           "address": address, "prefix_len": length})
    return result
