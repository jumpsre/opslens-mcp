"""Parse the fixed-width procps formats used by the catalog."""

import re


class ParseError(ValueError):
    """Command output does not match the expected format."""


_PID = re.compile(r" *([0-9]{1,10}) +")
_STATS = re.compile(
    r" *([0-9]{1,10}) +([0-9]{1,10}) +(.{32}) +"
    r"([0-9]{1,10}(?:\.[0-9]+)?) +([0-9]{1,10}(?:\.[0-9]+)?) +"
    r"([0-9]{1,20}) +([0-9]{1,20}) +"
)


def _column(text: str, width: int) -> tuple[str, str]:
    if text[width:width + 1] != " " or not text[:width].strip():
        raise ParseError("Invalid process column")
    # Consume exactly one separator so leading spaces in args survive.
    return text[:width].strip(), text[width + 1:]


def parse_ps(text: str, with_unit: bool) -> list[dict]:
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        match = _STATS.match(line)
        if not match or not int(match[1]) or not match[3].strip():
            raise ParseError("Invalid process statistics")
        tail = line[match.end():]
        unit = "-"
        if with_unit:
            unit, tail = _column(tail, 64)
        comm, args = _column(tail, 32)
        if not args.strip():
            raise ParseError("Missing process arguments")
        rows.append({
            "pid": int(match[1]), "ppid": int(match[2]), "user": match[3].strip(),
            "cpu_pct": float(match[4]), "mem_pct": float(match[5]),
            "rss_kib": int(match[6]), "elapsed_s": int(match[7]),
            "comm": comm, "cmdline": args, "unit": None if unit == "-" else unit,
        })
    if not rows:
        raise ParseError("Missing process list")
    return rows


def parse_pid_owners(text: str) -> dict[int, dict]:
    owners = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        match = _PID.match(line)
        if not match or not int(match[1]):
            raise ParseError("Invalid process ID")
        user, tail = _column(line[match.end():], 32)
        unit, comm = _column(tail, 64)
        if not comm.strip():
            raise ParseError("Missing process name")
        owners[int(match[1])] = {
            "user": user, "unit": None if unit == "-" else unit, "comm": comm.strip(),
        }
    return owners
