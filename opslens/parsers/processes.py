"""Parse the procps formats used by the catalog."""

import posixpath
import re


class ParseError(ValueError):
    """Command output does not match the expected format."""


_PID = re.compile(r" *([0-9]{1,10}) +")
_ID = re.compile(r"[0-9]{1,10}")
_COUNT = re.compile(r"[0-9]{1,20}")
_PERCENT = re.compile(r"[0-9]{1,10}(?:\.[0-9]+)?")


def _column(text: str, width: int) -> tuple[str, str]:
    if text[width:width + 1] != " " or not text[:width].strip():
        raise ParseError("Invalid process column")
    return text[:width].strip(), text[width + 1:]


def parse_ps(text: str, with_unit: bool) -> tuple[list[dict], int]:
    """Return usable process rows and the number of malformed records."""
    rows = []
    skipped = 0
    prefix = 8 if with_unit else 7
    for line in text.splitlines():
        # procps compensates for overflowing numeric columns by shrinking later padding.
        fields = line.split(None, prefix)
        if not fields:
            continue
        if len(fields) != prefix + 1:
            skipped += 1
            continue
        pid, ppid, user, cpu, mem, rss, elapsed = fields[:7]
        if not (
            _ID.fullmatch(pid) and int(pid) and _ID.fullmatch(ppid)
            and _PERCENT.fullmatch(cpu) and _PERCENT.fullmatch(mem)
            and _COUNT.fullmatch(rss) and _COUNT.fullmatch(elapsed)
        ):
            skipped += 1
            continue
        unit = fields[7] if with_unit else "-"
        rows.append({
            "pid": int(pid), "ppid": int(ppid), "user": user,
            "cpu_pct": float(cpu), "mem_pct": float(mem),
            "rss_kib": int(rss), "elapsed_s": int(elapsed),
            "cmdline": fields[-1], "unit": None if unit == "-" else unit,
        })
    if not rows:
        raise ParseError("Missing process list")
    return rows, skipped


def parse_comm(text: str) -> dict[int, str]:
    names = {}
    for line in text.splitlines():
        fields = line.split(None, 1)
        if not fields:
            continue
        if len(fields) != 2 or not _ID.fullmatch(fields[0]) or not int(fields[0]):
            raise ParseError("Invalid process name row")
        names[int(fields[0])] = fields[1].rstrip()
    return names


def attach_comm(rows: list[dict], comms: dict[int, str]) -> list[dict]:
    """Join two snapshots by PID, allowing for processes that have exited."""
    result = []
    for row in rows:
        name = comms.get(row["pid"])
        if name is None:
            args = row["cmdline"].rstrip()
            if args.startswith("[") and args.endswith("]"):
                name = args[1:-1]
            else:
                name = posixpath.basename(args.split(None, 1)[0])
        result.append({**row, "comm": name})
    return result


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
