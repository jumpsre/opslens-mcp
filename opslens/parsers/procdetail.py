"""Parse a single procps record and its procfs details."""

import re

from . import ParseError
from .host import lines, uint

_LIMITS = {
    "Max open files": "open_files",
    "Max processes": "processes",
    "Max core file size": "core_file_size",
    "Max stack size": "stack_size",
    "Max locked memory": "locked_memory",
    "Max address space": "address_space",
}


class ProcessNotFound(ParseError):
    """The requested PID produced no ps output."""


def parse_detail(text: str) -> dict[str, str | int | float | None]:
    if not text.strip():
        raise ProcessNotFound("Process not found")
    rows = lines(text)
    fields = rows[0].split(None, 10)
    if len(rows) != 1 or len(fields) != 11:
        raise ParseError("Invalid process detail")
    pid, ppid, user, cpu, mem, rss, vsz, elapsed, threads, unit, args = fields
    pid_num = uint(pid)
    if not pid_num or not all(re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]+)?", v) for v in (cpu, mem)):
        raise ParseError("Invalid process detail")
    return {
        "pid": pid_num, "ppid": uint(ppid), "user": user,
        "cpu_pct": float(cpu), "mem_pct": float(mem),
        "rss_kib": uint(rss), "vsz_kib": uint(vsz), "elapsed_s": uint(elapsed),
        "threads": uint(threads), "unit": None if unit == "-" else unit, "cmdline": args,
    }


def parse_status(text: str) -> dict[str, str | int | None]:
    fields = {}
    for row in lines(text):
        key, sep, value = row.partition(":")
        if key in ("State", "VmSwap", "Threads"):
            if not sep or key in fields:
                raise ParseError("Invalid process status")
            fields[key] = value.strip()
    state = fields.get("State", "")
    if not re.fullmatch(r"[A-Za-z](?:\s+\([^)]+\))?", state):
        raise ParseError("Invalid process state")
    swap = None
    if "VmSwap" in fields:
        parts = fields["VmSwap"].split()
        if len(parts) != 2 or parts[1] != "kB":
            raise ParseError("Invalid swap usage")
        swap = uint(parts[0])
    return {"state": state, "swap_kib": swap, "threads": uint(fields.get("Threads", ""))}


def parse_limits(text: str) -> dict[str, dict[str, int | str]]:
    result = {}
    for row in lines(text):
        parts = re.split(r"\s{2,}|\t", row.strip())
        key = _LIMITS.get(parts[0])
        if key is None or len(parts) not in (3, 4):
            continue
        try:
            result[key] = {
                name: value if value == "unlimited" else uint(value)
                for name, value in zip(("soft", "hard"), parts[1:3])
            }
        except ParseError:
            continue
    if not result:
        raise ParseError("Missing process limits")
    return result


def count_fds(text: str) -> int:
    return sum(bool(line.strip()) for line in text.splitlines())
