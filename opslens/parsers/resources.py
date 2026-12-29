"""Resource summaries from Linux procfs snapshots."""

import re

from .host import ParseError, lines, uint

_COUNTERS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")


def parse_loadavg(text: str) -> dict[str, float]:
    parts = text.strip().split()
    if len(parts) != 5 or len(lines(text)) != 1:
        raise ParseError("Invalid load average")
    if not all(re.fullmatch(r"[0-9]{1,20}(?:\.[0-9]+)?", part) for part in parts[:3]):
        raise ParseError("Invalid load value")
    if not re.fullmatch(r"[0-9]+/[0-9]+", parts[3]):
        raise ParseError("Invalid task counts")
    uint(parts[4])
    return dict(zip(("load1", "load5", "load15"), map(float, parts[:3])))


def parse_cpu_times(text: str) -> dict[str, int]:
    rows = [row.split() for row in lines(text) if re.match(r"^\s*cpu(?:\s|$)", row)]
    if len(rows) != 1 or not 9 <= len(rows[0]) <= 11:
        raise ParseError("Invalid aggregate CPU counters")
    # Guest ticks are already included in user and nice.
    counters = [uint(value) for value in rows[0][1:]]
    return dict(zip(_COUNTERS, counters))


def cpu_percentages(before: dict[str, int], after: dict[str, int]) -> dict[str, float | None]:
    try:
        delta = {key: after[key] - before[key] for key in _COUNTERS}
    except (KeyError, TypeError):
        raise ParseError("Invalid CPU samples") from None
    if any(type(value) is not int or value < 0 for value in delta.values()):
        raise ParseError("Invalid CPU delta")
    total = sum(delta.values())
    ticks = {
        "busy_pct": total - delta["idle"] - delta["iowait"],
        "user_pct": delta["user"] + delta["nice"],
        "system_pct": delta["system"] + delta["irq"] + delta["softirq"],
        "iowait_pct": delta["iowait"],
        "steal_pct": delta["steal"],
    }
    return {key: round(value * 100 / total, 1) if total else None for key, value in ticks.items()}


def memory_summary(meminfo: dict[str, int]) -> dict[str, int | float]:
    try:
        total, available = meminfo["MemTotal"], meminfo["MemAvailable"]
        swap, free = meminfo["SwapTotal"], meminfo["SwapFree"]
    except (KeyError, TypeError):
        raise ParseError("Missing memory counters") from None
    if any(type(value) is not int for value in (total, available, swap, free)):
        raise ParseError("Invalid memory counters")
    if not total or not 0 <= available <= total or not 0 <= free <= swap:
        raise ParseError("Inconsistent memory counters")
    return {
        "total_kib": total,
        "available_kib": available,
        "used_pct": round((total - available) * 100 / total, 1),
        "swap_total_kib": swap,
        "swap_free_kib": free,
    }
