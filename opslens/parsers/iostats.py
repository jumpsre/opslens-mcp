"""Parse Linux diskstats snapshots and derive per-device rates."""

import math
import re

from . import ParseError
from .host import uint

_DEVICE = re.compile(r"(?:sd|vd|xvd)[a-z]+|nvme[0-9]+n[0-9]+|(?:dm-|md)[0-9]+")
_COUNTERS = (
    "reads", "reads_merged", "sectors_read", "read_ms",
    "writes", "writes_merged", "sectors_written", "write_ms",
    "in_flight", "io_ms", "weighted_io_ms",
)
Snapshot = dict[str, dict[str, int]]


def parse_diskstats(text: str) -> tuple[Snapshot, int]:
    devices = {}
    skipped = 0
    for row in text.splitlines():
        parts = row.split(None, 14)
        if not parts:
            continue
        if len(parts) < 14 or "\0" in parts[2]:
            skipped += 1
            continue
        try:
            uint(parts[0])
            uint(parts[1])
            devices[parts[2]] = dict(zip(_COUNTERS, map(uint, parts[3:14])))
        except ParseError:
            skipped += 1
    if skipped and not devices:
        raise ParseError("Invalid disk statistics")
    return devices, skipped


def rates(before: Snapshot, after: Snapshot, interval_s: float) -> list[dict[str, str | float | None]]:
    if type(interval_s) not in (int, float) or not 0 < interval_s < math.inf:
        raise ParseError("Invalid sampling interval")
    result = []
    try:
        for name in after:
            if name not in before or not _DEVICE.fullmatch(name):
                continue
            # In-flight requests are a gauge and can decrease between samples.
            delta = {key: after[name][key] - before[name][key] for key in _COUNTERS if key != "in_flight"}
            if any(value < 0 for value in delta.values()):
                continue
            requests = delta["reads"] + delta["writes"]
            wait = delta["read_ms"] + delta["write_ms"]
            metrics = {
                "reads_per_s": delta["reads"] / interval_s,
                "writes_per_s": delta["writes"] / interval_s,
                "read_kib_per_s": delta["sectors_read"] / 2 / interval_s,
                "write_kib_per_s": delta["sectors_written"] / 2 / interval_s,
                "await_ms": wait / requests if requests else None,
                "util_pct": round(min(100.0, delta["io_ms"] / interval_s / 10), 1),
            }
            if any(v is not None and not math.isfinite(v) for v in metrics.values()):
                raise ParseError("Invalid disk rates")
            result.append({"device": name, **metrics})
    except (KeyError, TypeError, OverflowError):
        raise ParseError("Invalid disk samples") from None
    return result
