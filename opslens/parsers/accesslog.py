"""Summarize common and combined access logs without retaining raw records."""

from collections import Counter
from collections.abc import Callable
from datetime import datetime
from math import ceil, isfinite
import re

from . import ParseError


class FormatUnsupported(ParseError):
    """Fewer than half of the records have a supported request format."""


# Consume escaped quotes as a unit so quoted fields cannot absorb following columns.
_QUOTED = r'"(?:[^"\\]++|\\.)*+"'
_LINE = re.compile(
    r'^\s*+(?P<client>\S++)\s++\S++\s++\S++\s++\[(?P<timestamp>[^\]]++)\]\s++'
    r'"(?P<method>[^\s"]++)\s++(?P<target>[^\s"]++)\s++HTTP/[0-9]+(?:\.[0-9]+)?"\s++'
    r'(?P<status>[1-5][0-9]{2})\s++(?:[0-9]++|-)'
    # A truncated referer or agent must not fall back to common plus extra fields.
    rf'(?:(?P<combined>\s++{_QUOTED}\s++{_QUOTED})|(?!\s++"))'
    r'(?P<extra>\s.*)?'
)
_DURATION = re.compile(r'(?<!\S)[0-9]++\.[0-9]++(?!\S)')
_METHOD = re.compile(r"[A-Z]+")


def _timestamp(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None


def _percentiles(times: list[float], parsed: int) -> dict | None:
    if not times or len(times) * 2 < parsed:
        return None
    times.sort()
    return {
        "p50_ms": times[ceil(len(times) * 0.50) - 1],
        "p95_ms": times[ceil(len(times) * 0.95) - 1],
        "max_ms": times[-1],
    }


def summarize(text: str, top: int = 10, redactor: Callable[[str], str] = lambda s: s) -> dict:
    top = max(0, min(top, 50))
    paths, errors, clients = Counter(), Counter(), Counter()
    statuses, methods, minutes = Counter(), Counter(), Counter()
    classes = dict.fromkeys(("2xx", "3xx", "4xx", "5xx", "other"), 0)
    parsed = unparsed = combined = 0
    first = last = start = end = None
    times = []
    for line in text.splitlines():
        match = _LINE.fullmatch(line)
        if not match:
            unparsed += 1
            continue
        parsed += 1
        combined += match["combined"] is not None
        clients[match["client"]] += 1
        method = match["method"]
        methods[method if _METHOD.fullmatch(method) else "OTHER"] += 1
        path = redactor(match["target"].partition("?")[0])[:200]
        paths[path] += 1
        status = int(match["status"])
        statuses[status] += 1
        classes[f"{status // 100}xx" if status >= 200 else "other"] += 1
        if status >= 500:
            errors[path] += 1

        last = match["timestamp"]
        end = _timestamp(last)
        if parsed == 1:
            first, start = last, end
        if end is not None:
            minutes[end.replace(second=0)] += 1
        duration = _DURATION.search(match["extra"] or "")
        if duration:
            ms = float(duration[0]) * 1000
            if isfinite(ms):
                times.append(ms)

    if parsed < unparsed:
        raise FormatUnsupported("Unsupported access log format")
    window = rate = None
    if start is not None and end is not None and end >= start:
        window = int((end - start).total_seconds())
        if window >= 60:
            rate = {"average": round(parsed * 60 / window, 1), "peak": max(minutes.values())}

    return {
        "format": "combined" if combined * 2 > parsed else "common",
        "parsed_lines": parsed, "unparsed_lines": unparsed,
        "first_timestamp": first, "last_timestamp": last,
        "window_seconds": window, "requests_per_minute": rate,
        "status_classes": classes,
        "top_status": [{"status": code, "count": n} for code, n in statuses.most_common(20)],
        "methods": dict(methods),
        "top_paths": [
            {"path": path, "count": n, "errors_5xx": errors[path]} for path, n in paths.most_common(top)
        ],
        "top_clients": [{"address": addr, "count": n} for addr, n in clients.most_common(top)],
        "request_time": _percentiles(times, parsed),
    }
