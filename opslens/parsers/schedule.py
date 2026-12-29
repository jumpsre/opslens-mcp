"""Parse cron paths and systemd timer listings."""

import re
from collections.abc import Callable
from typing import TypeVar

from . import ParseError

_T = TypeVar("_T")
_PERIODS = ("hourly", "daily", "weekly", "monthly")
_TIMER = re.compile(r"\S+\.timer")


def _rows(text: str, parse: Callable[[str], _T | None]) -> tuple[list[_T], int]:
    rows = []
    skipped = 0
    # find delimits paths with LF only. Other line separators can be filename characters.
    lines = text.removesuffix("\n").split("\n") if text else []
    for line in lines:
        row = None if "\0" in line else parse(line)
        if row is None:
            skipped += 1
        else:
            rows.append(row)
    if skipped and not rows:
        raise ParseError("No valid schedule rows")
    return rows, skipped


def _cron_path(line: str) -> tuple[str, str] | None:
    if re.fullmatch(r"/etc/cron\.d/[A-Za-z0-9_.-]{1,100}", line):
        return "cron_d", line
    match = re.fullmatch(r"/etc/cron\.([a-z]+)/([^/]+)", line)
    if match and match[1] in _PERIODS:
        return match[1], match[2]
    return None


def parse_cron_files(text: str) -> tuple[dict, int]:
    rows, skipped = _rows(text, _cron_path)
    cron_d = []
    periodic: dict[str, list[str]] = {period: [] for period in _PERIODS}
    for category, value in rows:
        if category == "cron_d":
            cron_d.append(value)
        elif not value.startswith("."):
            periodic[category].append(value)
    return {"cron_d": cron_d, "periodic": periodic}, skipped


def _username(line: str) -> str | None:
    match = re.fullmatch(r"/var/spool/cron/(?:crontabs/)?([^/\s]+)", line)
    return match[1] if match else None


def parse_user_crontabs(text: str) -> tuple[list[str], int]:
    users, skipped = _rows(text, _username)
    return sorted(set(users)), skipped


def _timer_unit(line: str) -> dict | None:
    fields = line.strip().removeprefix("●").split(None, 4)
    if len(fields) != 5 or not _TIMER.fullmatch(fields[0]):
        return None
    return {"timer": fields[0], "active_state": fields[2], "description": fields[4][:300]}


def parse_timer_units(text: str) -> tuple[list[dict], int]:
    return _rows(text, _timer_unit)


def _activation(line: str) -> tuple[str, str | None] | None:
    fields = line.rsplit(None, 2)
    if len(fields) >= 2 and _TIMER.fullmatch(fields[-2]):
        return fields[-2], None if fields[-1] in ("n/a", "-") else fields[-1]
    if fields and _TIMER.fullmatch(fields[-1]):
        return fields[-1], None
    return None


def parse_timer_list(text: str) -> tuple[dict[str, str | None], int]:
    rows, skipped = _rows(text, _activation)
    return dict(rows), skipped


def merge_timers(units: list[dict], activates: dict[str, str | None]) -> list[dict]:
    return [{**unit, "activates": activates.get(unit["timer"])} for unit in units]
