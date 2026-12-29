"""Parse apt simulation output and local update indicators."""

import math
import re

from . import ParseError

_INSTALL = re.compile(
    r"Inst +(?P<name>[^\s()\[\]]+) +(?:\[(?P<current>[^\s\[\]]+)\] +)?"
    r"\((?P<candidate>[^\s()\[\]]+) +"
    r"(?P<source>[^\s()\[\]]+(?: +[^\s()\[\]]+)*) +\[[^\s\[\]]+\]\)"
    r"(?: +\[[^\[\]]*\])*"
)


def parse_apt_simulation(text: str) -> tuple[list[dict], int]:
    packages = []
    skipped = 0
    zero_upgraded = False
    for line in text.splitlines():
        if not line.startswith("Inst "):
            if re.match(r"^0 upgraded\b", line):
                zero_upgraded = True
            continue
        match = _INSTALL.fullmatch(line.rstrip())
        if not match or "\0" in line:
            skipped += 1
            continue
        source = match["source"]
        packages.append({
            "name": match["name"], "current": match["current"], "candidate": match["candidate"],
            "security": "-security" in source or "Debian-Security" in source,
        })
    if not packages and text and (skipped or not zero_upgraded):
        raise ParseError("No valid apt simulation results")
    return packages, skipped


def cache_age_hours(stamp_text: str, now: float) -> float | None:
    stamp = stamp_text.strip()
    if not re.fullmatch(r"-?[0-9]{1,20}", stamp) or not math.isfinite(now):
        return None
    return round(max(0.0, (now - int(stamp)) / 3600), 1)


def parse_reboot(text: str, exit_code: int | None = 0) -> bool | None:
    if exit_code == 2:
        return False
    if exit_code == 0 and text.strip() == "/var/run/reboot-required":
        return True
    return None
