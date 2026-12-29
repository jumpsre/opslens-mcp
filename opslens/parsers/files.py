"""Parse GNU stat and find metadata."""

import re
from datetime import datetime, timezone

from . import ParseError

_STAT_TYPES = {
    "regular file": "file",
    "regular empty file": "file",
    "directory": "directory",
    "symbolic link": "symlink",
}
_FIND_TYPES = {"f": "file", "d": "directory", "l": "symlink"}


def _metadata(size: str, mode: str, owner: str, group: str, timestamp: str) -> dict:
    if not re.fullmatch(r"[0-9]{1,20}", size) or not re.fullmatch(r"[0-7]{1,4}", mode):
        raise ParseError("Invalid size or permissions")
    if not owner.strip() or not group.strip():
        raise ParseError("Missing file ownership")
    whole, _, fraction = timestamp.partition(".")
    if not re.fullmatch(r"-?[0-9]{1,20}", whole):
        raise ParseError("Invalid file timestamp")
    # Floor to whole seconds without rounding nanoseconds up at a second boundary.
    seconds = int(whole)
    if whole.startswith("-") and fraction.strip("0"):
        seconds -= 1
    try:
        instant = datetime.fromtimestamp(seconds, timezone.utc)
    except (ValueError, OverflowError, OSError):
        raise ParseError("Invalid file timestamp") from None
    return {
        "size_bytes": int(size), "mode": mode.zfill(3), "owner": owner, "group": group,
        "mtime": instant.isoformat().replace("+00:00", "Z"),
    }


def parse_stat(text: str) -> dict:
    lines = text.splitlines()
    if len(lines) != 1 or "\0" in text:
        raise ParseError("Expected one stat row")
    fields = lines[0].split(":")
    if len(fields) != 6 or not fields[0].strip() or "." in fields[-1]:
        raise ParseError("Invalid stat row")
    return {"type": _STAT_TYPES.get(fields[0], "other"), **_metadata(*fields[1:])}


def parse_dir_list(text: str) -> tuple[list[dict], int]:
    entries = []
    skipped = 0
    # find delimits paths with LF only. Other line separators can be filename characters.
    lines = text.removesuffix("\n").split("\n") if text else []
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 8 or "\0" in line:
            skipped += 1
            continue
        kind, size, mode, owner, group, timestamp, name, target = fields
        if (not re.fullmatch("[a-zA-Z]", kind) or not 1 <= len(name) <= 255 or "/" in name
                or not re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?", timestamp)):
            skipped += 1
            continue
        try:
            metadata = _metadata(size, mode, owner, group, timestamp)
        except ParseError:
            skipped += 1
            continue
        entries.append({
            "name": name, "type": _FIND_TYPES.get(kind, "other"), **metadata,
            "link_target": target or None,
        })
    if skipped and not entries:
        raise ParseError("No valid directory entries")
    return entries, skipped
