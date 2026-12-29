"""Parse Docker's line-delimited container list."""

import json
import re

from . import ParseError


class FormatUnsupported(ParseError):
    """Docker did not produce JSON objects."""


_FIELDS = {
    "ID": "id", "Names": "name", "Image": "image", "Command": "command",
    "State": "state", "Status": "status", "CreatedAt": "created_at", "Ports": "ports",
}


def parse_docker_ps(text: str) -> tuple[list[dict], int]:
    rows = []
    skipped = 0
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            obj = None
        if not isinstance(obj, dict):
            if not rows and not skipped:
                raise FormatUnsupported("Expected Docker JSON objects")
            skipped += 1
            continue
        if not all(isinstance(obj.get(key), str) for key in _FIELDS):
            skipped += 1
            continue
        if not re.fullmatch("[0-9a-f]{12,64}", obj["ID"]):
            skipped += 1
            continue
        row = {field: obj[key] for key, field in _FIELDS.items()}
        command = row["command"]
        if len(command) >= 2 and command[0] == command[-1] == '"':
            command = command[1:-1]
        row["command"] = command[:2048]
        row["ports"] = row["ports"][:2048]
        rows.append(row)
    if skipped and not rows:
        raise ParseError("No valid Docker rows")
    return rows, skipped
