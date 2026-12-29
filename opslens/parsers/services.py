"""Parse systemctl service listings and selected unit properties."""

import re
import shlex
from datetime import datetime, timezone

from .processes import ParseError


class UnitNotFound(ParseError):
    """systemd could not find the requested unit."""


def _unit(name: str) -> str:
    if not re.fullmatch(r"\S+\.service", name):
        raise ParseError("Invalid service name")
    return name


def parse_list_units(text: str) -> list[dict]:
    services = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.strip().removeprefix("●").split(None, 4)
        if len(fields) != 5:
            raise ParseError("Incomplete service row")
        name, load, active, sub, description = fields
        services.append({
            "unit": _unit(name), "load_state": load, "active_state": active,
            "sub_state": sub, "unit_file_state": None, "description": description,
        })
    return services


def parse_unit_files(text: str) -> dict[str, str]:
    states = {}
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if len(fields) not in (2, 3):
            raise ParseError("Invalid unit file row")
        states[_unit(fields[0])] = fields[1]
    return states


def _number(value: str, *unset: str) -> int | None:
    if not value or value in unset:
        return None
    if not re.fullmatch("[0-9]{1,20}", value):
        raise ParseError("Invalid service counter")
    return int(value)


def _timestamp(value: str) -> str | None:
    if not value:
        return None
    match = re.fullmatch(
        r"(?:[A-Za-z]{3} )?([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) "
        r"([A-Z]{2,6}|[+-][0-9]{2}:?[0-5][0-9])", value,
    )
    if not match:
        return None
    offset = "Z" if match[2] in ("UTC", "GMT") else match[2]
    try:
        if offset.isalpha() and offset != "Z":
            return datetime.fromisoformat(match[1]).isoformat()
        instant = datetime.fromisoformat(match[1] + offset).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    return instant.isoformat().replace("+00:00", "Z")


def _words(value: str) -> list[str]:
    try:
        return shlex.split(value)
    except ValueError:
        raise ParseError("Invalid service quoting") from None


def _environment_keys(value: str) -> list[str]:
    keys = []
    for assignment in _words(value):
        name, separator, _ = assignment.partition("=")
        if not separator or not re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", name):
            raise ParseError("Invalid environment assignment")
        keys.append(name)
    return keys


def _environment_files(value: str) -> list[str]:
    paths = []
    for word in _words(re.sub(r"(?<!\S)\([^()]*\)(?=\s|$)", "", value)):
        path = word.removeprefix("-")
        if not path.startswith("/"):
            raise ParseError("Invalid environment file")
        paths.append(path)
    return paths


def _exec_start(value: str) -> str | None:
    if not value:
        return None
    if not value.startswith("{") or not value.endswith("}"):
        raise ParseError("Incomplete start command")
    match = re.search(r";\s*argv\[\]=", value)
    if not match:
        raise ParseError("Missing start arguments")
    args = value[match.end():-1].partition(" ;")[0].strip()
    if not args:
        raise ParseError("Missing start arguments")
    return args


def parse_show(text: str) -> dict:
    props = {}
    commands = []
    for line in text.split("\n"):
        if not line.strip():
            continue
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch("[A-Za-z0-9]+", key):
            raise ParseError("Invalid unit property")
        value = value.strip()
        if key == "ExecStart":
            command = _exec_start(value)
            if command is not None:
                commands.append(command)
        else:
            props[key] = value

    if props.get("LoadState") == "not-found":
        raise UnitNotFound("Service not found")
    if not all(props.get(key) for key in ("Id", "LoadState", "ActiveState", "SubState")):
        raise ParseError("Missing unit properties")

    unset = ("[not set]", "18446744073709551615")
    return {
        "unit": _unit(props["Id"]),
        "description": props.get("Description", ""),
        "load_state": props["LoadState"],
        "active_state": props["ActiveState"],
        "sub_state": props["SubState"],
        "unit_file_state": props.get("UnitFileState") or None,
        "fragment_path": props.get("FragmentPath") or None,
        "main_pid": _number(props.get("MainPID", "")) or None,
        "exec_start": " ; ".join(commands) or None,
        "user": props.get("User") or None,
        "group": props.get("Group") or None,
        "working_directory": props.get("WorkingDirectory") or None,
        "restart": props.get("Restart") or None,
        "restart_count": _number(props.get("NRestarts", "")),
        "active_since": _timestamp(props.get("ActiveEnterTimestamp", "")),
        "limit_nofile": _number(props.get("LimitNOFILE", ""), "infinity"),
        "memory_current_bytes": _number(props.get("MemoryCurrent", ""), *unset),
        "tasks_current": _number(props.get("TasksCurrent", ""), *unset),
        "environment_keys": _environment_keys(props.get("Environment", "")),
        "environment_files": _environment_files(props.get("EnvironmentFiles", "")),
        "requires": props.get("Requires", "").split(),
        "after": props.get("After", "").split(),
    }
