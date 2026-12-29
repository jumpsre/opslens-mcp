"""Parse local account files and lslogins export records."""

import posixpath
import shlex
from collections.abc import Callable
from typing import TypeVar

from . import ParseError

_FIELD_SEPARATOR = ":"
PRIVILEGED_GROUPS = (
    "root", "wheel", "sudo", "admin", "docker", "disk", "lxd", "shadow", "adm", "systemd-journal",
)
NON_LOGIN_SHELLS = frozenset({"nologin", "false", "sync", "shutdown", "halt"})
_T = TypeVar("_T")


def _rows(text: str, parse: Callable[[str], _T]) -> tuple[list[_T], int]:
    rows = []
    skipped = 0
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            if "\0" in line:
                raise ValueError
            rows.append(parse(line.rstrip("\r")))
        except (ValueError, KeyError):
            skipped += 1
    if skipped and not rows:
        raise ParseError("No valid account records")
    return rows, skipped


def _number(value: str) -> int:
    if not value.isascii() or not value.isdecimal():
        raise ValueError
    return int(value)


def _name(value: str) -> str:
    if not value.strip() or value.startswith("+"):
        raise ValueError
    return value


def _passwd(line: str) -> dict:
    user, _, uid, gid, _, home, shell = line.split(_FIELD_SEPARATOR)
    return {"user": _name(user), "uid": _number(uid), "gid": _number(gid), "home": home, "shell": shell}


def parse_passwd(text: str) -> tuple[list[dict], int]:
    return _rows(text, _passwd)


def _group(line: str) -> tuple[str, dict]:
    name, _, gid, members = line.split(_FIELD_SEPARATOR)
    return _name(name), {"gid": _number(gid), "members": [m for m in members.split(",") if m]}


def parse_group(text: str) -> tuple[dict, int]:
    rows, skipped = _rows(text, _group)
    return dict(rows), skipped


def _login(line: str) -> tuple[str, dict]:
    fields = dict(token.split("=", 1) for token in shlex.split(line))
    flags = {"1": True, "0": False, "": None}
    maximum = fields["PWD-MAX"]
    return _name(fields["USER"]), {
        "empty": flags[fields["PWD-EMPTY"]],
        "locked": flags[fields["PWD-LOCK"]],
        "last_change": fields["PWD-CHANGE"] or None,
        "max_days": _number(maximum) if maximum else None,
    }


def parse_lslogins(text: str) -> tuple[dict, int]:
    rows, skipped = _rows(text, _login)
    return dict(rows), skipped


def build_accounts(passwd: list[dict], groups: dict, logins: dict | None) -> dict:
    accounts = []
    primary: dict[int, set[str]] = {}
    for row in passwd:
        primary.setdefault(row["gid"], set()).add(row["user"])
        status = logins.get(row["user"], {}) if logins is not None else {}
        shell = row["shell"]
        accounts.append({
            **row,
            "can_login": bool(shell) and posixpath.basename(shell) not in NON_LOGIN_SHELLS,
            "system": 1 <= row["uid"] <= 999,
            "password_empty": status.get("empty"),
            "password_locked": status.get("locked"),
            "password_last_change": status.get("last_change"),
            "password_max_days": status.get("max_days"),
        })

    privileged = {}
    for name in PRIVILEGED_GROUPS:
        if name in groups:
            group = groups[name]
            members = set(group["members"]).union(primary.get(group["gid"], ()))
            if members:
                privileged[name] = sorted(members)
    return {
        "accounts": accounts,
        "total_count": len(accounts),
        "uid0_accounts": [row["user"] for row in passwd if row["uid"] == 0],
        "privileged_groups": privileged,
        "password_status_available": logins is not None,
    }
