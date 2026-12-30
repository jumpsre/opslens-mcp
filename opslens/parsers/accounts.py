"""Parse local account files and lslogins export records."""

import posixpath
import re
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
        "denied": flags[fields.get("PWD-DENY", "0")],
        "last_change": fields["PWD-CHANGE"] or None,
        "max_days": _number(maximum) if maximum else None,
    }


def parse_lslogins(text: str) -> tuple[dict, int, bool]:
    rows, skipped = _rows(text, _login)
    discarded = False
    for _, status in rows:
        change = status["last_change"]
        if change:
            if re.match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", change) and change[:10] >= "1970-01-02":
                status["last_change"] = change[:10]
            else:
                status["last_change"] = None
                discarded = True
    return dict(rows), skipped, discarded


def parse_lslogins_version(text: str) -> tuple[int, int] | None:
    match = re.search(r"(?<![0-9])([0-9]+)\.([0-9]+)", text)
    if not match:
        return None
    try:
        return int(match[1]), int(match[2])
    except ValueError:
        return None


def parse_pwstatus(text: str) -> dict[str, str]:
    statuses = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] in {"P", "NP", "L"}:
            statuses[parts[0]] = parts[1]
    if not statuses:
        raise ParseError("No valid password status records")
    return statuses


def password_flags(status: dict, legacy: bool, override: str | None) -> tuple[bool | None, bool | None]:
    if override is not None:
        return override == "NP", override == "L"
    empty, locked, denied = status.get("empty"), status.get("locked"), status.get("denied")
    if not legacy and empty is True:
        # Since 2.38, both '*' and an empty password produce EMPTY=1, LOCK=0.
        return (False, True) if locked else (None, None)
    if locked or denied:
        return empty, True
    return empty, False if locked is False and denied is False else None


def build_accounts(passwd: list[dict], groups: dict, logins: dict | None, *,
                   legacy: bool = False, pwstatus: dict[str, str] | None = None) -> dict:
    source = "passwd" if pwstatus is not None else "lslogins" if logins is not None else None
    accounts = []
    primary: dict[int, set[str]] = {}
    for row in passwd:
        primary.setdefault(row["gid"], set()).add(row["user"])
        status = logins.get(row["user"], {}) if logins is not None else {}
        override = pwstatus.get(row["user"]) if pwstatus is not None else None
        empty, locked = password_flags(status, legacy, override)
        shell = row["shell"]
        accounts.append({
            **row,
            "can_login": bool(shell) and posixpath.basename(shell) not in NON_LOGIN_SHELLS,
            "system": 1 <= row["uid"] <= 999,
            "password_empty": empty,
            "password_locked": locked,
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
        "password_status_available": source is not None,
        "password_empty_source": source,
    }
