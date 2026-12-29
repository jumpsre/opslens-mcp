"""Parse tab-separated GNU find output for privileged files."""

import re
from collections.abc import Callable
from operator import itemgetter

from . import ParseError
from .files import _metadata

COMMON_SETID = frozenset("""
    passwd chsh chfn chage gpasswd newgrp expiry su sudo sudoedit mount umount fusermount fusermount3
    ping ping6 pkexec crontab at wall write ssh-agent ssh-keysign unix_chkpwd unix_update pam_timestamp_check
    dbus-daemon-launch-helper polkit-agent-helper-1 userhelper usernetctl staprun locate plocate mlocate
    snap-confine Xorg.wrap chrome-sandbox newuidmap newgidmap mount.nfs mount.cifs utempter lockfile
    postdrop postqueue cockpit-session
""".split())


def _setid(fields: list[str]) -> dict:
    mode, owner, group, size, stamp, path = fields
    if not re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?", stamp):
        raise ParseError("Invalid file timestamp")
    entry = _metadata(size, mode, owner, group, stamp)
    bits = int(mode, 8)
    return {
        **entry, "path": path, "mode": mode.zfill(4),
        "setuid": bool(bits & 0o4000), "setgid": bool(bits & 0o2000),
        "common": owner == "root" and path.rsplit("/", 1)[-1] in COMMON_SETID,
    }


def _world_writable(fields: list[str]) -> dict:
    kind, mode, owner, group, path = fields
    if not re.fullmatch("[a-zA-Z]", kind) or not re.fullmatch("[0-7]{1,4}", mode):
        raise ParseError("Invalid file type or permissions")
    if not owner.strip() or not group.strip():
        raise ParseError("Missing file ownership")
    return {
        "path": path, "type": {"f": "file", "d": "directory"}.get(kind, "other"),
        "mode": mode.zfill(4), "owner": owner, "group": group,
    }


def _parse(text: str, columns: int, parse_row: Callable[[list[str]], dict]) -> tuple[list[dict], int]:
    entries = []
    skipped = 0
    # Only LF delimits find records. Other line separators can occur in paths.
    for line in text.removesuffix("\n").split("\n") if text else []:
        fields = line.split("\t")
        if len(fields) != columns or "\0" in line or not fields[-1].startswith("/"):
            skipped += 1
            continue
        try:
            entries.append(parse_row(fields))
        except ParseError:
            skipped += 1
    if skipped and not entries:
        raise ParseError("No valid file entries")
    entries.sort(key=itemgetter("path"))
    return entries, skipped


def parse_setid(text: str) -> tuple[list[dict], int]:
    return _parse(text, 6, _setid)


def parse_world_writable(text: str) -> tuple[list[dict], int]:
    return _parse(text, 5, _world_writable)
