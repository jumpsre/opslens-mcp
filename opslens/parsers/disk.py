"""Join byte, inode and mount snapshots by mount point."""

import re
from dataclasses import dataclass
from typing import Any

from .host import ParseError, lines, uint

_PSEUDO = frozenset("""
    tmpfs devtmpfs proc sysfs overlay squashfs efivarfs autofs devpts debugfs tracefs
    securityfs configfs pstore mqueue hugetlbfs ramfs rootfs rpc_pipefs fusectl
    binfmt_misc selinuxfs bpf nsfs usbfs fuse.lxcfs
""".split())

Inodes = dict[str, dict[str, int | None]]


def _rows(text: str, columns: int) -> list[list[str]]:
    header, *rows = lines(text)
    if not rows or header.split()[0] != "Filesystem":
        raise ParseError("Invalid df table")
    result = []
    for row in rows:
        parts = row.split(maxsplit=columns - 1)
        if len(parts) != columns or not parts[-1].startswith("/"):
            raise ParseError("Invalid df row")
        result.append(parts)
    return result


def _percent(token: str) -> int:
    if not token.endswith("%") or (value := uint(token[:-1])) > 100:
        raise ParseError("Invalid usage percentage")
    return value


def _filesystem(parts: list[str], *, allow_dash: bool = False) -> dict[str, str | int]:
    source, fstype, size, used, avail, percent, mount = parts
    return {
        "mount": mount,
        "source": source,
        "fstype": fstype,
        "size_bytes": uint(size),
        "used_bytes": uint(used),
        "avail_bytes": uint(avail),
        "used_pct": 0 if allow_dash and percent == "-" else _percent(percent),
    }


def parse_df(text: str) -> list[dict[str, str | int]]:
    return [_filesystem(parts) for parts in _rows(text, 7)]


def parse_path_fs(text: str, path: str) -> dict[str, Any]:
    parts = lines(text)[-1].split(maxsplit=6)
    if len(parts) != 7 or not parts[-1].startswith("/"):
        raise ParseError("Invalid df row")
    row = _filesystem(parts, allow_dash=True)
    return {"path": path, **row, "on_root_filesystem": row["mount"] == "/"}


def parse_df_inodes(text: str) -> Inodes:
    result = {}
    for _, total, used, free, percent, mount in _rows(text, 6):
        count = None if total == "-" else uint(total) or None
        for token in (used, free):
            if count or token != "-":
                uint(token)
        usage = _percent(percent) if count or percent != "-" else None
        result[mount] = {"inodes_total": count, "inodes_used_pct": usage if count else None}
    return result


def parse_mounts(text: str) -> dict[str, bool]:
    mounts = {}
    for row in lines(text):
        parts = row.split()
        if len(parts) != 6 or not parts[1].startswith("/"):
            raise ParseError("Invalid mount row")
        options = parts[3].split(",")
        if ("ro" in options) == ("rw" in options):
            raise ParseError("Invalid mount mode")
        uint(parts[4])
        uint(parts[5])
        mount = re.sub(r"\\(040|011|012|134)", lambda match: chr(int(match[1], 8)), parts[1])
        mounts[mount] = "ro" in options
    return mounts


def merge_filesystems(
    df: list[dict[str, str | int]], inodes: Inodes, mounts: dict[str, bool]
) -> list[dict[str, str | int | bool | None]]:
    result = []
    for row in df:
        fstype, mount = row.get("fstype"), row.get("mount")
        if not isinstance(fstype, str) or not isinstance(mount, str):
            raise ParseError("Invalid filesystem")
        if fstype in _PSEUDO or fstype.startswith("cgroup"):
            continue
        inode = inodes.get(mount, {})
        result.append({
            **row,
            "inodes_total": inode.get("inodes_total"),
            "inodes_used_pct": inode.get("inodes_used_pct"),
            "read_only": mounts.get(mount),
        })
    return result


_KNAME = re.compile(r"[A-Za-z0-9_.:+-]{1,64}")
_PAIR = re.compile(r'([A-Z]+)="([^"\0]*)"(?:\s+|$)')
_COLUMNS = frozenset("NAME KNAME PKNAME TYPE SIZE FSTYPE MOUNTPOINT RO ROTA".split())
_FLAGS = {"0": False, "1": True}


@dataclass
class BlockDevices:
    data: dict[str, Any]
    skipped: bool
    truncated: bool


def _block_row(row: str) -> dict[str, Any]:
    fields = {}
    pos = 0
    while pos < len(row):
        match = _PAIR.match(row, pos)
        if not match or match[1] in fields:
            raise ParseError("Invalid lsblk pair")
        fields[match[1]] = match[2]
        pos = match.end()
    if fields.keys() != _COLUMNS:
        raise ParseError("Unexpected lsblk columns")
    key, parent = fields["KNAME"], fields["PKNAME"]
    if not _KNAME.fullmatch(key) or (parent and not _KNAME.fullmatch(parent)):
        raise ParseError("Invalid kernel device name")
    if not fields["NAME"] or not fields["TYPE"]:
        raise ParseError("Missing device name or type")
    return {
        "name": fields["NAME"],
        "kname": key,
        "parents": [parent] if parent else [],
        "type": fields["TYPE"].lower(),
        "size_bytes": uint(fields["SIZE"]),
        "fstype": fields["FSTYPE"] or None,
        "mountpoint": fields["MOUNTPOINT"] or None,
        "read_only": _FLAGS.get(fields["RO"]),
        "rotational": _FLAGS.get(fields["ROTA"]),
    }


def _state(device: dict[str, Any], parents: set[str]) -> str:
    if device["mountpoint"] == "[SWAP]":
        return "swap"
    if device["mountpoint"]:
        return "mounted"
    if device["kname"] in parents:
        return "has_children"
    return "formatted_unmounted" if device["fstype"] else "unformatted"


def parse_lsblk(text: str) -> BlockDevices:
    devices: dict[str, dict[str, Any]] = {}
    parents: set[str] = set()
    skipped = truncated = False
    for row in text.splitlines():
        if not row.strip():
            continue
        try:
            device = _block_row(row.strip())
        except ParseError:
            skipped = True
            continue
        key = device["kname"]
        merged = devices.setdefault(key, device)
        for parent in device["parents"]:
            if parent != key:
                parents.add(parent)
            if parent not in merged["parents"]:
                if len(merged["parents"]) == 64:
                    truncated = True
                else:
                    merged["parents"].append(parent)
    if not devices:
        raise ParseError("No valid block devices")

    # Children beyond the display limit still disqualify their parents.
    visible = list(devices.values())[:500]
    candidates = []
    for device in visible:
        state = device["state"] = _state(device, parents)
        if state == "swap":
            device["mountpoint"] = None
        if (state in ("formatted_unmounted", "unformatted") and device["type"] not in ("loop", "rom")
                and device["size_bytes"] >= 1 << 30 and not device["read_only"]):
            candidates.append(device["kname"])
    data = {"total_count": len(devices), "devices": visible, "unused_candidates": candidates}
    return BlockDevices(data, skipped, truncated or len(devices) > 500)
