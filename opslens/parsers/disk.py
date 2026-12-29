"""Join byte, inode and mount snapshots by mount point."""

import re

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


def parse_df(text: str) -> list[dict[str, str | int]]:
    return [
        {
            "mount": mount,
            "source": source,
            "fstype": fstype,
            "size_bytes": uint(size),
            "used_bytes": uint(used),
            "avail_bytes": uint(avail),
            "used_pct": _percent(percent),
        }
        for source, fstype, size, used, avail, percent, mount in _rows(text, 7)
    ]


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
