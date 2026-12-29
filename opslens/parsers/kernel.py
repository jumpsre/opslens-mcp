"""Parse the kernel settings requested by the catalog."""

import re

from . import ParseError
from .host import lines, uint

SYSCTL_KEYS = (
    "vm.swappiness", "vm.max_map_count", "vm.overcommit_memory", "vm.dirty_ratio",
    "vm.dirty_background_ratio", "vm.nr_hugepages", "fs.file-max", "fs.nr_open",
    "fs.aio-max-nr", "fs.inotify.max_user_watches", "fs.inotify.max_user_instances",
    "kernel.pid_max", "kernel.threads-max", "kernel.shmmax", "kernel.shmall", "kernel.sem",
    "kernel.core_pattern", "kernel.randomize_va_space", "net.core.somaxconn",
    "net.core.netdev_max_backlog", "net.core.rmem_max", "net.core.wmem_max",
    "net.ipv4.tcp_max_syn_backlog", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_tw_reuse",
    "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_syncookies",
    "net.ipv4.tcp_max_tw_buckets", "net.ipv4.ip_forward", "net.netfilter.nf_conntrack_max",
)


def parse_sysctl(text: str) -> dict[str, str | None]:
    params: dict[str, str | None] = dict.fromkeys(SYSCTL_KEYS)
    for row in text.splitlines():
        key, sep, value = row.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or key not in params or not value or "\0" in value:
            continue
        if key in ("kernel.sem", "net.ipv4.ip_local_port_range"):
            value = " ".join(value.split())
        params[key] = value
    if text.strip() and not any(params.values()):
        raise ParseError("Invalid sysctl output")
    return params


def parse_thp(text: str) -> str:
    selected = re.findall(r"(?<!\S)\[(always|madvise|never)\](?!\S)", text)
    if len(selected) != 1 or text.count("[") != 1 or text.count("]") != 1:
        raise ParseError("Invalid hugepage mode")
    return selected[0]


def parse_file_nr(text: str) -> dict[str, int]:
    parts = text.split()
    if len(parts) != 3 or len(lines(text)) != 1:
        raise ParseError("Invalid file counters")
    allocated, _, maximum = map(uint, parts)
    return {"allocated": allocated, "max": maximum}
