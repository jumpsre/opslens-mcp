"""Approved command templates. Transport adds wrappers and quotes each argument."""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True)
class Entry:
    id: str
    argv: tuple[str, ...]
    sudo: bool
    timeout_s: int = 10
    max_bytes: int = 1048576
    params: Mapping[str, Callable[[Any], str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if any(re.search(r"[|><;&`$\r\n]", arg) for arg in self.argv):
            raise ValueError("Unsafe command template")
        placeholders = {arg for arg in self.argv if "{" in arg or "}" in arg}
        if placeholders != {"{" + key + "}" for key in self.params}:
            raise ValueError("Invalid command placeholders")
        object.__setattr__(self, "params", MappingProxyType(dict(self.params)))


def _matching(pattern: str) -> Callable[[Any], str]:
    def validate(value: Any) -> str:
        if type(value) is not str or not re.fullmatch(pattern, value):
            raise ValueError("Invalid command argument")
        return value

    return validate


def _pids(value: Any) -> str:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise ValueError("Expected PID sequence")
    if not 1 <= len(value) <= 500:
        raise ValueError("Invalid PID count")
    parts = []
    for pid in value:
        if type(pid) is not int or pid <= 0:
            raise ValueError("Invalid PID")
        parts.append(str(pid))
    return ",".join(parts)


_UNIT = _matching(r"[A-Za-z0-9][A-Za-z0-9_@.:-]{0,119}\.service")
_HOME = _matching(r"/[A-Za-z0-9_./-]{1,200}")
_USER = _matching(r"[a-z_][a-z0-9_-]{0,31}")

_ENTRIES = (
    Entry("host.os_release", ("cat", "/etc/os-release"), False),
    Entry("host.uname", ("uname", "-srm"), False),
    Entry("host.hostname", ("hostname",), False),
    Entry("host.uptime", ("cat", "/proc/uptime"), False),
    Entry("host.nproc", ("nproc",), False),
    Entry("host.meminfo", ("cat", "/proc/meminfo"), False),
    Entry("host.virt", ("systemd-detect-virt",), False),
    Entry("host.timesync", ("timedatectl", "show", "-p", "NTPSynchronized", "--value"), False),
    Entry("host.addresses", ("ip", "-o", "addr", "show"), False),
    Entry("res.loadavg", ("cat", "/proc/loadavg"), False),
    Entry("res.stat", ("cat", "/proc/stat"), False),
    Entry("disk.df", ("df", "-PT", "-B1"), False),
    Entry("disk.inodes", ("df", "-Pi"), False),
    Entry("disk.mounts", ("cat", "/proc/mounts"), False),
    Entry(
        "proc.list",
        ("ps", "-eo", "pid=,ppid=,user:32=,pcpu=,pmem=,rss=,etimes=,unit:64=,args="),
        False,
    ),
    Entry(
        "proc.list_nounit",
        ("ps", "-eo", "pid=,ppid=,user:32=,pcpu=,pmem=,rss=,etimes=,args="),
        False,
    ),
    Entry("proc.comm", ("ps", "-eo", "pid=,comm="), False),
    Entry(
        "svc.units",
        ("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"),
        False,
    ),
    Entry(
        "svc.unit_files",
        ("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"),
        False,
    ),
    Entry(
        "svc.show",
        (
            "systemctl", "show", "--no-pager", "-p",
            "Id,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,MainPID,"
            "ExecStart,User,Group,WorkingDirectory,Restart,NRestarts,ActiveEnterTimestamp,"
            "LimitNOFILE,MemoryCurrent,TasksCurrent,Environment,EnvironmentFiles,Requires,After",
            "--", "{unit}",
        ),
        False,
        params={"unit": _UNIT},
    ),
    Entry("net.listen_sudo", ("ss", "-H", "-lntup"), True),
    Entry("net.listen", ("ss", "-H", "-lntup"), False),
    Entry(
        "net.pids",
        ("ps", "-o", "pid=,user:32=,unit:64=,comm=", "-p", "{pids}"),
        False,
        params={"pids": _pids},
    ),
    Entry("check.groups", ("id", "-Gn"), False),
    Entry("check.sudo_list", ("sudo", "-n", "-l"), False),
    Entry("check.home", ("stat", "-c", "%a:%U:%G", "--", "{home}"), False, params={"home": _HOME}),
    Entry("check.passwd", ("getent", "passwd", "{user}"), False, params={"user": _USER}),
)

ENTRIES: Mapping[str, Entry] = MappingProxyType({entry.id: entry for entry in _ENTRIES})
if len(ENTRIES) != len(_ENTRIES):
    raise ValueError("Duplicate command ID")


def render(entry_id: str, **params: Any) -> tuple[str, ...]:
    entry = ENTRIES.get(entry_id)
    if entry is None or params.keys() != entry.params.keys():
        raise ValueError("Unknown command or incorrect parameters")
    values = {"{" + key + "}": validate(params[key]) for key, validate in entry.params.items()}
    return tuple(values.get(arg, arg) for arg in entry.argv)
