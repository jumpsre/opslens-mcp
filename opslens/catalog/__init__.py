"""Approved command templates. Transport adds wrappers and quotes each argument."""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any


_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")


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
        placeholders = set()
        for arg in self.argv:
            literal, count = _PLACEHOLDER.subn("", arg)
            if count > 1 or "{" in literal or "}" in literal:
                raise ValueError("Invalid command placeholders")
            placeholders.update(_PLACEHOLDER.findall(arg))
        if placeholders != self.params.keys():
            raise ValueError("Invalid command placeholders")
        object.__setattr__(self, "params", MappingProxyType(dict(self.params)))


def _matching(pattern: str) -> Callable[[Any], str]:
    def validate(value: Any) -> str:
        if type(value) is not str or not re.fullmatch(pattern, value):
            raise ValueError("Invalid command argument")
        return value

    return validate


def _positive_int(maximum: int) -> Callable[[Any], str]:
    def validate(value: Any) -> str:
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError("Invalid command argument")
        return str(value)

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
_PATH = _matching(r"^(?!.*(^|/)\.\.?(/|$))/[A-Za-z0-9_.@+,:=/-]{1,255}$")
_CRON_FILE = _matching(r"/etc/cron\.d/[A-Za-z0-9_.-]{1,100}")
_PRIORITY = _matching(r"err|warning|info|debug")
_MINUTES = _positive_int(10080)
_PID = _positive_int(4194304)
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
    Entry("host.timesync_files",
          ("stat", "-c", "%n", "/run/systemd/timesync", "/run/systemd/timesync/synchronized"), False),
    Entry("host.timesync_chrony", ("chronyc", "-n", "tracking"), False),
    Entry("host.addresses", ("ip", "-o", "addr", "show"), False),
    Entry("res.loadavg", ("cat", "/proc/loadavg"), False),
    Entry("res.stat", ("cat", "/proc/stat"), False),
    Entry("disk.blockdev", (
        "lsblk", "-P", "-b", "-o", "NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,RO,ROTA",
    ), False),
    Entry("disk.path_fs", ("df", "-PT", "-B1", "--", "{path}"), False, params={"path": _PATH}),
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
    Entry("file.realpath", ("realpath", "-e", "--", "{path}"), False, params={"path": _PATH}),
    Entry("file.stat", ("stat", "-c", "%F:%s:%a:%U:%G:%Y", "--", "{path}"), False, params={"path": _PATH}),
    Entry("file.head", ("head", "-c", "262144", "--", "{path}"), False, params={"path": _PATH}),
    Entry("file.tail", ("tail", "-c", "1048576", "--", "{path}"), False, params={"path": _PATH}),
    Entry(
        "dir.list",
        (
            "find", "{path}", "-mindepth", "1", "-maxdepth", "1", "-printf",
            r"%y\t%s\t%m\t%u\t%g\t%T@\t%f\t%l\n",
        ),
        False,
        params={"path": _PATH},
    ),
    Entry(
        "kern.sysctl",
        (
            "sysctl", "vm.swappiness", "vm.max_map_count", "vm.overcommit_memory", "vm.dirty_ratio",
            "vm.dirty_background_ratio", "vm.nr_hugepages", "fs.file-max", "fs.nr_open", "fs.aio-max-nr",
            "fs.inotify.max_user_watches", "fs.inotify.max_user_instances", "kernel.pid_max",
            "kernel.threads-max", "kernel.shmmax", "kernel.shmall", "kernel.sem", "kernel.core_pattern",
            "kernel.randomize_va_space", "net.core.somaxconn", "net.core.netdev_max_backlog",
            "net.core.rmem_max", "net.core.wmem_max", "net.ipv4.tcp_max_syn_backlog",
            "net.ipv4.ip_local_port_range", "net.ipv4.tcp_tw_reuse", "net.ipv4.tcp_fin_timeout",
            "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_syncookies", "net.ipv4.tcp_max_tw_buckets",
            "net.ipv4.ip_forward", "net.netfilter.nf_conntrack_max",
        ),
        False,
    ),
    Entry("kern.thp", ("cat", "/sys/kernel/mm/transparent_hugepage/enabled"), False),
    Entry("kern.file_nr", ("cat", "/proc/sys/fs/file-nr"), False),
    Entry("cron.system", ("head", "-c", "65536", "--", "/etc/crontab"), False),
    Entry(
        "cron.files",
        (
            "find", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
            "/etc/cron.monthly", "-mindepth", "1", "-maxdepth", "1", "-type", "f",
        ),
        False,
    ),
    Entry("cron.read", ("head", "-c", "65536", "--", "{cron_file}"), False, params={"cron_file": _CRON_FILE}),
    Entry("cron.users_sudo", ("find", "/var/spool/cron", "-type", "f"), True),
    Entry(
        "timer.units",
        ("systemctl", "list-units", "--type=timer", "--all", "--no-legend", "--no-pager", "--plain"),
        False,
    ),
    Entry("timer.list", ("systemctl", "list-timers", "--all", "--no-legend", "--no-pager"), False),
    Entry(
        "log.journal_unit",
        (
            "journalctl", "--no-pager", "-q", "-o", "short-iso", "-n", "5000", "-p", "{priority}",
            "--since=-{minutes}min", "-u", "{unit}",
        ),
        False,
        params={"priority": _PRIORITY, "minutes": _MINUTES, "unit": _UNIT},
    ),
    Entry(
        "log.journal_kernel",
        (
            "journalctl", "--no-pager", "-q", "-o", "short-iso", "-n", "5000", "-p", "{priority}",
            "--since=-{minutes}min", "-k",
        ),
        False,
        params={"priority": _PRIORITY, "minutes": _MINUTES},
    ),
    Entry(
        "proc.detail",
        ("ps", "-o", "pid=,ppid=,user:32=,pcpu=,pmem=,rss=,vsz=,etimes=,nlwp=,unit:64=,args=", "-p", "{pid}"),
        False,
        params={"pid": _PID},
    ),
    Entry("proc.detail_comm", ("ps", "-o", "pid=,comm=", "-p", "{pid}"), False, params={"pid": _PID}),
    Entry("proc.status", ("cat", "/proc/{pid}/status"), False, params={"pid": _PID}),
    Entry("proc.limits", ("cat", "/proc/{pid}/limits"), False, params={"pid": _PID}),
    Entry("proc.fds", ("ls", "/proc/{pid}/fd"), False, params={"pid": _PID}),
    Entry("net.conn_sudo", ("ss", "-H", "-tnp", "state", "established"), True),
    Entry("net.conn", ("ss", "-H", "-tnp", "state", "established"), False),
    Entry("net.links", ("ip", "-o", "link", "show"), False),
    Entry("net.routes4", ("ip", "route", "show"), False),
    Entry("net.routes6", ("ip", "-6", "route", "show"), False),
    Entry("net.resolv", ("cat", "/etc/resolv.conf"), False),
    Entry("net.hosts", ("cat", "/etc/hosts"), False),
    Entry("io.diskstats", ("cat", "/proc/diskstats"), False),
    Entry("ctr.docker_sudo", ("docker", "ps", "-a", "--no-trunc", "--format", "json"), True),
    Entry("ctr.docker", ("docker", "ps", "-a", "--no-trunc", "--format", "json"), False),
    Entry("acct.passwd", ("cat", "/etc/passwd"), False),
    Entry("acct.group", ("cat", "/etc/group"), False),
    Entry("acct.lslogins_sudo", ("lslogins", "-p", "-a", "--export", "--time-format=iso"), True),
    Entry("acct.lslogins_version", ("lslogins", "--version"), False),
    Entry("acct.pwstatus_sudo", ("passwd", "-S", "-a"), True),
    Entry("sudo.rules_sudo", ("cvtsudoers", "-f", "json", "/etc/sudoers"), True),
    Entry("ssh.effective_sudo", ("sshd", "-T"), True),
    Entry("ssh.config_file", ("cat", "/etc/ssh/sshd_config"), False),
    Entry(
        "fw.active",
        ("systemctl", "is-active", "firewalld", "ufw", "nftables", "iptables", "ip6tables"),
        False,
    ),
    Entry(
        "fw.enabled",
        ("systemctl", "is-enabled", "firewalld", "ufw", "nftables", "iptables", "ip6tables"),
        False,
    ),
    Entry(
        "priv.setid",
        (
            "find", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin",
            "/usr/libexec", "/opt", "-xdev", "-type", "f", "-perm", "/6000", "-printf",
            r"%m\t%u\t%g\t%s\t%T@\t%p\n",
        ),
        False,
        timeout_s=30,
    ),
    Entry(
        "priv.world_writable",
        (
            "find", "/etc", "/usr/local", "/opt", "-xdev", "-perm", "-0002", "-not", "-type", "l",
            "-not", "-perm", "-1000", "-printf", r"%y\t%m\t%u\t%g\t%p\n",
        ),
        False,
        timeout_s=30,
    ),
    Entry("upd.apt", ("apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"), False),
    Entry("upd.apt_cache", ("stat", "-c", "%Y", "--", "/var/lib/apt/lists"), False),
    Entry("upd.reboot", ("ls", "/var/run/reboot-required"), False),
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
    values = {key: validate(params[key]) for key, validate in entry.params.items()}
    return tuple(_PLACEHOLDER.sub(lambda match: values[match[1]], arg) for arg in entry.argv)
