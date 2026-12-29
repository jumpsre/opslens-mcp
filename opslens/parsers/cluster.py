"""Combine process and socket snapshots into cluster evidence."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from ipaddress import ip_address

from . import ParseError
from .host import parse_addresses


# A command line may quote class names or options from unrelated documentation.
FRAGMENT_LAUNCHERS = {
    "kafka": ("java",),
    "rocketmq": ("java",),
    "zookeeper": ("java",),
    "nacos": ("java",),
    "elasticsearch": ("java",),
    "patroni": ("python*", "patroni"),
}


@dataclass(frozen=True)
class Software:
    name: str
    category: str
    comms: tuple[str, ...] = ()
    fragments: tuple[str, ...] = ()
    fragment_comm: str | None = None

    def matches(self, comm: str, cmdline: str) -> bool:
        if comm in self.comms:
            return True
        if not self.fragments or (self.fragment_comm and comm != self.fragment_comm):
            return False
        launchers = FRAGMENT_LAUNCHERS.get(self.name)
        if launchers and not any(fnmatchcase(comm, pattern) for pattern in launchers):
            return False
        return any(fragment in cmdline for fragment in self.fragments)


KNOWN_SOFTWARE = (
    Software("keepalived", "virtual-ip", ("keepalived",)),
    Software("haproxy", "load-balancer", ("haproxy",)),
    Software("nginx", "load-balancer", ("nginx",)),
    Software("envoy", "load-balancer", ("envoy",)),
    Software("pacemaker", "cluster-manager", ("pacemakerd", "pacemaker-controld", "crmd")),
    Software("corosync", "cluster-manager", ("corosync",)),
    Software("patroni", "cluster-manager", fragments=("patroni",)),
    Software("mysql", "database", ("mysqld", "mariadbd")),
    Software("postgres", "database", ("postgres", "postmaster")),
    Software("mongodb", "database", ("mongod", "mongos")),
    Software("redis", "cache", ("redis-server",)),
    Software("redis-sentinel", "cache", ("redis-sentinel",), ("[sentinel]",), "redis-server"),
    Software("memcached", "cache", ("memcached",)),
    Software("kafka", "queue", fragments=("kafka.Kafka",)),
    Software("rabbitmq", "queue", fragments=("rabbit",), fragment_comm="beam.smp"),
    Software("rocketmq", "queue", fragments=("NamesrvStartup", "BrokerStartup")),
    Software("zookeeper", "coordination", fragments=("QuorumPeerMain",)),
    Software("etcd", "coordination", ("etcd",)),
    Software("consul", "coordination", ("consul",)),
    Software("nacos", "registry", fragments=("nacos-server", "com.alibaba.nacos")),
    Software("elasticsearch", "search", fragments=("org.elasticsearch",)),
    Software("kubernetes", "orchestration", (
        "kubelet", "kube-apiserver", "kube-controller", "kube-scheduler", "kube-proxy",
    )),
    Software("minio", "storage", ("minio",)),
    Software("ceph", "storage", ("ceph-mon", "ceph-osd", "ceph-mgr")),
)
HINTS = (
    "--cluster-enabled", "--replicaof", "--slaveof", "--sentinel", "--initial-cluster", "--join",
    "--wsrep", "--replSet", "--server-id", "-Dzookeeper", "--cluster-init", "--retry-join",
)
_VIRTUAL = ("docker", "veth", "br-", "cni", "flannel", "cali", "tun", "tap", "virbr")


def match_components(processes: list[dict]) -> dict[str, dict]:
    components = {}
    for rule in KNOWN_SOFTWARE:
        pids, units = set(), set()
        for row in processes:
            pid = row.get("pid")
            if type(pid) is not int or pid < 1:
                continue
            if not rule.matches(row.get("comm") or "", row.get("cmdline") or ""):
                continue
            pids.add(pid)
            unit = row.get("unit")
            if unit and not fnmatchcase(unit, "session-*.scope") and not fnmatchcase(unit, "user@*.service"):
                units.add(unit)
        if pids:
            components[rule.name] = {
                "category": rule.category, "pids": sorted(pids), "units": sorted(units),
            }
    return components


def _port(value: object) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ParseError("Invalid socket port")
    return value


def _peers(connections: list[dict], pids: set[int], ports: set[int]) -> list[dict]:
    counts = Counter()
    for row in connections:
        if row.get("pid") not in pids:
            continue
        address = row.get("remote_address")
        try:
            remote = ip_address(address)
        except ValueError:
            raise ParseError("Invalid peer address") from None
        if remote.is_loopback:
            continue
        local_port = _port(row.get("local_port"))
        if local_port in ports:
            counts[address, local_port, "inbound"] += 1
        else:
            counts[address, _port(row.get("remote_port")), "outbound"] += 1
    return [
        {"address": address, "port": port, "direction": direction, "count": count,
         "same_service": direction == "outbound" and port in ports}
        for (address, port, direction), count in counts.most_common(50)
    ]


def build_components(
    processes: list[dict], listeners: list[dict], connections: list[dict], *,
    cmdline_redactor: Callable[[str], str], include_hints: bool,
) -> list[dict]:
    components = []
    commands = {row.get("pid"): row.get("cmdline") or "" for row in processes}
    for name, group in match_components(processes).items():
        # Attribute sockets before applying the schema's display limits.
        pids = set(group["pids"])
        ports = {_port(row.get("port")) for row in listeners if row.get("pid") in pids}
        found = set()
        if include_hints:
            for pid in group["pids"]:
                safe = cmdline_redactor(commands[pid])
                found.update(fragment for fragment in HINTS if fragment in safe)
        components.append({
            "name": name, "category": group["category"], "pids": group["pids"][:200],
            "units": group["units"][:20], "listening_ports": sorted(ports)[:100],
            "peers": _peers(connections, pids, ports),
            "hints": [f"command line contains {fragment}" for fragment in HINTS if fragment in found],
        })
    return components


def parse_secondary_addresses(text: str) -> tuple[list[dict], int]:
    result = []
    seen = set()
    valid = skipped = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            row = parse_addresses(line, include_loopback=True)[0]
        except ParseError:
            skipped += 1
            continue
        valid += 1
        interface = row["interface"]
        if interface == "lo" or interface.startswith(_VIRTUAL):
            continue
        fields = line.replace("\\", " ").split()[4:]
        global_scope = any(a == "scope" and b == "global" for a, b in zip(fields, fields[1:]))
        key = interface, row["family"]
        if "secondary" in fields or (global_scope and key in seen):
            result.append(row)
        if global_scope:
            seen.add(key)
    if skipped and not valid:
        raise ParseError("No valid address rows")
    return result[:64], skipped
