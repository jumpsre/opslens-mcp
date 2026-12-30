"""Combine process and socket snapshots into cluster evidence."""

from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from ipaddress import ip_address

from . import ParseError
from .host import parse_addresses


@dataclass(frozen=True)
class Software:
    name: str
    category: str
    comms: tuple[str, ...] = ()
    fragments: tuple[str, ...] = ()
    fragment_comms: tuple[str, ...] = ()

    def matches(self, comm: str, cmdline: str) -> bool:
        if comm in self.comms:
            return True
        if not self.fragment_comms or not any(fnmatchcase(comm, pattern) for pattern in self.fragment_comms):
            return False
        return any(fragment in cmdline for fragment in self.fragments)


KNOWN_SOFTWARE = (
    Software("keepalived", "virtual-ip", ("keepalived",)),
    Software("haproxy", "load-balancer", ("haproxy",)),
    Software("nginx", "load-balancer", ("nginx",)),
    Software("envoy", "load-balancer", ("envoy",)),
    Software("pacemaker", "cluster-manager", ("pacemakerd", "pacemaker-controld", "crmd")),
    Software("corosync", "cluster-manager", ("corosync",)),
    Software("patroni", "cluster-manager", fragments=("patroni",), fragment_comms=("patroni", "python*")),
    Software("mysql", "database", ("mysqld", "mariadbd")),
    Software("postgres", "database", ("postgres", "postmaster")),
    Software("mongodb", "database", ("mongod", "mongos")),
    Software("redis", "cache", ("redis-server",)),
    Software("redis-sentinel", "cache", ("redis-sentinel",), ("[sentinel]",), ("redis-server",)),
    Software("memcached", "cache", ("memcached",)),
    Software("kafka", "queue", fragments=("kafka.Kafka",), fragment_comms=("java",)),
    Software("rabbitmq", "queue", fragments=("rabbit",), fragment_comms=("beam.smp",)),
    Software("rocketmq", "queue", fragments=("NamesrvStartup", "BrokerStartup"), fragment_comms=("java",)),
    Software("zookeeper", "coordination", fragments=("QuorumPeerMain",), fragment_comms=("java",)),
    Software("etcd", "coordination", ("etcd",)),
    Software("consul", "coordination", ("consul",)),
    Software("nacos", "registry", fragments=("nacos-server", "com.alibaba.nacos"), fragment_comms=("java",)),
    Software("elasticsearch", "search", fragments=("org.elasticsearch",), fragment_comms=("java",)),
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


def _included_unit(unit: str | None) -> bool:
    return bool(unit and not fnmatchcase(unit, "session-*.scope") and not fnmatchcase(unit, "user@*.service"))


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
            if _included_unit(unit):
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


def _addresses(text: str, secondary_only: bool) -> tuple[list[dict], int]:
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
        if not secondary_only:
            address = ip_address(row["address"])
            if interface != "lo" and not address.is_loopback:
                result.append({**row, "address": str(address)})
            continue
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
    return (result[:64] if secondary_only else result), skipped


def parse_secondary_addresses(text: str) -> tuple[list[dict], int]:
    return _addresses(text, True)


def parse_host_addresses(text: str) -> tuple[list[dict], int]:
    return _addresses(text, False)


@dataclass
class Snapshot:
    processes: list[dict]
    listeners: list[dict]
    peers: list[dict]
    addresses: list[dict]
    attribution: str
    connections_complete: bool = True


def _components(edges: dict[int, set[int]]) -> list[list[int]]:
    """Iterative traversal also handles cycles in inconsistent process snapshots."""
    seen = set()
    groups = []
    for start in sorted(edges):
        if start in seen:
            continue
        pending = [start]
        group = []
        seen.add(start)
        while pending:
            current = pending.pop()
            group.append(current)
            for neighbor in edges[current]:
                if neighbor not in seen:
                    pending.append(neighbor)
                    seen.add(neighbor)
        groups.append(sorted(group))
    return groups


def instances(host_id: str, snapshot: Snapshot) -> dict[str, list[dict]]:
    by_pid = {row["pid"]: row for row in snapshot.processes}
    ports = defaultdict(set)
    for row in snapshot.listeners:
        if row["pid"] is not None:
            ports[row["pid"]].add(_port(row["port"]))
    result = {}
    for name, match in match_components(snapshot.processes).items():
        edges = {pid: set() for pid in match["pids"]}
        for pid in edges:
            parent = by_pid[pid].get("ppid")
            if parent in edges:
                edges[pid].add(parent)
                edges[parent].add(pid)
        nodes = []
        for pids in _components(edges):
            units = {by_pid[pid].get("unit") for pid in pids}
            nodes.append({
                "host_id": host_id, "pids": pids,
                "units": sorted(unit for unit in units if _included_unit(unit)),
                "listening_ports": sorted({port for pid in pids for port in ports.get(pid, ())}),
            })
        result[name] = nodes
    return result


def _address_table(snapshots: dict[str, Snapshot]) -> tuple[dict[str, str], bool]:
    owners = defaultdict(set)
    for host, snapshot in snapshots.items():
        for row in snapshot.addresses:
            owners[row["address"]].add(host)
    unique = {}
    conflict = False
    for address, hosts in owners.items():
        if len(hosts) == 1:
            unique[address] = next(iter(hosts))
        else:
            ip = ip_address(address)
            if not (ip.is_link_local or ip.is_loopback):
                conflict = True
    return unique, conflict


def _client_counts(groups: list[list[int]], nodes: list[dict], inbound: dict,
                   internal: set) -> tuple[list[set[str]], list[int], list[int]]:
    # A shared endpoint can belong to many deployments. A bit per deployment
    # lets us exclude internal peers and deduplicate addresses in one pass.
    membership = defaultdict(int)
    for index, group in enumerate(groups):
        for member in group:
            node = nodes[member]
            for port in node["listening_ports"]:
                membership[node["host_id"], port] |= 1 << index

    scoped = defaultdict(int)
    external = defaultdict(int)
    local = Counter()
    for endpoint, connections in inbound.items():
        mask = membership[endpoint]
        for remote, address in connections:
            if (endpoint, remote) in internal:
                continue
            if remote[0] is None:
                external[address] |= mask
                continue
            clients = mask & ~membership.get(remote, 0)
            if remote[0] == endpoint[0]:
                local[clients] += 1
            else:
                scoped[remote[0]] |= clients

    def totals(counts: Counter) -> list[int]:
        result = [0] * len(groups)
        for mask, count in counts.items():
            while mask:
                bit = mask & -mask
                result[bit.bit_length() - 1] += count
                mask ^= bit
        return result

    hosts = [{host for host, mask in scoped.items() if mask & (1 << i)} for i in range(len(groups))]
    return hosts, totals(Counter(external.values())), totals(local)


def _deployments(name: str, category: str, nodes: list[dict], snapshots: dict[str, Snapshot],
                 owners: dict[str, str]) -> list[dict]:
    nodes.sort(key=lambda n: (n["host_id"], n["pids"][0]))
    processes = {}
    listeners = defaultdict(set)
    edges = {}
    for index, node in enumerate(nodes):
        host = node["host_id"]
        edges[index] = set()
        for pid in node["pids"]:
            processes[host, pid] = index
        for port in node["listening_ports"]:
            listeners[host, port].add(index)

    inbound = defaultdict(list)
    internal = set()
    anchors = {}
    for host in {node["host_id"] for node in nodes}:
        for conn in snapshots[host].peers:
            local = host, conn["local_port"]
            source = processes.get((host, conn["pid"]))
            if source is None and local not in listeners:
                continue
            address = conn["remote_address"]
            peer = host if ip_address(address).is_loopback else owners.get(address)
            remote = peer, conn["remote_port"]
            if source is not None and remote in listeners:
                # Connect a shared port's listeners once, avoiding a dense graph.
                if remote not in anchors:
                    anchors[remote] = source
                    for target in listeners[remote]:
                        if source != target:
                            edges[source].add(target)
                            edges[target].add(source)
                anchor = anchors[remote]
                if source != anchor:
                    edges[source].add(anchor)
                    edges[anchor].add(source)
                # Exclude the reverse half even for ephemeral source ports.
                if source not in listeners[remote] or len(listeners[remote]) > 1:
                    internal.add((remote, local))
            if local in listeners:
                inbound[local].append((remote, address))

    deployments = []
    groups = _components(edges)
    scoped, external, local = _client_counts(groups, nodes, inbound, internal)
    for index, group in enumerate(groups):
        members = [nodes[i] for i in group]
        hosts = {n["host_id"] for n in members}
        known = all(n["listening_ports"] and snapshots[n["host_id"]].connections_complete
                    for n in members)
        clients, other_count, local_count = scoped[index], external[index], local[index]
        flags = []
        if len(group) == 1:
            flags.append("single_node")
        if known and not (clients or other_count or local_count):
            flags.append("no_clients_observed")
        if len(hosts) < len(group):
            flags.append("co_located_instances")
        deployments.append({
            "software": name, "category": category, "node_count": len(group), "host_count": len(hosts),
            "nodes": members, "flags": flags,
            "clients": {
                "in_scope_hosts": sorted(clients),
                "other_address_count": other_count if known else None,
                "local_connection_count": local_count if known else None,
            },
        })
    return deployments


_MAX_INSTANCES_PER_HOST_SOFTWARE = 256


def summarize(snapshots: dict[str, Snapshot], statuses: dict[str, str]) -> tuple[dict, bool, bool]:
    owners, conflict = _address_table(snapshots)
    truncated = False
    by_name = defaultdict(list)
    for host, snapshot in snapshots.items():
        for name, nodes in instances(host, snapshot).items():
            if len(nodes) > _MAX_INSTANCES_PER_HOST_SOFTWARE:
                truncated = True
            by_name[name].extend(nodes[:_MAX_INSTANCES_PER_HOST_SOFTWARE])
    categories = {rule.name: rule.category for rule in KNOWN_SOFTWARE}
    software, deployments = [], []
    for name, nodes in sorted(by_name.items()):
        category = categories[name]
        groups = _deployments(name, category, nodes, snapshots, owners)
        software.append({
            "name": name, "category": category, "deployment_count": len(groups),
            "instance_count": len(nodes), "host_count": len({n["host_id"] for n in nodes}),
        })
        for deployment in groups:
            if len(deployments) >= 200:
                truncated = True
                break
            if deployment["node_count"] > 50:
                deployment["nodes"] = deployment["nodes"][:50]
                truncated = True
            for node in deployment["nodes"]:
                for key, limit in (("pids", 200), ("units", 20), ("listening_ports", 100)):
                    if len(node[key]) > limit:
                        node[key] = node[key][:limit]
                        truncated = True
            deployments.append(deployment)
    hosts = [{"host_id": host, "status": status,
              "attribution": snapshots[host].attribution if host in snapshots else None}
             for host, status in statuses.items()]
    return {"hosts": hosts, "software": software, "deployments": deployments}, truncated, conflict
