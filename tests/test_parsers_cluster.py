import re
import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.cluster import (
    HINTS, KNOWN_SOFTWARE, Snapshot, build_components, match_components, parse_host_addresses,
    parse_secondary_addresses, summarize,
)
from opslens.parsers.connections import parse_established
from opslens.parsers.network import parse_ss
from opslens.parsers.processes import attach_comm, parse_comm, parse_ps
from opslens.redact import redact_cmdline

FIXTURES = Path(__file__).parent / "fixtures/cluster"
SCHEMA = load(SCHEMAS / "tools/get_cluster_evidence.json")


class ClusterTests(unittest.TestCase):
    def test_contract_table_and_hints(self):
        section = (SCHEMAS.parent / "python-api.md").read_text().split("**集群取证")[1]
        table = section.split("|---|---|---|\n")[1].split("\n\n")[0]
        rows = []
        for rule in KNOWN_SOFTWARE:
            match = ""
            if rule.comms:
                match = "comm " + "、".join(f"`{name}`" for name in rule.comms)
            if len(rule.fragment_comms) == 2:
                self.assertFalse(rule.comms)
                exact, prefix = rule.fragment_comms
                self.assertTrue(prefix.endswith("*"))
                match = f"comm 为 `{exact}`，或 comm 以 `{prefix[:-1]}` 开头且"
            elif rule.fragment_comms:
                launcher, = rule.fragment_comms
                match += "，或 " if match else "comm "
                match += f"`{launcher}` 且"
            if rule.fragments:
                match += "命令行含 " + " 或 ".join(f"`{part}`" for part in rule.fragments)
            rows.append(f"| `{rule.name}` | {rule.category} | {match} |")
        self.assertEqual("\n".join(rows), table)
        hints = section.split("command line contains <片段>`：")[1].split("。")[0]
        self.assertEqual(tuple(re.findall("`([^`]+)`", hints)), HINTS)

    def test_every_match_rule(self):
        def names(comm, args):
            return match_components([{"pid": 1, "comm": comm, "cmdline": args}])

        for rule in KNOWN_SOFTWARE:
            with self.subTest(name=rule.name):
                for comm in rule.comms:
                    self.assertIn(rule.name, names(comm, ""))
                    self.assertNotIn(rule.name, names(comm + "-test", comm))
                for fragment in rule.fragments:
                    command = f"/example/{fragment}.jar --test"
                    self.assertNotIn(rule.name, names("grep", command))
                    if "java" not in rule.fragment_comms:
                        self.assertNotIn(rule.name, names("java", command))
                    for pattern in rule.fragment_comms:
                        launcher = pattern.replace("*", "3")
                        self.assertIn(rule.name, names(launcher, command))
                        self.assertNotIn(rule.name, names(launcher, "other"))
        self.assertEqual(names("java", "unrelated"), {})

    def test_java_references_in_unrelated_commands(self):
        java = {"kafka", "rocketmq", "zookeeper", "nacos", "elasticsearch"}
        references = (
            "kafka.Kafka NamesrvStartup BrokerStartup QuorumPeerMain nacos-server.jar "
            "com.alibaba.nacos org.elasticsearch --cluster-enabled --wsrep --server-id"
        )
        processes = [
            dict(pid=pid, comm=comm, cmdline=f"{comm} {references}")
            for pid, comm in enumerate(("bash", "grep", "python3", "vim", "java-helper"), 1)
        ]
        self.assertEqual(match_components(processes), {})
        self.assertEqual(set(match_components([dict(pid=9, comm="java", cmdline=references)])), java)
        processes.append(dict(pid=10, comm="java", cmdline="java org.example.QuorumPeerMain"))
        components = build_components(processes, [], [], cmdline_redactor=str, include_hints=True)
        self.assertEqual(components, [dict(name="zookeeper", category="coordination", pids=[10],
                                           units=[], listening_ports=[], peers=[], hints=[])])

    def test_patroni_requires_launcher_and_fragment(self):
        for comm in ("python", "python3", "python3.11", "patroni", "patronictl", "grep", "java", "bash"):
            with self.subTest(comm=comm):
                row = dict(pid=1, comm=comm, cmdline="/usr/bin/patroni /etc/example.yml")
                self.assertEqual("patroni" in match_components([row]),
                                 comm in {"python", "python3", "python3.11", "patroni"})
                self.assertEqual(match_components([dict(row, cmdline="unrelated")]), {})

    def test_snapshot_join(self):
        rows, skipped = parse_ps(
            "20 1 example 0 0 100 20 db.service mysqld --server-id=2 --password=S3cr3t-EXAMPLE\n"
            "10 1 example 0 0 100 20 session-2.scope mariadbd --server-id=1\n"
            "30 1 example 0 0 100 20 user@2.service mysqld\n"
            "40 1 example 0 0 100 20 db.service mysqld", True,
        )
        self.assertEqual(skipped, 0)
        rows = attach_comm(rows, parse_comm("20 mysqld\n10 mariadbd\n30 mysqld\n40 mysqld"))
        listeners = parse_ss(
            'tcp LISTEN 0 10 *:3306 *:* users:(("mysqld",pid=20,fd=1))\n'
            'tcp LISTEN 0 10 192.0.2.1:3306 *:* users:(("mysqld",pid=20,fd=2))\n'
            'tcp LISTEN 0 10 *:80 *:*'
        )
        sockets, skipped = parse_established(
            '0 0 192.0.2.1:3306 192.0.2.2:4444 users:(("mariadbd",pid=10,fd=1))\n'
            '0 0 192.0.2.1:3306 192.0.2.2:4445 users:(("mysqld",pid=20,fd=2))\n'
            '0 0 192.0.2.1:4444 192.0.2.2:3306 users:(("mysqld",pid=20,fd=3))\n'
            '0 0 127.0.0.1:3306 127.0.0.2:4444 users:(("mysqld",pid=20,fd=4))\n'
            '0 0 [::1]:4444 [::1]:3306 users:(("mysqld",pid=20,fd=5))\n'
            '0 0 192.0.2.1:3306 192.0.2.3:4444'
        )
        self.assertEqual(skipped, 0)
        result = build_components(rows, listeners, sockets, include_hints=True,
                                  cmdline_redactor=lambda s: redact_cmdline(s)[0])
        self.assertNotIn("S3cr3t-EXAMPLE", repr(result))
        self.assertEqual(result, [{
            "name": "mysql", "category": "database", "pids": [10, 20, 30, 40],
            "units": ["db.service"], "listening_ports": [3306],
            "hints": ["command line contains --server-id"],
            "peers": [
                dict(address="192.0.2.2", direction="inbound", port=3306, count=2, same_service=False),
                dict(address="192.0.2.2", direction="outbound", port=3306, count=1, same_service=True),
            ],
        }])
        self.assertEqual(validate(dict(components=result, peer_attribution="partial",
                                       secondary_addresses=[]), SCHEMA), [])

    def test_hints_only_after_redaction(self):
        rows = [dict(pid=1, comm="etcd", cmdline="etcd --join --password=S3cr3t-EXAMPLE")]
        for enabled in (True, False):
            def redact(text):
                self.assertTrue(enabled)
                return text.replace("--join", "[REDACTED]")

            component, = build_components(rows, [], [], cmdline_redactor=redact, include_hints=enabled)
            self.assertEqual(component["hints"], [])
            self.assertEqual(component["listening_ports"], [])

    def test_incomplete_sockets(self):
        rows = [dict(pid=1, comm="nginx")]
        for listeners, connections in (([{"pid": 1}], []), ([], [{"pid": 1}])):
            with self.assertRaises(ParseError):
                build_components(rows, listeners, connections, include_hints=False, cmdline_redactor=str)

    def test_limits_after_aggregation(self):
        rows = [dict(pid=i, comm="nginx", unit=f"{i}.service") for i in range(1, 202)]
        listeners = [dict(pid=201, port=i) for i in range(1, 102)]
        sockets = [dict(pid=201, local_port=5000, remote_port=i, remote_address="192.0.2.1")
                   for i in range(150, 205)]
        result = build_components(rows, listeners, sockets + sockets[-1:], include_hints=False,
                                  cmdline_redactor=str)
        component, = result
        for key, count in (("pids", 200), ("units", 20), ("listening_ports", 100), ("peers", 50)):
            self.assertEqual(len(component[key]), count)
        self.assertEqual(component["peers"][0], dict(address="192.0.2.1", port=204,
                                                      direction="outbound", count=2, same_service=False))
        self.assertEqual(validate(dict(components=result, peer_attribution="full",
                                       secondary_addresses=[]), SCHEMA), [])

    def test_addresses(self):
        for distro, expected in (("rocky8", ["192.0.2.14", "192.0.2.21"]),
                                 ("ubuntu2204", ["2001:db8::14", "192.0.2.15"])):
            text = (FIXTURES / f"{distro}-addresses.txt").read_text()
            addresses, skipped = parse_secondary_addresses(text + "broken\n2: eth0 inet 192.0.2.1/99")
            self.assertEqual(skipped, 2)
            self.assertEqual([row["address"] for row in addresses], expected)
            self.assertEqual(validate(dict(components=[], peer_attribution="none",
                                           secondary_addresses=addresses), SCHEMA), [])
        self.assertEqual(parse_secondary_addresses(""), ([], 0))
        self.assertEqual(parse_secondary_addresses("1: lo inet 127.0.0.1/8 scope host lo"), ([], 0))
        with self.assertRaises(ParseError):
            parse_secondary_addresses("2: eth0 inet")


class MiddlewareParserTests(unittest.TestCase):
    def redis(self, count=1, connected=False):
        rows = [{"pid": i, "ppid": 0, "comm": "redis-server", "unit": f"redis-{i}.service"}
                for i in range(1, count + 1)]
        listeners = [{"pid": r["pid"], "port": 6000 + r["pid"]} for r in rows]
        peers = [self.connection(40000 + i, "127.0.0.1", 6001 + i, i)
                 for i in range(1, count)] if connected else []
        return Snapshot(rows, listeners, peers, [], "full")

    @staticmethod
    def connection(local, address, remote, pid=None):
        return {"local_port": local, "remote_address": address, "remote_port": remote, "pid": pid}

    def summary(self, truncated=False, **snapshots):
        data, limited, _ = summarize(snapshots, dict.fromkeys(snapshots, "ok"))
        self.assertEqual(limited, truncated)
        self.assertEqual(validate(data, load(SCHEMAS / "tools/summarize_middleware.json")), [])
        return data

    def test_independent_and_connected(self):
        data = self.summary(db=self.redis(2))
        self.assertEqual(len(data["deployments"]), 2)
        self.assertEqual(data["software"][0]["deployment_count"], 2)
        for i, deployment in enumerate(data["deployments"], 1):
            self.assertEqual(deployment["flags"], ["single_node", "no_clients_observed"])
            self.assertEqual(deployment["nodes"][0]["units"], [f"redis-{i}.service"])
        data = self.summary(db=self.redis(6, True))
        group, = data["deployments"]
        self.assertEqual((group["node_count"], group["host_count"]), (6, 1))
        self.assertEqual(group["flags"], ["no_clients_observed", "co_located_instances"])

    def test_postgres_family(self):
        snapshot = self.redis()
        snapshot.processes.extend([
            {"pid": 7, "ppid": 9, "comm": "postgres", "unit": "session-1.scope"},
            {"pid": 9, "ppid": 1, "comm": "postmaster", "unit": "postgres.service"},
            {"pid": 5, "ppid": 7, "comm": "postgres", "unit": "user@1.service"},
        ])
        snapshot.listeners.append({"port": 5432, "pid": 9})
        data = self.summary(db=snapshot)
        self.assertEqual([s["name"] for s in data["software"]], ["postgres", "redis"])
        node, = data["deployments"][0]["nodes"]
        self.assertEqual(node, {"host_id": "db", "pids": [5, 7, 9], "units": ["postgres.service"],
                                "listening_ports": [5432]})

    def test_addresses_and_clients(self):
        a, b = self.redis(), self.redis()
        for i, snapshot in enumerate((a, b), 1):
            snapshot.addresses, _ = parse_host_addresses(
                f"2: eth0 inet 192.0.2.{i}/24 scope global\n3: docker0 inet 172.17.0.1/16 scope global\n"
            )
        a.peers = [self.connection(40000, "172.17.0.1", 6001, 1)]
        a.peers.extend(self.connection(6001, addr, 41000 + i) for i, addr in enumerate((
            "192.0.2.2", "192.0.2.2", "127.0.0.1", "192.0.2.1", "172.17.0.1", "203.0.113.1", "203.0.113.1"
        )))
        data = self.summary(b=b, a=a)
        self.assertEqual(len(data["deployments"]), 2)
        self.assertEqual(data["deployments"][0]["clients"], {
            "in_scope_hosts": ["b"], "other_address_count": 2, "local_connection_count": 2,
        })
        self.assertNotIn("172.17.", str(data))
        b.peers.append(self.connection(41111, "192.0.2.1", 6001, 1))
        a.peers.append(self.connection(6001, "192.0.2.2", 41111))
        group, = self.summary(b=b, a=a)["deployments"]
        self.assertEqual(group["host_count"], 2)
        self.assertEqual(group["clients"]["in_scope_hosts"], ["b"])

    def test_limits(self):
        data = self.summary(truncated=True, db=self.redis(201))
        self.assertEqual(len(data["deployments"]), 200)
        self.assertEqual(data["software"][0]["deployment_count"], 201)
        group, = self.summary(truncated=True, db=self.redis(51, True))["deployments"]
        self.assertEqual(group["node_count"], 51)
        self.assertEqual(len(group["nodes"]), 50)
