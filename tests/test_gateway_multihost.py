import asyncio
import json
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from contracts.validate import check_result
from opslens import catalog, policy
from opslens.parsers import cluster
from opslens.config import Config, HostConfig, Principal
from opslens.executor import ExecResult
from opslens.gateway import Gateway, TOOLS

TOOL = "summarize_middleware"
EXAMPLES = Path(__file__).resolve().parents[1] / "contracts/examples"


class MiddlewareTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        loop = asyncio.get_running_loop()

        def tick():
            loop.call_later(0.01, tick)

        tick()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        hosts = {
            name: HostConfig(name, f"192.0.2.{i}", 22, "reader", "/key", "/known", True,
                             "standard", ("cluster", "inventory"), {}, (), ())
            for i, name in enumerate(("app-01", "app-02", "app-03", "db", "extra", "outside"), 1)
        }
        hosts["blocked"] = replace(hosts["db"], host_id="blocked", tool_groups=())
        hosts["meta"] = replace(hosts["db"], host_id="meta", sensitivity="metadata_only")
        bot = Principal("bot", "ab" * 32, hosts=tuple(h for h in hosts if h != "outside"),
                        tool_groups=("cluster",), min_sensitivity="restricted")
        principals = {"bot": bot, "limited": replace(bot, name="limited", calls_per_minute=3),
                      "meta": replace(bot, name="meta", min_sensitivity="metadata_only"),
                      "inventory": replace(bot, name="inventory", tool_groups=("inventory",))}
        config = Config(directory.name, 30, 180, 100, 6, 5, hosts, "digest", principals=principals)
        self.calls = []
        self.failures = {}
        self.overrides = {}
        self.gateway = Gateway(config, self.transport, clock=lambda: 0)
        self.addCleanup(self.gateway.close)

    async def transport(self, host, argv, *, sudo, **kwargs):
        self.calls.append((host, argv, sudo))
        failure = self.failures.get(host.host_id)
        if isinstance(failure, Exception):
            raise failure
        if failure:
            return failure
        if (host.host_id, argv) in self.overrides:
            return self.overrides[host.host_id, argv]
        peer = "192.0.2.2" if host.host_id == "app-01" else "192.0.2.1"
        owner = ' users:(("redis",pid=42,fd=4))' if sudo else ""
        output = {
            catalog.render("proc.list"): "42 1 redis 0 0 1 1 redis.service redis-server --example\n",
            catalog.render("proc.comm"): "42 redis-server\n",
            catalog.render("net.listen"): f"tcp LISTEN 0 1 *:6379 *:*{owner}\n",
            catalog.render("net.conn"): f"0 0 {host.address}:41000 {peer}:6379{owner}\n"
                                        f"0 0 {host.address}:6379 203.0.113.99:50001\n",
            catalog.render("host.addresses"): f"2: eth0 inet {host.address}/24 scope global\n",
        }[argv]
        return ExecResult(0, output.encode(), b"", False, False, None)

    async def call(self, ids, principal="bot"):
        result = await self.gateway.call("user", TOOL, {"host_ids": ids}, principal=principal)
        self.assertEqual(check_result(result), [])
        return result

    def audit_end(self, request_id):
        event, = [row for row in self.gateway.audit.list_events()
                  if row["request_id"] == request_id and row["phase"] == "END"]
        return event

    async def test_denials(self):
        for target in ("missing", "outside", "blocked", "meta"):
            for index in range(3):
                ids = ["app-01", "app-02"]
                ids.insert(index, target)
                with self.subTest(ids=ids), patch.object(policy, "authorize", wraps=policy.authorize) as auth:
                    result = await self.call(ids)
                    request_id = result.pop("request_id")
                    self.assertEqual(result, {"error": {"code": "DENIED", "message": "Access denied."}})
                    self.assertEqual([call.args[1] for call in auth.call_args_list], ids)
                    event = self.audit_end(request_id)
                    self.assertEqual(event["status"], "DENIED")
                    self.assertIsNone(event["host_id"])
                    self.assertEqual(json.loads(event["arguments"]), {"host_ids": ids})
        for caller in ("unknown", "meta", "inventory"):
            self.assertEqual((await self.call(["db"], caller))["error"]["code"], "DENIED")
        self.assertEqual(self.calls, [])

    async def test_atomic_limit(self):
        ids = ["app-01", "app-02", "app-03", "db"]
        self.assertEqual((await self.call(ids, "limited"))["error"]["code"], "RATE_LIMITED")
        self.assertEqual(self.calls, [])
        self.assertIn("data", await self.call(ids[:3], "limited"))
        self.assertEqual((await self.call(["missing"], "limited"))["error"]["code"], "RATE_LIMITED")

    async def test_schema_and_audit(self):
        self.assertEqual(len(TOOLS), 29)
        ids = ["app-02", "app-01"]
        result = await self.call(ids)
        self.assertNotIn("host_id", result)
        self.assertFalse(result["partial"])
        self.assertNotIn("192.0.2.", str(result))
        self.assertNotIn("--example", str(result))
        deployment, = result["data"]["deployments"]
        self.assertEqual(deployment["node_count"], 2)
        self.assertEqual([n["host_id"] for n in deployment["nodes"]], sorted(ids))
        self.assertTrue(all(h.sensitivity == "restricted" and h.tool_groups == ("cluster",)
                            for h, _, _ in self.calls))
        start, end = sorted(self.gateway.audit.list_events(), key=lambda row: row["seq"])
        self.assertIsNone(start["host_id"])
        self.assertIsNone(end["host_id"])
        self.assertEqual(json.loads(start["arguments"]), {"host_ids": ids})
        self.assertEqual(sorted(c["host_id"] for c in json.loads(end["commands"])), sorted(ids * 5))
        evidence, = self.gateway.audit.list_evidence()
        self.assertIsNone(evidence["host_id"])
        self.assertEqual(deployment["clients"]["other_address_count"], 1)
        self.assertNotIn("203.0.113.99", str((result, start, end, evidence)))
        single = await self.gateway.call("user", "get_cluster_evidence", {"host_id": ids[0]})
        commands = json.loads(self.audit_end(single["request_id"])["commands"])
        self.assertTrue(commands and all("host_id" not in c for c in commands))

    async def test_examples(self):
        cases = json.loads((EXAMPLES / f"{TOOL}.args.json").read_text())
        for args in cases["invalid"]:
            result = await self.gateway.call("user", TOOL, args)
            self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
        self.assertEqual(self.calls, [])
        for args in cases["valid"]:
            self.assertIn("data", await self.call(args["host_ids"]))

    async def test_failures(self):
        stderr = b"example-user@example-host /example/identity-file"
        self.failures = {"app-02": ExecResult(None, b"", stderr, False, False, "connect"),
                         "db": RuntimeError("EXAMPLE"), "extra": TimeoutError(),
                         "app-03": ExecResult(127, b"", b"", False, False, None)}
        result = await self.call(["app-01", *self.failures])
        self.assertTrue(result["partial"])
        stored = str((result, self.gateway.audit.list_events(), self.gateway.audit.list_evidence()))
        for marker in ("EXAMPLE", "example-user", "example-host", "/example/identity-file"):
            self.assertNotIn(marker, stored)
        self.assertEqual([h["status"] for h in result["data"]["hosts"]],
                         ["ok", "unavailable", "failed", "timeout", "failed"])
        self.assertEqual(result["gaps"][0]["field"], "hosts")
        self.assertIn("4 of 5", result["gaps"][0]["detail"])
        self.failures["app-01"] = self.failures["app-02"]
        for ids in (["app-01", "app-02"], list(self.failures)):
            self.assertEqual((await self.call(ids))["error"]["code"], "UNAVAILABLE")
        self.assertEqual((await self.call(["extra"]))["error"]["code"], "TIMEOUT")

    async def test_sudo_cache_and_missing_attribution(self):
        attempts = []

        async def deny(host, argv, *, sudo, **kwargs):
            if sudo:
                attempts.append(host.host_id)
                if host.host_id == "db":
                    return ExecResult(1, b"", b"not allowed", False, False, None)
            return await self.transport(host, argv, sudo=sudo)

        self.gateway.transport = deny
        for _ in range(2):
            result = await self.call(["db", "extra"])
            self.assertEqual([h["attribution"] for h in result["data"]["hosts"]], ["none", "full"])
            self.assertTrue(result["partial"])
            self.assertIn(("PERMISSION_DENIED", "deployments"),
                          [(g["code"], g["field"]) for g in result["gaps"]])
            first = result["data"]["deployments"][0]
            self.assertIsNone(first["clients"]["other_address_count"])
            self.assertIsNone(first["clients"]["local_connection_count"])
            self.assertEqual(first["flags"], ["single_node"])
        self.assertEqual(attempts.count("db"), 2)
        self.assertEqual(attempts.count("extra"), 4)

    async def test_parallelism(self):
        for limit in (2, 6):
            active = set()
            peak = 0
            ready = asyncio.Event()
            release = asyncio.Event()

            async def observe(host, argv, **kwargs):
                nonlocal peak
                active.add(host.host_id)
                peak = max(peak, len(active))
                if len(active) == min(limit, 4):
                    ready.set()
                await release.wait()
                try:
                    return await self.transport(host, argv, **kwargs)
                finally:
                    active.remove(host.host_id)

            config = replace(self.gateway.config, global_concurrency=limit)
            gateway = Gateway(config, observe, database=":memory:")
            self.addCleanup(gateway.close)
            ids = list(config.hosts)[:5]
            async with asyncio.timeout(5):
                task = asyncio.create_task(gateway.call("user", TOOL, {"host_ids": ids}))
                await ready.wait()
                release.set()
                result = await task
            self.assertFalse(result["partial"])
            self.assertEqual(peak, min(limit, 4))

    async def test_deadline_and_cancel(self):
        entered = asyncio.Event()

        async def block(host, argv, **kwargs):
            if host.host_id == "db":
                entered.set()
                await asyncio.Event().wait()
            return await self.transport(host, argv, **kwargs)

        self.gateway.transport = block
        with patch("opslens.tools.cluster.MIDDLEWARE_TIMEOUT_S", 0.05):
            result = await self.call(["app-01", "db"])
        self.assertEqual([h["status"] for h in result["data"]["hosts"]], ["ok", "timeout"])
        entered.clear()
        task = asyncio.create_task(self.call(["db"]))
        await asyncio.wait_for(entered.wait(), 5)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        end = max(self.gateway.audit.list_events(), key=lambda row: row["seq"])
        self.assertEqual(end["status"], "CANCELLED")
        self.assertEqual(json.loads(end["commands"])[0]["host_id"], "db")

    async def test_redaction_failure(self):
        with patch("opslens.redact.redact_text", side_effect=ValueError("EXAMPLE")):
            result = await self.call(["db"])
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
        self.assertNotIn("EXAMPLE", str(result))
        self.assertEqual(self.gateway.audit.list_evidence(), [])

    async def test_merge_timeout(self):
        release = threading.Event()
        started = threading.Event()
        original = cluster.summarize

        def blocked(*args):
            started.set()
            release.wait(3)
            return original(*args)

        try:
            with patch("opslens.tools.cluster.MIDDLEWARE_TIMEOUT_S", 0.2), \
                    patch.object(cluster, "summarize", blocked):
                result = await self.call(["db"])
        finally:
            release.set()
        self.assertTrue(started.is_set())
        self.assertEqual(result["error"]["code"], "TIMEOUT")
        self.assertEqual(self.audit_end(result["request_id"])["status"], "TIMEOUT")
        self.assertEqual(self.gateway.audit.list_evidence(), [])

    async def test_missing_connections(self):
        self.overrides["app-02", catalog.render("net.conn")] = ExecResult(
            0, b'0 0 192.0.2.2:41000 192.0.2.1:6379 users:(("redis",pid=42,fd=4))\n',
            b"", False, False, None)
        observed = b"0 0 192.0.2.1:6379 192.0.2.2:41001\npartial"
        for result in (ExecResult(127, b"", b"", False, False, None),
                       ExecResult(124, b"", b"", False, True, None),
                       ExecResult(None, b"", b"", False, False, "connect"),
                       ExecResult(0, observed, b"", True, False, None)):
            with self.subTest(result=result):
                self.overrides["app-01", catalog.render("net.conn")] = result
                response = await self.call(["app-01", "app-02"])
                self.assertIn({"code": "UNSUPPORTED", "field": "deployments",
                               "detail": "Connection data missing on some hosts; client counts unknown."},
                              response["gaps"])
                group, = response["data"]["deployments"]
                self.assertIsNone(group["clients"]["other_address_count"])
                self.assertIsNone(group["clients"]["local_connection_count"])
                self.assertNotIn("no_clients_observed", group["flags"])
                if result.truncated:
                    self.assertEqual(group["clients"]["in_scope_hosts"], ["app-02"])

    async def test_address_conflict(self):
        for address in ("169.254.1.1", "127.0.0.1", "172.17.0.1"):
            for i in (1, 2):
                output = f"1: eth0 inet 192.0.2.{i}/24\n2: docker0 inet {address}/16\n"
                self.overrides[f"app-0{i}", catalog.render("host.addresses")] = ExecResult(
                    0, output.encode(), b"", False, False, None)
            result = await self.call(["app-01", "app-02"])
            self.assertEqual(result["partial"], address == "172.17.0.1")
            self.assertNotIn(address, str(result))
        self.assertEqual(result["gaps"], [{
            "code": "UNSUPPORTED", "field": "deployments",
            "detail": "Addresses claimed by more than one host were ignored; deployments may be split.",
        }])

    async def test_large_shared_port(self):
        outputs = {entry: [] for entry in ("proc.list", "proc.comm", "net.listen", "net.conn")}
        for pid in range(2, 8002):
            address = f"10.0.{pid // 256}.{pid % 256}"
            outputs["proc.list"].append(f"{pid} 1 r 0 0 1 1 - redis-server")
            outputs["proc.comm"].append(f"{pid} redis-server")
            outputs["net.listen"].append(
                f'tcp LISTEN 0 1 {address}:6379 *:* users:(("redis",pid={pid},fd=1))')
            outputs["net.conn"].append(f"0 0 {address}:6379 203.0.113.99:{pid}")
        for entry, lines in outputs.items():
            output = "\n".join(lines).encode()
            self.assertLess(len(output), 1024 ** 2)
            self.overrides["db", catalog.render(entry)] = ExecResult(0, output, b"", False, False, None)

        loop = asyncio.get_running_loop()
        main = threading.get_ident()
        original = cluster.summarize
        measurements = {}

        def timed(*args, **kwargs):
            start = time.monotonic()
            measurements["thread"] = threading.get_ident()
            loop.call_soon_threadsafe(lambda: measurements.update(delay=time.monotonic() - start))
            data = original(*args, **kwargs)
            measurements["elapsed"] = time.monotonic() - start
            return data

        with patch.object(cluster, "summarize", timed):
            result = await self.call(["db"])
        self.assertNotEqual(measurements["thread"], main)
        self.assertLess(measurements["elapsed"], 2)
        self.assertLess(measurements["delay"], 0.5)
        self.assertIn(("TRUNCATED", "deployments"), [(g["code"], g["field"]) for g in result["gaps"]])
        self.assertLess(result["data"]["software"][0]["instance_count"], 8000)
        self.assertEqual(result["data"]["deployments"][0]["clients"]["other_address_count"], 1)
