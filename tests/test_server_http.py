"""HTTP service layer on a real loopback port. Requires the mcp package (which brings uvicorn and httpx)."""
import asyncio
import importlib.util
import io
import os
import re
import signal
import json
import logging
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import anyio
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from opslens import auth, config, server_http
from opslens.executor import ExecResult
from opslens.gateway import Gateway

ROOT = Path(__file__).resolve().parent.parent
ALL_GROUPS = '["inventory", "resources", "processes", "services", "network", "files", "logs", "runtime", "cluster", "security"]'
CONFIG = """\
[opslens]
state_dir = "{state}"

[server]
listen = "127.0.0.1:{port}"
{transport}
allowed_hosts = ["opslens.test:{port}"]
max_request_bytes = 4096
auth_fail_limit = 4
auth_fail_window_s = 60
auth_block_s = 300

[hosts.app-01]
address = "192.0.2.11"
labels = {{ system = "orders" }}
tool_groups = {groups}

[hosts.pay-01]
address = "192.0.2.12"
labels = {{ system = "billing" }}
tool_groups = {groups}

[principals.alice]
digest = "{alice}"
select = [{{ system = "orders" }}]

[principals.bob]
digest = "{bob}"
hosts = ["pay-01"]
tool_groups = ["inventory", "resources"]

[principals.former]
digest = "{former}"
expires = "2020-01-01"
hosts = ["*"]
"""
ACCEPT = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def contract():
    spec = importlib.util.spec_from_file_location("contract_validate", ROOT / "contracts" / "validate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def rpc(method: str, params: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}


class Service:
    """Run the real server (uvicorn, real socket) in a background thread."""

    def __init__(self, case: unittest.TestCase, *, tls: bool = False, delay: float = 0.0) -> None:
        self.tmp = Path(case.enterContext(tempfile.TemporaryDirectory()))
        self.port = free_port()
        self.keys = {name: auth.new_token() for name in ("alice", "bob", "former")}
        transport = "behind_proxy = true"
        self.ca = None
        if tls:
            cert, key = self.tmp / "tls.crt", self.tmp / "tls.key"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(key),
                 "-out", str(cert), "-subj", "/CN=opslens.test", "-addext",
                 "subjectAltName=DNS:opslens.test,IP:127.0.0.1"],
                check=True, capture_output=True)
            key.chmod(0o600)
            transport = f'tls_cert = "{cert}"\ntls_key = "{key}"'
            self.ca = str(cert)
        path = self.tmp / "config.toml"
        path.write_text(CONFIG.format(
            state=self.tmp / "state", port=self.port, transport=transport, groups=ALL_GROUPS,
            **{name: auth.token_digest(value) for name, value in self.keys.items()}), encoding="utf-8")
        path.chmod(0o600)
        self.config = config.load(path)
        self.remote = []
        self.release = threading.Event()
        self.release.set()

        async def transport_fn(host, argv, **kwargs):
            self.remote.append((host.host_id, argv[0]))
            if delay:
                await asyncio.sleep(delay)
            while not self.release.is_set():
                await asyncio.sleep(0.02)
            return ExecResult(127, b"", b"", False, False, None)

        self.gateway = Gateway(self.config, transport_fn)
        self.calls = []
        original = self.gateway.call

        async def counted(*args, **kwargs):
            self.calls.append((args, kwargs))
            return await original(*args, **kwargs)

        self.gateway.call = counted
        self.log = io.StringIO()
        handler = logging.StreamHandler(self.log)
        logging.getLogger("opslens.http").addHandler(handler)
        logging.getLogger("opslens.http").setLevel(logging.INFO)
        logging.getLogger("opslens.http").propagate = False
        case.addCleanup(logging.getLogger("opslens.http").removeHandler, handler)
        self.server = None
        self.error = None
        ready = threading.Event()

        def started(server):
            self.server = server
            ready.set()

        def main():
            try:
                anyio.run(server_http.serve, self.config, self.gateway, started)
            except BaseException as exc:  # surfaced by stop()
                self.error = exc
                ready.set()

        self.thread = threading.Thread(target=main, daemon=True)
        self.thread.start()
        ready.wait(10)
        self.scheme = "https" if tls else "http"
        self.url = f"{self.scheme}://127.0.0.1:{self.port}"
        case.addCleanup(self.stop)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

    def client(self, **kwargs) -> httpx.Client:
        return httpx.Client(base_url=self.url, verify=self.ca or True, timeout=10, **kwargs)

    def post(self, name: str | None, body: dict | bytes, headers: dict | None = None, raw_key: str | None = None):
        merged = dict(ACCEPT)
        if name or raw_key:
            merged["Authorization"] = "Bearer " + (raw_key or self.keys[name])
        merged.update(headers or {})
        content = body if isinstance(body, bytes) else json.dumps(body).encode()
        with self.client() as client:
            return client.post("/mcp", content=content, headers=merged)

    def stop(self) -> None:
        self.release.set()
        if self.server is not None:
            self.server.should_exit = True
        self.thread.join(15)
        if self.error is not None and not isinstance(self.error, (KeyboardInterrupt, SystemExit)):
            raise self.error

    def audit_rows(self, query: str) -> list[tuple]:
        db = sqlite3.connect(str(self.tmp / "state" / "audit.sqlite"))
        try:
            return db.execute(query).fetchall()
        finally:
            db.close()


class RoutingAndAuthTest(unittest.TestCase):
    def setUp(self):
        self.svc = Service(self)

    def test_healthz_needs_no_credentials_and_says_nothing(self):
        with self.svc.client() as client:
            response = client.get("/healthz")
        self.assertEqual((response.status_code, response.json()), (200, {"status": "ok"}))
        self.assertNotIn("server", response.headers)

    def test_unknown_path_and_method(self):
        with self.svc.client() as client:
            self.assertEqual(client.get("/").status_code, 404)
            self.assertEqual(client.post("/admin").status_code, 404)
            get = client.get("/mcp")
            self.assertEqual((get.status_code, get.headers["allow"], get.json()), (405, "POST", {"error": "method_not_allowed"}))
            self.assertEqual(client.delete("/mcp").status_code, 405)

    def test_missing_wrong_and_expired_credentials_are_indistinguishable(self):
        bodies = set()
        for kwargs in ({"name": None}, {"name": None, "raw_key": auth.new_token()}, {"name": "former"},
                       {"name": None, "raw_key": "not-a-key"}):
            response = self.svc.post(kwargs.pop("name"), rpc("tools/list"), **kwargs)
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.headers["www-authenticate"], "Bearer")
            bodies.add(response.content)
        self.assertEqual(bodies, {b'{"error": "unauthorized"}'})
        self.assertEqual(self.svc.calls, [])
        self.assertEqual(self.svc.remote, [])

    def test_only_the_bearer_scheme_is_accepted(self):
        with self.svc.client() as client:
            basic = client.post("/mcp", json=rpc("tools/list"),
                                headers={**ACCEPT, "Authorization": "Basic " + self.svc.keys["alice"]})
        self.assertEqual(basic.status_code, 401)
        self.assertEqual(self.svc.calls, [])
        self.assertEqual(self.svc.remote, [])

    def test_unauthenticated_body_is_never_parsed(self):
        # A syntactically broken body still gets 401, not a protocol error: nothing looked at it.
        self.assertEqual(self.svc.post(None, b"{not json").status_code, 401)
        self.assertEqual(self.svc.post(None, b"x" * 100_000).status_code, 401)

    def test_host_and_origin_allow_list(self):
        self.assertEqual(self.svc.post("alice", rpc("tools/list")).status_code, 200)
        self.assertEqual(self.svc.post("alice", rpc("tools/list"), {"Host": f"opslens.test:{self.svc.port}"}).status_code, 200)
        self.assertEqual(self.svc.post("alice", rpc("tools/list"), {"Host": f"OPSLENS.test:{self.svc.port}"}).status_code, 200)
        for host in ("evil.example", f"evil.example:{self.svc.port}", "opslens.test", ""):
            response = self.svc.post("alice", rpc("tools/list"), {"Host": host})
            self.assertEqual((response.status_code, response.json()), (421, {"error": "misdirected"}), host)
        self.assertEqual(self.svc.post("alice", rpc("tools/list"), {"Origin": "https://evil.example"}).status_code, 421)
        self.assertEqual(self.svc.post("alice", rpc("tools/list"), {"Origin": f"https://opslens.test:{self.svc.port}"}).status_code, 200)
        # The Host check comes first and does not consume authentication attempts.
        for _ in range(10):
            self.svc.post(None, rpc("tools/list"), {"Host": "evil.example"})
        self.assertEqual(self.svc.post("alice", rpc("tools/list")).status_code, 200)

    def test_body_limit(self):
        big = json.dumps(rpc("tools/call", {"name": "list_hosts", "arguments": {"label": "x" * 5000}})).encode()
        declared = self.svc.post("alice", big)
        self.assertEqual((declared.status_code, declared.json()), (413, {"error": "too_large"}))

        def chunks():
            yield big[:2000]
            yield big[2000:]

        with self.svc.client() as client:
            chunked = client.post("/mcp", content=chunks(), headers={**ACCEPT, "Authorization": "Bearer " + self.svc.keys["alice"]})
        self.assertEqual(chunked.status_code, 413)
        self.assertEqual(self.svc.calls, [])

    def test_repeated_failures_block_the_source_even_with_a_valid_key(self):
        for _ in range(4):
            self.assertEqual(self.svc.post(None, rpc("tools/list"), raw_key=auth.new_token()).status_code, 401)
        blocked = self.svc.post("alice", rpc("tools/list"))
        self.assertEqual((blocked.status_code, blocked.json()), (429, {"error": "blocked"}))
        self.assertTrue(1 <= int(blocked.headers["retry-after"]) <= 300)
        self.assertEqual(self.svc.calls, [])
        self.svc.stop()
        rows = self.svc.audit_rows("SELECT source, reason, count FROM auth_event ORDER BY seq")
        self.assertEqual(rows[0], ("127.0.0.1", "invalid", 1))
        self.assertIn(("127.0.0.1", "blocked", 1), rows)
        self.assertLessEqual(len(rows), 2)

    def test_forwarded_header_is_used_only_from_the_right_most_entry(self):
        # behind_proxy = true in this fixture: the proxy appends the real client on the right.
        self.svc.post("alice", rpc("tools/call", {"name": "list_hosts", "arguments": {}}),
                      {"X-Forwarded-For": "203.0.113.5, 198.51.100.77"})
        self.svc.post("alice", rpc("tools/call", {"name": "list_hosts", "arguments": {}}),
                      {"X-Forwarded-For": "198.51.100.78, not-an-address"})
        self.svc.stop()
        sources = [row[0] for row in self.svc.audit_rows("SELECT source FROM audit_event WHERE phase='START' ORDER BY seq")]
        self.assertEqual(sources, ["198.51.100.77", "127.0.0.1"])


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.svc = Service(self)

    def names(self, who: str) -> list[str]:
        return [tool["name"] for tool in self.svc.post(who, rpc("tools/list")).json()["result"]["tools"]]

    def call(self, who: str, tool: str, **arguments) -> dict:
        response = self.svc.post(who, rpc("tools/call", {"name": tool, "arguments": arguments}))
        self.assertEqual(response.status_code, 200)
        return response.json()["result"]

    def test_tool_list_follows_the_callers_tool_groups(self):
        validate = contract()
        frozen = {t["name"]: t for t in json.loads((ROOT / "contracts" / "tools.json").read_text())["tools"]}
        self.assertEqual(len(self.names("alice")), 29)
        bob = self.names("bob")
        self.assertEqual({frozen[name]["group"] for name in bob}, {"inventory", "resources"})
        self.assertNotIn("read_config", bob)
        del validate

    def test_results_match_the_gateway_and_the_contract(self):
        check = contract().check_result
        result = self.call("alice", "list_hosts")
        self.assertFalse(result["isError"])
        self.assertEqual(check(result["structuredContent"]), [])
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        self.assertEqual([h["host_id"] for h in result["structuredContent"]["data"]["hosts"]], ["app-01"])
        self.assertEqual([h["host_id"] for h in self.call("bob", "list_hosts")["structuredContent"]["data"]["hosts"]], ["pay-01"])

    def test_callers_cannot_reach_each_others_hosts(self):
        other = self.call("alice", "get_disk_usage", host_id="pay-01")
        missing = self.call("alice", "get_disk_usage", host_id="nope")
        for result in (other, missing):
            self.assertTrue(result["isError"])
            result["structuredContent"].pop("request_id")
        self.assertEqual(other["structuredContent"], missing["structuredContent"])
        self.assertEqual(other["structuredContent"]["error"]["code"], "DENIED")
        self.assertEqual(self.call("bob", "list_listeners", host_id="pay-01")["structuredContent"]["error"]["code"], "DENIED")
        self.assertEqual(self.svc.remote, [])
        self.call("bob", "get_disk_usage", host_id="pay-01")
        self.assertEqual({host for host, _ in self.svc.remote}, {"pay-01"})

    def test_identity_comes_from_the_credential_not_from_the_request(self):
        self.svc.post("bob", rpc("tools/call", {"name": "list_hosts", "arguments": {}, "_meta": {"principal": "alice"}}),
                      {"X-Principal": "alice", "X-Forwarded-User": "alice"})
        injected = self.call("bob", "list_hosts", principal="alice")
        self.assertEqual(injected["structuredContent"]["error"]["code"], "INVALID_ARGUMENT")
        self.svc.stop()
        subjects = {row[0] for row in self.svc.audit_rows("SELECT subject FROM audit_event")}
        self.assertEqual(subjects, {"bob"})
        for _, kwargs in self.svc.calls:
            self.assertEqual(kwargs["principal"], "bob")

    def test_keys_never_reach_the_log_or_the_audit_store(self):
        self.call("alice", "list_hosts")
        self.svc.post(None, rpc("tools/list"), raw_key=auth.new_token())
        self.svc.post("alice", rpc("tools/list"), {"Host": "evil.example"})
        self.svc.stop()
        lines = self.svc.log.getvalue()
        self.assertIn("127.0.0.1 POST /mcp 200 alice", lines)
        self.assertIn("127.0.0.1 POST /mcp 401 -", lines)
        stored = b"".join(path.read_bytes() for path in (self.svc.tmp / "state").rglob("*") if path.is_file())
        for value in self.svc.keys.values():
            self.assertNotIn(value, lines)
            self.assertNotIn(value.encode(), stored)
        self.assertNotIn("olt_", lines)

    def test_sdk_client_round_trip(self):
        async def run():
            headers = {"Authorization": "Bearer " + self.svc.keys["alice"]}
            async with streamablehttp_client(self.svc.url + "/mcp", headers=headers) as (reader, writer, _):
                async with ClientSession(reader, writer) as session:
                    init = await session.initialize()
                    tools = await session.list_tools()
                    result = await session.call_tool("list_hosts", {})
                    return init, tools, result

        init, tools, result = asyncio.run(run())
        self.assertEqual(init.serverInfo.name, "opslens")
        self.assertIn("read-only", init.instructions)
        self.assertEqual(len(tools.tools), 29)
        self.assertTrue(all(tool.annotations.readOnlyHint for tool in tools.tools))
        self.assertEqual(result.structuredContent["data"]["hosts"][0]["host_id"], "app-01")

    def test_sdk_client_without_credentials_is_refused(self):
        async def run():
            async with streamablehttp_client(self.svc.url + "/mcp") as (reader, writer, _):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()

        with self.assertRaises(BaseException):
            asyncio.run(run())
        self.assertEqual(self.svc.calls, [])


class HardeningTest(unittest.TestCase):
    """Regressions for the findings of the independent review."""

    def test_refusals_close_the_connection_and_results_are_not_cacheable(self):
        svc = Service(self)
        refused = svc.post(None, rpc("tools/list"))
        self.assertEqual((refused.status_code, refused.headers["connection"]), (401, "close"))
        ok = svc.post("alice", rpc("tools/list"))
        self.assertEqual((ok.status_code, ok.headers["cache-control"]), (200, "no-store"))
        with svc.client() as client:
            self.assertEqual(client.get("/nothing").headers["connection"], "close")
            self.assertEqual(client.put("/healthz").headers["allow"], "GET, HEAD")

    def test_duplicate_credentials_and_odd_origins_are_refused(self):
        svc = Service(self)
        good = ("Authorization", "Bearer " + svc.keys["alice"])
        with svc.client() as client:
            twice = client.post("/mcp", json=rpc("tools/list"),
                                headers=[*ACCEPT.items(), ("Authorization", "Bearer nope"), good])
            self.assertEqual(twice.status_code, 401)
            for origin in (f"file://127.0.0.1:{svc.port}", "null", f"ftp://opslens.test:{svc.port}"):
                self.assertEqual(client.post("/mcp", json=rpc("tools/list"),
                                             headers=[*ACCEPT.items(), good, ("Origin", origin)]).status_code, 421, origin)
            origins = [("Origin", "https://evil.example"), ("Origin", f"https://opslens.test:{svc.port}")]
            self.assertEqual(client.post("/mcp", json=rpc("tools/list"), headers=[*ACCEPT.items(), good, *origins]).status_code, 421)
        self.assertEqual(svc.calls, [])

    def test_one_spelling_per_source_address(self):
        self.assertEqual(server_http._address("::ffff:9.9.9.5"), "9.9.9.5")
        self.assertEqual(server_http._address("2001:DB8::1"), "2001:db8::1")
        self.assertEqual(server_http._address("unknown"), "unknown")

    def test_silent_and_dripping_connections_are_closed(self):
        self.addCleanup(setattr, server_http, "HEADER_TIMEOUT_S", server_http.HEADER_TIMEOUT_S)
        server_http.HEADER_TIMEOUT_S = 0.6
        svc = Service(self)
        silent = [socket.create_connection(("127.0.0.1", svc.port), timeout=5) for _ in range(5)]
        drip = socket.create_connection(("127.0.0.1", svc.port), timeout=5)
        self.addCleanup(lambda: [sock.close() for sock in (*silent, drip)])
        started = time.monotonic()
        try:
            for chunk in (b"POST /mcp HTTP/1.1\r\n", b"Host: x\r\n", b"X-A: 1\r\n", b"X-B: 2\r\n", b"X-C: 3\r\n"):
                drip.sendall(chunk)
                time.sleep(0.3)
        except OSError:
            pass
        for sock in (*silent, drip):
            sock.settimeout(3)
            try:
                self.assertEqual(sock.recv(1), b"")       # closed by the server, nothing sent
            except ConnectionError:
                pass
        self.assertLess(time.monotonic() - started, 6)
        self.assertEqual(svc.post("alice", rpc("tools/list")).status_code, 200)

    def test_plaintext_is_refused_off_loopback(self):
        svc = Service(self)
        from dataclasses import replace
        exposed = replace(svc.config.server, host="192.0.2.1")
        with self.assertRaises(server_http.StartupError):
            server_http.uvicorn_config(None, exposed)


HARNESS = """
import asyncio, sys
from opslens import config, server_http
from opslens.executor import ExecResult
from opslens.gateway import Gateway

async def transport(host, argv, **kwargs):
    await asyncio.sleep(float(sys.argv[2]))
    return ExecResult(127, b"", b"", False, False, None)

class Fake(Gateway):
    def __init__(self, cfg):
        super().__init__(cfg, transport)

server_http.Gateway = Fake
server_http.run(config.load(sys.argv[1]))
"""
LOG_LINE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4} opslens: "
                      r"\S+ (GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH|other) (/mcp|/healthz|other) \d{3} (-|[a-z][a-z0-9_.-]*)$")


class ProcessTest(unittest.TestCase):
    """The real entry point (run) in its own process: signals, logging and start-up failures."""

    def start(self, delay: float, mutate=None) -> tuple[subprocess.Popen, Service]:
        fixture = Service(self)      # only used as a config factory: same file, new port owner
        fixture.stop()
        path = fixture.tmp / "config.toml"
        if mutate:
            path.write_text(mutate(path.read_text(encoding="utf-8")), encoding="utf-8")
        script = fixture.tmp / "harness.py"
        script.write_text(HARNESS, encoding="utf-8")
        proc = subprocess.Popen([sys.executable, str(script), str(path), str(delay)], cwd=ROOT,
                                env={**os.environ, "PYTHONPATH": str(ROOT)}, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        return proc, fixture

    def wait_ready(self, proc: subprocess.Popen, svc: Service) -> None:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                if httpx.get(svc.url + "/healthz", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.1)
        self.fail("service did not start: " + (proc.stderr.read() if proc.poll() is not None else "timeout"))

    def test_sigterm_mid_call_closes_the_audit_record_and_exits_cleanly(self):
        proc, svc = self.start(30)
        self.wait_ready(proc, svc)
        outcome = []

        def request():
            try:
                outcome.append(svc.post("alice", rpc("tools/call", {"name": "get_disk_usage", "arguments": {"host_id": "app-01"}})).status_code)
            except httpx.HTTPError as exc:
                outcome.append(type(exc).__name__)

        worker = threading.Thread(target=request)
        worker.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not svc.audit_rows("SELECT 1 FROM audit_event"):
            time.sleep(0.05)
        proc.send_signal(signal.SIGTERM)
        code = proc.wait(20)
        worker.join(10)
        errors = proc.stderr.read()
        self.assertEqual(code, 0, errors)
        self.assertNotIn("Traceback", errors)
        rows = svc.audit_rows("SELECT phase, status FROM audit_event ORDER BY seq")
        self.assertEqual(rows, [("START", None), ("END", "CANCELLED")], outcome)

    def test_log_holds_fixed_fields_only(self):
        proc, svc = self.start(0)
        self.wait_ready(proc, svc)
        marker = "zzz-CALLER-INPUT"
        with svc.client() as client:
            client.get("/x%0aopslens:%2010.9.8.7%20POST%20/mcp%20200%20alice")
            client.get("/" + "A" * 5000 + "%1b[31m")
        svc.post("alice", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 5, "arguments": marker}})
        svc.post("alice", {"jsonrpc": "2.0", "id": 9, "result": {"note": marker}})
        svc.post("alice", rpc("tools/call", {"name": "list_hosts", "arguments": {"label": marker}}))
        svc.post(None, rpc("tools/list"), raw_key=marker)
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(20), 0)
        lines = [line for line in proc.stderr.read().splitlines() if line]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            self.assertRegex(line, LOG_LINE)
        self.assertFalse([line for line in lines if marker in line or "10.9.8.7" in line])

    def test_start_up_failures_are_one_line_and_exit_2(self):
        def garbage(text):
            cert = Path(tempfile.mkdtemp()) / "bad.crt"
            cert.write_text("not a certificate")
            cert.chmod(0o600)
            return text.replace("behind_proxy = true", f'tls_cert = "{cert}"\ntls_key = "{cert}"')

        proc, _ = self.start(0, garbage)
        self.assertEqual(proc.wait(20), 2)
        errors = proc.stderr.read()
        self.assertEqual(len(errors.strip().splitlines()), 1, errors)
        self.assertIn("cannot start HTTP service", errors)

        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen(1)
            port = taken.getsockname()[1]
            proc, _ = self.start(0, lambda text: re.sub(r"127\.0\.0\.1:\d+", f"127.0.0.1:{port}", text, count=1))
            self.assertEqual(proc.wait(20), 2)
            errors = proc.stderr.read()
        self.assertEqual(len(errors.strip().splitlines()), 1, errors)
        self.assertIn("cannot listen", errors)


class TlsTest(unittest.TestCase):
    def setUp(self):
        self.svc = Service(self, tls=True)

    def test_verified_tls_round_trip(self):
        response = self.svc.post("alice", rpc("tools/list"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["result"]["tools"]), 29)

    def test_plaintext_and_old_protocols_are_refused(self):
        with self.assertRaises(httpx.HTTPError):
            httpx.post(f"http://127.0.0.1:{self.svc.port}/mcp", json=rpc("tools/list"), timeout=5)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1_1
        except ValueError:
            self.skipTest("local OpenSSL cannot offer TLS 1.1")
        with self.assertRaises((ssl.SSLError, OSError)):
            with socket.create_connection(("127.0.0.1", self.svc.port), timeout=5) as raw:
                with context.wrap_socket(raw):
                    pass


class LifecycleTest(unittest.TestCase):
    def pairs(self, svc: Service) -> dict[str, list]:
        rows = svc.audit_rows("SELECT request_id, phase, status FROM audit_event ORDER BY seq")
        calls: dict[str, list] = {}
        for request, phase, status in rows:
            calls.setdefault(request, []).append((phase, status))
        return calls

    def test_client_disconnect_mid_call_still_closes_the_audit_record(self):
        svc = Service(self)
        svc.release.clear()
        with self.assertRaises(httpx.TimeoutException):
            with svc.client() as client:
                client.post("/mcp", json=rpc("tools/call", {"name": "get_disk_usage", "arguments": {"host_id": "app-01"}}),
                            headers={**ACCEPT, "Authorization": "Bearer " + svc.keys["alice"]}, timeout=0.5)
        # The remote command is still blocked: only cancellation can close the record now.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and len(next(iter(self.pairs(svc).values()), [])) < 2:
            time.sleep(0.05)
        calls = self.pairs(svc)
        self.assertEqual(len(calls), 1)
        (phases,) = calls.values()
        self.assertEqual(phases, [("START", None), ("END", "CANCELLED")])
        self.assertEqual(svc.post("alice", rpc("tools/list")).status_code, 200)  # the service survived
        svc.release.set()

    def test_shutdown_mid_call_drains_before_closing_the_audit_store(self):
        svc = Service(self, delay=0.6)
        outcome = []

        def request():
            try:
                outcome.append(svc.post("alice", rpc("tools/call", {"name": "get_disk_usage", "arguments": {"host_id": "app-01"}})).status_code)
            except httpx.HTTPError as exc:
                outcome.append(type(exc).__name__)

        worker = threading.Thread(target=request)
        worker.start()
        deadline = time.monotonic() + 5
        while not svc.remote and time.monotonic() < deadline:
            time.sleep(0.02)
        svc.stop()
        worker.join(10)
        calls = self.pairs(svc)
        self.assertEqual(len(calls), 1)
        (phases,) = calls.values()
        self.assertEqual([phase for phase, _ in phases], ["START", "END"], outcome)

    def test_refuses_to_start_without_an_audit_store(self):
        svc_config = Service(self).config

        class Broken(Gateway):
            def __init__(self):
                self.audit = None

            def close(self):
                pass

        with self.assertRaisesRegex(server_http.StartupError, "audit store is unavailable"):
            anyio.run(server_http.serve, svc_config, Broken())


if __name__ == "__main__":
    unittest.main()
