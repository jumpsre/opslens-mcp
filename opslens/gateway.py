import asyncio
import hashlib
import ipaddress
import json
import sqlite3
import time
import uuid
from collections import deque
from datetime import datetime, timezone

from .collector import ACTIONS, LIMIT, check, valid

TOOLS = ("list_hosts", *ACTIONS)
SCHEMAS = {
    "get_host_info": ("linux", "uptime_s"),
    "get_cpu_info": ("cpus", "load1_milli"),
    "get_memory_info": ("total_kib", "available_kib"),
    "get_disk_info": ("root_bytes", "available_bytes"),
}


def filter_result(action, response, host):
    check(type(response) is dict)
    if action in SCHEMAS:
        check(set(response) == set(SCHEMAS[action]))
        check(all(type(i) is int and 0 <= i < 2**64 for i in response.values()))
    elif action == "get_service_status":
        check(set(response) == {"state"} and response["state"] in
              ("active", "inactive", "failed", "activating", "deactivating", "reloading"))
    else:
        key = {"list_services": "services", "get_service_config": "upstreams"}.get(action, "endpoints")
        allowed = host["services" if key == "services" else "endpoints"]
        check(set(response) == {key} and type(response[key]) is list)
        check(all(valid(i) and i in allowed for i in response[key]))
    return response


async def ssh(host, action, args):
    check(action in ACTIONS)
    address = str(ipaddress.ip_address(host["address"]))
    port = host.get("port", 22)
    check(type(port) is int and 0 < port < 65536)
    cmd = ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-oBatchMode=yes",
           "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oClearAllForwardings=yes",
           "-oStrictHostKeyChecking=yes", "-oGlobalKnownHostsFile=/dev/null",
           "-oUpdateHostKeys=no", "-oConnectTimeout=5", "-oPasswordAuthentication=no",
           "-oUserKnownHostsFile=" + host["known_hosts"], "-i", host["key"],
           "-p", str(port), "ai-audit@" + address, action]
    proc = await asyncio.create_subprocess_exec(*cmd, stdin=-1, stdout=-1, stderr=-3,
                                                env={"PATH": "/usr/bin:/bin"})
    try:
        proc.stdin.write(json.dumps(args).encode())
        proc.stdin.close()
        data = bytearray()
        while chunk := await proc.stdout.read(16384):
            data.extend(chunk)
            check(len(data) <= LIMIT)
        check(await proc.wait() == 0)
        return json.loads(data)
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()


class Gateway:
    def __init__(self, cfg, transport=ssh):
        self.cfg = cfg
        self.transport = transport
        self.slots = asyncio.Semaphore(5)
        self.calls = {}
        self.db = sqlite3.connect(cfg["database"], timeout=1)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS audit(
          id TEXT, ts REAL, subject TEXT, host TEXT, action TEXT, resource TEXT,
          policy TEXT, status TEXT, duration_ms INTEGER, bytes INTEGER);
        CREATE TABLE IF NOT EXISTS evidence(
          id TEXT PRIMARY KEY, subject TEXT, payload TEXT, digest TEXT);
        """)

    def log(self, record, status, result=None):
        raw = json.dumps(result, sort_keys=True) if result else ""
        check(len(raw) <= LIMIT)
        with self.db:
            self.db.execute("INSERT INTO audit VALUES(?,?,?,?,?,?,?,?,?,?)",
                            (*record, status, int((time.time()-record[1])*1000), len(raw)))
            if raw:
                self.db.execute("INSERT INTO evidence VALUES(?,?,?,?)",
                                (record[0], record[2], raw, hashlib.sha256(raw.encode()).hexdigest()))

    async def call(self, subject, action, **args):
        policy = self.cfg["principals"].get(subject, {})
        name = args.get("host_id")
        sid = args.get("service_id")
        hosts = self.cfg["hosts"]
        host = hosts.get(name) if valid(name) and name in policy.get("hosts", []) else None
        service_ok = bool(host and valid(sid) and sid in host["services"])
        rid = uuid.uuid4().hex
        record = (rid, time.time(), subject, name if host else None,
                  action if action in TOOLS else None, sid if service_ok else None, self.cfg["version"])
        status = "DENIED"
        result = None
        try:
            self.log(record, "START")
            check(action in TOOLS and action in policy.get("actions", []))
            check(policy.get("expires", 0) > time.time())
            calls = self.calls.setdefault(subject, deque())
            now = time.monotonic()
            while calls and calls[0] <= now-60:
                calls.popleft()
            status = "RATE_LIMIT"
            check(len(calls) < self.cfg.get("per_minute", 120))
            calls.append(now)
            status = "INVALID_ARGUMENT"
            keys = set() if action == "list_hosts" else {"host_id"}
            needs_service = action in ("get_service_config", "get_service_status")
            if needs_service:
                keys.add("service_id")
            check(set(args) == keys)
            status = "DENIED"
            if action == "list_hosts":
                data = {"hosts": sorted(set(policy["hosts"]) & hosts.keys())}
            else:
                check(host and (not needs_service or service_ok))
                status = "UNAVAILABLE"
                async with asyncio.timeout(15), self.slots:
                    response = await self.transport(host, action, {"service_id": sid} if needs_service else {})
                status = "REDACTION_FAILED"
                data = filter_result(action, response, host)
                if action == "get_host_info":
                    check(valid(host["domain"]))
                    data["domain"] = host["domain"]
            status = "DENIED"
            check(policy["expires"] > time.time())
            result = dict(principal=subject, policy=self.cfg["version"], schema_version="0.1", request_id=rid, evidence_id=rid,
                          source=action, observed_at=datetime.now(timezone.utc).isoformat(),
                          redacted=True, partial=False, data=data, **args)
            status = "OK"
        except sqlite3.Error:
            return {"error": "AUDIT_UNAVAILABLE"}
        except TimeoutError:
            status = "TIMEOUT"
        except Exception:
            pass
        try:
            self.log(record, status, result)
        except Exception:
            return {"error": "AUDIT_UNAVAILABLE"}
        return result or {"error": status, "request_id": rid}
