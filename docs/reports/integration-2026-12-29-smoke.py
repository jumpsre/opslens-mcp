"""Full-chain smoke: MCP client -> stdio `opslens serve` subprocess -> real SSH (loopback sshd) -> this machine."""
import asyncio, json, os, sys, sqlite3, hashlib
from pathlib import Path
sys.path.insert(0, os.getcwd()); sys.path.insert(0, os.path.join(os.getcwd(), "tests", "e2e"))
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from contracts.validate import check_result
import test_loopback as T
from tests.sshd_fixture import sshd_fixture

results = []
def rec(name, ok, note=""):
    results.append((name, ok)); print(("PASS " if ok else "FAIL ") + name + (" | " + note if note else ""))

async def main():
    async with sshd_fixture() as server:
        path = T.write_config(server)
        ctl = server.state_dir / "controlled"; ctl.mkdir(); (ctl / "a.txt").write_text("x\n")
        before = {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in ctl.iterdir()}
        env = {"PATH": os.environ["PATH"], "PYTHONPATH": os.getcwd(), "HOME": str(server.state_dir)}
        params = StdioServerParameters(command=sys.executable, args=["-m", "opslens.cli", "serve", "--config", str(path)], env=env)
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as c:
                init = await c.initialize()
                tools = [t.name for t in (await c.list_tools()).tools]
                rec("initialize + 8 tools listed", len(tools) == 8 and init.serverInfo.name == "opslens", ",".join(tools))
                async def call(tool, **a):
                    res = await c.call_tool(tool, a); return res, res.structuredContent
                port = server.host.port
                for tool, args in [("list_hosts", {}), ("get_host_facts", {"host_id": "local-01"}), ("get_resource_usage", {"host_id": "local-01"}),
                                   ("get_disk_usage", {"host_id": "local-01"}), ("list_processes", {"host_id": "local-01", "name": "sshd"}),
                                   ("list_services", {"host_id": "local-01"}), ("get_service_detail", {"host_id": "local-01", "unit": "ssh.service"}),
                                   ("list_listeners", {"host_id": "local-01", "protocol": "tcp"})]:
                    res, sc = await call(tool, **args); errs = check_result(sc)
                    ok = not res.isError and not errs and sc["partial"] == bool(sc["gaps"])
                    note = f"partial={sc.get('partial')} gaps={[g['code'] for g in sc.get('gaps', [])]}"
                    if tool == "list_listeners":
                        mine = [l for l in sc["data"]["listeners"] if l["port"] == port]
                        ok = ok and bool(mine) and mine[0]["process"] == "sshd"; note += f" fixture-port-attributed-to={mine and mine[0]['process']}"
                    rec(f"real SSH: {tool}", ok, note)
                # US-01 flow: declared vs observed for the fixture's own port
                _, sc = await call("list_listeners", host_id="local-01")
                observed = {(l["protocol"], l["port"]) for l in sc["data"]["listeners"]}
                rec("US-01: declared port observed, undeclared port absent", ("tcp", port) in observed and ("tcp", 1) not in observed)
                # security baseline
                for name, tool, args, code in [
                    ("unknown host -> DENIED", "get_host_facts", {"host_id": "not-configured"}, "DENIED"),
                    ("shell metacharacters in host_id -> INVALID_ARGUMENT", "get_host_facts", {"host_id": "local-01; id"}, "INVALID_ARGUMENT"),
                    ("extra 'command' field -> INVALID_ARGUMENT", "get_host_facts", {"host_id": "local-01", "command": "id"}, "INVALID_ARGUMENT"),
                    ("unit injection -> INVALID_ARGUMENT", "get_service_detail", {"host_id": "local-01", "unit": "a.service;touch /tmp/x"}, "INVALID_ARGUMENT"),
                    ("option injection in unit -> INVALID_ARGUMENT", "get_service_detail", {"host_id": "local-01", "unit": "--help.service"}, "INVALID_ARGUMENT"),
                    ("unknown tool execute_command -> INVALID_ARGUMENT", "execute_command", {"command": "id"}, "INVALID_ARGUMENT"),
                    ("missing unit -> UNSUPPORTED/unit_not_found", "get_service_detail", {"host_id": "local-01", "unit": "nosuch-itest.service"}, "UNSUPPORTED")]:
                    res, sc = await call(tool, **args)
                    rec("security: " + name, res.isError and sc["error"]["code"] == code and not check_result(sc), json.dumps(sc["error"].get("details", {})))
        after = {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in ctl.iterdir()}
        rec("read-only: controlled files unchanged", before == after)
        db = sqlite3.connect(str(server.state_dir / "audit.sqlite")); rows = db.execute("select phase, status, commands, arguments from audit_event").fetchall()
        starts = sum(1 for r in rows if r[0] == "START"); ends = sum(1 for r in rows if r[0] == "END")
        rec("audit: every call has START and END", starts == ends and starts >= 16, f"{starts} calls")
        from opslens import catalog
        entries = {c["entry"] for r in rows if r[2] for c in json.loads(r[2])}
        rec("audit: only catalog commands were executed", entries <= set(catalog.ENTRIES) and bool(entries), f"{len(entries)} distinct entries")
        rejected = [r for r in rows if r[0] == "END" and r[1] == "INVALID_ARGUMENT"]
        rec("audit: rejected arguments are not stored", all(r[3] is None for r in rejected) and len(rejected) == 5)
        rec("audit db mode 0600", (os.stat(server.state_dir / "audit.sqlite").st_mode & 0o777) == 0o600)
asyncio.run(main())
bad = [n for n, ok in results if not ok]
print(f"{len(results) - len(bad)}/{len(results)} passed"); sys.exit(1 if bad else 0)
