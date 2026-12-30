"""Three-machine run. Client = this machine; service = remote operations node (HTTPS); target = a third host.
Keys are read from the operations node over SSH into memory and never printed."""
import asyncio, json, os, ssl, subprocess, sys
sys.path.insert(0, os.getcwd())
import httpx
from contracts.validate import check_result
from opslens import auth
NODE, BASE, CA, HOST, OTHER = sys.argv[1:6]
def node(cmd, **kw): return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", NODE, cmd], capture_output=True, text=True, timeout=120, **kw)
keys = {n: node(f"cat opslens-test/token.{n}").stdout.strip() for n in ("ops", "bot")}
assert all(k.startswith("olt_") for k in keys.values())
ca = ssl.create_default_context(cafile=CA)
results = []
def rec(name, ok, note=""):
    results.append((name, ok)); print(("PASS " if ok else "FAIL ") + name + (" | " + str(note) if note else ""))
def post(who, method, params=None, token=None, headers=None):
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", **(headers or {})}
    if who or token: h["Authorization"] = "Bearer " + (token or keys[who])
    return httpx.post(BASE + "/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, verify=ca, timeout=90)
def call(who, tool, **a):
    return post(who, "tools/call", {"name": tool, "arguments": a}).json()["result"]["structuredContent"]
tools = [t["name"] for t in post("ops", "tools/list").json()["result"]["tools"]]
rec("ops sees 27 tools", len(tools) == 27)
args = {"get_service_detail": {"unit": "ssh.service"}, "read_config": {"path": "/etc/ssh/sshd_config"}, "list_directory": {"path": "/etc/ssh"},
        "read_journal": {"unit": "ssh.service", "max_lines": 20}, "read_log": {"path": "/var/log/syslog", "max_lines": 20}, "get_process_detail": {"pid": 1},
        "summarize_access_log": {"path": "/var/log/syslog"}}
dump = {}; bad = []
for t in tools:
    sc = call("ops", t, **({} if t == "list_hosts" else {"host_id": HOST, **args.get(t, {})})); dump[t] = sc
    errs = check_result(sc)
    if errs or ("error" in sc and t not in ("list_containers", "get_sudo_rules", "summarize_access_log")): bad.append((t, sc.get("error"), errs[:1]))
json.dump(dump, open(os.path.expanduser("~/.cache/ol-rt/m4/remote_results.json"), "w"), ensure_ascii=False, indent=1)
rec("27 tools against the third host through the remote service (contract-valid)", not bad, bad or "27 ok")
facts = dump["get_host_facts"]["data"]; truth = node(f"ssh -o BatchMode=yes {sys.argv[6]} hostname").stdout.strip()
rec("results describe the target, not the operations node", facts["hostname"] == truth and any(a["address"] == sys.argv[6] for a in facts["addresses"]), f"hostname={facts['hostname']}")
hosts = call("bot", "list_hosts")["data"]["hosts"]
rec("bot lists only its host, restricted, two tool groups", [(h["host_id"], h["sensitivity"], h["tool_groups"]) for h in hosts] == [(HOST, "restricted", ["inventory", "resources"])])
a, b = call("bot", "get_disk_usage", host_id=OTHER), call("bot", "get_disk_usage", host_id="no-such-host"); a.pop("request_id"); b.pop("request_id")
rec("bot: out-of-scope host is indistinguishable from a missing one", a == b and a["error"]["code"] == "DENIED")
rec("bot: tool outside its groups denied", call("bot", "read_config", host_id=HOST, path="/etc/hosts")["error"]["code"] == "DENIED")
rec("bot: allowed tool works", "data" in call("bot", "get_resource_usage", host_id=HOST))
rec("ops: /etc/shadow denied; traversal rejected", call("ops", "read_config", host_id=HOST, path="/etc/shadow")["error"]["code"] == "DENIED" and call("ops", "read_config", host_id=HOST, path="/etc/../root/x")["error"]["code"] == "INVALID_ARGUMENT")
rec("no key -> 401; unknown key -> 401", post(None, "tools/list").status_code == 401 and post(None, "tools/list", token=auth.new_token()).status_code == 401)
rec("wrong Host -> 421", post("ops", "tools/list", headers={"Host": "evil.example"}).status_code == 421)
async def sdk():
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client
    f = lambda headers=None, timeout=None, auth=None: httpx.AsyncClient(headers=headers, timeout=timeout or 60, auth=auth, verify=ca)
    async with streamablehttp_client(BASE + "/mcp", headers={"Authorization": "Bearer " + keys["ops"]}, httpx_client_factory=f) as (r, w, _):
        async with ClientSession(r, w) as s:
            init = await s.initialize(); res = await s.call_tool("list_listeners", {"host_id": HOST}); return init.serverInfo.name, res
name, res = asyncio.run(sdk())
rec("MCP SDK client over TLS: initialize + list_listeners", name == "opslens" and not res.isError, f"{len(res.structuredContent['data']['listeners'])} listeners")
aud = json.loads(node("cd opslens-test && ./venv/bin/opslens audit --json --config config.toml").stdout or "[]")
ends = [e for e in aud if e.get("phase") == "END"]
me = {e.get("source") for e in ends}
rec("audit on the operations node: callers and this client's address", {e["subject"] for e in ends} == {"ops", "bot"} and len(me) == 1, f"{len(ends)} calls, source={me}")
rec("denied calls ran no remote command", all(not json.loads(e.get("commands") or "[]") if isinstance(e.get("commands"), str) else not e.get("commands") for e in ends if e["status"] == "DENIED"))
leak = node("cd opslens-test && cat service.log state/audit.sqlite* 2>/dev/null | grep -c -a -F -f token.ops -f token.bot").stdout.strip()
rec("keys absent from the service log and audit store on the operations node", leak == "0", leak)
bad = [n for n, ok in results if not ok]
print(f"{len(results) - len(bad)}/{len(results)} passed"); sys.exit(1 if bad else 0)
