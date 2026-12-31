"""M5 real read-only account run (contract 0.7.1). Client = this machine over HTTPS; service = systemd unit
on the operations node; target reached as opslens-ro with the sudoers template (8 approved commands).
usage: <ssh-to-node> <base-url> <ca-file> <host_id> <other_host_id> <target-ip>   (cwd = project root)"""
import json, os, re, ssl, subprocess, sys, time
sys.path.insert(0, os.getcwd())
import httpx
from contracts.validate import check_result
NODE, BASE, CA, HOST, OTHER, TARGET = sys.argv[1:7]
def node(cmd): return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", NODE, cmd], capture_output=True, text=True, timeout=120).stdout
def target(cmd): return node(f"ssh -o BatchMode=yes {TARGET} {json.dumps(cmd)}")   # admin's own account, ground truth only
keys = {n: node(f"cat opslens-tokens/token.{n}").strip() for n in ("ops", "bot")}
assert all(k.startswith("olt_") for k in keys.values())
ca = ssl.create_default_context(cafile=CA)
results = []
def rec(name, ok, note=""):
    results.append((name, bool(ok))); print(("PASS " if ok else "FAIL ") + name + (" | " + str(note) if note else ""))
def post(who, method, params=None):
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", "Authorization": "Bearer " + keys[who]}
    return httpx.post(BASE + "/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, verify=ca, timeout=150)
def call(who, tool, **a): return post(who, "tools/call", {"name": tool, "arguments": a}).json()["result"]["structuredContent"]
def gaps(sc): return [(g["code"], g["detail"]) for g in sc.get("gaps", [])]
def strip(sc): return json.dumps({k: v for k, v in sc.items() if k != "request_id"}, sort_keys=True)
# /tmp is left out: a background process on this target touches it every ~33 s with OpsLens idle (measured).
SNAP = "stat -c '%n %Y' /var/tmp /etc /etc/sudoers.d /etc/ssh; sha256sum /etc/passwd /etc/group /etc/fstab; lsblk -P -o NAME,FSTYPE,MOUNTPOINT | sha256sum"
SUDO = "grep -a 'sudo:.*opslens-ro' /var/log/auth.log"
before, sudo_before = target(SNAP), len(target(SUDO).splitlines())

tools = [t["name"] for t in post("ops", "tools/list").json()["result"]["tools"]]
rec("service lists 29 tools incl. the two new ones", len(tools) == 29 and {"list_block_devices", "summarize_middleware"} <= set(tools), len(tools))
bot_tools = [t["name"] for t in post("bot", "tools/list").json()["result"]["tools"]]
rec("limited caller sees list_block_devices but not summarize_middleware", "list_block_devices" in bot_tools and "summarize_middleware" not in bot_tools)

B = call("ops", "list_block_devices", host_id=HOST)
rec("blockdev: contract-valid, unused_candidates == [sdb]", not check_result(B) and B["data"]["unused_candidates"] == ["sdb"], B.get("data", {}).get("unused_candidates"))
P = call("ops", "get_disk_usage", host_id=HOST, path="/home")
look = P.get("data", {}).get("path_lookup")
rec("path: /home resolved as opslens-ro, on root filesystem", not check_result(P) and bool(look) and look["on_root_filesystem"], look or gaps(P))
P = call("ops", "get_disk_usage", host_id=HOST, path="/home/dell-coder/node-middleware")   # home is 0750: opslens-ro cannot enter
rec("path: dir inside another user's private home -> null + gap, filesystems still returned", not check_result(P) and P["data"]["path_lookup"] is None
    and ("UNSUPPORTED", "Path not found or not accessible.") in gaps(P) and P["data"]["filesystems"], gaps(P))

M = call("ops", "summarize_middleware", host_ids=[HOST])
rec("mw: contract-valid, no host_id in envelope", not check_result(M) and "host_id" not in M and "error" not in M, M.get("error") or check_result(M))
data = M.get("data", {})
rec("mw: sudo gives full attribution, no ownership gap", data.get("hosts") == [{"host_id": HOST, "status": "ok", "attribution": "full"}]
    and not any(c == "PERMISSION_DENIED" for c, _ in gaps(M)), (data.get("hosts"), gaps(M)))
deps = [d for d in data.get("deployments", []) if d["software"] == "redis"]
ports = sorted(p for d in deps for n in d["nodes"] for p in n["listening_ports"])
rec("mw: another user's redis processes: 2 deployments, ports attributed via sudo", len(deps) == 2 and ports == [6379, 6380], ports)
rec("mw: both single_node + no_clients_observed while idle", all(set(d["flags"]) == {"single_node", "no_clients_observed"} for d in deps), [d["flags"] for d in deps])
truth = sorted(int(x) for x in target("pgrep -x redis-server").split())
rec("mw: pids match ground truth on target", sorted(p for d in deps for n in d["nodes"] for p in n["pids"]) == truth, truth)

holder = subprocess.Popen(["ssh", "-o", "BatchMode=yes", NODE, f"ssh -o BatchMode=yes {TARGET} " + json.dumps(
    "python3 -c \"import socket,time; s=socket.create_connection(('127.0.0.1',6380)); print('up',flush=True); time.sleep(25)\"")], stdout=subprocess.PIPE, text=True)
holder.stdout.readline()
M2 = call("ops", "summarize_middleware", host_ids=[HOST])
holder.wait()
by = {n["listening_ports"][0]: d for d in M2.get("data", {}).get("deployments", []) if d["software"] == "redis" for n in d["nodes"] if n["listening_ports"]}
rec("mw: local client on 6380 counted (1), 6379 unchanged", 6380 in by and by[6380]["clients"]["local_connection_count"] == 1 and "no_clients_observed" not in by[6380]["flags"]
    and "no_clients_observed" in by[6379]["flags"], {p: (d["clients"], d["flags"]) for p, d in by.items()})

M3 = call("ops", "summarize_middleware", host_ids=[HOST, OTHER])
rec("mw: two host ids on one address: both ok, duplicate-address gap, no address in result", not check_result(M3)
    and [h["status"] for h in M3["data"]["hosts"]] == ["ok", "ok"] and any("claimed by more than one host" in d for _, d in gaps(M3)) and TARGET not in json.dumps(M3), gaps(M3))

denied = [call("bot", "summarize_middleware", host_ids=[HOST]),            # tool group not enabled for this caller
          call("bot", "summarize_middleware", host_ids=[OTHER]),           # host outside caller scope
          call("ops", "summarize_middleware", host_ids=[HOST, "no-such-host"]),
          call("ops", "summarize_middleware", host_ids=["no-such-host", HOST]),
          call("bot", "summarize_middleware", host_ids=[HOST, OTHER])]
rec("authz over HTTPS: five denial causes/positions -> one identical DENIED body", len({strip(x) for x in denied}) == 1 and denied[0]["error"]["code"] == "DENIED", {strip(x) for x in denied})
rec("authz: limited caller may list block devices on its own host", "error" not in call("bot", "list_block_devices", host_id=HOST))
rec("authz: limited caller denied on out-of-scope host", call("bot", "list_block_devices", host_id=OTHER).get("error", {}).get("code") == "DENIED")

time.sleep(2)
lines = target(SUDO).splitlines()[sudo_before:]
cmds = sorted({re.sub(r"^/\S*/", "", m.group(1)).strip() for l in lines if (m := re.search(r"COMMAND=(.*)$", l))})
APPROVED = {"ss -H -lntup", "ss -H -tnp state established", "find /var/spool/cron -type f", "docker ps -a --no-trunc --format json", "lslogins -p -a --export --time-format=iso", "passwd -S -a", "cvtsudoers -f json /etc/sudoers", "sshd -T"}
rec("target auth log: sudo ran only approved commands, none refused", bool(cmds) and set(cmds) <= APPROVED and not any("NOT allowed" in l or "command not allowed" in l for l in lines), cmds)
rec("target unchanged (etc, sudoers.d, ssh, passwd, group, fstab, block device layout)", target(SNAP) == before)
bad = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(bad)} PASS / {len(bad)} FAIL")
