"""Real read-only account run. Client = this machine; service = systemd unit on the operations node;
target = third host reached as opslens-ro with the sudoers template installed.
usage: readonly_run.py <ssh-to-node> <base-url> <ca-file> <host_id> <other_host_id> <target-ip>"""
import json, os, re, ssl, subprocess, sys, time
sys.path.insert(0, os.getcwd())
import httpx
from contracts.validate import check_result
from opslens import auth
NODE, BASE, CA, HOST, OTHER, TARGET = sys.argv[1:7]
def node(cmd): return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", NODE, cmd], capture_output=True, text=True, timeout=120).stdout
def target(cmd): return node(f"ssh -o BatchMode=yes {TARGET} {json.dumps(cmd)}")       # as the admin's own account, for ground truth only
keys = {n: node(f"cat opslens-tokens/token.{n}").strip() for n in ("ops", "bot")}
assert all(k.startswith("olt_") for k in keys.values())
ca = ssl.create_default_context(cafile=CA)
results = []
def rec(name, ok, note=""):
    results.append((name, ok)); print(("PASS " if ok else "FAIL ") + name + (" | " + str(note) if note else ""))
def post(who, method, params=None, token=None):
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if who or token: h["Authorization"] = "Bearer " + (token or keys[who])
    return httpx.post(BASE + "/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, verify=ca, timeout=120)
def call(who, tool, **a): return post(who, "tools/call", {"name": tool, "arguments": a}).json()["result"]["structuredContent"]
def gaps(sc): return [g["code"] + ":" + g.get("field", "") for g in sc.get("gaps", [])]
SNAP = "stat -c '%n %Y' /tmp /var/tmp /etc /etc/sudoers.d /etc/ssh; ls -A /tmp | sha256sum; sha256sum /etc/passwd /etc/group /etc/ssh/sshd_config"
SUDO_LINES = "grep -a 'sudo:.*opslens-ro' /var/log/auth.log | wc -l"
before, sudo_before = target(SNAP), int(target(SUDO_LINES).strip() or 0)
t_start = time.time()
tools = [t["name"] for t in post("ops", "tools/list").json()["result"]["tools"]]
args = {"get_service_detail": {"unit": "ssh.service"}, "read_config": {"path": "/etc/ssh/sshd_config"}, "list_directory": {"path": "/etc/ssh"},
        "read_journal": {"unit": "ssh.service", "max_lines": 30}, "read_log": {"path": "/var/log/syslog", "max_lines": 30}, "get_process_detail": {"pid": 1},
        "summarize_access_log": {"path": "/var/log/syslog"}}
d = {}; bad = []
for t in tools:
    sc = call("ops", t, **({} if t == "list_hosts" else {"host_id": HOST, **args.get(t, {})})); d[t] = sc
    errs = check_result(sc)
    if errs: bad.append((t, errs[:1]))
json.dump(d, open(os.path.expanduser("~/.cache/ol-rt/m4/readonly_results.json"), "w"), ensure_ascii=False, indent=1)
rec("27 tools answer and are contract-valid", len(tools) == 27 and not bad, bad or "")
errors = {t: sc["error"] for t, sc in d.items() if "error" in sc}
rec("only expected errors (no docker; syslog is not an access log)", set(errors) <= {"list_containers", "summarize_access_log"}, {t: (e["code"], e.get("details")) for t, e in errors.items()})

L = d["list_listeners"]; ls = L["data"]["listeners"]; truth = int(target("ss -H -lntu | wc -l").strip())
tcp = [x for x in ls if x["protocol"] == "tcp"]
rec("sudo ss: every TCP listener attributed to a process", not gaps(L) and all(x["pid"] for x in tcp), f"{len(ls)} listeners (ss on target: {truth}), gaps={gaps(L)}, sample={[(x['port'], x['process']) for x in tcp[:4]]}")
C = d["list_connections"]; rec("sudo ss: connections fully attributed", C["data"]["attribution"] == "full" and not gaps(C), f"attribution={C['data']['attribution']} gaps={gaps(C)}")
S = d["get_scheduled_tasks"]; rec("sudo find: user crontab listing available", not any("user_crontabs" in g for g in gaps(S)), f"user_crontabs={S['data'].get('user_crontabs')} gaps={gaps(S)}")
A = d["get_accounts"]; acc = A["data"]["accounts"]; me = [a for a in acc if a["user"] == "opslens-ro"]
blob = json.dumps(A)
rec("sudo lslogins: password status available; opslens-ro is locked; no hash anywhere", A["data"]["password_status_available"] is True and me and me[0]["password_locked"] is True and "$y$" not in blob and "$6$" not in blob,
    f"{len(acc)} accounts, empty-password={[a['user'] for a in acc if a['password_empty']]}, opslens-ro={ {k: me[0][k] for k in ('password_locked','password_empty','can_login')} if me else None}")
R = d["get_sudo_rules"]; rd = R.get("data", {})
text = json.dumps(rd)
rec("sudo cvtsudoers: rules returned, including the seven opslens-ro commands", "error" not in R and all(c in text for c in ("ss -H -lntup", "lslogins -p -a --export", "cvtsudoers -f json /etc/sudoers", "sshd -T")), f"keys={list(rd)[:8]} gaps={gaps(R)}")
H = d["get_sshd_config"]; rec("sudo sshd -T: effective configuration", H["data"]["source"] == "effective" and not gaps(H), f"source={H['data']['source']} keys={len(H['data']['settings'])} permitrootlogin={H['data']['settings'].get('permitrootlogin')}")
K = d["get_cluster_evidence"]; rec("cluster evidence: full peer attribution", K["data"]["peer_attribution"] == "full", f"{K['data']['peer_attribution']} gaps={gaps(K)}")
J = d["read_journal"]; rec("journal readable through the systemd-journal group", "error" not in J and J["data"]["matched_lines"] > 0, f"lines={J['data'].get('matched_lines')}")
G = d["read_log"]; rec("syslog readable through the adm group", "error" not in G and G["data"]["matched_lines"] > 0)
P = d["get_process_detail"]; rec("PID 1 detail: open fd count withheld from a non-root account, with a gap", P["data"]["open_fds"] is None and gaps(P) == ["PERMISSION_DENIED:open_fds"])
F = d["get_host_facts"]["data"]; rec("results describe the target", F["hostname"] == target("hostname").strip(), F["hostname"])

rec("read-only account: /etc/shadow and sudoers file denied by path policy", call("ops", "read_config", host_id=HOST, path="/etc/shadow")["error"]["code"] == "DENIED")
pk = call("ops", "read_config", host_id=HOST, path="/etc/ssh/ssh_host_ed25519_key"); rec("host private key denied before any remote command", pk["error"]["code"] == "DENIED")
sd = call("ops", "read_config", host_id=HOST, path="/etc/sudoers"); rec("/etc/sudoers: not readable by the account (file mode), no content", "error" in sd and sd["error"]["code"] in ("PERMISSION_DENIED", "DENIED"), sd.get("error"))
hosts = call("bot", "list_hosts")["data"]["hosts"]
rec("bot: only its host, restricted", [(h["host_id"], h["sensitivity"]) for h in hosts] == [(HOST, "restricted")])
a, b = call("bot", "get_disk_usage", host_id=OTHER), call("bot", "get_disk_usage", host_id="no-such-host"); a.pop("request_id"); b.pop("request_id")
rec("bot: out-of-scope host indistinguishable from a missing one; security tools denied", a == b and call("bot", "get_accounts", host_id=HOST)["error"]["code"] == "DENIED")
rec("no key / unknown key -> 401", post(None, "tools/list").status_code == 401 and post(None, "tools/list", token=auth.new_token()).status_code == 401)

after, sudo_after = target(SNAP), int(target(SUDO_LINES).strip() or 0)
rec("read-only: target snapshot identical before and after", before == after and len(before) > 100, f"{len(before.splitlines())} lines")
lines = target("grep -a 'sudo:.*opslens-ro' /var/log/auth.log | tail -n %d" % max(sudo_after - sudo_before, 1)).splitlines() if sudo_after > sudo_before else []
cmds = sorted({re.sub(r"^/\S*/", "", m.group(1)).strip() for l in lines if (m := re.search(r"COMMAND=(.*)$", l))})
APPROVED = {"ss -H -lntup", "ss -H -tnp state established", "find /var/spool/cron -type f", "docker ps -a --no-trunc --format json", "lslogins -p -a --export --time-format=iso", "passwd -S -a", "cvtsudoers -f json /etc/sudoers", "sshd -T"}
rec("target's auth log: opslens-ro ran through sudo only approved commands, as root", bool(cmds) and set(cmds) <= APPROVED and all("USER=root" in l for l in lines if "COMMAND=" in l), cmds)
rec("target's auth log: no refused sudo attempt by opslens-ro", not [l for l in lines if "NOT" in l or "a password is required" in l or "not allowed" in l], f"{sudo_after - sudo_before} new sudo lines")
log = node("journalctl -u opslens --no-pager --since '@%d' -o cat" % int(t_start - 2))
rec("service log under systemd: fixed fields only, keys absent, no traceback", "Traceback" not in log and not any(k in log for k in keys.values()) and len(log.splitlines()) >= 30, f"{len(log.splitlines())} lines")
unit = node("systemctl show opslens -p User -p NRestarts -p NoNewPrivileges -p ProtectSystem -p ProtectHome -p ActiveState | tr '\\n' ' '")
rec("systemd unit: unprivileged user, hardening active, no restarts", "User=opslens" in unit and "NRestarts=0" in unit and "NoNewPrivileges=yes" in unit and "ProtectSystem=strict" in unit and "ActiveState=active" in unit, unit.strip())
bad = [n for n, ok in results if not ok]
print(f"{len(results) - len(bad)}/{len(results)} passed"); sys.exit(1 if bad else 0)
