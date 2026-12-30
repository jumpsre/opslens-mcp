"""M4 real-host run. Operations node = this machine (HTTPS service on the tunnel address);
target = remote host over SSH; second client = curl executed ON the remote host, back to the service."""
import asyncio, base64, hashlib, json, os, signal, sqlite3, ssl, subprocess, sys, time
sys.path.insert(0, os.getcwd())
import httpx
from contracts.validate import check_result
from opslens import auth
LISTEN, PORT, TARGET, USER, IDENT, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
os.makedirs(OUT, exist_ok=True)
results = []
def rec(name, ok, note=""):
    results.append((name, ok)); print(("PASS " if ok else "FAIL ") + name + (" | " + str(note) if note else ""))
cert, key = f"{OUT}/tls.crt", f"{OUT}/tls.key"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", key, "-out", cert, "-subj", "/CN=opslens-realtest", "-addext", f"subjectAltName=IP:{LISTEN}"], check=True, capture_output=True)
os.chmod(key, 0o600)
pub = subprocess.run(["openssl", "x509", "-in", cert, "-pubkey", "-noout"], check=True, capture_output=True).stdout
der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub, check=True, capture_output=True).stdout
pin = "sha256//" + base64.b64encode(hashlib.sha256(der).digest()).decode()
keys = {n: auth.new_token() for n in ("ops", "bot")}
cfg = f"{OUT}/config.toml"
open(cfg, "w").write(f'''[opslens]
state_dir = "{OUT}/state"
[server]
listen = "{LISTEN}:{PORT}"
tls_cert = "{cert}"
tls_key = "{key}"
[defaults]
user = "{USER}"
identity_file = "{IDENT}"
known_hosts = "{os.path.expanduser('~/.ssh/known_hosts')}"
sudo = false
tool_groups = ["inventory","resources","processes","services","network","files","logs","runtime","cluster","security"]
read_paths = ["/etc"]
log_paths = ["/var/log"]
[hosts.real-01]
address = "{TARGET}"
labels = {{ env = "test" }}
[hosts.other-01]
address = "{TARGET}"
labels = {{ env = "prod" }}
[principals.ops]
digest = "{auth.token_digest(keys['ops'])}"
hosts = ["*"]
[principals.bot]
digest = "{auth.token_digest(keys['bot'])}"
select = [{{ env = "test" }}]
tool_groups = ["inventory", "resources"]
min_sensitivity = "restricted"
''')
os.chmod(cfg, 0o600)
env = {"PATH": os.environ["PATH"], "PYTHONPATH": os.getcwd(), "HOME": os.environ["HOME"], "XDG_RUNTIME_DIR": os.environ.get("XDG_RUNTIME_DIR", "")}
proc = subprocess.Popen([sys.executable, "-m", "opslens.cli", "serve-http", "--config", cfg], env=env, stderr=open(f"{OUT}/service.log", "w"))
ca = ssl.create_default_context(cafile=cert)
base = f"https://{LISTEN}:{PORT}"
def post(who, method, params=None, token=None):
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if who or token: h["Authorization"] = "Bearer " + (token or keys[who])
    return httpx.post(base + "/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, verify=ca, timeout=60)
def remote_curl(who, body):
    # Runs curl on the remote host. The key travels on stdin (never on a command line) and the
    # server certificate is pinned by public key, so no file is written on the remote host.
    cmd = f"curl -sS -k --pinnedpubkey '{pin}' --max-time 60 -o - -w '\\nHTTP %{{http_code}}' -H @- -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{json.dumps(body)}' {base}/mcp"
    head = ("Authorization: Bearer " + keys[who] + "\n") if who else "X-None: 1\n"
    p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-i", IDENT, f"{USER}@{TARGET}", cmd], input=head, capture_output=True, text=True, timeout=90)
    out, _, code = p.stdout.rpartition("\nHTTP ")
    return int(code or 0), out, p.stderr
try:
    for _ in range(100):
        try:
            if httpx.get(base + "/healthz", verify=ca, timeout=2).status_code == 200: break
        except httpx.HTTPError: time.sleep(0.1)
    else: raise SystemExit("service did not start: " + open(f"{OUT}/service.log").read())
    tools = [t["name"] for t in post("ops", "tools/list").json()["result"]["tools"]]
    rec("ops sees 27 tools over HTTPS", len(tools) == 27, len(tools))
    args = {"get_service_detail": {"unit": "ssh.service"}, "read_config": {"path": "/etc/ssh/sshd_config"}, "list_directory": {"path": "/etc/ssh"},
            "read_journal": {"unit": "ssh.service", "max_lines": 20}, "read_log": {"path": "/var/log/syslog", "max_lines": 20}, "get_process_detail": {"pid": 1},
            "summarize_access_log": {"path": "/var/log/syslog"}}
    ok = bad = 0; detail = []
    for t in tools:
        a = {} if t == "list_hosts" else {"host_id": "real-01", **args.get(t, {})}
        r = post("ops", "tools/call", {"name": t, "arguments": a}); sc = r.json()["result"]["structuredContent"]; errs = check_result(sc)
        expected_error = t in ("list_containers", "get_sudo_rules", "summarize_access_log")
        fine = r.status_code == 200 and not errs and (("error" in sc) == expected_error or "error" not in sc)
        ok += fine; bad += not fine
        if not fine: detail.append((t, sc.get("error"), errs[:1]))
    rec("all 27 tools answer over HTTPS against the real host (contract-valid)", bad == 0, f"{ok} ok, {bad} bad {detail}")
    code, out, err = remote_curl("bot", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_hosts", "arguments": {}}})
    hosts = json.loads(out)["result"]["structuredContent"]["data"]["hosts"] if code == 200 else []
    rec("client on another machine (curl on the target, pinned TLS key): bot lists only its host, restricted", code == 200 and [(h["host_id"], h["sensitivity"]) for h in hosts] == [("real-01", "restricted")], f"http={code} {err[:120]}")
    code, out, _ = remote_curl("bot", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_resource_usage", "arguments": {"host_id": "real-01"}}})
    sc = json.loads(out)["result"]["structuredContent"] if code == 200 else {}
    rec("remote client: bot reads resource usage of its host", "data" in sc and not check_result(sc), f"http={code} mem_used_pct={sc.get('data', {}).get('memory', {}).get('used_pct')}")
    code, out, _ = remote_curl("bot", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_resource_usage", "arguments": {"host_id": "other-01"}}})
    rec("remote client: bot is denied the host outside its scope", code == 200 and json.loads(out)["result"]["structuredContent"]["error"]["code"] == "DENIED")
    code, out, _ = remote_curl("bot", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_config", "arguments": {"host_id": "real-01", "path": "/etc/ssh/sshd_config"}}})
    rec("remote client: bot is denied a tool outside its groups", code == 200 and json.loads(out)["result"]["structuredContent"]["error"]["code"] == "DENIED")
    code, out, _ = remote_curl(None, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    rec("remote client without a key gets 401", code == 401 and json.loads(out) == {"error": "unauthorized"}, f"http={code}")
    r = post(None, "tools/list", token=auth.new_token()); rec("unknown key gets 401", r.status_code == 401)
    r = httpx.post(base + "/mcp", headers={"Host": "evil.example", "Authorization": "Bearer " + keys["ops"]}, json={}, verify=ca); rec("wrong Host header gets 421", r.status_code == 421)
finally:
    proc.send_signal(signal.SIGTERM); rc = proc.wait(30)
log = open(f"{OUT}/service.log").read()
rec("service stopped cleanly on SIGTERM", rc == 0 and "Traceback" not in log, f"rc={rc}")
db = sqlite3.connect(f"{OUT}/state/audit.sqlite")
rows = db.execute("select subject, source, status, commands from audit_event where phase='END'").fetchall()
sources = {(s, src) for s, src, _, _ in rows}
rec("audit records caller and source address for both machines", {s for s, _ in sources} == {"ops", "bot"} and {src for s, src in sources if s == "bot"} == {TARGET}, sorted(sources))
rec("denied calls ran no remote command", all(not json.loads(c or "[]") for _, _, st, c in rows if st == "DENIED"), sum(1 for r in rows if r[2] == "DENIED"))
rec("no sudo attempted (sudo = false)", not any(x.get("sudo") for _, _, _, c in rows for x in json.loads(c or "[]")))
blob = log.encode() + b"".join(open(os.path.join(dp, f), "rb").read() for dp, _, fs in os.walk(f"{OUT}/state") for f in fs if os.path.isfile(os.path.join(dp, f)))
rec("keys appear in neither the service log nor the state directory", not any(k.encode() in blob for k in keys.values()))
rec("auth failures recorded", {r[0] for r in db.execute("select reason from auth_event")} >= {"missing", "invalid"})
bad = [n for n, ok in results if not ok]
print(f"{len(results) - len(bad)}/{len(results)} passed"); sys.exit(1 if bad else 0)
