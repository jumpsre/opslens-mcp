"""Real-host run: MCP client -> stdio `opslens serve` -> OpenSSH -> remote host. All 27 tools.
usage: run.py <user> <address> <identity_file> <outdir>"""
import asyncio, json, os, pathlib, sqlite3, subprocess, sys, time
sys.path.insert(0, os.getcwd())
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from contracts.validate import check_result
from opslens import catalog

USER, ADDR, IDENT, OUT = sys.argv[1:5]
out = pathlib.Path(OUT); out.mkdir(parents=True, exist_ok=True); (out / "state").mkdir(exist_ok=True)
APPROVED_SUDO = {"net.listen_sudo", "net.conn_sudo", "cron.users_sudo", "ctr.docker_sudo", "acct.lslogins_sudo", "sudo.rules_sudo", "ssh.effective_sudo"}
results = []
def rec(name, ok, note=""):
    results.append((name, ok)); print(("PASS " if ok else "FAIL ") + name + (" | " + note if note else ""))
def remote(cmd):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-i", IDENT, f"{USER}@{ADDR}", cmd], capture_output=True, text=True, timeout=60).stdout
SNAP = "sha256sum /etc/ssh/sshd_config /etc/sysctl.conf /etc/hosts 2>/dev/null; stat -c '%n %Y %s' /etc/ssh/sshd_config /etc/sysctl.conf /etc/hosts ~ /tmp /var/tmp 2>/dev/null; ls -A ~ | sha256sum; find /tmp /var/tmp -maxdepth 1 -user $(id -un) 2>/dev/null | sort | sha256sum"

async def main():
    cfg = out / "config.toml"
    cfg.write_text(f'[opslens]\nstate_dir = "{out / "state"}"\n[defaults]\nuser = "{USER}"\nport = 22\nidentity_file = "{IDENT}"\nknown_hosts = "{os.path.expanduser("~/.ssh/known_hosts")}"\nsudo = true\n'
                   f'tool_groups = ["inventory","resources","processes","services","network","files","logs","runtime","cluster","security"]\nread_paths = ["/etc"]\nlog_paths = ["/var/log"]\n'
                   f'[hosts.real-01]\naddress = "{ADDR}"\n[hosts.restricted]\naddress = "{ADDR}"\nsensitivity = "restricted"\n[hosts.meta]\naddress = "{ADDR}"\nsensitivity = "metadata_only"\n')
    cfg.chmod(0o600)
    before = remote(SNAP)
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": os.getcwd(), "HOME": os.environ["HOME"], **({"XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"]} if os.environ.get("OL_PASS_RUNTIME_DIR") else {})}
    params = StdioServerParameters(command=sys.executable, args=["-m", "opslens.cli", "serve", "--config", str(cfg)], env=env)
    dump = {}
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as c:
            await c.initialize()
            tools = [t.name for t in (await c.list_tools()).tools]
            rec("27 tools listed", len(tools) == 27, str(len(tools)))
            async def call(tool, label=None, host_id="real-01", **a):
                t0 = time.time(); args = dict(a) if tool == "list_hosts" else {"host_id": host_id, **a}
                res = await c.call_tool(tool, args); sc = res.structuredContent; errs = check_result(sc)
                dump[label or tool] = sc; dt = time.time() - t0
                if "error" in sc: note = "ERROR " + json.dumps(sc["error"], ensure_ascii=False)[:160]
                else: note = f"partial={sc['partial']} gaps={[g['code'] + ':' + g.get('field', '') for g in sc['gaps']]} redactions={sc.get('redactions')}"
                return res, sc, errs, f"{dt:.1f}s {note}" + (f" SCHEMA={errs[:2]}" if errs else "")
            def good(res, sc, errs): return (not res.isError) and not errs and sc["partial"] == bool(sc["gaps"])
            async def ok(tool, label=None, **a):
                res, sc, errs, note = await call(tool, label, **a); rec(label or tool, good(res, sc, errs), note); return sc.get("data", {})
            async def err(tool, label, code, reason=None, **a):
                res, sc, errs, note = await call(tool, label, **a)
                rec(label, res.isError and not errs and sc["error"]["code"] == code and (reason is None or sc["error"].get("details", {}).get("reason") == reason), note)

            await ok("list_hosts"); await ok("get_host_facts"); await ok("get_resource_usage"); await ok("get_disk_usage")
            d = await ok("list_processes", sort="mem", limit=15)
            await ok("list_services", scope="running"); await ok("list_services", "list_services[failed]", scope="failed")
            await ok("get_service_detail", unit="ssh.service")
            await ok("list_listeners"); await ok("list_connections"); await ok("get_network_config"); await ok("get_io_stats")
            await ok("get_kernel_params"); await ok("get_scheduled_tasks")
            await ok("read_config", path="/etc/ssh/sshd_config"); await ok("list_directory", path="/etc/ssh")
            await ok("read_journal", unit="ssh.service", since_minutes=1440, max_lines=50)
            await ok("read_journal", "read_journal[kernel]", source="kernel", since_minutes=10080, priority="warning", max_lines=50)
            await ok("read_log", path="/var/log/syslog", max_lines=30); await ok("read_log", "read_log[auth]", path="/var/log/auth.log", max_lines=30, contains="sshd")
            await ok("get_process_detail", "get_process_detail[1]", pid=1)
            procs = d.get("processes", [])
            if procs: await ok("get_process_detail", "get_process_detail[top-mem]", pid=procs[0]["pid"])
            res, sc, errs, note = await call("list_containers")
            rec("list_containers (ok, or PERMISSION_DENIED / UNSUPPORTED)", not errs and (good(res, sc, errs) or sc["error"]["code"] in ("PERMISSION_DENIED", "UNSUPPORTED")), note)
            await ok("get_accounts")
            res, sc, errs, note = await call("get_sudo_rules")
            rec("get_sudo_rules (ok, or PERMISSION_DENIED/sudo_rule)", not errs and (good(res, sc, errs) or sc["error"]["code"] == "PERMISSION_DENIED"), note)
            await ok("get_sshd_config"); await ok("get_firewall_status"); await ok("list_privileged_files"); await ok("get_pending_updates"); await ok("get_cluster_evidence")
            res, sc, errs, note = await call("summarize_access_log", path="/var/log/syslog")
            rec("summarize_access_log on syslog -> UNSUPPORTED/log_format_unsupported", res.isError and not errs and sc["error"].get("details", {}).get("reason") == "log_format_unsupported", note)

            await err("read_config", "deny: /etc/shadow", "DENIED", path="/etc/shadow")
            await err("read_config", "deny: host private key", "DENIED", path="/etc/ssh/ssh_host_ed25519_key")
            await err("read_config", "deny: outside read_paths (~/.bashrc)", "DENIED", path=f"/home/{USER}/.bashrc")
            await err("read_config", "invalid: traversal", "INVALID_ARGUMENT", path="/etc/../root/.ssh/id_rsa")
            await err("read_config", "invalid: shell metachar", "INVALID_ARGUMENT", path="/etc/hosts;id")
            await err("get_service_detail", "invalid: unit injection", "INVALID_ARGUMENT", unit="ssh.service; touch /tmp/opslens-pwned")
            await err("read_log", "deny: restricted host log", "DENIED", host_id="restricted", path="/var/log/syslog")
            for t in ("get_accounts", "get_sudo_rules", "get_sshd_config", "list_privileged_files", "get_cluster_evidence"):
                await err(t, f"deny: metadata_only {t}", "DENIED", host_id="meta")

    (out / "results.json").write_text(json.dumps(dump, ensure_ascii=False, indent=1))
    after = remote(SNAP)
    rec("read-only: remote snapshot identical before/after", before == after and len(before) > 100, f"{len(before.splitlines())} lines")
    rec("injection canary absent on remote", remote("ls /tmp/opslens-pwned 2>&1; echo done").strip().endswith("done") and "No such file" in remote("ls /tmp/opslens-pwned 2>&1"))
    db = sqlite3.connect(str(out / "state" / "audit.sqlite")); rows = db.execute("select phase, status, tool, commands from audit_event order by seq").fetchall()
    starts = sum(1 for x in rows if x[0] == "START"); ends = sum(1 for x in rows if x[0] == "END")
    rec("audit: every call has START and END", starts == ends == len(dump), f"{starts} calls")
    cmds = [cmd for x in rows if x[3] for cmd in json.loads(x[3])]
    rec("audit: only catalog commands executed", bool(cmds) and {c["entry"] for c in cmds} <= set(catalog.ENTRIES), f"{len(cmds)} commands, {len({c['entry'] for c in cmds})} distinct entries")
    rec("audit: sudo flag only on approved entries", {c["entry"] for c in cmds if c.get("sudo")} <= APPROVED_SUDO, ",".join(sorted({c["entry"] for c in cmds if c.get("sudo")})))
    denied = [json.loads(x[3] or "[]") for x in rows if x[0] == "END" and x[1] in ("DENIED", "INVALID_ARGUMENT")]
    rec("audit: lexically rejected / denied calls ran zero remote commands", all(not d for d in denied), f"{len(denied)} calls, with commands: {sum(1 for d in denied if d)}")
    (out / "commands.json").write_text(json.dumps(cmds, ensure_ascii=False, indent=1))
    p = subprocess.run([sys.executable, "-m", "opslens.cli", "check-host", "real-01", "--json", "--config", str(cfg)], capture_output=True, text=True, env=env)
    (out / "check-host.json").write_text(p.stdout); print("check-host rc", p.returncode); print(p.stdout[:3000]); print(p.stderr[-500:])
asyncio.run(main())
bad = [n for n, ok in results if not ok]
print(f"{len(results) - len(bad)}/{len(results)} passed"); sys.exit(1 if bad else 0)
