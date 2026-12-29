"""M3 full-chain smoke: MCP client -> stdio `opslens serve` subprocess -> real SSH (loopback sshd) -> this machine. 27 tools."""
import asyncio, json, os, random, sqlite3, subprocess, sys, time
sys.path.insert(0, os.getcwd())
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from contracts.validate import check_result
from opslens import catalog
from opslens.parsers import cluster as cluster_parser, sshd as sshd_parser
from tests.sshd_fixture import sshd_fixture

V = "S3cr3t-" + "EXAMPLE"
APPROVED_SUDO = {"net.listen_sudo", "net.conn_sudo", "cron.users_sudo", "ctr.docker_sudo", "acct.lslogins_sudo", "sudo.rules_sudo", "ssh.effective_sudo"}
results = []
def rec(name, ok, note=""):
    results.append((name, ok)); print(("PASS " if ok else "FAIL ") + name + (" | " + note if note else ""))

async def main():
    async with sshd_fixture() as server:
        root = server.state_dir; logs = root / "logs"; logs.mkdir()
        random.seed(3); t0 = 1798534800; lines = []; expect = {"2xx": 0, "4xx": 0, "5xx": 0}
        for i in range(4000):
            ts = time.strftime("%d/%b/%Y:%H:%M:%S +0800", time.gmtime(t0 + i // 8 + 8 * 3600)); st = random.choices([200, 404, 502], [90, 6, 4])[0]
            expect[f"{st // 100}xx"] += 1
            lines.append(f'192.0.2.{i % 5 + 1} - - [{ts}] "GET /api/orders{"?token=" + V if i % 11 == 0 else ""} HTTP/1.1" {st} 512 "-" "curl/8.0"')
        (logs / "access.log").write_text("\n".join(lines) + "\n"); (logs / "app.log").write_text("plain log\nnot an access log\nthird\n")
        host = server.host; cfg = root / "config.toml"; me = host.user
        cfg.write_text(f'[opslens]\nstate_dir = "{root}"\n[defaults]\nuser = "{host.user}"\nport = {host.port}\nidentity_file = "{host.identity_file}"\nknown_hosts = "{host.known_hosts}"\nsudo = true\n'
                       f'tool_groups = ["inventory","resources","processes","services","network","files","logs","runtime","cluster","security"]\nlog_paths = ["{logs}"]\n'
                       f'[hosts.local-01]\naddress = "127.0.0.1"\n[hosts.restricted]\naddress = "127.0.0.1"\nsensitivity = "restricted"\n[hosts.meta]\naddress = "127.0.0.1"\nsensitivity = "metadata_only"\n')
        cfg.chmod(0o600)
        env = {"PATH": os.environ["PATH"], "PYTHONPATH": os.getcwd(), "HOME": str(root)}
        params = StdioServerParameters(command=sys.executable, args=["-m", "opslens.cli", "serve", "--config", str(cfg)], env=env)
        blob = []; evidence = []
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as c:
                await c.initialize()
                tools = [t.name for t in (await c.list_tools()).tools]
                rec("27 tools listed", len(tools) == 27, str(len(tools)))
                async def call(tool, host_id="local-01", **a):
                    res = await c.call_tool(tool, {"host_id": host_id, **a}); sc = res.structuredContent; blob.append(json.dumps(sc, ensure_ascii=False))
                    if "evidence_id" in sc: evidence.append(sc["evidence_id"])
                    return res, sc, check_result(sc)
                def good(res, sc, errs): return (not res.isError) and not errs and sc["partial"] == bool(sc["gaps"])
                def note(sc): return "error" in sc and json.dumps(sc["error"])[:110] or f"partial={sc['partial']} gaps={[g['code'] + ':' + g.get('field', '') for g in sc['gaps']]}"

                res, sc, errs = await call("get_accounts")
                d = sc.get("data", {}); users = [a["user"] for a in d.get("accounts", [])]
                consistent = d.get("password_status_available") or (all(a["password_empty"] is None for a in d["accounts"]) and any(g.get("field") == "accounts[].password_empty" for g in sc["gaps"]))
                rec("get_accounts (current user listed; status fields consistent with availability)", good(res, sc, errs) and me in users and bool(consistent) and "root" in d["uid0_accounts"], note(sc) + f" avail={d.get('password_status_available')}")
                rec("get_accounts never returns a hash-like field", not any(k for a in d.get("accounts", []) for k in a if "hash" in k) and "$6$" not in blob[-1] and "$y$" not in blob[-1])
                res, sc, errs = await call("get_sudo_rules")
                rec("get_sudo_rules (ok, or PERMISSION_DENIED/sudo_rule)", not errs and (good(res, sc, errs) or (sc["error"]["code"] == "PERMISSION_DENIED" and sc["error"]["details"]["reason"] == "sudo_rule") or sc["error"]["code"] == "UNSUPPORTED"), note(sc))
                res, sc, errs = await call("get_sshd_config")
                ok = good(res, sc, errs) and set(sc["data"]["settings"]) <= set(sshd_parser.SSHD_KEYS) and (sc["data"]["source"] == "effective" or any(g.get("field") == "settings" for g in sc["gaps"]))
                rec("get_sshd_config (whitelisted keys only; file source carries a gap)", ok or (not errs and res.isError and sc["error"]["code"] == "PERMISSION_DENIED"), note(sc) + (f" source={sc['data']['source']} keys={len(sc['data']['settings'])}" if "data" in sc else ""))
                res, sc, errs = await call("get_firewall_status")
                rec("get_firewall_status (five services, no rules field)", good(res, sc, errs) and len(sc["data"]["services"]) == 5 and "rules" not in sc["data"], f"any_active={sc['data']['any_active']}")
                res, sc, errs = await call("list_privileged_files")
                s = sc["data"]["setid"]
                rec("list_privileged_files (set-id files found, some common)", good(res, sc, errs) and len(s) > 0 and all(x["setuid"] or x["setgid"] for x in s) and any(x["common"] for x in s), note(sc) + f" setid={sc['data']['setid_count']} ww={sc['data']['world_writable_count']}")
                res, sc, errs = await call("get_pending_updates")
                rec("get_pending_updates (ok, or UNSUPPORTED/package_manager_unsupported)", not errs and (good(res, sc, errs) or sc["error"].get("details", {}).get("reason") == "package_manager_unsupported"), note(sc) + (f" cache_age_h={sc['data']['cache_age_hours']} total={sc['data']['total_count']}" if "data" in sc else ""))
                res, sc, errs = await call("get_cluster_evidence")
                known = {x.name for x in cluster_parser.KNOWN_SOFTWARE}
                rec("get_cluster_evidence (only known software names)", good(res, sc, errs) and all(x["name"] in known for x in sc["data"]["components"]), note(sc) + f" components={[x['name'] for x in sc['data']['components']]}")
                res, sc, errs = await call("summarize_access_log", path=str(logs / "access.log"), top=3)
                d = sc.get("data", {})
                exact = d.get("parsed_lines") == 4000 and d.get("status_classes", {}).get("2xx") == expect["2xx"] and d["status_classes"]["4xx"] == expect["4xx"] and d["status_classes"]["5xx"] == expect["5xx"] and d["top_paths"][0] == {"path": "/api/orders", "count": 4000, "errors_5xx": expect["5xx"]} and len(d["top_clients"]) == 3
                rec("summarize_access_log (counts exactly match the generated log)", good(res, sc, errs) and exact, f"parsed={d.get('parsed_lines')} classes={d.get('status_classes')} rpm={d.get('requests_per_minute')}")
                rec("summarize_access_log returns no query string and no secret", "?" not in blob[-1] and V not in blob[-1] and "curl/8.0" not in blob[-1])
                res, sc, errs = await call("summarize_access_log", path=str(logs / "app.log"))
                rec("summarize_access_log non-access log -> UNSUPPORTED/log_format_unsupported", res.isError and not errs and sc["error"].get("details", {}).get("reason") == "log_format_unsupported")
                for name, kw, code in [("summarize_access_log outside log_paths -> DENIED", dict(path="/etc/passwd"), "DENIED"),
                                       ("summarize_access_log traversal -> INVALID_ARGUMENT", dict(path=str(logs) + "/../../etc/shadow"), "INVALID_ARGUMENT"),
                                       ("summarize_access_log on restricted host -> DENIED", dict(host_id="restricted", path=str(logs / "access.log")), "DENIED")]:
                    res, sc, errs = await call("summarize_access_log", **kw); rec(name, res.isError and not errs and sc["error"]["code"] == code)
                for t in ("get_accounts", "get_sudo_rules", "get_sshd_config", "list_privileged_files", "get_cluster_evidence"):
                    res, sc, errs = await call(t, host_id="meta"); rec(f"metadata_only host: {t} -> DENIED", res.isError and not errs and sc["error"]["code"] == "DENIED")
                res, sc, errs = await call("get_firewall_status", host_id="meta"); rec("metadata_only host: get_firewall_status allowed", good(res, sc, errs))
                res, sc, errs = await call("get_cluster_evidence", host_id="restricted")
                rec("restricted host: cluster hints withheld", good(res, sc, errs) and all(x["hints"] == [] for x in sc["data"]["components"]) and any(g["code"] == "WITHHELD_BY_POLICY" for g in sc["gaps"]))
                res, sc, errs = await call("get_accounts", user="root"); rec("extra argument -> INVALID_ARGUMENT", res.isError and sc["error"]["code"] == "INVALID_ARGUMENT")
                res, sc, errs = await call("get_firewall_rules"); rec("renamed tool get_firewall_rules -> INVALID_ARGUMENT", res.isError and sc["error"]["code"] == "INVALID_ARGUMENT")

        rec("no secret in any response", not any(V in b for b in blob))
        dbfile = root / "audit.sqlite"; rec("no secret in audit database file", V.encode() not in dbfile.read_bytes())
        db = sqlite3.connect(str(dbfile)); rows = db.execute("select phase, status, tool, commands from audit_event order by seq").fetchall()
        starts = sum(1 for x in rows if x[0] == "START"); ends = sum(1 for x in rows if x[0] == "END")
        rec("audit: every call has START and END", starts == ends == len(blob), f"{starts} calls")
        cmds = [cmd for x in rows if x[3] for cmd in json.loads(x[3])]
        rec("audit: only catalog commands executed", bool(cmds) and {c["entry"] for c in cmds} <= set(catalog.ENTRIES), f"{len({c['entry'] for c in cmds})} distinct entries")
        rec("audit: sudo flag only on the seven approved entries", {c["entry"] for c in cmds if c.get("sudo")} <= APPROVED_SUDO and all(c.get("sudo") for c in cmds if c["entry"] in APPROVED_SUDO), ",".join(sorted({c["entry"] for c in cmds if c.get("sudo")})))
        denied = [json.loads(x[3] or "[]") for x in rows if x[0] == "END" and x[1] == "DENIED"]
        rec("audit: denied calls ran zero remote commands", len(denied) >= 7 and all(not d for d in denied), f"{len(denied)} denied")
        def cli(*a):
            p = subprocess.run([sys.executable, "-m", "opslens.cli", *a, "--config", str(cfg)], capture_output=True, text=True, env=env); return p.returncode, p.stdout
        rc, out = cli("evidence", "show", evidence[0]); rec("CLI evidence show: digest OK", rc == 0 and "digest: OK" in out)
        dest = root / "evidence.json"; rc, out = cli("evidence", "export", "--out", str(dest))
        rec("CLI evidence export: 0600 file with every successful result", rc == 0 and (os.stat(dest).st_mode & 0o777) == 0o600 and {e["evidence_id"] for e in json.loads(dest.read_text())} == set(evidence), f"{len(evidence)} records")
        rc, out = cli("check-host", "local-01", "--json"); checks = {c["name"]: c["status"] for c in json.loads(out)}
        rec("CLI check-host runs and lists the M3 sudo checks", rc in (0, 1) and checks.get("connect") == "PASS" and {"sudo-logins", "sudo-sudoers", "sudo-sshd"} <= set(checks), json.dumps(checks))
asyncio.run(main())
bad = [n for n, ok in results if not ok]
print(f"{len(results) - len(bad)}/{len(results)} passed"); sys.exit(1 if bad else 0)
