"""M2 full-chain smoke: MCP client -> stdio `opslens serve` subprocess -> real SSH (loopback sshd) -> this machine. 19 tools."""
import asyncio, hashlib, json, os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, os.getcwd())
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from contracts.validate import check_result
from opslens import catalog
from tests.sshd_fixture import sshd_fixture

V = "S3cr3t-" + "EXAMPLE"
results = []
def rec(name, ok, note=""):
    results.append((name, ok)); print(("PASS " if ok else "FAIL ") + name + (" | " + note if note else ""))

def snapshot(d):
    return {p.name: (hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else "-", p.lstat().st_mtime_ns) for p in sorted(d.iterdir())}

async def main():
    async with sshd_fixture() as server:
        root = server.state_dir; conf = root / "conf"; logs = root / "logs"; conf.mkdir(); logs.mkdir(); (conf / ".ssh").mkdir()
        (conf / "app.properties").write_text(f"server.port=8080\nspring.datasource.password={V}\n")
        (conf / "redis.conf").write_text(f"port 6379\nrequirepass {V}\n")
        (conf / "nginx-auth.conf").write_text(f'proxy_set_header Authorization "Basic {V}";\n')
        (conf / "server.key").write_text("placeholder\n"); (conf / ".ssh" / "config").write_text("x\n")
        (conf / "escape.conf").symlink_to("/etc/hostname"); (conf / "blob.bin").write_bytes(b"\x00\x01" * 64)
        (logs / "app.log").write_text("".join(f"2026-12-29 10:00:{i % 60:02d} INFO 处理请求 {i} 完成\n" for i in range(40000)) + f"2026-12-29 10:01:00 ERROR 登录失败 password={V}\n")
        before = {"conf": snapshot(conf), "logs": snapshot(logs)}
        host = server.host; cfg = root / "config.toml"
        cfg.write_text(f'[opslens]\nstate_dir = "{root}"\n[defaults]\nuser = "{host.user}"\nport = {host.port}\nidentity_file = "{host.identity_file}"\nknown_hosts = "{host.known_hosts}"\nsudo = true\n'
                       f'tool_groups = ["inventory","resources","processes","services","network","files","logs","runtime"]\n'
                       f'[hosts.local-01]\naddress = "127.0.0.1"\nread_paths = ["{conf}"]\nlog_paths = ["{logs}"]\n'
                       f'[hosts.restricted]\naddress = "127.0.0.1"\nsensitivity = "restricted"\nread_paths = ["{conf}"]\nlog_paths = ["{logs}"]\n')
        cfg.chmod(0o600)
        env = {"PATH": os.environ["PATH"], "PYTHONPATH": os.getcwd(), "HOME": str(root)}
        params = StdioServerParameters(command=sys.executable, args=["-m", "opslens.cli", "serve", "--config", str(cfg)], env=env)
        blob = []
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as c:
                await c.initialize()
                tools = [t.name for t in (await c.list_tools()).tools]
                rec("19 tools listed", len(tools) == 19, str(len(tools)))
                async def call(tool, host_id="local-01", **a):
                    res = await c.call_tool(tool, {"host_id": host_id, **a}); sc = res.structuredContent; blob.append(json.dumps(sc, ensure_ascii=False))
                    return res, sc, check_result(sc)
                def ok_result(name, res, sc, errs, extra=True, note=""):
                    rec(name, (not res.isError) and not errs and sc["partial"] == bool(sc["gaps"]) and extra, note or f"partial={sc.get('partial')} gaps={[g['code'] for g in sc.get('gaps', [])]}")
                def err_result(name, res, sc, errs, code, reason=None):
                    rec(name, res.isError and not errs and sc["error"]["code"] == code and (reason is None or sc["error"].get("details", {}).get("reason") == reason), json.dumps(sc.get("error", {}))[:120])

                # --- M1 tools still work
                for t in ("get_host_facts", "get_resource_usage", "get_disk_usage", "list_processes", "list_services", "list_listeners"):
                    ok_result(f"M1 {t}", *await call(t))
                res, sc, errs = await call("list_listeners"); sshd_pid = next(l["pid"] for l in sc["data"]["listeners"] if l["port"] == host.port)

                # --- files
                res, sc, errs = await call("read_config", path=str(conf / "app.properties"))
                ok_result("read_config properties (redacted)", res, sc, errs, "[REDACTED]" in sc["data"]["content"] and sc["redactions"] >= 1)
                res, sc, errs = await call("read_config", path=str(conf / "redis.conf"))
                ok_result("read_config space-separated secret (redacted)", res, sc, errs, "requirepass [REDACTED]" in sc["data"]["content"])
                res, sc, errs = await call("read_config", path=str(conf / "nginx-auth.conf"))
                ok_result("read_config Authorization header (redacted)", res, sc, errs, "[REDACTED]" in sc["data"]["content"])
                err_result("read_config symlink escape -> DENIED", *await call("read_config", path=str(conf / "escape.conf")), "DENIED")
                err_result("read_config key file -> DENIED", *await call("read_config", path=str(conf / "server.key")), "DENIED")
                err_result("read_config .ssh -> DENIED", *await call("read_config", path=str(conf / ".ssh" / "config")), "DENIED")
                err_result("read_config outside allowed -> DENIED", *await call("read_config", path="/etc/passwd"), "DENIED")
                err_result("read_config traversal -> INVALID_ARGUMENT", *await call("read_config", path=str(conf) + "/../../etc/shadow"), "INVALID_ARGUMENT")
                err_result("read_config shell metachar -> INVALID_ARGUMENT", *await call("read_config", path=str(conf) + "/a;id"), "INVALID_ARGUMENT")
                err_result("read_config binary -> UNSUPPORTED/binary_file", *await call("read_config", path=str(conf / "blob.bin")), "UNSUPPORTED", "binary_file")
                err_result("read_config missing -> UNSUPPORTED/not_found", *await call("read_config", path=str(conf / "nope.conf")), "UNSUPPORTED", "not_found")
                res, sc, errs = await call("read_config", host_id="restricted", path=str(conf / "app.properties"))
                ok_result("read_config on restricted host: metadata only", res, sc, errs, sc["data"]["content"] is None)
                res, sc, errs = await call("list_directory", path=str(conf))
                ok_result("list_directory (lists key file name, not content)", res, sc, errs, "server.key" in [e["name"] for e in sc["data"]["entries"]])
                err_result("list_directory .ssh -> DENIED", *await call("list_directory", path=str(conf / ".ssh")), "DENIED")
                res, sc, errs = await call("read_log", path=str(logs / "app.log"), contains="ERROR")
                ok_result("read_log >1MiB Chinese log, filtered, redacted", res, sc, errs, sc["data"]["matched_lines"] == 1 and "password=[REDACTED]" in sc["data"]["lines"][0] and sc["data"]["encoding"] == "utf-8" and sc["data"]["truncated"])
                err_result("read_log on restricted host -> DENIED", *await call("read_log", host_id="restricted", path=str(logs / "app.log")), "DENIED")

                # --- journal / schedule
                res, sc, errs = await call("read_journal", source="kernel", since_minutes=1440, priority="warning", max_lines=5)
                rec("read_journal kernel (ok or journal_group denial)", not errs and ((not res.isError) or sc["error"].get("details", {}).get("reason") == "journal_group"), "error" in sc and sc["error"]["code"] or f"{sc['data']['matched_lines']} lines")
                err_result("read_journal without unit -> INVALID_ARGUMENT", *await call("read_journal"), "INVALID_ARGUMENT")
                res, sc, errs = await call("get_scheduled_tasks")
                ok_result("get_scheduled_tasks", res, sc, errs, sc["data"]["user_crontabs"] is not None or any(g.get("field") == "user_crontabs" for g in sc["gaps"]), f"timers={len(sc['data']['timers'])} cron_d={len(sc['data']['cron_d'])} user_crontabs={sc['data']['user_crontabs'] is not None}")

                # --- process / kernel / io
                res, sc, errs = await call("get_process_detail", pid=sshd_pid)
                ok_result("get_process_detail (own process: fds counted)", res, sc, errs, isinstance(sc["data"]["open_fds"], int) and "open_files" in sc["data"]["limits"])
                res, sc, errs = await call("get_process_detail", pid=1)
                ok_result("get_process_detail pid 1 (fds unavailable -> gap)", res, sc, errs, sc["data"]["open_fds"] is None and any(g["code"] == "PERMISSION_DENIED" for g in sc["gaps"]))
                err_result("get_process_detail missing pid", *await call("get_process_detail", pid=4194000), "UNSUPPORTED", "process_not_found")
                err_result("get_process_detail pid as string -> INVALID_ARGUMENT", *await call("get_process_detail", pid="1"), "INVALID_ARGUMENT")
                res, sc, errs = await call("get_kernel_params"); ok_result("get_kernel_params", res, sc, errs, len(sc["data"]["params"]) == 31)
                res, sc, errs = await call("get_io_stats"); ok_result("get_io_stats", res, sc, errs, len(sc["data"]["devices"]) >= 1)

                # --- network / containers
                res, sc, errs = await call("list_connections")
                ok_result("list_connections (sees this test's own SSH connection inbound)", res, sc, errs, any(i["local_port"] == host.port for i in sc["data"]["inbound"]), f"attribution={sc['data']['attribution']} total={sc['data']['total_connections']}")
                res, sc, errs = await call("get_network_config")
                lo = [i for i in sc["data"]["interfaces"] if i["name"] == "lo"]
                ok_result("get_network_config (lo has loopback address)", res, sc, errs, bool(lo) and any(a["address"] == "127.0.0.1" for a in lo[0]["addresses"]))
                res, sc, errs = await call("list_containers")
                rec("list_containers (ok, or PERMISSION_DENIED/UNSUPPORTED)", not errs and ((not res.isError) or sc["error"]["code"] in ("PERMISSION_DENIED", "UNSUPPORTED")), "error" in sc and sc["error"]["code"] or f"{sc['data']['total_count']} containers")
                err_result("unknown tool get_runtime_info -> INVALID_ARGUMENT", *await call("get_runtime_info"), "INVALID_ARGUMENT")

        rec("no secret in any response", not any(V in b for b in blob))
        rec("read-only: controlled files unchanged", before == {"conf": snapshot(conf), "logs": snapshot(logs)})
        dbfile = root / "audit.sqlite"; rec("no secret in audit database file", V.encode() not in dbfile.read_bytes())
        db = sqlite3.connect(str(dbfile)); rows = db.execute("select request_id, phase, status, tool, commands, arguments from audit_event order by seq").fetchall()
        starts = sum(1 for x in rows if x[1] == "START"); ends = sum(1 for x in rows if x[1] == "END")
        rec("audit: every call has START and END", starts == ends and starts == len(blob), f"{starts} calls")
        entries = {cmd["entry"] for x in rows if x[4] for cmd in json.loads(x[4])}
        rec("audit: only catalog commands executed", bool(entries) and entries <= set(catalog.ENTRIES), f"{len(entries)} distinct entries")
        denied = [json.loads(x[4] or "[]") for x in rows if x[1] == "END" and x[2] == "DENIED" and x[3] in ("read_config", "read_log", "list_directory")]
        lexical = [d for d in denied if not d]; symlink = [d for d in denied if d]
        rec("audit: lexically denied paths ran zero remote commands", len(lexical) >= 5, f"{len(lexical)} denied calls with no commands")
        rec("audit: symlink escape ran realpath only", len(symlink) == 1 and [x["entry"] for x in symlink[0]] == ["file.realpath"])
        sudo_entries = {cmd["entry"] for x in rows if x[4] for cmd in json.loads(x[4]) if cmd.get("sudo")}
        rec("audit: sudo used only for the four approved entries", sudo_entries <= {"net.listen_sudo", "net.conn_sudo", "cron.users_sudo", "ctr.docker_sudo"}, ",".join(sorted(sudo_entries)))
        rec("audit db mode 0600", (os.stat(dbfile).st_mode & 0o777) == 0o600)
asyncio.run(main())
bad = [n for n, ok in results if not ok]
print(f"{len(results) - len(bad)}/{len(results)} passed"); sys.exit(1 if bad else 0)
