"""M5 real-host run (contract 0.7.1). Runs ON the operations node as an unprivileged user,
in-process (no HTTP), against the target over real SSH. Read-only: the only thing it opens on
the target is one idle TCP connection to a loopback redis port, to exercise client counting.

usage: python realhost-2026-12-31-m5.py <ssh-user> <identity> <target-address> <unreachable-address> <out-dir>
run with cwd = source root.
"""
import asyncio, json, os, sqlite3, subprocess, sys, time
sys.path.insert(0, os.getcwd())
from contracts.validate import check_result
from opslens import config as config_mod
from opslens.gateway import Gateway

USER, IDENT, TARGET, DEAD, OUT = sys.argv[1:6]
os.makedirs(OUT, exist_ok=True)
results = []
def rec(name, ok, note=""):
    results.append({"name": name, "ok": bool(ok), "note": str(note)})
    print(("PASS " if ok else "FAIL ") + name + (" | " + str(note) if note else ""))

cfg = f"{OUT}/config.toml"
open(cfg, "w").write(f'''[opslens]
state_dir = "{OUT}/state"
[defaults]
user = "{USER}"
identity_file = "{IDENT}"
known_hosts = "{os.path.expanduser('~/.ssh/known_hosts')}"
sudo = false
tool_groups = ["inventory","resources","processes","services","network","files","logs","runtime","cluster","security"]
read_paths = ["/etc"]
log_paths = ["/var/log"]
[hosts.target-04]
address = "{TARGET}"
[hosts.alias-04]
address = "{TARGET}"
[hosts.dead-01]
address = "{DEAD}"
[hosts.nocluster-04]
address = "{TARGET}"
tool_groups = ["inventory", "resources"]
[hosts.meta-04]
address = "{TARGET}"
sensitivity = "metadata_only"
''')
os.chmod(cfg, 0o600)
gw = Gateway(config_mod.load(cfg))

async def call(tool, **args):
    started = time.monotonic()
    res = await gw.call("realtest", tool, args)
    return res, time.monotonic() - started

def valid(tool, res):
    try:
        errors = check_result(res)
    except Exception as exc:  # validator signature differences are a test-rig problem, not a product one
        return False, repr(exc)
    return not errors, errors

async def main():
    # --- list_block_devices
    res, _ = await call("list_block_devices", host_id="target-04")
    ok, errs = valid("list_block_devices", res)
    rec("blockdev: schema valid", ok and "error" not in res, errs)
    data = res.get("data", {})
    devs = {d["kname"]: d for d in data.get("devices", [])}
    rec("blockdev: unused_candidates == [sdb]", data.get("unused_candidates") == ["sdb"], data.get("unused_candidates"))
    rec("blockdev: sdb is 20 GiB, unformatted", devs.get("sdb", {}).get("state") == "unformatted"
        and devs.get("sdb", {}).get("size_bytes") == 20 * 2**30, devs.get("sdb"))
    rec("blockdev: sda has_children, sda2 mounted on /", devs.get("sda", {}).get("state") == "has_children"
        and devs.get("sda2", {}).get("mountpoint") == "/" and devs.get("sda2", {}).get("state") == "mounted")
    rec("blockdev: loop and rom devices not candidates",
        all(devs[k]["type"] not in ("loop", "rom") for k in data.get("unused_candidates", [])))
    rec("blockdev: sda1 (1 MiB bios_grub) below 1 GiB, not a candidate", "sda1" not in data.get("unused_candidates", []),
        devs.get("sda1", {}).get("state"))
    res, _ = await call("list_block_devices", host_id="meta-04")
    rec("blockdev: available on metadata_only host", "error" not in res, res.get("error"))

    # --- get_disk_usage path
    home = f"/home/{USER}/node-middleware"
    res, _ = await call("get_disk_usage", host_id="target-04", path=home)
    ok, errs = valid("get_disk_usage", res)
    look = res.get("data", {}).get("path_lookup")
    rec("path: schema valid", ok, errs)
    rec("path: redis directory is on the root filesystem", bool(look) and look["on_root_filesystem"] is True
        and look["mount"] == "/" and look["path"] == home, look)
    res, _ = await call("get_disk_usage", host_id="target-04")
    rec("path: key absent when path not given", "path_lookup" not in res.get("data", {}))
    res, _ = await call("get_disk_usage", host_id="target-04", path="/no/such/dir-m5")
    gaps = [(g["code"], g["detail"]) for g in res.get("gaps", [])]
    rec("path: missing path -> null + UNSUPPORTED gap, rest returned",
        res.get("data", {}).get("path_lookup", 0) is None and ("UNSUPPORTED", "Path not found or not accessible.") in gaps
        and res["data"].get("filesystems"), gaps)
    res, _ = await call("get_disk_usage", host_id="target-04", path="/etc/shadow")
    rec("path: deny-listed path -> DENIED", res.get("error", {}).get("code") == "DENIED", res.get("error"))
    res, _ = await call("get_disk_usage", host_id="target-04", path="/run")
    look = res.get("data", {}).get("path_lookup")
    rec("path: pseudo filesystem (tmpfs) path returned", bool(look) and look["fstype"] == "tmpfs", look)
    res, _ = await call("get_disk_usage", host_id="target-04", path="/proc/1")
    rec("path: /proc is on the deny list -> DENIED", res.get("error", {}).get("code") == "DENIED", res.get("error"))

    # --- summarize_middleware, one host
    res, took = await call("summarize_middleware", host_ids=["target-04"])
    ok, errs = valid("summarize_middleware", res)
    rec("mw: schema valid (single host)", ok and "error" not in res, errs)
    rec("mw: envelope has no host_id", "host_id" not in res)
    data = res.get("data", {})
    redis = [s for s in data.get("software", []) if s["name"] == "redis"]
    rec("mw: redis has 2 deployments, 2 instances, 1 host",
        bool(redis) and (redis[0]["deployment_count"], redis[0]["instance_count"], redis[0]["host_count"]) == (2, 2, 1), redis)
    deps = [d for d in data.get("deployments", []) if d["software"] == "redis"]
    ports = sorted(p for d in deps for n in d["nodes"] for p in n["listening_ports"])
    rec("mw: without sudo the listener ports of own-uid processes are still attributed", ports == [6379, 6380],
        (ports, data.get("hosts")))
    rec("mw: each redis is single_node", all("single_node" in d["flags"] for d in deps), [d["flags"] for d in deps])
    rec("mw: idle redis flagged no_clients_observed or counts null (never a false 0 with missing data)",
        all(("no_clients_observed" in d["flags"]) == (d["clients"]["other_address_count"] == 0
            and d["clients"]["local_connection_count"] == 0 and not d["clients"]["in_scope_hosts"]) for d in deps),
        [(d["flags"], d["clients"]) for d in deps])
    blob = json.dumps(res)
    rec("mw: no command line in result", "redis-server 127" not in blob and "node-middleware" not in blob)
    print("   single-host took %.1fs; gaps=%s" % (took, [(g["code"], g["detail"]) for g in res.get("gaps", [])]))

    # --- with one local client held open on 6379
    holder = subprocess.Popen(["ssh", "-o", "BatchMode=yes", "-i", IDENT, f"{USER}@{TARGET}",
        "python3 -c \"import socket,time; s=socket.create_connection(('127.0.0.1',6379)); print('up',flush=True); time.sleep(40)\""],
        stdout=subprocess.PIPE, text=True)
    holder.stdout.readline()
    res, _ = await call("summarize_middleware", host_ids=["target-04"])
    holder.terminate()
    by_port = {tuple(n["listening_ports"]): d for d in res.get("data", {}).get("deployments", [])
               if d["software"] == "redis" for n in d["nodes"]}
    a, b = by_port.get((6379,)), by_port.get((6380,))
    rec("mw: local client on 6379 counted, flag removed", bool(a) and a["clients"]["local_connection_count"] == 1
        and "no_clients_observed" not in a["flags"], a and (a["clients"], a["flags"]))
    rec("mw: 6380 still has no clients", bool(b) and "no_clients_observed" in b["flags"], b and (b["clients"], b["flags"]))

    # --- several hosts: duplicate address claim + unreachable host
    res, took = await call("summarize_middleware", host_ids=["target-04", "alias-04", "dead-01"])
    ok, errs = valid("summarize_middleware", res)
    rec("mw: schema valid (three hosts)", ok and "error" not in res, errs)
    hosts = {h["host_id"]: h["status"] for h in res.get("data", {}).get("hosts", [])}
    gaps = [(g["code"], g["detail"]) for g in res.get("gaps", [])]
    rec("mw: unreachable host reported, others ok, partial", hosts.get("dead-01") in ("unavailable", "timeout", "failed")
        and hosts.get("target-04") == "ok" and hosts.get("alias-04") == "ok" and res.get("partial") is True, hosts)
    rec("mw: gap for hosts not inspected", any(c == "UNSUPPORTED" and d.startswith("1 of 3 hosts") for c, d in gaps), gaps)
    rec("mw: gap for address claimed by more than one host",
        ("UNSUPPORTED", "Addresses claimed by more than one host were ignored; deployments may be split.") in gaps, gaps)
    blob = json.dumps(res)
    rec("mw: no target or unreachable address anywhere in result", TARGET not in blob and DEAD not in blob)
    print("   three-host took %.1fs" % took)

    # --- authorization: all-or-nothing, identical bodies, nothing contacted
    def audit_rows():
        db = sqlite3.connect(f"{OUT}/state/audit.sqlite")
        try:
            return db.execute("select count(*) from audit_event").fetchone()[0], db.execute(
                "select commands from audit_event order by rowid desc limit 1").fetchone()[0]
        finally:
            db.close()
    bodies = set()
    untouched = True
    for bad in ("no-such-host", "nocluster-04", "meta-04"):
        for order in (["target-04", bad], [bad, "target-04"]):
            res, _ = await call("summarize_middleware", host_ids=order)
            bodies.add(json.dumps(res.get("error"), sort_keys=True))
            untouched = untouched and audit_rows()[1] in ("[]", None)
    rec("authz: unknown / group off / metadata_only, first or last -> one identical DENIED body",
        len(bodies) == 1 and '"DENIED"' in next(iter(bodies)), bodies)
    rec("authz: denied calls ran no command on any host (audit)", untouched)
    res, _ = await call("summarize_middleware", host_ids=["target-04", "target-04"])
    rec("args: duplicate host ids -> INVALID_ARGUMENT", res.get("error", {}).get("code") == "INVALID_ARGUMENT")
    res, _ = await call("summarize_middleware", host_ids=["dead-01"])
    rec("mw: all hosts failing -> UNAVAILABLE or TIMEOUT", res.get("error", {}).get("code") in ("UNAVAILABLE", "TIMEOUT"),
        res.get("error"))

    # --- audit shape of the last successful multi-host call
    db = sqlite3.connect(f"{OUT}/state/audit.sqlite")
    cols = [r[1] for r in db.execute("pragma table_info(audit_event)")]
    row = db.execute("select * from audit_event where tool='summarize_middleware' and commands like '%alias-04%' "
                     "order by rowid desc limit 1").fetchone()
    db.close()
    rowd = dict(zip(cols, row)) if row else {}
    cmds = json.loads(rowd.get("commands") or "[]")
    rec("audit: one record, host_id empty, every command carries host_id",
        bool(cmds) and not rowd.get("host_id") and all(c.get("host_id") in ("target-04", "alias-04", "dead-01") for c in cmds),
        (rowd.get("host_id"), len(cmds)))
    rec("audit: no sudo used by this unprivileged run", all(not c.get("sudo") for c in cmds))

asyncio.run(main())
gw.close()
json.dump(results, open(f"{OUT}/m5_results.json", "w"), ensure_ascii=False, indent=1)
bad = [r for r in results if not r["ok"]]
print(f"\n{len(results) - len(bad)} PASS / {len(bad)} FAIL")
