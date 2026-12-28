#!/usr/bin/python3 -I
"""Standalone Linux collector. Install as a root-owned executable with -I."""
import json
import os
import re
import socket
import stat
import subprocess
import sys
from pathlib import Path

LIMIT = 1048576
ACTIONS = ("get_host_info", "list_services", "get_service_config",
           "get_service_status", "list_connections", "list_listeners",
           "get_memory_info", "get_cpu_info", "get_disk_info")


def valid(value):
    return isinstance(value, str) and bool(re.fullmatch("[a-z][a-z0-9_-]{0,47}", value))


def check(condition):
    if not condition:
        raise ValueError("invalid")


def read_json(path):
    parts = Path(path).parts
    check(parts[0] == "/" and ".." not in parts)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open("/", flags | os.O_DIRECTORY)
    try:
        for i, part in enumerate(parts[1:], 2):
            new = os.open(part, flags | (os.O_DIRECTORY if i < len(parts) else 0), dir_fd=fd)
            os.close(fd)
            fd = new
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_size <= LIMIT)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(LIMIT + 1)
        check(len(data) <= LIMIT)
        return json.loads(data)
    finally:
        os.close(fd)


def connections(cfg, listen):
    aliases = set()
    for family, filename in [(socket.AF_INET, "tcp"), (socket.AF_INET6, "tcp6")]:
        path = Path("/proc/net") / filename
        if family == socket.AF_INET6 and not path.exists():
            continue
        with path.open() as rows:
            next(rows)
            for i, line in enumerate(rows):
                check(i < 50000)
                fields = line.split()
                if fields[3] != ("0A" if listen else "01"):
                    continue
                addr, port = fields[1 if listen else 2].split(":")
                raw = b"".join(int(addr[j:j+8], 16).to_bytes(4, sys.byteorder)
                               for j in range(0, len(addr), 8))
                key = f"{socket.inet_ntop(family, raw)}:{int(port, 16)}"
                alias = cfg["endpoints"].get(key)
                if alias:
                    aliases.add(alias)
    return {"endpoints": sorted(aliases)}


def collect(action, args, cfg):
    check(action in ACTIONS and type(args) is dict)
    if action in ("get_service_config", "get_service_status"):
        check(set(args) == {"service_id"} and valid(args["service_id"]))
        service = cfg["services"][args["service_id"]]
        if action == "get_service_status":
            unit = service["unit"]
            check(re.fullmatch(r"[a-zA-Z0-9_@.-]+\.service", unit))
            result = subprocess.run(["/usr/bin/systemctl", "is-active", "--", unit],
                                    env={"LC_ALL": "C"}, capture_output=True, timeout=3)
            state = result.stdout.decode().strip()
            check(state in ("active", "inactive", "failed", "activating", "deactivating", "reloading"))
            return {"state": state}
        config = read_json(service["file"])
        upstreams = set()
        for keys in service["fields"]:
            item = config
            for key in keys:
                item = item[key]
            upstreams.add(cfg["endpoints"][item])
        return {"upstreams": sorted(upstreams)}
    check(not args)
    if action == "get_host_info":
        return {"linux": int(sys.platform == "linux"), "uptime_s": int(float(
            Path("/proc/uptime").read_text().split()[0]))}
    if action == "list_services":
        return {"services": sorted(cfg["services"])}
    if action in ("list_connections", "list_listeners"):
        return connections(cfg, action == "list_listeners")
    if action == "get_memory_info":
        mem = dict((line.split(":")[0], int(line.split()[1]))
                   for line in Path("/proc/meminfo").read_text().splitlines())
        return {"total_kib": mem["MemTotal"], "available_kib": mem["MemAvailable"]}
    if action == "get_cpu_info":
        return {"cpus": os.cpu_count(), "load1_milli": int(os.getloadavg()[0]*1000)}
    if action == "get_disk_info":
        fs = os.statvfs("/")
        return {"root_bytes": fs.f_blocks*fs.f_frsize, "available_bytes": fs.f_bavail*fs.f_frsize}
    raise ValueError()


if __name__ == "__main__":
    try:
        action = os.environ.get("SSH_ORIGINAL_COMMAND", "")
        check(action in ACTIONS)
        payload = sys.stdin.buffer.read(1025)
        check(len(payload) <= 1024)
        response = collect(action, json.loads(payload), read_json("/etc/opslens/collector.json"))
        encoded = json.dumps(response)
        check(len(encoded) <= LIMIT)
        print(encoded)
    except Exception:
        sys.exit(1)
