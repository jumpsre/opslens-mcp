"""Local command-line interface for OpsLens."""

import argparse
import asyncio
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import time
from contextlib import closing
from dataclasses import asdict
from datetime import date, datetime, timezone
from itertools import chain
from pathlib import Path

from opslens.audit import AuditStore, _timestamp
from opslens.auth import new_token, token_digest
from opslens.checkhost import check_host
from opslens.config import Config, ConfigError, load
from opslens.executor import control_dir
from opslens.policy import effective_sensitivity, host_in_scope


def _evidence_id(value: str) -> str:
    if not re.fullmatch(r"E-[0-9a-f]{12}", value):
        raise argparse.ArgumentTypeError("Invalid evidence ID")
    return value


def _evidence_ids(value: str) -> list[str]:
    return [_evidence_id(item) for item in value.split(",")]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="opslens")
    parser.add_argument("--config")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="Run the stdio MCP service")
    http = commands.add_parser("serve-http", help="Run the HTTP MCP service")
    token = commands.add_parser("token", help="Generate credentials")
    token.add_subparsers(required=True).add_parser("new", help="Print a new token and its digest")
    principal = commands.add_parser("principal", help="Review HTTP access")
    review = principal.add_subparsers(dest="action", required=True)
    listing = review.add_parser("list", help="List configured principals")
    detail = review.add_parser("show", help="Show effective host permissions")
    detail.add_argument("name")
    check = commands.add_parser("check-host", help="Check a configured host")
    check.add_argument("host_id")
    audit = commands.add_parser("audit", help="List matching audit events")
    filters = audit.add_mutually_exclusive_group()
    filters.add_argument("--auth", action="store_true", help="List authentication failures")
    filters.add_argument("--host", metavar="HOST_ID")
    evidence = commands.add_parser("evidence", help="Inspect or export stored evidence")
    actions = evidence.add_subparsers(dest="action", required=True)
    show = actions.add_parser("show", help="Show evidence and verify its digest")
    show.add_argument("evidence_id", type=_evidence_id, metavar="EVIDENCE_ID")
    export = actions.add_parser("export", help="Export matching evidence to a new JSON file")
    export.add_argument("--out", required=True, metavar="FILE")
    export.add_argument("--ids", type=_evidence_ids, metavar="ID,ID,...")
    for command in (audit, export):
        command.add_argument("--since", type=_timestamp, metavar="ISO8601")
    export.add_argument("--host", metavar="HOST_ID")
    for command in (serve, http, check, audit, evidence, show, export, principal, listing, detail):
        command.add_argument("--config", default=argparse.SUPPRESS)
    for command in (check, audit, show, listing, detail):
        command.add_argument("--json", action="store_true")
    return parser


def _serve(config: Config) -> int:
    try:
        from opslens.server import run
    except ImportError:
        print("Cannot load MCP service. Please install opslens-mcp with its mcp dependency.", file=sys.stderr)
        return 2
    run(config)
    return 0


def _tls_mode(path: str | None, field: str) -> int:
    try:
        mode = os.stat(path).st_mode if path else 0
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Cannot access server.{field} file.") from exc
    if not stat.S_ISREG(mode):
        raise ConfigError(f"server.{field} must be a regular file.")
    return mode


def _serve_http(config: Config) -> int:
    server = config.server
    if server is None:
        raise ConfigError("HTTP service requires [server].")
    if not config.principals:
        raise ConfigError("HTTP service requires at least one principal.")
    if not server.behind_proxy:
        _tls_mode(server.tls_cert, "tls_cert")
        if _tls_mode(server.tls_key, "tls_key") & (stat.S_IRGRP | stat.S_IROTH):
            raise ConfigError("TLS private key (server.tls_key) must not be readable by group or others.")

    control_dir(config)
    try:
        root = Path(config.state_dir)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = root / "audit.sqlite"
        # AuditStore sets mode 0600 on open, even for a privileged process.
        if path.exists() and not path.lstat().st_mode & stat.S_IWUSR:
            raise ConfigError("The audit database is read-only.")
        # Opening AuditStore checks write access and runs schema setup under BEGIN IMMEDIATE.
        AuditStore(path).close()
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        raise ConfigError("Cannot open audit database for writing.") from exc

    try:
        from opslens.server_http import run
    except ImportError as exc:
        raise ConfigError("Cannot load HTTP service. Check the HTTP installation.") from exc
    run(config)
    return 0


def _principal(config: Config, args: argparse.Namespace) -> int:
    if args.action == "list":
        today = date.fromtimestamp(time.time())
        columns = ("name", "expires", "expired", "host_count", "tool_groups", "min_sensitivity")
        rows = [
            {
                "name": caller.name,
                "expires": caller.expires.isoformat() if caller.expires else None,
                "expired": caller.expires is not None and today > caller.expires,
                "host_count": sum(host_in_scope(host, caller) for host in config.hosts.values()),
                "tool_groups": caller.tool_groups,
                "min_sensitivity": caller.min_sensitivity,
            }
            for caller in config.principals.values()
        ]
    else:
        caller = config.principals.get(args.name)
        if caller is None:
            print("Unknown principal.", file=sys.stderr)
            return 1
        columns = ("host_id", "sensitivity", "tool_groups")
        rows = [
            {
                "host_id": host.host_id,
                "sensitivity": effective_sensitivity(host, caller),
                "tool_groups": tuple(group for group in host.tool_groups
                                     if caller.tool_groups is None or group in caller.tool_groups),
            }
            for host in config.hosts.values() if host_in_scope(host, caller)
        ]
    if args.json:
        print(json.dumps(rows))
    else:
        print(*columns, sep="\t")
        for row in rows:
            groups = row["tool_groups"]
            row["tool_groups"] = "*" if groups is None else ",".join(groups) or "-"
            print(*(row[key] if row[key] is not None else "-" for key in columns), sep="\t")
    return 0


def _print_events(events: sqlite3.Cursor, as_json: bool, auth: bool) -> None:
    if as_json:
        print("[", end="")
        for index, event in enumerate(events):
            if index:
                print(",", end="")
            print(json.dumps(dict(event)), end="")
        print("]")
        return
    columns = ("phase", "subject", "host_id", "tool", "status", "request_id", "source")
    if auth:
        columns = ("source", "reason", "count")
    print("time_utc", *columns, sep="\t")
    for event in events:
        timestamp = datetime.fromtimestamp(event["ts"], timezone.utc).isoformat()
        print(timestamp, *(event[key] or "-" for key in columns), sep="\t")


def _show_evidence(row: sqlite3.Row, as_json: bool) -> int:
    # AuditStore hashes the exact UTF-8 JSON bytes persisted in the payload column.
    matches = hashlib.sha256(row["payload"].encode("utf-8")).hexdigest() == row["sha256"]
    digest = "OK" if matches else "MISMATCH"
    try:
        payload = json.loads(row["payload"])
    except json.JSONDecodeError:
        if matches:
            raise
        payload = None
    record = dict(row, payload=payload, digest=digest)
    if as_json:
        print(json.dumps(record))
    else:
        for key, value in record.items():
            if key == "payload":
                value = json.dumps(value, ensure_ascii=False, indent=2)
            print(f"{key}: {value}")
    return int(not matches)


def _export_evidence(path: str, rows: sqlite3.Cursor) -> int:
    first = rows.fetchone()
    if first is None:
        return 1
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("Output file already exists.", file=sys.stderr)
        return 2
    except OSError:
        print("Cannot write evidence file.", file=sys.stderr)
        return 2
    created = os.fstat(fd)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write("[")
            for index, row in enumerate(chain((first,), rows)):
                if index:
                    output.write(",")
                json.dump(dict(row, payload=json.loads(row["payload"])), output, ensure_ascii=False)
            output.write("]\n")
    except (OSError, ValueError, sqlite3.Error, RecursionError):
        # Leave an existing or replaced destination untouched.
        if os.path.samestat(created, os.lstat(path)):
            os.unlink(path)
        print("Cannot export evidence.", file=sys.stderr)
        return 2
    return 0


def _evidence(db: sqlite3.Connection, args: argparse.Namespace) -> int:
    query = """SELECT evidence_id, request_id, tool, host_id, observed_at, sha256, payload
               FROM evidence WHERE expires_at > ?"""
    params: list[float | str] = [time.time()]
    if args.action == "show":
        row = db.execute(query + " AND evidence_id = ?", (*params, args.evidence_id)).fetchone()
        return _show_evidence(row, args.json) if row else 1

    db.create_function("iso_timestamp", 1, _timestamp, deterministic=True)
    if args.since is not None:
        query += " AND iso_timestamp(observed_at) >= ?"
        params.append(args.since)
    if args.host is not None:
        query += " AND host_id = ?"
        params.append(args.host)
    if args.ids is not None:
        query += " AND evidence_id IN (" + ",".join("?" for _ in args.ids) + ")"
        params.extend(args.ids)
    query += " ORDER BY iso_timestamp(observed_at), rowid"
    return _export_evidence(args.out, db.execute(query, params))


def _audit(db: sqlite3.Connection, args: argparse.Namespace) -> int:
    # Read-only CLI queries cannot migrate a version 1 database.
    legacy = db.execute("SELECT max(version) FROM schema_meta").fetchone()[0] == 1
    if args.auth:
        if legacy:
            print("[]" if args.json else "No audit events.")
            return 0
        query = "SELECT seq, ts, source, reason, count FROM auth_event WHERE 1"
    else:
        query = """SELECT seq, request_id, phase, ts, subject, tool, host_id, arguments, status,
                          commands, duration_ms, bytes_out, redactions, config_digest, """
        query += "NULL AS source" if legacy else "source"
        query += " FROM audit_event WHERE 1"
    params = []
    if args.host is not None:
        query += " AND host_id = ?"
        params.append(args.host)
    if args.since is not None:
        query += " AND ts >= ?"
        params.append(args.since)
    query += " ORDER BY ts, seq"
    _print_events(db.execute(query, params), args.json, args.auth)
    return 0


def _read_records(config: Config, args: argparse.Namespace) -> int:
    path = Path(config.state_dir) / "audit.sqlite"
    try:
        if path.is_symlink():
            raise OSError("Invalid audit file")
        if not path.exists():
            if args.command == "evidence":
                return 1
            print("[]" if args.json else "No audit events.")
            return 0
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            if args.command == "evidence":
                return _evidence(db, args)
            return _audit(db, args)
    except (OSError, sqlite3.Error, ValueError, OverflowError):
        print("Cannot read audit database.", file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)
    if args.command == "token":
        value = new_token()
        print(value)
        print(f'digest = "{token_digest(value)}"')
        return 0
    path = args.config or os.environ.get("OPSLENS_CONFIG") or "~/.config/opslens/config.toml"
    try:
        config = load(path)
        if args.command in ("audit", "evidence"):
            return _read_records(config, args)
        if args.command == "principal":
            return _principal(config, args)
        if args.command == "serve-http":
            return _serve_http(config)
        control_dir(config)
        if args.command == "serve":
            return _serve(config)
        checks = asyncio.run(check_host(config, args.host_id))
    except ConfigError as exc:
        message = " ".join(str(exc).splitlines())
        print(f"opslens: {message}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([asdict(check) for check in checks]))
    else:
        for check in checks:
            print(f"{check.name:<12} {check.status:<4}  {check.detail}")
    return int(any(check.status == "FAIL" for check in checks))


if __name__ == "__main__":
    sys.exit(main())
