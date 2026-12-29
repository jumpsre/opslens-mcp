"""Local command-line interface for OpsLens."""

import argparse
import asyncio
import json
import os
import sqlite3
import sys
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from opslens.checkhost import check_host
from opslens.config import Config, ConfigError, load


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="opslens")
    parser.add_argument("--config")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="Run the stdio MCP service")
    check = commands.add_parser("check-host", help="Check a configured host")
    check.add_argument("host_id")
    audit = commands.add_parser("audit", help="List matching audit events")
    audit.add_argument("--since", type=datetime.fromisoformat, metavar="ISO8601")
    audit.add_argument("--host", metavar="HOST_ID")
    for command in (serve, check, audit):
        command.add_argument("--config", default=argparse.SUPPRESS)
    for command in (check, audit):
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


def _print_events(events: sqlite3.Cursor, as_json: bool) -> None:
    if as_json:
        print("[", end="")
        for index, event in enumerate(events):
            if index:
                print(",", end="")
            print(json.dumps(dict(event)), end="")
        print("]")
        return
    columns = ("phase", "subject", "host_id", "tool", "status", "request_id")
    print("time_utc", *columns, sep="\t")
    for event in events:
        timestamp = datetime.fromtimestamp(event["ts"], timezone.utc).isoformat()
        print(timestamp, *(event[key] or "-" for key in columns), sep="\t")


def _audit(config: Config, args: argparse.Namespace) -> int:
    path = Path(config.state_dir) / "audit.sqlite"
    query = """SELECT seq, request_id, phase, ts, subject, tool, host_id, arguments, status,
                      commands, duration_ms, bytes_out, redactions, config_digest
               FROM audit_event WHERE 1"""
    params = []
    if args.host is not None:
        query += " AND host_id = ?"
        params.append(args.host)
    if args.since is not None:
        since = args.since
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        query += " AND ts >= ?"
        params.append(since.timestamp())
    query += " ORDER BY ts, seq"
    try:
        if path.is_symlink():
            raise OSError("Invalid audit file")
        if not path.exists():
            print("[]" if args.json else "No audit events.")
            return 0
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            _print_events(db.execute(query, params), args.json)
    except (OSError, sqlite3.Error, ValueError, OverflowError):
        print("Cannot read audit database.", file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)
    path = args.config or os.environ.get("OPSLENS_CONFIG") or "~/.config/opslens/config.toml"
    try:
        config = load(path)
        if args.command == "serve":
            return _serve(config)
        if args.command == "audit":
            return _audit(config, args)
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
