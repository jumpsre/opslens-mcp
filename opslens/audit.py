"""Synchronous persistence for gateway-validated metadata and redacted envelopes."""

import hashlib
import json
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

_VERSION = 1
_DAY = 86400
_COMMAND_FIELDS = {"name", "entry", "sudo", "exit_code", "duration_ms", "bytes_out"}
_SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS schema_meta (version INTEGER NOT NULL);
INSERT INTO schema_meta(version) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM schema_meta);

CREATE TABLE IF NOT EXISTS audit_event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('START', 'END')),
    ts REAL NOT NULL,
    subject TEXT NOT NULL,
    tool TEXT,
    host_id TEXT,
    arguments TEXT,
    status TEXT,
    commands TEXT,
    duration_ms INTEGER,
    bytes_out INTEGER,
    redactions INTEGER,
    config_digest TEXT NOT NULL,
    CHECK ((phase = 'START') = (status IS NULL))
);
-- Locate the START for finish and prevent duplicate phases.
CREATE UNIQUE INDEX IF NOT EXISTS audit_request_phase ON audit_event(request_id, phase);
-- Time scans support both listing and retention cleanup.
CREATE INDEX IF NOT EXISTS audit_time ON audit_event(ts);
-- Host-filtered CLI listings use the same time ordering.
CREATE INDEX IF NOT EXISTS audit_host ON audit_event(host_id, ts);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY NOT NULL,
    request_id TEXT NOT NULL UNIQUE,
    host_id TEXT,
    tool TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    expires_at REAL NOT NULL
);
-- Find evidence for one host.
CREATE INDEX IF NOT EXISTS evidence_host ON evidence(host_id);
-- Avoid scanning retained payloads during purge.
CREATE INDEX IF NOT EXISTS evidence_expiry ON evidence(expires_at);
"""


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _timestamp(value: str) -> float:
    date = datetime.fromisoformat(value)
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    return date.timestamp()


def _open(path: str) -> sqlite3.Connection:
    if path != ":memory:":
        # Set permissions before SQLite creates any journal files.
        try:
            fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise sqlite3.OperationalError("Invalid audit database file")
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        except OSError as exc:
            raise sqlite3.OperationalError("Cannot open audit database") from exc

    db = sqlite3.connect(path, check_same_thread=False)
    db.row_factory = sqlite3.Row
    try:
        # SQLite date functions round fractional seconds to milliseconds.
        db.create_function("iso_timestamp", 1, _timestamp, deterministic=True)
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta'").fetchone():
            version = db.execute("SELECT max(version) FROM schema_meta").fetchone()[0]
            if version is not None and version > _VERSION:
                raise RuntimeError("Unsupported audit schema version")
        if path != ":memory:" and db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
            raise sqlite3.OperationalError("Cannot enable WAL")
        with db:
            db.executescript(_SCHEMA)
    except BaseException:
        db.close()
        raise
    return db


class AuditStore:
    def __init__(self, path: str | os.PathLike[str], clock: Callable[[], float] = time.time,
                 *, audit_retention_days: int = 180) -> None:
        if audit_retention_days < 1:
            raise ValueError("Invalid audit retention")
        self._retention = audit_retention_days * _DAY
        self._clock = clock
        self._lock = threading.Lock()
        self._path = ":memory:" if os.fspath(path) == ":memory:" else os.path.abspath(path)
        self._db = _open(self._path)

    def start(self, request_id: str, subject: str, tool: str | None, host_id: str | None,
              arguments: Mapping[str, Any] | None, config_digest: str) -> None:
        """Use None for unknown tools, unauthorized hosts and invalid arguments."""
        args = None if arguments is None else _json(dict(arguments))
        with self._lock, self._db:
            # An open WAL can remain writable after the database file becomes read-only.
            if self._path != ":memory:":
                try:
                    mode = os.stat(self._path, follow_symlinks=False).st_mode
                except OSError as exc:
                    raise sqlite3.OperationalError("Cannot access audit database") from exc
                if not stat.S_ISREG(mode) or not mode & stat.S_IWUSR:
                    raise sqlite3.OperationalError("Audit database is not writable")
            self._db.execute(
                """INSERT INTO audit_event
                   (request_id, phase, ts, subject, tool, host_id, arguments, config_digest)
                   VALUES (?, 'START', ?, ?, ?, ?, ?, ?)""",
                (request_id, self._clock(), subject, tool, host_id, args, config_digest),
            )

    def finish(self, request_id: str, status: str, commands: Sequence[Mapping[str, Any]],
               duration_ms: int, bytes_out: int, redactions: int) -> None:
        """Append command metadata only. Never accept raw execution results."""
        metadata = _json([{k: v for k, v in cmd.items() if k in _COMMAND_FIELDS} for cmd in commands])
        with self._lock, self._db:
            cursor = self._db.execute(
                """INSERT INTO audit_event
                   (request_id, phase, ts, subject, tool, host_id, arguments, config_digest,
                    status, commands, duration_ms, bytes_out, redactions)
                   SELECT request_id, 'END', ?, subject, tool, host_id, arguments, config_digest,
                          ?, ?, ?, ?, ?
                   FROM audit_event WHERE request_id = ? AND phase = 'START'""",
                (self._clock(), status, metadata, duration_ms, bytes_out, redactions, request_id),
            )
            if cursor.rowcount != 1:
                raise sqlite3.IntegrityError("Missing START event")

    def put_evidence(self, evidence_id: str, request_id: str, host_id: str | None, tool: str,
                     observed_at: str, payload: dict, retention_days: int) -> None:
        """Persist the exact envelope already redacted by the gateway."""
        if retention_days < 1:
            raise ValueError("Invalid evidence retention")
        data = _json(payload)
        digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
        with self._lock, self._db:
            self._db.execute(
                """INSERT INTO evidence
                   (evidence_id, request_id, host_id, tool, observed_at, payload, sha256, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (evidence_id, request_id, host_id, tool, observed_at, data, digest,
                 self._clock() + retention_days * _DAY),
            )

    def get_evidence(self, evidence_id: str) -> dict[str, Any] | None:
        rows = self.list_evidence(ids=[evidence_id], limit=1)
        return rows[0] if rows else None

    def list_evidence(self, since: float | str | None = None, host_id: str | None = None,
                      ids: Sequence[str] | None = None, limit: int = 10000) -> list[dict[str, Any]]:
        """Return the latest unexpired matches in chronological order, including since."""
        if type(limit) is not int or limit < 0:
            raise ValueError("Invalid evidence limit")
        query = """SELECT evidence_id, request_id, host_id, tool, observed_at, sha256, payload
                   FROM evidence WHERE expires_at > ?"""
        params: list[Any] = []
        if since is not None:
            query += " AND iso_timestamp(observed_at) >= ?"
            params.append(_timestamp(since) if isinstance(since, str) else since)
        if host_id is not None:
            query += " AND host_id = ?"
            params.append(host_id)
        if ids is not None:
            if not ids:
                return []
            query += " AND evidence_id IN (" + ",".join("?" for _ in ids) + ")"
            params.extend(ids)
        query += " ORDER BY iso_timestamp(observed_at) DESC, rowid DESC LIMIT ?"
        with self._lock:
            rows = self._db.execute(query, (self._clock(), *params, limit)).fetchall()
        return [dict(row, payload=json.loads(row["payload"])) for row in reversed(rows)]

    def list_events(self, since: float | str | None = None, host_id: str | None = None,
                    limit: int = 1000) -> list[dict[str, Any]]:
        """Return the latest matching rows in chronological order, including since."""
        if limit < 0:
            raise ValueError("Invalid event limit")
        if isinstance(since, str):
            since = _timestamp(since)
        query = "SELECT * FROM audit_event WHERE 1"
        params: list[Any] = []
        if since is not None:
            query += " AND ts >= ?"
            params.append(since)
        if host_id is not None:
            query += " AND host_id = ?"
            params.append(host_id)
        query += " ORDER BY ts DESC, seq DESC LIMIT ?"
        with self._lock:
            rows = self._db.execute(query, (*params, limit)).fetchall()
        return [dict(row) for row in reversed(rows)]

    def purge(self, now: float) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM evidence WHERE expires_at <= ?", (now,))
            self._db.execute("DELETE FROM audit_event WHERE ts < ?", (now - self._retention,))

    def close(self) -> None:
        with self._lock:
            self._db.close()
