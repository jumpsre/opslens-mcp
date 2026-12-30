"""Schema migration and authentication audit tests."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from opslens.audit import AuditStore

_V1_SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE schema_meta (version INTEGER NOT NULL);
INSERT INTO schema_meta(version) VALUES (1);

CREATE TABLE audit_event (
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
CREATE UNIQUE INDEX audit_request_phase ON audit_event(request_id, phase);
CREATE INDEX audit_time ON audit_event(ts);
CREATE INDEX audit_host ON audit_event(host_id, ts);

CREATE TABLE evidence (
    evidence_id TEXT PRIMARY KEY NOT NULL,
    request_id TEXT NOT NULL UNIQUE,
    host_id TEXT,
    tool TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX evidence_host ON evidence(host_id);
CREATE INDEX evidence_expiry ON evidence(expires_at);
COMMIT;
"""


class AuditV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "audit.sqlite"
        self.now = 0.0

    def open_store(self, path: str | Path = ":memory:") -> AuditStore:
        store = AuditStore(path, clock=lambda: self.now, audit_retention_days=1)
        self.addCleanup(store.close)
        return store

    def test_upgrade_and_reopen(self) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript(_V1_SCHEMA)
            db.executemany(
                """INSERT INTO audit_event(request_id, phase, ts, subject, status, config_digest)
                   VALUES (?, ?, ?, 'operator', ?, ?)""",
                [("r", "START", 0, None, "ab" * 32), ("r", "END", 1, "OK", "ab" * 32),
                 ("s", "START", 2, None, "ab" * 32)],
            )
            db.execute("""INSERT INTO evidence VALUES
                          ('e', 'r', NULL, 'inventory', '1970-01-01T00:00:01Z', '{}', ?, 86400)""",
                       ("cd" * 32,))
            db.row_factory = sqlite3.Row
            old_columns = [r["name"] for r in db.execute("PRAGMA table_info(audit_event)")]
            rows = db.execute("SELECT * FROM audit_event ORDER BY seq")
            expected = [dict(row, source=None) for row in rows]

        for attempt in range(2):
            with self.subTest(attempt=attempt), closing(self.open_store(self.path)) as store:
                self.assertEqual(store.list_events(), expected)
                self.assertEqual(store.get_evidence("e")["request_id"], "r")
                self.assertEqual(len(store.list_auth_events()), attempt)
                store.record_auth_failure("192.0.2.1", "missing")
                self.assertEqual(len(store.list_auth_events()), 1)
                with closing(sqlite3.connect(self.path)) as db:
                    self.assertEqual(db.execute("SELECT version FROM schema_meta").fetchall(), [(2,)])
                    columns = [r[1] for r in db.execute("PRAGMA table_info(audit_event)")]
                    self.assertEqual(columns, [*old_columns, "source"])

    def test_upgrade_rolls_back_on_failure(self) -> None:
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(_V1_SCHEMA)
            db.execute("""CREATE TRIGGER fail BEFORE UPDATE ON schema_meta
                          BEGIN SELECT RAISE(ABORT, 'failure'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                self.open_store(self.path)
            self.assertEqual(db.execute("SELECT version FROM schema_meta").fetchall(), [(1,)])
            self.assertNotIn("source", [row[1] for row in db.execute("PRAGMA table_info(audit_event)")])
            self.assertEqual(db.execute("PRAGMA table_info(auth_event)").fetchall(), [])

    def test_new_schema_and_source(self) -> None:
        store = self.open_store(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT version FROM schema_meta").fetchall(), [(2,)])
            columns = [r[1] for r in db.execute("PRAGMA table_info(auth_event)")]
            self.assertEqual(columns, ["seq", "ts", "source", "reason", "count"])
        store.start("http", "operator", None, None, None, "ab" * 32, source="2001:db8::1")
        store.finish("http", "DENIED", [], 0, 0, 0)
        store.start("stdio", "operator", None, None, None, "ab" * 32)
        self.assertEqual([r["source"] for r in store.list_events()], ["2001:db8::1"] * 2 + [None])

    def test_window_carries_suppressed_failures_once(self) -> None:
        store = self.open_store()
        for i in range(100):
            self.now = i * 0.6
            store.record_auth_failure("192.0.2.1", "invalid")
        self.assertEqual(store.list_auth_events(), [
            dict(seq=1, ts=0, source="192.0.2.1", reason="invalid", count=1)
        ])
        for self.now in (60, 120):
            store.record_auth_failure("192.0.2.1", "invalid")
        self.assertEqual([r["count"] for r in store.list_auth_events()], [1, 100, 1])

    def test_independent_keys_filters_and_purge(self) -> None:
        store = self.open_store()
        store.record_auth_failure("192.0.2.1", "missing")
        self.now = 1
        store.record_auth_failure("192.0.2.2", "missing")
        store.record_auth_failure("192.0.2.1", "blocked")
        store.record_auth_failure("192.0.2.1", "expired")
        rows = store.list_auth_events()
        self.assertEqual([r["seq"] for r in rows], [1, 2, 3, 4])
        self.assertEqual(store.list_auth_events("1970-01-01T00:00:01Z"), rows[1:])
        self.assertEqual(store.list_auth_events(1, limit=2), rows[-2:])
        self.assertEqual(store.list_auth_events(limit=0), [])
        with self.assertRaises(ValueError):
            store.list_auth_events(limit=-1)
        store.purge(86401)
        self.assertEqual(store.list_auth_events(), rows[1:])

    def test_invalid_reason(self) -> None:
        store = self.open_store()
        for reason in ("", "INVALID", "unknown", "missing "):
            with self.assertRaises(ValueError):
                store.record_auth_failure("192.0.2.1", reason)
        self.assertEqual(store.list_auth_events(), [])

    def test_two_writers_share_the_window(self) -> None:
        first = self.open_store(self.path)
        second = self.open_store(self.path)
        for self.now in (0, 60):
            first.record_auth_failure("192.0.2.1", "invalid")
            second.record_auth_failure("192.0.2.1", "invalid")
        self.now = 120
        second.record_auth_failure("192.0.2.1", "invalid")
        self.assertEqual([r["count"] for r in first.list_auth_events()], [1, 1, 3])

    def test_future_schema_is_rejected(self) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript(_V1_SCHEMA)
            db.execute("UPDATE schema_meta SET version = 3")
        with self.assertRaises(RuntimeError):
            self.open_store(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT version FROM schema_meta").fetchall(), [(3,)])

    def test_bounded_counters(self) -> None:
        store = self.open_store()
        for i in range(10001):
            store.record_auth_failure(f"2001:db8::{i:x}", "invalid")
        self.assertEqual(len(store._auth_counts), 10000)
        store.record_auth_failure("2001:db8::0", "invalid")
        self.assertEqual(len(store.list_auth_events(limit=10002)), 10001)
