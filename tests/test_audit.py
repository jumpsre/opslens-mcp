"""Audit persistence tests against disposable SQLite databases."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from opslens.audit import AuditStore

DAY = 86400


class AuditTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "audit.sqlite"
        self.now = 0.0
        self.store = AuditStore(self.path, clock=lambda: self.now)
        self.addCleanup(self.store.close)
        self.reader = sqlite3.connect(self.path)
        self.addCleanup(self.reader.close)

    def start(self, request: str, host: str = "node") -> None:
        self.store.start(request, "operator", "inventory", host, {"host_id": host}, "digest")

    def evidence(self, key: str, request: str, days: int) -> None:
        self.store.put_evidence(key, request, "node", "inventory", "2025-01-01T00:00:00Z",
                                {"z": 1, "a": {"b": "示例", "a": False}}, days)

    def test_schema_and_reopen(self) -> None:
        columns = {
            "schema_meta": "version",
            "audit_event": ("seq request_id phase ts subject tool host_id arguments status commands "
                            "duration_ms bytes_out redactions config_digest source"),
            "evidence": "evidence_id request_id host_id tool observed_at payload sha256 expires_at",
        }
        for table, names in columns.items():
            with self.subTest(table=table):
                rows = self.reader.execute(f"PRAGMA table_info({table})")
                self.assertEqual([row[1] for row in rows], names.split())
        self.assertEqual(self.reader.execute("PRAGMA journal_mode").fetchone(), ("wal",))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.start("r")
        self.store.close()
        self.path.chmod(0o644)
        reopened = AuditStore(self.path)
        self.addCleanup(reopened.close)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(reopened.list_events()[0]["request_id"], "r")
        self.assertEqual(self.reader.execute("SELECT version FROM schema_meta").fetchall(), [(2,)])

    def test_future_version(self) -> None:
        with self.reader:
            self.reader.execute("UPDATE schema_meta SET version=3")
        with self.assertRaises(RuntimeError):
            AuditStore(self.path)
        self.assertEqual(self.reader.execute("SELECT version FROM schema_meta").fetchall(), [(3,)])

    def test_schema_rollback_and_retry(self) -> None:
        path = self.path.with_name("retry.sqlite")
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        db.execute("CREATE TABLE evidence (unrelated TEXT)")
        with self.assertRaises(sqlite3.Error):
            AuditStore(path)
        tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        self.assertEqual(tables, [("evidence",)])
        db.execute("DROP TABLE evidence")
        store = AuditStore(path)
        self.addCleanup(store.close)
        self.assertEqual(store.list_events(), [])

    def test_pair_and_command_metadata(self) -> None:
        self.start("r")
        self.assertEqual(self.reader.execute("SELECT phase FROM audit_event").fetchall(), [("START",)])
        cmd = dict(name="sample", sudo=False, exit_code=0, duration_ms=5, bytes_out=8)
        self.store.finish("r", "OK", [dict(cmd, stdout="discard", stderr="discard")], 6, 9, 1)
        start, end = self.store.list_events()
        self.assertEqual([start["phase"], end["phase"]], ["START", "END"])
        for row in (start, end):
            self.assertEqual((row["request_id"], row["subject"], row["tool"], row["config_digest"]),
                             ("r", "operator", "inventory", "digest"))
            self.assertEqual(json.loads(row["arguments"]), {"host_id": "node"})
        self.assertIsNone(start["status"])
        self.assertEqual(json.loads(end["commands"]), [cmd])
        self.assertEqual((end["status"], end["duration_ms"], end["bytes_out"], end["redactions"]),
                         ("OK", 6, 9, 1))

    def test_rejected_request_and_duplicate_phases(self) -> None:
        store = AuditStore(":memory:", clock=lambda: 1)
        self.addCleanup(store.close)
        with self.assertRaises(sqlite3.IntegrityError):
            store.finish("r", "OK", [], 0, 0, 0)
        store.start("r", "operator", None, None, None, "digest")
        store.finish("r", "INVALID_ARGUMENT", [], 0, 0, 0)
        with self.assertRaises(sqlite3.IntegrityError):
            store.start("r", "operator", None, None, None, "digest")
        with self.assertRaises(sqlite3.IntegrityError):
            store.finish("r", "OK", [], 0, 0, 0)
        first, last = store.list_events()
        self.assertEqual(last["status"], "INVALID_ARGUMENT")
        for row in (first, last):
            self.assertEqual((row["tool"], row["host_id"], row["arguments"]), (None, None, None))

    def test_open_and_write_failures(self) -> None:
        with self.assertRaises(sqlite3.Error):
            AuditStore(self.path / "child")
        self.path.chmod(0o400)
        with self.assertRaises(sqlite3.Error):
            self.start("readonly")
        self.path.chmod(0o600)
        self.store._db.execute("PRAGMA query_only=ON")
        with self.assertRaises(sqlite3.Error):
            self.start("r")
        self.assertEqual(self.store.list_events(), [])
        self.store.close()
        with self.assertRaises(sqlite3.Error):
            self.start("closed")

    def test_filters_and_limit(self) -> None:
        self.start("old")
        self.now = 60
        self.start("new")
        self.start("other", "second")
        rows = self.store.list_events("1970-01-01T01:01:00+01:00", "node")
        self.assertEqual([row["request_id"] for row in rows], ["new"])
        self.assertEqual(self.store.list_events(since=60, limit=1)[0]["request_id"], "other")
        self.assertEqual(self.store.list_events(limit=0), [])
        with self.assertRaises(ValueError):
            self.store.list_events(limit=-1)

    def test_evidence_hash_and_uniqueness(self) -> None:
        self.now = 123.5
        self.evidence("e", "r", 2)
        for key, request in [("e", "other"), ("other", "r")]:
            with self.assertRaises(sqlite3.IntegrityError):
                self.evidence(key, request, 1)
        query = "SELECT payload, sha256, expires_at FROM evidence"
        data, digest, expires = self.reader.execute(query).fetchone()
        self.assertEqual(data, '{"a":{"a":false,"b":"示例"},"z":1}')
        self.assertEqual(digest, hashlib.sha256(data.encode()).hexdigest())
        self.assertEqual(expires, 123.5 + 2 * DAY)

    def test_read_evidence_until_expiry(self) -> None:
        self.evidence("e", "r", 1)
        self.store._db.execute("PRAGMA query_only=ON")
        self.now = DAY - 0.001
        expected = {
            "evidence_id": "e", "request_id": "r", "host_id": "node", "tool": "inventory",
            "observed_at": "2025-01-01T00:00:00Z",
            "sha256": hashlib.sha256('{"a":{"a":false,"b":"示例"},"z":1}'.encode()).hexdigest(),
            "payload": {"z": 1, "a": {"b": "示例", "a": False}},
        }
        self.assertEqual(self.store.get_evidence("e"), expected)
        self.assertEqual(self.store.list_evidence(), [expected])
        self.assertIsNone(self.store.get_evidence("missing"))
        self.now = DAY
        self.assertIsNone(self.store.get_evidence("e"))
        self.assertEqual(self.store.list_evidence(ids=["e"]), [])
        self.assertEqual(self.reader.execute("SELECT count(*) FROM evidence").fetchone(), (1,))

    def test_evidence_filters_and_limit(self) -> None:
        for key, host, seconds in (("b", "node", "00.000001"), ("a", "node", "00"), ("c", "other", "01")):
            self.store.put_evidence(key, key, host, "inventory", f"1970-01-01T00:00:{seconds}Z", {}, 1)

        def keys(**filters) -> list[str]:
            return [row["evidence_id"] for row in self.store.list_evidence(**filters)]

        self.assertEqual(keys(), ["a", "b", "c"])
        self.assertEqual(keys(host_id="node"), ["a", "b"])
        self.assertEqual(keys(since=0.000001), ["b", "c"])
        self.assertEqual(keys(since="1970-01-01T01:00:00.000001+01:00", host_id="node",
                              ids=["a", "b", "c"]), ["b"])
        self.assertEqual(keys(ids=["c", "missing", "a", "a"]), ["a", "c"])
        self.assertEqual(keys(ids=[]), [])
        self.assertEqual(keys(ids=["a' OR 1=1 --"]), [])
        self.assertEqual(keys(limit=1), ["c"])
        self.assertEqual(keys(limit=0), [])
        with self.assertRaises(ValueError):
            keys(limit=-1)
        with self.assertRaises(ValueError):
            keys(since="invalid")

    def test_configured_retention(self) -> None:
        with self.assertRaises(ValueError):
            AuditStore(":memory:", audit_retention_days=0)
        with self.assertRaises(ValueError):
            self.evidence("e", "r", -1)
        store = AuditStore(":memory:", clock=lambda: 0, audit_retention_days=1)
        self.addCleanup(store.close)
        store.start("r", "operator", None, None, None, "digest")
        store.purge(DAY + 1)
        self.assertEqual(store.list_events(), [])

    def test_purge_boundaries(self) -> None:
        self.start("old")
        self.evidence("a", "old", 180)
        self.now = 1
        self.start("new")
        self.evidence("b", "new", 181)
        self.store.purge(180 * DAY)
        self.assertEqual(len(self.store.list_events()), 2)
        self.assertEqual(self.reader.execute("SELECT evidence_id FROM evidence").fetchall(), [("b",)])
        self.store.purge(180 * DAY + 1)
        self.assertEqual([row["request_id"] for row in self.store.list_events()], ["new"])
        self.assertEqual(self.reader.execute("SELECT evidence_id FROM evidence").fetchall(), [("b",)])

    def test_atomic_purge(self) -> None:
        self.start("old")
        self.evidence("a", "old", 1)
        self.reader.execute("""CREATE TRIGGER fail BEFORE DELETE ON audit_event
                               BEGIN SELECT RAISE(ABORT, 'failure'); END""")
        with self.assertRaises(sqlite3.Error):
            self.store.purge(181 * DAY)
        self.assertEqual(self.reader.execute("SELECT count(*) FROM evidence").fetchone(), (1,))
        self.assertEqual(len(self.store.list_events()), 1)

    def test_concurrent_pairs(self) -> None:
        def write(index: int) -> None:
            self.start(str(index))
            self.store.finish(str(index), "PARTIAL", [], 1, 2, 0)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(write, range(200)))
        rows = self.store.list_events()
        self.assertEqual(len(rows), 400)
        self.assertEqual({(row["request_id"], row["phase"]) for row in rows},
                         {(str(i), phase) for i in range(200) for phase in ("START", "END")})
