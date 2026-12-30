import json
import os
import sqlite3
import sys
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import datetime
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from opslens import cli
from opslens.audit import AuditStore
from opslens.auth import token_digest
from opslens.config import load


EXAMPLE = Path(__file__).resolve().parents[1] / "contracts/examples/config.http.example.toml"
LIMITED = ["inventory", "resources", "processes", "services", "network"]
ALL_GROUPS = LIMITED + ["files", "logs", "security"]


class HttpCliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "config.toml"
        self.db = self.root / "audit.sqlite"
        self.cert = self.root / "server.crt"
        self.key = self.root / "server.key"
        self.cert.touch()
        self.key.touch(mode=0o600)
        example = EXAMPLE.read_text(encoding="utf-8")
        self.config = example.replace("/var/lib/opslens", str(self.root)).replace(
            "/etc/opslens/tls", str(self.root)
        )
        self.path.write_text(self.config)
        self.path.chmod(0o600)
        self.enterContext(patch.dict(os.environ, OPSLENS_CONFIG=str(self.path)))
        self.server = Mock()
        self.enterContext(patch.dict(sys.modules, {"opslens.server_http": self.server}))

    def invoke(self, *args: str) -> tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def records(self, *args: str) -> list[dict]:
        code, out, err = self.invoke(*args, "--json")
        self.assertEqual((code, err), (0, ""))
        return json.loads(out)

    def assert_startup_error(self, field: str) -> None:
        code, out, err = self.invoke("serve-http")
        self.assertEqual((code, out, len(err.splitlines())), (2, "", 1))
        self.assertIn(field, err)
        self.server.run.assert_not_called()

    def test_missing_server(self):
        self.path.write_text(self.config[:self.config.index("[server]")] +
                             self.config[self.config.index("[defaults]"):])
        self.assert_startup_error("[server]")

    def test_missing_principals(self):
        self.path.write_text(self.config.split("[principals.alice]")[0])
        self.assert_startup_error("principal")

    def test_missing_tls_files(self):
        for path, field in ((self.cert, "tls_cert"), (self.key, "tls_key")):
            with self.subTest(field=field):
                path.unlink()
                self.assert_startup_error(field)
                path.touch(mode=0o600)

    def test_private_key_permissions(self):
        for mode in (0o640, 0o604):
            with self.subTest(mode=mode):
                self.key.chmod(mode)
                self.assert_startup_error("tls_key")

    def test_unwritable_audit_database(self):
        self.db.mkdir()
        self.assert_startup_error("audit database")

    def test_read_only_audit_database_keeps_permissions(self):
        AuditStore(self.db, clock=lambda: 0).close()
        self.db.chmod(0o400)
        self.assert_startup_error("audit database")
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o400)

    def test_unavailable_control_directory(self):
        (self.root / "cm").touch()
        self.assert_startup_error("control directory")

    def test_serve_http(self):
        self.assertEqual(self.invoke("serve-http", "--config", str(self.path)), (0, "", ""))
        self.server.run.assert_called_once_with(load(self.path))
        self.assertTrue(self.db.is_file())
        self.assertTrue((self.root / "cm").is_dir())

    def test_proxy_without_tls(self):
        self.path.write_text(self.config[:self.config.index("[server]")] +
                             '[server]\nlisten = "127.0.0.1:8443"\nbehind_proxy = true\n' +
                             self.config[self.config.index("[defaults]"):])
        self.cert.unlink()
        self.key.unlink()
        self.assertEqual(self.invoke("serve-http"), (0, "", ""))
        self.server.run.assert_called_once_with(load(self.path))

    def test_new_token(self):
        before = set(self.root.iterdir())
        with patch.object(cli, "load") as loader:
            values = set()
            for _ in range(2):
                code, out, err = self.invoke("token", "new")
                self.assertEqual((code, err), (0, ""))
                value, digest = out.splitlines()
                self.assertRegex(value, r"^olt_[A-Za-z0-9_-]{43}$")
                self.assertEqual(digest, f'digest = "{token_digest(value)}"')
                values.add(value)
            loader.assert_not_called()
        self.assertEqual(len(values), 2)
        self.assertEqual(set(self.root.iterdir()), before)

    def test_list_expiry_local_date(self):
        for moment, expired in ((datetime(2027, 6, 30, 23, 59), False), (datetime(2027, 7, 1), True)):
            with patch.object(cli.time, "time", return_value=moment.timestamp()):
                self.assertEqual(self.records("principal", "list"), [
                    {"name": "alice", "expires": "2027-06-30", "expired": expired, "host_count": 3,
                     "tool_groups": None, "min_sensitivity": "standard"},
                    {"name": "inspection-bot", "expires": None, "expired": False, "host_count": 1,
                     "tool_groups": LIMITED, "min_sensitivity": "restricted"},
                ])

    def test_show_effective_access(self):
        self.assertEqual(self.records("principal", "show", "alice"), [
            {"host_id": "app-01", "sensitivity": "standard", "tool_groups": ALL_GROUPS},
            {"host_id": "db-01", "sensitivity": "restricted", "tool_groups": ALL_GROUPS},
            {"host_id": "test-01", "sensitivity": "standard", "tool_groups": ALL_GROUPS},
        ])
        self.assertEqual(self.records("principal", "show", "inspection-bot"), [
            {"host_id": "test-01", "sensitivity": "restricted", "tool_groups": LIMITED},
        ])
        self.assertEqual(self.invoke("principal", "show", "unknown")[:2], (1, ""))
        self.assertFalse(self.db.exists())

    def test_principal_text_excludes_digests(self):
        with patch.object(cli.time, "time", return_value=0):
            for args in (("list",), ("show", "alice"), ("show", "inspection-bot")):
                code, out, err = self.invoke("principal", *args)
                self.assertEqual((code, err), (0, ""))
                self.assertIn("restricted", out)
                for caller in load(self.path).principals.values():
                    self.assertNotIn(caller.digest, out)

    def test_audit_sources_and_auth_filter(self):
        times = iter([0, 10, 60, 61, 62])
        source = "192.0.2.5"
        with closing(AuditStore(self.db, clock=times.__next__)) as store:
            for _ in range(3):
                store.record_auth_failure(source, "invalid")
            store.start("one", "alice", "list_hosts", None, {}, "digest", source=source)
            store.start("two", "local", "list_hosts", None, {}, "digest")
        self.db.chmod(0o400)
        self.assertEqual([row["source"] for row in self.records("audit")], [source, None])
        args = ("audit", "--auth", "--since", "1970-01-01T00:01:00Z")
        self.assertEqual(self.records(*args), [
            {"seq": 2, "ts": 60, "source": source, "reason": "invalid", "count": 2},
        ])
        for command in (args, ("audit",)):
            code, out, err = self.invoke(*command)
            self.assertEqual((code, err), (0, ""))
            self.assertIn("source", out.splitlines()[0])
            self.assertIn(source, out)
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o400)
        self.assertEqual(self.invoke("audit", "--auth", "--host", "app-01")[0], 2)

    def test_read_legacy_database_without_migration(self):
        with closing(AuditStore(self.db, clock=lambda: 0)) as store:
            store.start("one", "local", "list_hosts", None, {}, "digest")
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("ALTER TABLE audit_event DROP COLUMN source")
            db.execute("DROP TABLE auth_event")
            db.execute("UPDATE schema_meta SET version = 1")
        self.assertIsNone(self.records("audit")[0]["source"])
        self.assertEqual(self.records("audit", "--auth"), [])
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT version FROM schema_meta").fetchone(), (1,))
