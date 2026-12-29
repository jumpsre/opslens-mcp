import json
import os
import sqlite3
import sys
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from opslens import cli
from opslens.audit import AuditStore
from opslens.checkhost import Check
from opslens.config import load


class CliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "config.toml"
        self.path.write_text(f'[opslens]\nstate_dir="{self.root}"\n[hosts.node]\naddress="127.0.0.1"\n')
        self.path.chmod(0o600)
        self.enterContext(patch.dict(os.environ, HOME=str(self.root), OPSLENS_CONFIG=str(self.path)))

    def invoke(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_serve_and_config_precedence(self):
        server = Mock()
        with patch.dict(sys.modules, {"opslens.server": server}):
            expected = load(self.path)
            self.assertEqual(self.invoke("serve"), (0, "", ""))
            os.environ["OPSLENS_CONFIG"] = "/missing"
            self.assertEqual(self.invoke("serve", "--config", str(self.path)), (0, "", ""))
            del os.environ["OPSLENS_CONFIG"]
            default = self.root / ".config/opslens/config.toml"
            default.parent.mkdir(parents=True)
            self.path.rename(default)
            self.assertEqual(self.invoke("serve"), (0, "", ""))
            self.assertEqual(server.run.call_count, 3)
            server.run.assert_called_with(expected)

    def test_control_path_error_precedes_serve_and_host_checks(self):
        state = self.root / ("s" * 50)
        self.path.write_text(f'[opslens]\nstate_dir="{state}"\n[hosts.node]\naddress="127.0.0.1"\n')
        os.environ.pop("XDG_RUNTIME_DIR", None)
        with patch.object(cli, "_serve") as serve, patch.object(cli, "check_host") as check:
            for args in (("serve",), ("check-host", "node", "--json")):
                with self.subTest(command=args[0]):
                    code, out, err = self.invoke(*args)
                    self.assertEqual((code, out), (2, ""))
                    self.assertRegex(err, "state_dir is too long.*Shorten state_dir.*XDG_RUNTIME_DIR")
            serve.assert_not_called()
            check.assert_not_called()
        self.assertEqual(self.invoke("audit", "--json"), (0, "[]\n", ""))

    def test_missing_mcp_only_affects_serve(self):
        original = __import__

        def missing(name, *args, **kwargs):
            if name == "opslens.server":
                raise ModuleNotFoundError("EXAMPLE", name="mcp")
            return original(name, *args, **kwargs)

        with patch("builtins.__import__", missing), patch.object(cli, "check_host") as check:
            code, out, err = self.invoke("serve")
            self.assertEqual((code, out, len(err.splitlines())), (2, "", 1))
            self.assertIn("install", err)
            self.assertIn("mcp", err)
            check.return_value = [Check("sudo-ss", "WARN", "Unavailable")]
            code, out, err = self.invoke("check-host", "node")
            self.assertEqual((code, err), (0, ""))
            self.assertIn("WARN", out)
            self.assertEqual(self.invoke("audit", "--json"), (0, "[]\n", ""))

    def test_bad_config_and_arguments(self):
        for args in (("serve",), ("check-host", "node"), ("audit",)):
            code, out, err = self.invoke(*args, "--config", "/missing")
            self.assertEqual((code, out, len(err.splitlines())), (2, "", 1))
        for args in (("report",), ("audit", "--since", "invalid")):
            self.assertEqual(self.invoke(*args)[0], 2)
        self.assertEqual(self.invoke("check-host", "unknown"), (2, "", "opslens: Unknown host_id\n"))

    def test_config_error_identifies_field(self):
        self.path.write_text('[hosts.app-01]\nadress="127.0.0.1"\n')
        for args in (("serve",), ("check-host", "app-01"), ("audit", "--json")):
            with self.subTest(command=args[0]):
                self.assertEqual(self.invoke(*args), (2, "", "opslens: Unknown key hosts.app-01.adress\n"))

    def test_config_error_stays_on_one_line(self):
        self.path.write_text('[hosts.node]\n"bad\\nkey"=1\n')
        self.assertEqual(self.invoke("audit"), (2, "", "opslens: Unknown key hosts.node.bad key\n"))

    def test_config_permissions_error(self):
        self.path.chmod(0o620)
        code, out, err = self.invoke("serve")
        self.assertEqual((code, out, len(err.splitlines())), (2, "", 1))
        self.assertIn("opslens: Unsafe config file permissions", err)

    def test_read_only_audit_export_includes_older_events(self):
        db = self.root / "audit.sqlite"
        with closing(AuditStore(db, clock=lambda: 0)) as store:
            for i in range(1001):
                store.start(str(i), "tester", "get_host_facts", "node", {}, "digest")
        db.chmod(0o400)
        code, out, err = self.invoke("audit", "--json")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(db.stat().st_mode & 0o777, 0o400)
        self.assertEqual([row["seq"] for row in json.loads(out)], list(range(1, 1002)))

    def test_audit_filters_and_metadata_only(self):
        times = iter([0, 60, 61, 62, 63])
        with closing(AuditStore(self.root / "audit.sqlite", clock=times.__next__)) as store:
            for request, host in (("old", "node"), ("current", "node"), ("other", "elsewhere")):
                store.start(request, "tester", "get_host_facts", host, {}, "digest")
            store.finish("current", "OK", [], 1, 5, 0)
            store.put_evidence("id", "current", "node", "get_host_facts", "1970-01-01T00:01:03Z",
                               {"value": "EXAMPLE"}, 1)
        args = ("audit", "--host", "node", "--since", "1970-01-01T01:01:00+01:00")
        code, out, err = self.invoke(*args, "--json")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([(r["request_id"], r["phase"]) for r in json.loads(out)],
                         [("current", "START"), ("current", "END")])
        self.assertNotIn("payload", out)
        self.assertNotIn("EXAMPLE", out)
        code, out, err = self.invoke(*args)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("get_host_facts", out)
        self.assertNotIn("EXAMPLE", out)

    def seed_evidence(self):
        self.enterContext(patch("opslens.cli.time.time", return_value=86400))
        db = self.root / "audit.sqlite"
        with closing(AuditStore(db, clock=lambda: 0)) as store:
            for i, host in enumerate(("node", "node", "other", "node", "node")):
                store.put_evidence(f"E-{i:012x}", str(i), host, "get_host_facts",
                                   f"1970-01-01T00:0{i}:00Z", {"value": "例", "index": i},
                                   1 if i == 4 else 2)
        return db

    def test_evidence_show_and_digest(self):
        db = self.seed_evidence()
        args = ("evidence", "show", "E-000000000001")
        db.chmod(0o400)
        code, out, err = self.invoke(*args)
        self.assertEqual((code, err), (0, ""))
        for value in ("digest: OK", "get_host_facts", "E-000000000001", "value"):
            self.assertIn(value, out)
        self.assertEqual(db.stat().st_mode & 0o777, 0o400)
        code, out, err = self.invoke(*args, "--json")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["payload"], {"value": "例", "index": 1})

    def test_evidence_digest_mismatch(self):
        db = self.seed_evidence()
        args = ("evidence", "show", "E-000000000001")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE evidence SET payload = '{}'")
        code, out, _ = self.invoke(*args)
        self.assertEqual(code, 1)
        self.assertIn("digest: MISMATCH", out)
        code, out, _ = self.invoke(*args, "--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["digest"], "MISMATCH")

    def test_corrupt_payload_and_export(self):
        db = self.seed_evidence()
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE evidence SET payload = 'invalid' WHERE request_id = '1'")
        code, out, _ = self.invoke("evidence", "show", "E-000000000001")
        self.assertEqual(code, 1)
        self.assertIn("digest: MISMATCH", out)
        self.assertNotIn("invalid", out)
        target = self.root / "out.json"
        self.assertEqual(self.invoke("evidence", "export", "--out", str(target))[0], 2)
        self.assertFalse(target.exists())

    def test_evidence_missing_expired_and_invalid(self):
        target = self.root / "out.json"
        export = ("evidence", "export", "--out", str(target))
        show = ("evidence", "show")
        self.assertEqual(self.invoke(*show, "E-ffffffffffff")[0], 1)
        self.assertFalse((self.root / "audit.sqlite").exists())
        self.seed_evidence()
        for key in ("E-ffffffffffff", "E-000000000004"):
            self.assertEqual(self.invoke(*show, key)[0], 1)
            self.assertEqual(self.invoke(*export, "--ids", key)[0], 1)
        for key in ("", "E-123", "E-FFFFFFFFFFFF", "E-000000000001\n"):
            self.assertEqual(self.invoke(*show, key)[0], 2)
            self.assertEqual(self.invoke(*export, "--ids", "E-000000000001," + key)[0], 2)
        self.assertEqual(self.invoke(*export, "--since", "invalid")[0], 2)
        self.assertFalse(target.exists())

    def test_evidence_export_filters_and_exclusive_creation(self):
        self.seed_evidence()
        target = self.root / "out.json"
        args = ("evidence", "export", "--out", str(target))
        ids = ",".join(f"E-{i:012x}" for i in (0, 1, 2, 4))
        code, _, err = self.invoke(*args, "--ids", ids, "--host", "node",
                                   "--since", "1970-01-01T01:01:00+01:00")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        data = target.read_bytes()
        row, = json.loads(data)
        self.assertEqual(set(row), {"evidence_id", "request_id", "tool", "host_id",
                                    "observed_at", "sha256", "payload"})
        self.assertEqual(row["payload"], {"value": "例", "index": 1})
        self.assertEqual(self.invoke(*args)[0], 2)
        self.assertEqual(target.read_bytes(), data)
        target.unlink()
        self.assertEqual(self.invoke(*args)[0], 0)
        self.assertEqual([r["request_id"] for r in json.loads(target.read_bytes())], list("0123"))
