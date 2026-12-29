import json
import os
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
