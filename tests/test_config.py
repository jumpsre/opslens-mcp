import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from opslens.config import Config, ConfigError, load


EXAMPLE = Path(__file__).resolve().parents[1] / "contracts/examples/config.example.toml"


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "config.toml"

    def parse(self, text: str) -> Config:
        self.path.write_text(text, encoding="utf-8")
        self.path.chmod(0o600)
        return load(self.path)

    def test_example(self) -> None:
        raw = EXAMPLE.read_bytes()
        self.path.write_bytes(raw)
        self.path.chmod(0o600)
        config = load(self.path)
        self.assertEqual(config.digest, hashlib.sha256(raw).hexdigest())
        db = config.hosts["db-01"]
        app = config.hosts["app-01"]
        self.assertEqual(db.address, "192.0.2.40")
        self.assertEqual(db.user, "opslens-ro")
        self.assertEqual(db.tool_groups, app.tool_groups)
        self.assertEqual(db.labels["role"], "database")
        self.assertFalse(db.sudo)
        self.assertEqual(db.sensitivity, "restricted")
        self.assertTrue(app.sudo)
        self.assertEqual(app.read_paths, ("/etc/nginx", "/opt/orders/conf"))
        self.assertEqual(app.log_paths, ("/var/log/nginx", "/opt/orders/logs"))
        self.assertEqual(db.read_paths, ())

    def test_builtin_defaults_and_expansion(self) -> None:
        with patch.dict("os.environ", HOME=str(self.path.parent)):
            config = self.parse('[hosts.a]\naddress="2001:0DB8:0::1"')
            self.assertEqual(load("~/config.toml"), config)
        host = config.hosts["a"]
        self.assertEqual(host.address, "2001:db8::1")
        self.assertEqual(host.port, 22)
        self.assertEqual(host.user, "opslens-ro")
        self.assertFalse(host.sudo)
        self.assertEqual(host.sensitivity, "standard")
        self.assertEqual(host.tool_groups, ("inventory", "resources", "processes", "services", "network"))
        self.assertEqual(host.identity_file, str(self.path.parent / ".ssh/opslens_ro_ed25519"))
        self.assertEqual(host.known_hosts, str(self.path.parent / ".config/opslens/known_hosts"))
        self.assertEqual(config.state_dir, str(self.path.parent / ".local/state/opslens"))
        self.assertEqual((config.evidence_retention_days, config.audit_retention_days), (30, 180))
        self.assertEqual((config.calls_per_minute, config.global_concurrency, config.connect_timeout_s),
                         (120, 5, 5))

    def test_merged_required_fields_and_boundaries(self) -> None:
        name = "a" * 48
        paths = ["/" + "x" * 255] * 64
        config = self.parse(f"""
            [limits]
            calls_per_minute = 6000
            global_concurrency = 1
            connect_timeout_s = 60
            [defaults]
            address = "::"
            port = 65535
            user = "custom-ro"
            sudo = true
            sensitivity = "metadata_only"
            tool_groups = ["logs"]
            [hosts.inherited]
            [hosts.{name}]
            sudo = false
            tool_groups = []
            log_paths = {json.dumps(paths)}
        """)
        host = config.hosts[name]
        inherited = config.hosts["inherited"]
        self.assertEqual(inherited.tool_groups, ("logs",))
        self.assertTrue(inherited.sudo)
        self.assertFalse(host.sudo)
        self.assertEqual((host.user, host.sensitivity), ("custom-ro", "metadata_only"))
        self.assertEqual((host.address, host.port, host.tool_groups), ("::", 65535, ()))
        self.assertEqual(host.log_paths, tuple(paths))
        self.assertEqual(config.calls_per_minute, 6000)

    def test_invalid_config(self) -> None:
        for text, field in [
            ("", "hosts"), ("hosts=[]", "hosts"), ("hosts.a=1", "hosts"),
            ("[hosts.a]", "address"), ("[hosts.BAD]", "host_id"),
            ("[hosts.1a]", "host_id"), ("[hosts." + "a" * 49 + "]", "host_id"),
            ("[hosts", "TOML"), ("[hosts]\n[defaults]\nport=0", "port"),
            ("[hosts]\n[opslens]\nstate_dir='local'", "state_dir"),
            ("[hosts]\n[opslens]\naudit_retention_days=-1", "audit_retention_days"),
            ("[hosts]\n[opslens]\nevidence_retention_days=3651", "evidence_retention_days"),
            ("[hosts]\n[limits]\nconnect_timeout_s=true", "connect_timeout_s"),
            ("[hosts]\n[limits]\nglobal_concurrency=51", "global_concurrency"),
            ("[hosts]\n[limits]\ncalls_per_minute=6001", "calls_per_minute"),
        ]:
            with self.subTest(text=text), self.assertRaisesRegex(ConfigError, field):
                self.parse(text)

    def test_unknown_keys(self) -> None:
        for prefix in ("", "opslens.", "limits.", "defaults.", "hosts.a."):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ConfigError, "unknown_option"):
                self.parse(f"{prefix}unknown_option=1\n[hosts.b]\naddress='::1'")

    def test_invalid_host_settings(self) -> None:
        cases = {
            "address": ["example.invalid", "999.0.0.1", "fe80::1%1", 123],
            "port": [True, 22.0, 0, 65536],
            "user": ["", "-root", "a" * 33],
            "identity_file": ["relative"],
            "known_hosts": ["~user/file"],
            "sudo": [1, "false"],
            "sensitivity": ["other"],
            "tool_groups": ["inventory", ["unknown"], [[]]],
            "labels": ["1", '{"bad" = "a b"}', '{"bad" = 3}'],
            "read_paths": [["~/file"], ["/" * 257], ["/"] * 65],
            "log_paths": [["/a\0b"], [False], "/"],
        }
        for key, values in cases.items():
            for value in values:
                literal = value if key == "labels" else json.dumps(value)
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ConfigError, key):
                    self.parse(f"[defaults]\naddress='::1'\n[hosts.a]\n{key}={literal}")

    def test_file_errors(self) -> None:
        with self.assertRaisesRegex(ConfigError, "config"):
            load(self.path)
        self.parse("[hosts]")
        for mode in (0o620, 0o602):
            self.path.chmod(mode)
            with self.subTest(mode=mode), self.assertRaisesRegex(ConfigError, "permissions"):
                load(self.path)

    def test_label_keys(self) -> None:
        key = "A0_-." + "x" * 27
        host = self.parse(f'[hosts.a]\naddress="::1"\nlabels={{"{key}"="a:b"}}').hosts["a"]
        self.assertEqual(host.labels[key], "a:b")
        for invalid in ("", key + "x", "a:b", "a b", "标签", "a\n"):
            with self.subTest(key=invalid), self.assertRaisesRegex(ConfigError, "labels"):
                self.parse(f'[hosts.a]\naddress="::1"\nlabels={{{json.dumps(invalid)}="ok"}}')

    def test_remote_prefixes(self) -> None:
        host = self.parse("""
            [defaults]
            read_paths = ["//etc///nginx/", "/app..v2//"]
            [hosts.a]
            address = "::1"
            log_paths = ["///", "/var//log/"]
        """).hosts["a"]
        self.assertEqual(host.read_paths, ("/etc/nginx", "/app..v2"))
        self.assertEqual(host.log_paths, ("/", "/var/log"))

    def test_invalid_remote_prefixes(self) -> None:
        for field in ("read_paths", "log_paths"):
            for path in ("/etc/../var", "/..", "/etc//..", "relative"):
                with self.subTest(field=field, path=path), self.assertRaisesRegex(ConfigError, field):
                    self.parse(f'[defaults]\n{field}=["/ok","{path}"]\n[hosts.a]\naddress="::1"')
