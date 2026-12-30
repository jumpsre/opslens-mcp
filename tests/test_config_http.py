import hashlib
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

from opslens.config import Config, ConfigError, Principal, ServerConfig, load


EXAMPLE = Path(__file__).resolve().parents[1] / "contracts/examples/config.http.example.toml"
DIGEST = "ab" * 32
CALLER = f'[principals.reader]\ndigest="{DIGEST}"\n'
PROXY = '[server]\nlisten="[::1]:65535"\nbehind_proxy=true\n'


class HTTPConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "config.toml"

    def parse(self, text: str, mode: int = 0o600) -> Config:
        self.path.write_text("hosts.a.address='::1'\n" + text, encoding="utf-8")
        self.path.chmod(mode)
        return load(self.path)

    def test_http_example(self) -> None:
        raw = EXAMPLE.read_bytes()
        self.path.write_bytes(raw)
        self.path.chmod(0o600)
        config = load(self.path)
        self.assertEqual(config.digest, hashlib.sha256(raw).hexdigest())
        self.assertEqual(set(config.hosts), {"app-01", "db-01", "test-01"})
        self.assertEqual(config.server, ServerConfig(
            "10.20.0.5", 8443, "/etc/opslens/tls/server.crt", "/etc/opslens/tls/server.key",
            False, ("opslens.ops.example:8443",), 262144, 10, 60, 300,
        ))
        self.assertEqual(config.principals, {
            "alice": Principal("alice", "0" * 64, date(2027, 6, 30), ("test-01",),
                               ({"system": "orders"},), None, "standard", None),
            "inspection-bot": Principal(
                "inspection-bot", "1" * 64, None, (), ({"env": "test"},),
                ("inventory", "resources", "processes", "services", "network"), "restricted", 30,
            ),
        })

    def test_legacy_positional_config(self) -> None:
        config = self.parse("")
        legacy = Config(config.state_dir, 30, 180, 120, 5, 5, config.hosts, config.digest)
        self.assertEqual(legacy, config)
        self.assertIsNone(config.server)
        self.assertEqual(config.principals, {})

    def test_proxy_defaults_and_limits(self) -> None:
        self.assertEqual(self.parse(PROXY).server,
                         ServerConfig("::1", 65535, None, None, True, (), 262144, 10, 60, 300))
        self.assertEqual(self.parse(PROXY.replace("[::1]", "127.0.0.2")).server.host, "127.0.0.2")
        for field, low, high in [
            ("max_request_bytes", 1024, 4194304), ("auth_fail_limit", 1, 1000),
            ("auth_fail_window_s", 1, 3600), ("auth_block_s", 1, 86400),
        ]:
            for value in (low, high):
                with self.subTest(field=field, value=value):
                    self.assertEqual(getattr(self.parse(PROXY + f"{field}={value}").server, field), value)
            for value in (low - 1, high + 1, True):
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ConfigError, field):
                    self.parse(PROXY + f"{field}={json.dumps(value)}")

    def test_tls_paths_without_files(self) -> None:
        with patch.dict("os.environ", HOME=str(self.path.parent)):
            server = self.parse("""
                [server]
                listen = "[2001:db8::1]:1"
                tls_cert = "~/cert"
                tls_key = "~/key"
            """).server
        self.assertEqual(server, ServerConfig("2001:db8::1", 1, str(self.path.parent / "cert"),
                                              str(self.path.parent / "key"), False))

    def test_invalid_listen(self) -> None:
        for value in (1, "localhost:443", "256.0.0.1:443", "127.0.0.1", "127.0.0.1:0",
                      "127.0.0.1:65536", "[::1]:000001", "::1:443", "[:::]:443", "[::1%lo]:443",
                      "[127.0.0.1]:443", "[::1]:+1", "[::1]:４４３"):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigError, "listen"):
                self.parse(f'[server]\nlisten={json.dumps(value, ensure_ascii=False)}\n'
                           'tls_cert="/cert"\ntls_key="/key"')

    def test_tls_and_proxy_combinations(self) -> None:
        local = '[server]\nlisten="127.0.0.1:443"\n'
        for text, field in [
            ("[server]", "listen"), ("server=[]", "server"), (PROXY + "extra=1", "extra"),
            (local, "tls_cert"), (local + 'tls_cert="/cert"', "tls_key"),
            (local + 'tls_key="/key"\nbehind_proxy=false', "tls_cert"),
            (local + 'tls_cert="relative"\ntls_key="/key"', "tls_cert"),
            (local + 'tls_cert="/cert"\ntls_key="relative"', "tls_key"),
            (local + "behind_proxy=1", "behind_proxy"),
            (PROXY + 'tls_key="/key"', "tls_key"), (PROXY + 'tls_cert="/cert"', "tls_cert"),
            (PROXY + 'tls_cert="/cert"\ntls_key="/key"', "behind_proxy"),
            (PROXY.replace("[::1]", "0.0.0.0"), "listen"),
            (PROXY.replace("[::1]", "[2001:db8::1]"), "listen"),
        ]:
            with self.subTest(text=text), self.assertRaisesRegex(ConfigError, field):
                self.parse(text)

    def test_allowed_hosts(self) -> None:
        valid = ["a" * 255, "[::1]:443"] * 8
        prefix = PROXY + "allowed_hosts="
        self.assertEqual(self.parse(prefix + json.dumps(valid)).server.allowed_hosts, tuple(valid))
        for value in ("host", [1], [""], ["*"], ["a/b"], ["a" * 256], valid + ["a"]):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigError, "allowed_hosts"):
                self.parse(prefix + json.dumps(value))

    def test_principal_defaults_and_explicit_empty_groups(self) -> None:
        name = "a0_.-" + "x" * 59
        config = self.parse(CALLER + f"""
            [principals."{name}"]
            digest = "{'cd' * 32}"
            expires = "2000-02-29"
            hosts = ["*"]
            tool_groups = []
            min_sensitivity = "metadata_only"
            calls_per_minute = 6000
        """)
        self.assertEqual(config.principals["reader"],
                         Principal("reader", DIGEST, None, (), (), None, "standard", None))
        self.assertEqual(config.principals[name], Principal(
            name, "cd" * 32, date(2000, 2, 29), ("*",), (), (), "metadata_only", 6000,
        ))

    def test_invalid_principals(self) -> None:
        for name in ("", "User", "0reader", "a b", "a" * 65):
            with self.subTest(name=name), self.assertRaisesRegex(ConfigError, "name"):
                self.parse(f'[principals."{name}"]\ndigest="{DIGEST}"')
        for text, field in [
            ("principals=[]", "principals"), ("principals.reader=1", "reader"),
            ("[principals.reader]", "digest"), (CALLER + "extra=1", "extra"),
            (CALLER + CALLER.replace("reader", "other"), "digest"),
        ]:
            with self.subTest(text=text), self.assertRaisesRegex(ConfigError, field):
                self.parse(text)
        for value in (1, DIGEST.upper(), "g" * 64, DIGEST[:-1], DIGEST + "a"):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigError, "digest"):
                self.parse("principals.reader.digest=" + json.dumps(value))

    def test_invalid_principal_fields(self) -> None:
        for field, values in {
            "expires": ['"2023-02-29"', '"20240229"', '"2024-W01-1"', "2024-02-29"],
            "hosts": ['"a"', '[[]]', '["missing"]', '["*", "a"]', '["*", "*"]', json.dumps(["a"] * 1001)],
            "select": ["{}", "[1]", "[{}]", "[{env=1}]", '[{env="bad value"}]',
                       '[{env="' + "a" * 65 + '"}]', "[" + '{env="a"},' * 33 + "]"],
            "tool_groups": ['"logs"', '["unknown"]', "[[]]"],
            "min_sensitivity": ['"other"', "1"],
            "calls_per_minute": ["0", "6001", "true", "1.0"],
        }.items():
            for value in values:
                with self.subTest(field=field, value=value[:60]), self.assertRaisesRegex(ConfigError, field):
                    self.parse(CALLER + f"{field}={value}")

    def test_principal_count_and_permissions(self) -> None:
        entries = [f'principals.p{i}.digest="{i:064x}"' for i in range(501)]
        self.assertEqual(len(self.parse("\n".join(entries[:500])).principals), 500)
        with self.assertRaisesRegex(ConfigError, "principals"):
            self.parse("\n".join(entries))
        for mode in (0o620, 0o602):
            with self.subTest(mode=mode), self.assertRaisesRegex(ConfigError, "permissions"):
                self.parse(CALLER, mode)
