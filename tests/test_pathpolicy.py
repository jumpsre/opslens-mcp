import unittest
from dataclasses import replace

from opslens.config import HostConfig
from opslens.pathpolicy import PathDenied, check, is_listable, is_secret_path, normalize


HOST = HostConfig("example", "127.0.0.1", 22, "reader", "/identity", "/known_hosts", False,
                  "standard", ("files", "logs"), {}, ("/etc/nginx/", "/opt/app"), ("/var//log/",))
ROOT = replace(HOST, read_paths=("/",), log_paths=("/",))
LOG_TOOLS = ("read_log", "summarize_access_log")
TOOLS = ("read_config", *LOG_TOOLS, "list_directory")


class PathPolicyTests(unittest.TestCase):
    def test_normalize_and_prefix_boundaries(self) -> None:
        self.assertEqual(normalize("///"), "/")
        self.assertEqual(normalize("//etc///nginx/"), "/etc/nginx")
        for tool, allowed, denied in (
            ("read_config", ("/etc/nginx", "/opt/app"), ("/var/log", "/etc/nginx-old")),
            *((tool, ("/var/log",), ("/etc/nginx", "/var/logger")) for tool in LOG_TOOLS),
            ("list_directory", ("/var/log", "/etc/nginx"), ("/etc/nginx-old", "/var/logger")),
        ):
            for prefix in allowed:
                with self.subTest(tool=tool, prefix=prefix):
                    self.assertEqual(check(HOST, tool, prefix), prefix)
                    self.assertEqual(check(HOST, tool, prefix + "/"), prefix)
                    self.assertEqual(check(HOST, tool, prefix + "//x/"), prefix + "/x")
            for path in denied:
                with self.subTest(tool=tool, path=path), self.assertRaises(PathDenied):
                    check(HOST, tool, path + "/x")

    def test_default_deny(self) -> None:
        empty = replace(HOST, read_paths=(), log_paths=())
        for tool in TOOLS:
            with self.subTest(tool=tool), self.assertRaises(PathDenied):
                check(empty, tool, "/etc/nginx")
        with self.assertRaises(PathDenied):
            check(ROOT, "other", "/etc/nginx")

    def test_invalid_paths(self) -> None:
        for path in ("", "/", "//", "etc/nginx", "/a/.", "/a/./b", "/a/..", "/../b", "/a/../b", "/a\0b",
                     "/a\n", "/a b", "/" + "x" * 256):
            for tool in TOOLS:
                with self.subTest(path=path, tool=tool), self.assertRaises(PathDenied):
                    check(ROOT, tool, path)

    def assert_blocked_directory(self, path: str) -> None:
        self.assertFalse(is_listable(path))
        self.assertTrue(is_secret_path(path))
        for tool in TOOLS:
            with self.assertRaises(PathDenied):
                check(ROOT, tool, path)

    def test_system_prefixes(self) -> None:
        for prefix, near in (("/proc", "/process"), ("/sys", "/system"), ("/dev", "/device"),
                             ("/run/secrets", "/run/secrets-old")):
            with self.subTest(prefix=prefix):
                self.assert_blocked_directory(prefix)
                self.assert_blocked_directory("/" + prefix + "//x")
                self.assertEqual(check(ROOT, "read_config", near + "/x"), near + "/x")

    def test_sensitive_segments(self) -> None:
        for segment in (".SSH", ".gnupg", ".aws", ".kube", ".docker", "secrets"):
            path = "/opt/app/" + segment
            with self.subTest(segment=segment):
                self.assert_blocked_directory(path)
                self.assert_blocked_directory(path + "/x")
                self.assertEqual(check(HOST, "read_config", path + "-old/x"),
                                 path + "-old/x")
        self.assertEqual(check(HOST, "list_directory", "/opt/app/secretary"), "/opt/app/secretary")
        self.assertFalse(is_secret_path("/opt/app/secretary/x"))

    def test_sensitive_basenames_only_block_reads(self) -> None:
        names = (
            "shadow shadow- gshadow gshadow- master.passwd .pgpass .netrc .my.cnf .htpasswd htpasswd "
            ".git-credentials .dockercfg credentials credentials.json kubeconfig admin.conf "
            "id_rsa id_dsa id_ecdsa id_ed25519 server.pem server.key a.p12 a.pfx a.jks a.keystore "
            "a.kdbx a.ppk a.keytab a.gpg a_rsa a_ed25519 mysecretfile "
            "ssh_host_rsa_key ssh_host_ecdsa_key ssh_host_ed25519_key deploy_key backup_dsa ci_ecdsa API_KEY "
            "server.key.old server.key.bak ca.pem.old keystore.jks.20260101 my.keystore "
            "x.p12.bak x.pfx.bak x.keystore.bak x.kdbx.bak x.ppk.bak x.keytab.bak x.gpg.bak"
        )
        for name in names.split():
            path = "/opt/app/" + name.upper()
            with self.subTest(name=name):
                self.assertTrue(is_secret_path("/opt/app/" + name))
                self.assertTrue(is_secret_path(path + "/"))
                self.assertTrue(is_listable(path))
                self.assertEqual(check(HOST, "list_directory", path), path)
                for tool in ("read_config", *LOG_TOOLS):
                    with self.assertRaises(PathDenied):
                        check(ROOT, tool, path)
                self.assertFalse(is_secret_path(path + "/x"))
        for name in ("server.crt", "keyboard.conf", "key.conf", "a.keyboard.bak", "shadow.bak",
                     "credentials.txt", "a_rsa.pub", "a_ed25519.pub", "ssh_host_ed25519_key.pub",
                     "key_rotation.conf", "monkey.conf"):
            path = "/opt/app/" + name
            self.assertFalse(is_secret_path(path))
            self.assertEqual(check(HOST, "read_config", path), path)
