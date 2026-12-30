import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from opslens.config import Principal, load
from opslens.policy import RateLimiter, authorize, effective_sensitivity, host_in_scope


class PrincipalPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.write_text(
                '[hosts.app]\naddress = "127.0.0.1"\n'
                'labels = { env = "test", role = "web" }\n'
                'tool_groups = ["inventory", "resources"]\n',
                encoding="utf-8",
            )
            path.chmod(0o600)
            self.config = load(path)
        self.host = self.config.hosts["app"]
        self.principal = Principal(name="reader", digest="ab" * 32)

    def test_host_scope(self) -> None:
        cases = (
            ("empty", (), (), False),
            ("named", ("db", "app"), (), True),
            ("other name", ("db",), (), False),
            ("wildcard", ("*",), (), True),
            ("single selector", (), ({"env": "test"},), True),
            ("second selector", (), ({"env": "prod"}, {"role": "web"}), True),
            ("no match", (), ({"env": "prod"}, {"role": "db"}), False),
            ("all keys", (), ({"env": "test", "role": "web"},), True),
            ("wrong value", (), ({"env": "test", "role": "db"},), False),
            ("missing label", (), ({"env": "test", "region": "west"},), False),
            ("name alone matches", ("app",), ({"env": "prod"},), True),
            ("selector alone matches", ("db",), ({"env": "test"},), True),
        )
        for case, hosts, select, expected in cases:
            with self.subTest(case=case):
                principal = replace(self.principal, hosts=hosts, select=select)
                self.assertIs(host_in_scope(self.host, principal), expected)

    def test_effective_sensitivity(self) -> None:
        floors = ("standard", "restricted", "metadata_only")
        matrix = {
            "standard": ("standard", "restricted", "metadata_only"),
            "restricted": ("restricted", "restricted", "metadata_only"),
            "metadata_only": ("metadata_only", "metadata_only", "metadata_only"),
        }
        for level, row in matrix.items():
            host = replace(self.host, sensitivity=level)
            self.assertEqual(effective_sensitivity(host, None), level)
            for floor, expected in zip(floors, row, strict=True):
                with self.subTest(level=level, floor=floor):
                    principal = replace(self.principal, min_sensitivity=floor)
                    self.assertEqual(effective_sensitivity(host, principal), expected)

    def test_authorize_requires_scope_and_both_group_permissions(self) -> None:
        principal = replace(self.principal, select=({"role": "web"},), tool_groups=("inventory", "logs"))
        self.assertIs(authorize(self.config, "app", "inventory", principal=principal), self.host)
        self.assertIsNone(authorize(self.config, "app", "resources", principal))
        self.assertIsNone(authorize(self.config, "app", "logs", principal))
        outside = replace(principal, select=({"role": "db"},))
        self.assertIsNone(authorize(self.config, "app", "inventory", outside))

    def test_wildcard_with_unset_or_empty_groups(self) -> None:
        principal = replace(self.principal, hosts=("*",))
        self.assertIs(authorize(self.config, "app", "resources", principal), self.host)
        self.assertIsNone(authorize(self.config, "app", "logs", principal))
        self.assertIsNone(authorize(self.config, "missing", "inventory", principal))
        self.assertIsNone(authorize(self.config, "app", "inventory", replace(principal, tool_groups=())))


class PrincipalRateTests(unittest.TestCase):
    def test_override_uses_subject_window_without_changing_default(self) -> None:
        now = 0.0
        limiter = RateLimiter(2, clock=lambda: now)
        self.assertTrue(limiter.allow("a", limit=1))
        self.assertFalse(limiter.allow("a", limit=1))
        self.assertTrue(limiter.allow("b"))
        self.assertTrue(limiter.allow("b", limit=None))
        self.assertFalse(limiter.allow("b"))
        self.assertTrue(limiter.allow("b", limit=3))
        self.assertFalse(limiter.allow("b", limit=3))
        now = 60.0
        self.assertTrue(limiter.allow("a", limit=1))

    def test_invalid_override(self) -> None:
        limiter = RateLimiter(1, clock=lambda: 0.0)
        for limit in (0, -1, True):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                limiter.allow("a", limit=limit)
        self.assertTrue(limiter.allow("a"))
