import tempfile
import unittest
from pathlib import Path

from opslens.config import load
from opslens.policy import RateLimiter, authorize, tool_allowed, withhold_fields


class PolicyTests(unittest.TestCase):
    def test_authorize(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.write_text('[hosts.a]\naddress="::1"\ntool_groups=["inventory"]', encoding="utf-8")
            path.chmod(0o600)
            config = load(path)
        self.assertIs(authorize(config, "a", "inventory"), config.hosts["a"])
        self.assertIsNone(authorize(config, "missing", "inventory"))
        self.assertIsNone(authorize(config, "a", "resources"))

    def test_m1_m2_m3_matrix(self) -> None:
        # Each cell lists withheld fields, or None for a denied call.
        matrix = {
            "list_hosts": ((), (), ()),
            "get_host_facts": ((), (), ()),
            "get_resource_usage": ((), (), ()),
            "list_block_devices": ((), (), ()),
            "get_disk_usage": ((), (), ()),
            "list_processes": ((), ("cmdline",), None),
            "list_services": ((), (), None),
            "get_service_detail": ((), ("exec_start", "environment_keys"), None),
            "list_listeners": ((), (), None),
            "get_kernel_params": ((), (), ()),
            "get_io_stats": ((), (), ()),
            "get_network_config": ((), (), ()),
            "list_directory": ((), (), None),
            "list_connections": ((), (), None),
            "read_config": ((), ("content", "line_count", "encoding"), None),
            "get_scheduled_tasks": ((), ("content",), None),
            "get_process_detail": ((), ("cmdline",), None),
            "list_containers": ((), ("command",), None),
            "read_journal": ((), None, None),
            "read_log": ((), None, None),
            "get_accounts": ((), (), None),
            "get_sudo_rules": ((), (), None),
            "get_sshd_config": ((), (), None),
            "get_firewall_status": ((), (), ()),
            "list_privileged_files": ((), (), None),
            "get_pending_updates": ((), (), ()),
            "get_cluster_evidence": ((), ("hints",), None),
            "summarize_middleware": ((), (), None),
            "summarize_access_log": ((), None, None),
        }
        levels = ("standard", "restricted", "metadata_only")
        for tool, row in matrix.items():
            for level, fields in zip(levels, row, strict=True):
                with self.subTest(tool=tool, level=level):
                    self.assertIs(tool_allowed(level, tool), fields is not None)
                    self.assertEqual(withhold_fields(level, tool), fields or ())

    def test_unknown_policy_denies(self) -> None:
        self.assertFalse(tool_allowed("unknown", "list_hosts"))
        self.assertFalse(tool_allowed("standard", "unknown"))

    def test_weighted_limit(self) -> None:
        now = 0.0
        limiter = RateLimiter(4, clock=lambda: now)
        for invalid in (True, 0, -1, 1.5):
            with self.assertRaises(ValueError):
                limiter.allow("bot", cost=invalid)
        self.assertTrue(limiter.allow("bot"))
        now = 10.0
        self.assertFalse(limiter.allow("bot", cost=4))
        self.assertTrue(limiter.allow("bot", cost=3))
        now = 60.0
        self.assertFalse(limiter.allow("bot", cost=2))
        self.assertTrue(limiter.allow("bot"))
        now = 70.0
        self.assertTrue(limiter.allow("bot", cost=3))

    def test_sliding_window(self) -> None:
        now = 0.0
        limiter = RateLimiter(2, clock=lambda: now)
        self.assertTrue(limiter.allow("a"))
        now = 15.0
        self.assertTrue(limiter.allow("a"))
        self.assertFalse(limiter.allow("a"))
        self.assertTrue(limiter.allow("b"))
        now = 59.999
        self.assertFalse(limiter.allow("a"))
        now = 60.0
        self.assertTrue(limiter.allow("a"))
        self.assertFalse(limiter.allow("a"))
        now = 75.0
        self.assertTrue(limiter.allow("a"))
        now = 135.0
        self.assertTrue(limiter.allow("a"))
        self.assertTrue(limiter.allow("a"))

    def test_invalid_limit(self) -> None:
        for limit in (0, -1, True):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                RateLimiter(limit)
