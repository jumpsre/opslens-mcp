"""HTTP authentication with independent local-date and monotonic clocks."""

import hashlib
import hmac
import unittest
from datetime import date, datetime
from unittest.mock import patch

from opslens.auth import Authenticator, AuthResult, new_token, token_digest
from opslens.config import Config, Principal, ServerConfig


class TokenTests(unittest.TestCase):
    def test_format_and_uniqueness(self) -> None:
        values = {new_token() for _ in range(100)}
        self.assertEqual(len(values), 100)
        for value in values:
            self.assertRegex(value, r"\Aolt_[A-Za-z0-9_-]{43}\Z")

    def test_digest_uses_utf8(self) -> None:
        value = "example-π"
        self.assertEqual(token_digest(value), hashlib.sha256(value.encode("utf-8")).hexdigest())


class AuthenticationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wall = datetime(2028, 2, 29, 23, 59, 59).timestamp()
        self.now = 0.0
        self.active = new_token()
        self.dated = new_token()
        self.config = Config(
            "/example", 30, 180, 120, 5, 10, {}, "ab" * 32,
            server=ServerConfig(
                "127.0.0.1", 8443, None, None, behind_proxy=True,
                auth_fail_limit=3, auth_fail_window_s=10, auth_block_s=20,
            ),
            principals={
                "bot": Principal("bot", token_digest(self.active)),
                "reader": Principal("reader", token_digest(self.dated), date(2028, 2, 29)),
            },
        )
        self.auth = Authenticator(self.config, clock=lambda: self.wall, monotonic=lambda: self.now)

    def test_compares_every_digest_even_on_first_match(self) -> None:
        for value, expected in (
            (self.active, AuthResult("bot", None, 0)),
            (new_token(), AuthResult(None, "invalid", 0)),
        ):
            with patch("opslens.auth.hmac.compare_digest", wraps=hmac.compare_digest) as compare:
                self.assertEqual(self.auth.authenticate(value, "a"), expected)
            self.assertCountEqual(
                [call.args for call in compare.call_args_list],
                [(token_digest(value), p.digest) for p in self.config.principals.values()],
            )

    def test_expiry_is_inclusive_in_local_time(self) -> None:
        self.assertEqual(self.auth.authenticate(self.dated, "a"), AuthResult("reader", None, 0))
        self.wall = datetime(2028, 3, 1).timestamp()
        self.assertEqual(self.auth.authenticate(self.dated, "a"), AuthResult(None, "expired", 0))
        self.assertEqual(self.auth.authenticate(self.active, "a"), AuthResult("bot", None, 0))

    def test_missing_and_invalid(self) -> None:
        for value in (None, ""):
            self.assertEqual(self.auth.authenticate(value, "a"), AuthResult(None, "missing", 0))
        for index, value in enumerate((" ", "example", "olt_", self.active + "=", self.active[:-1] + "/")):
            self.assertEqual(self.auth.authenticate(value, str(index)), AuthResult(None, "invalid", 0))

    def test_mixed_failures_and_fixed_block_deadline(self) -> None:
        check = self.auth.authenticate
        self.assertEqual(check(None, "a").reason, "missing")
        self.assertEqual(check(self.active, "a").principal, "bot")
        self.now = 5
        self.assertEqual(check(new_token(), "a").reason, "invalid")
        self.wall = datetime(2028, 3, 1).timestamp()
        self.now = 9
        self.assertEqual(check(self.dated, "a"), AuthResult(None, "expired", 0))
        self.assertEqual(check(self.active, "a"), AuthResult(None, "blocked", 20))
        self.assertEqual(check(self.active, "b"), AuthResult("bot", None, 0))
        self.now = 20.75
        self.assertEqual(check(None, "a"), AuthResult(None, "blocked", 9))
        self.now = 28.99
        self.assertEqual(check(self.active, "a"), AuthResult(None, "blocked", 1))
        self.now = 29
        self.assertEqual(check(self.active, "a"), AuthResult("bot", None, 0))

    def test_window_excludes_oldest_failure_at_exact_boundary(self) -> None:
        for self.now in (0, 9, 10):
            self.assertEqual(self.auth.authenticate(None, "a").reason, "missing")
        self.assertEqual(self.auth.authenticate(self.active, "a").principal, "bot")
        self.now = 11
        self.assertEqual(self.auth.authenticate(None, "a").reason, "missing")
        self.assertEqual(self.auth.authenticate(self.active, "a").reason, "blocked")

    def test_bounded_table_evicts_least_recently_seen_source(self) -> None:
        check = self.auth.authenticate
        for source in ("a", "b"):
            for _ in range(3):
                self.assertEqual(check(None, source).reason, "missing")
        for index in range(9_998):
            check(None, str(index))
        self.assertEqual(check(self.active, "a").reason, "blocked")
        check(None, "extra")
        self.assertEqual(check(self.active, "b").principal, "bot")
        self.assertEqual(check(self.active, "a").reason, "blocked")
        for index in range(10_000, 30_000):
            check(None, str(index))
        self.assertEqual(len(self.auth._sources), 10_000)
