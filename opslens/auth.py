"""Bearer credential generation and per-source authentication for HTTP."""

import hashlib
import hmac
import math
import re
import secrets
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from threading import Lock

from .config import Config

_MAX_SOURCES = 10_000
_FORMAT = re.compile(r"olt_[A-Za-z0-9_-]{43}")


def new_token() -> str:
    return "olt_" + secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuthResult:
    principal: str | None
    reason: str | None
    retry_after_s: int


@dataclass
class _Source:
    failures: deque[float]
    blocked_until: float | None = None


class Authenticator:
    def __init__(
        self,
        config: Config,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        server = config.server
        self._limit = server.auth_fail_limit if server else 10
        self._window = server.auth_fail_window_s if server else 60
        self._block = server.auth_block_s if server else 300
        self._principals = config.principals
        self._clock = clock
        self._monotonic = monotonic
        self._sources: OrderedDict[str, _Source] = OrderedDict()
        self._lock = Lock()

    def authenticate(self, token: str | None, source: str) -> AuthResult:
        with self._lock:
            now = self._monotonic()
            state = self._sources.get(source)
            if state is None:
                if len(self._sources) >= _MAX_SOURCES:
                    self._sources.popitem(last=False)
                state = _Source(deque(maxlen=self._limit))
                self._sources[source] = state
            else:
                self._sources.move_to_end(source)

            if state.blocked_until is not None and now < state.blocked_until:
                return AuthResult(None, "blocked", math.ceil(state.blocked_until - now))

            result = self._verify(token)
            if result.reason is not None:
                # Only the most recent limit failures can determine whether the window is full.
                failures = state.failures
                failures.append(now)
                if len(failures) == self._limit and now - failures[0] < self._window:
                    state.blocked_until = now + self._block
            return result

    def _verify(self, token: str | None) -> AuthResult:
        if not token:
            return AuthResult(None, "missing", 0)

        valid_format = _FORMAT.fullmatch(token) is not None
        digest = token_digest(token) if valid_format else "0" * 64
        match = None
        for principal in self._principals.values():
            if hmac.compare_digest(digest, principal.digest):
                match = principal

        if not valid_format or match is None:
            return AuthResult(None, "invalid", 0)
        if match.expires is not None and date.fromtimestamp(self._clock()) > match.expires:
            return AuthResult(None, "expired", 0)
        return AuthResult(match.name, None, 0)
