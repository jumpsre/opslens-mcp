"""Host authorization, M1 disclosure rules and per-subject rate limits."""

import time
from collections import deque
from collections.abc import Callable
from threading import Lock

from .config import Config, HostConfig


_METADATA_TOOLS = {"list_hosts", "get_host_facts", "get_resource_usage", "get_disk_usage"}
_M1_TOOLS = _METADATA_TOOLS | {"list_processes", "list_services", "get_service_detail", "list_listeners"}
_RESTRICTED_FIELDS = {
    "list_processes": ("cmdline",),
    "get_service_detail": ("exec_start", "environment_keys"),
}


def authorize(config: Config, host_id: str, tool_group: str) -> HostConfig | None:
    host = config.hosts.get(host_id)
    return host if host is not None and tool_group in host.tool_groups else None


def tool_allowed(sensitivity: str, tool: str) -> bool:
    if sensitivity == "metadata_only":
        return tool in _METADATA_TOOLS
    return sensitivity in ("standard", "restricted") and tool in _M1_TOOLS


def withhold_fields(sensitivity: str, tool: str) -> tuple[str, ...]:
    if sensitivity == "restricted":
        return _RESTRICTED_FIELDS.get(tool, ())
    return ()


class RateLimiter:
    """Count accepted calls in the preceding 60 seconds for each subject."""

    def __init__(self, calls_per_minute: int, clock: Callable[[], float] = time.monotonic) -> None:
        if type(calls_per_minute) is not int or calls_per_minute < 1:
            raise ValueError("Invalid calls_per_minute")
        self._limit = calls_per_minute
        self._clock = clock
        self._calls: dict[str, deque[float]] = {}
        self._lock = Lock()

    def allow(self, subject: str) -> bool:
        with self._lock:
            now = self._clock()
            calls = self._calls.setdefault(subject, deque())
            while calls and calls[0] <= now - 60:
                calls.popleft()
            if len(calls) >= self._limit:
                return False
            calls.append(now)
            return True
