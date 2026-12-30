"""Host authorization, disclosure rules and per-subject rate limits."""

import time
from collections import deque
from collections.abc import Callable
from threading import Lock

from .config import Config, HostConfig, Principal
from .toolspec import TOOL_SPECS


_SENSITIVITY_ORDER = ("standard", "restricted", "metadata_only")
_METADATA_TOOLS = {
    "list_hosts", "get_host_facts", "get_resource_usage", "get_disk_usage", "list_block_devices",
    "get_firewall_status", "get_pending_updates",
    "get_kernel_params", "get_io_stats", "get_network_config",
}
_RESTRICTED_FIELDS = {
    "get_cluster_evidence": ("hints",),
    "read_config": ("content", "line_count", "encoding"),
    "get_scheduled_tasks": ("content",),
    "get_process_detail": ("cmdline",),
    "list_containers": ("command",),
    "list_processes": ("cmdline",),
    "get_service_detail": ("exec_start", "environment_keys"),
}


def host_in_scope(host: HostConfig, principal: Principal) -> bool:
    if "*" in principal.hosts or host.host_id in principal.hosts:
        return True
    return any(
        selector and all(host.labels.get(key) == value for key, value in selector.items())
        for selector in principal.select
    )


def effective_sensitivity(host: HostConfig, principal: Principal | None) -> str:
    if principal is None:
        return host.sensitivity
    return max(host.sensitivity, principal.min_sensitivity, key=_SENSITIVITY_ORDER.index)


def authorize(
    config: Config, host_id: str, tool_group: str, principal: Principal | None = None
) -> HostConfig | None:
    host = config.hosts.get(host_id)
    if host is None or tool_group not in host.tool_groups:
        return None
    if principal is not None:
        if not host_in_scope(host, principal):
            return None
        if principal.tool_groups is not None and tool_group not in principal.tool_groups:
            return None
    return host


def tool_allowed(sensitivity: str, tool: str) -> bool:
    if tool == "summarize_middleware":
        tool = "get_cluster_evidence"
    if sensitivity == "metadata_only":
        return tool in _METADATA_TOOLS
    if sensitivity == "restricted" and tool in ("read_journal", "read_log", "summarize_access_log"):
        return False
    return sensitivity in ("standard", "restricted") and tool in TOOL_SPECS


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

    def allow(self, subject: str, limit: int | None = None, cost: int = 1) -> bool:
        if type(cost) is not int or cost < 1:
            raise ValueError("Invalid cost")
        if limit is None:
            limit = self._limit
        elif type(limit) is not int or limit < 1:
            raise ValueError("Invalid limit")
        with self._lock:
            now = self._clock()
            calls = self._calls.setdefault(subject, deque())
            while calls and calls[0] <= now - 60:
                calls.popleft()
            if len(calls) + cost > limit:
                return False
            calls.extend([now] * cost)
            return True
