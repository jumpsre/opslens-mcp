"""Per-call services and local tool discovery."""

import pkgutil
import time
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from importlib import import_module
from typing import Any

from .. import catalog, redact
from ..config import Config, HostConfig
from ..executor import ExecResult, Transport

_SUDO_DENIAL_TTL_S = 600


class ToolError(Exception):
    def __init__(self, code: str, reason: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.reason = reason


class RedactionFailed(ToolError):
    def __init__(self) -> None:
        super().__init__("REDACTION_FAILED")


@dataclass
class ToolContext:
    config: Config
    transport: Transport
    host: HostConfig | None
    arguments: Mapping[str, Any]
    withheld: tuple[str, ...]
    commands: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, str]] = field(default_factory=list)
    redactions: int = 0
    sudo_denied_until: dict[tuple[str, str], float] = field(default_factory=dict)
    clock: Callable[[], float] = time.monotonic
    host_slot: Callable[[str], AbstractAsyncContextManager] | None = None

    async def run(self, entry_id: str, **params: Any) -> ExecResult:
        if self.host is None or entry_id.startswith("check."):
            raise ToolError("DENIED")
        argv = catalog.render(entry_id, **params)
        entry = catalog.ENTRIES[entry_id]
        if entry.sudo:
            key = (self.host.host_id, entry_id)
            deadline = self.sudo_denied_until.get(key)
            if not self.host.sudo or (deadline is not None and self.clock() < deadline):
                return ExecResult(1, b"", b"not allowed", False, False, None)
            self.sudo_denied_until.pop(key, None)

        command = {"entry": entry_id, "sudo": entry.sudo, "exit_code": None, "bytes_out": 0}
        if self.host_slot is not None:
            command["host_id"] = self.host.host_id
        self.commands.append(command)
        started = time.monotonic()
        try:
            result = await self.transport(self.host, argv, sudo=entry.sudo, timeout_s=entry.timeout_s,
                                          max_bytes=entry.max_bytes, config=self.config)
        finally:
            command["duration_ms"] = int((time.monotonic() - started) * 1000)
        command.update(exit_code=result.exit_code, bytes_out=len(result.stdout))
        if result.failure:
            raise ToolError("UNAVAILABLE", result.failure)
        if entry.sudo and not self.timed_out(result) and self.is_permission_denied(result):
            self.sudo_denied_until[key] = self.clock() + _SUDO_DENIAL_TTL_S
        return result

    @staticmethod
    def is_permission_denied(result: ExecResult) -> bool:
        return result.exit_code == 1 and (
            b"a password is required" in result.stderr or b"not allowed" in result.stderr
        )

    @staticmethod
    def is_unsupported(result: ExecResult) -> bool:
        return result.exit_code == 127

    @staticmethod
    def timed_out(result: ExecResult) -> bool:
        return result.timed_out or result.exit_code in (124, 137)

    def gap(self, code: str, detail: str, field: str | None = None) -> None:
        if len(self.gaps) < 32:
            item = {"code": code, "detail": detail[:300]}
            if field is not None:
                item["field"] = field[:64]
            self.gaps.append(item)

    def _redact(self, func: Callable[[str], tuple[str, int]], text: str) -> str:
        try:
            value, count = func(text)
            self.redactions += count
            return value
        except Exception:
            raise RedactionFailed() from None

    def redact_text(self, text: str) -> str:
        return self._redact(redact.redact_text, text)

    def redact_cmdline(self, text: str) -> str:
        return self._redact(redact.redact_cmdline, text)


Handler = Callable[[ToolContext], Awaitable[dict[str, Any]]]


def _discover() -> dict[str, Handler]:
    handlers = {}
    for module in pkgutil.iter_modules(__path__, __name__ + "."):
        for name, handler in getattr(import_module(module.name), "HANDLERS", {}).items():
            if name in handlers:
                raise ValueError("Duplicate tool handler")
            handlers[name] = handler
    return handlers


HANDLERS = _discover()
