"""Per-call services and local tool discovery."""

import pkgutil
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from importlib import import_module
from typing import Any

from .. import catalog, redact
from ..config import Config, HostConfig
from ..executor import ExecResult, Transport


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

    async def run(self, entry_id: str, **params: Any) -> ExecResult:
        if self.host is None or entry_id.startswith("check."):
            raise ToolError("DENIED")
        argv = catalog.render(entry_id, **params)
        entry = catalog.ENTRIES[entry_id]
        if entry.sudo and not self.host.sudo:
            return ExecResult(1, b"", b"not allowed", False, False, None)

        command = {"entry": entry_id, "sudo": entry.sudo, "exit_code": None, "bytes_out": 0}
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
