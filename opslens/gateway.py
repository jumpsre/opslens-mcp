"""Validate, authorize, execute and audit read-only tool calls."""

import asyncio
import json
import sqlite3
import time
from collections.abc import Mapping
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import policy, toolspec
from .audit import AuditStore
from .config import Config
from .executor import Transport, ssh_transport
from .tools import HANDLERS, ToolContext, ToolError

TOOLS = tuple(name for name in toolspec.TOOL_SPECS if name in HANDLERS)
TOOL_TIMEOUT_S = 60
_MESSAGES = {
    "INVALID_ARGUMENT": "Invalid tool or arguments.",
    "DENIED": "Access denied.",
    "RATE_LIMITED": "Rate limit exceeded.",
    "UNAVAILABLE": "Host unavailable.",
    "TIMEOUT": "Tool timed out.",
    "PERMISSION_DENIED": "Command permission denied.",
    "UNSUPPORTED": "Required command or data unavailable.",
    "REDACTION_FAILED": "Redaction failed.",
    "AUDIT_UNAVAILABLE": "Audit storage unavailable.",
    "INTERNAL": "Internal error.",
}
_UNSUPPORTED_REASONS = {
    "unit not found": ("Unit not found.", "unit_not_found"),
}


def _error(request_id: str, code: str, reason: str | None = None) -> dict:
    if code not in _MESSAGES:
        code = "INTERNAL"
    error: dict[str, Any] = {"code": code, "message": _MESSAGES[code]}
    if code == "UNAVAILABLE" and reason in ("connect", "auth", "host_key"):
        error["details"] = {"reason": reason}
    elif code == "UNSUPPORTED" and reason in _UNSUPPORTED_REASONS:
        error["message"], public_reason = _UNSUPPORTED_REASONS[reason]
        error["details"] = {"reason": public_reason}
    return {"request_id": request_id, "error": error}


class Gateway:
    def __init__(self, config: Config, transport: Transport = ssh_transport,
                 database: str | None = None) -> None:
        self.config = config
        self.transport = transport
        self._limiter = policy.RateLimiter(config.calls_per_minute)
        self._slots = asyncio.Semaphore(config.global_concurrency)
        self._locks = {name: asyncio.Lock() for name in config.hosts}
        self.audit: AuditStore | None = None
        try:
            if database is None:
                root = Path(config.state_dir)
                root.mkdir(mode=0o700, parents=True, exist_ok=True)
                database = str(root / "audit.sqlite")
            self.audit = AuditStore(database, audit_retention_days=config.audit_retention_days)
        except (OSError, RuntimeError, sqlite3.Error):
            self.audit = None

    def close(self) -> None:
        if self.audit is not None:
            self.audit.close()
            self.audit = None

    async def _execute(self, request_id: str, tool: str, ctx: ToolContext) -> dict:
        try:
            async with asyncio.timeout(TOOL_TIMEOUT_S):
                lock = self._locks[ctx.host.host_id] if ctx.host else nullcontext()
                async with lock, self._slots:
                    data = await HANDLERS[tool](ctx)
            result = {
                "schema_version": "0.2", "request_id": request_id, "evidence_id": "E-" + uuid4().hex[:12],
                "tool": tool, "observed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "partial": bool(ctx.gaps), "gaps": ctx.gaps, "redactions": ctx.redactions, "data": data,
            }
            if ctx.host is not None:
                result["host_id"] = ctx.host.host_id
            return result
        except ToolError as exc:
            return _error(request_id, exc.code, exc.reason)
        except TimeoutError:
            return _error(request_id, "TIMEOUT")
        except (Exception, asyncio.CancelledError):
            return _error(request_id, "INTERNAL")

    async def call(self, subject: str, tool: str, arguments: Mapping[str, Any]) -> dict:
        started = time.monotonic()
        request_id = uuid4().hex
        ctx = ToolContext(self.config, self.transport, None, {}, ())
        name = args = host_id = result = None
        try:
            name = tool if isinstance(tool, str) and tool in TOOLS else None
            if name is None or toolspec.validate_arguments(name, arguments):
                raise ToolError("INVALID_ARGUMENT")
            args = dict(arguments)
            ctx.arguments = args
            if not self._limiter.allow(subject):
                raise ToolError("RATE_LIMITED")
            if name != "list_hosts":
                host = policy.authorize(self.config, args["host_id"], toolspec.TOOL_SPECS[name].group)
                if host is None or not policy.tool_allowed(host.sensitivity, name):
                    raise ToolError("DENIED")
                host_id = host.host_id
                ctx.host = host
                ctx.withheld = policy.withhold_fields(host.sensitivity, name)
        except ToolError as exc:
            result = _error(request_id, exc.code)
        except Exception:
            result = _error(request_id, "INTERNAL")

        audit = self.audit
        if audit is None:
            return _error(request_id, "AUDIT_UNAVAILABLE")
        if args and "label" in args:
            # Keep the original filter local even when the request was rate limited.
            try:
                args = {**args, "label": ctx.redact_text(args["label"])}
            except ToolError as exc:
                args = None
                result = _error(request_id, exc.code)
        try:
            await asyncio.to_thread(audit.start, request_id, subject, name, host_id, args, self.config.digest)
        except (Exception, asyncio.CancelledError):
            return _error(request_id, "AUDIT_UNAVAILABLE")

        if result is None:
            result = await self._execute(request_id, tool, ctx)
        if "error" not in result:
            try:
                await asyncio.to_thread(
                    audit.put_evidence, result["evidence_id"], request_id, host_id,
                    tool, result["observed_at"], result, self.config.evidence_retention_days,
                )
            except (Exception, asyncio.CancelledError):
                result = _error(request_id, "AUDIT_UNAVAILABLE")
        try:
            if "error" in result:
                status = result["error"]["code"]
            else:
                status = "PARTIAL" if result["partial"] else "OK"
            size = len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode())
            await asyncio.to_thread(audit.finish, request_id, status, ctx.commands,
                                    int((time.monotonic() - started) * 1000), size, ctx.redactions)
        except (Exception, asyncio.CancelledError):
            return _error(request_id, "AUDIT_UNAVAILABLE")
        return result
