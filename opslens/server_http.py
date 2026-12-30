"""Expose the gateway's read-only tools to MCP clients over HTTPS.

This is the only module allowed to import ``uvicorn``. Like ``opslens.server`` it may import ``mcp``.

Every request is authenticated before anything else is looked at: a request without a valid
bearer token never reaches the MCP layer or the gateway. See ``contracts/errors.md`` ("HTTP 层").
"""

import asyncio
import contextlib
import contextvars
import ipaddress
import json
import logging
import signal
import socket
import ssl
import sys
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import anyio
import anyio.lowlevel
import anyio.to_thread
import mcp.types as types
import uvicorn
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from uvicorn.protocols.http.h11_impl import H11Protocol

from . import __version__
from .config import Config, ServerConfig
from .gateway import Gateway
from .server import INSTRUCTIONS, _drain, _plain, _purge_forever
from .toolspec import TOOL_SPECS

BODY_TIMEOUT_S = 15
HEADER_TIMEOUT_S = 10
MAX_CONNECTIONS = 200
JSON = [(b"content-type", b"application/json"), (b"cache-control", b"no-store")]
CLOSE = (b"connection", b"close")
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


class StartupError(Exception):
    """The service cannot start; the message is safe to show to the operator."""

log = logging.getLogger("opslens.http")

# (principal, source) of the request being served. Set only after authentication succeeded;
# the MCP handlers refuse to run without it.
_caller: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar("opslens_caller", default=None)

_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"})

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


def build(gateway: Gateway, pending: set[asyncio.Task] | None = None) -> Server:
    """Create the MCP server. The caller identity comes from the authenticated request, never from arguments."""
    server: Server = Server("opslens", version=__version__, instructions=INSTRUCTIONS)
    annotations = types.ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True,
                                        openWorldHint=False)
    if pending is None:
        pending = set()

    def caller() -> tuple[str, str]:
        value = _caller.get()
        if value is None:
            # Unreachable through the ASGI app; fail closed if the module is ever wired differently.
            raise PermissionError("unauthenticated request reached the MCP layer")
        return value

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        principal, _ = caller()
        return [
            types.Tool(name=name, description=TOOL_SPECS[name].description,
                       inputSchema=_plain(TOOL_SPECS[name].input_schema), annotations=annotations)
            for name in gateway.visible_tools(principal)
        ]

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
        principal, source = caller()
        # Same shielding as the stdio server: let an interrupted call close its audit record.
        task = asyncio.ensure_future(gateway.call(
            principal, name, {} if arguments is None else arguments, principal=principal, source=source))
        pending.add(task)
        task.add_done_callback(pending.discard)
        try:
            result = await asyncio.shield(task)
        except asyncio.CancelledError:
            task.cancel()
            raise
        await anyio.lowlevel.checkpoint_if_cancelled()
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False))],
            structuredContent=result,
            isError="error" in result,
        )

    return server


def allowed_hosts(server: ServerConfig) -> frozenset[str]:
    """Host header values this service answers to, lower-cased."""
    address = ipaddress.ip_address(server.host)
    literal = f"[{address}]" if address.version == 6 else str(address)
    return frozenset({f"{literal}:{server.port}".lower(), *(item.lower() for item in server.allowed_hosts)})


def _source(scope: Scope, headers: dict[bytes, bytes], behind_proxy: bool) -> str:
    client = scope.get("client")
    peer = client[0] if client else "unknown"
    if behind_proxy:
        # Only the right-most entry was appended by our own proxy; anything left of it is client-supplied.
        last = headers.get(b"x-forwarded-for", b"").decode("latin-1").rsplit(",", 1)[-1].strip()
        try:
            return _address(last)
        except ValueError:
            return _address(peer)
    return _address(peer)


def _address(text: str) -> str:
    """One spelling per address, so 9.9.9.5 and ::ffff:9.9.9.5 share a lockout bucket."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        if text == "unknown":
            return text
        raise
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def _bearer(headers: dict[bytes, bytes]) -> str | None:
    if b"authorization" in headers.get(_DUPLICATES, ()):
        return None
    scheme, _, value = headers.get(b"authorization", b"").decode("latin-1").partition(" ")
    value = value.strip()
    return value if scheme.lower() == "bearer" and value else None


_DUPLICATES = b"\x00duplicates"   # not a legal header name, so it cannot collide with a real one


def _headers(scope: Scope) -> dict:
    """Header map plus the set of names that were sent more than once."""
    headers: dict = {}
    repeated = set()
    for key, value in scope.get("headers", []):
        key = key.lower()
        if key in headers:
            repeated.add(key)
        headers[key] = value
    headers[_DUPLICATES] = frozenset(repeated)
    return headers


def _route_label(path: str) -> str:
    # The path is caller-controlled and percent-decoded: never write it to the log.
    return path if path in ("/mcp", "/healthz") else "other"


class App:
    """ASGI application: routing, Host check, authentication and size limit in front of the MCP transport."""

    def __init__(self, gateway: Gateway, manager: StreamableHTTPSessionManager, server: ServerConfig) -> None:
        self._gateway = gateway
        self._manager = manager
        self._server = server
        self._hosts = allowed_hosts(server)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        status = [0]
        principal = [None]

        async def counted(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status[0] = message["status"]
                names = {key.lower() for key, _ in message.get("headers", [])}
                if b"cache-control" not in names:   # responses produced by the MCP transport
                    message = {**message, "headers": [*message.get("headers", []), (b"cache-control", b"no-store")]}
            await send(message)

        headers = _headers(scope)
        source = _source(scope, headers, self._server.behind_proxy)
        method = scope["method"] if scope["method"] in _METHODS else "other"
        try:
            await self._route(scope, receive, counted, headers, source, principal)
        except asyncio.CancelledError:
            # Shutdown gave up waiting for this request. The call has closed its own audit record;
            # ending the task quietly keeps uvicorn from logging a traceback for an expected event.
            pass
        finally:
            # Fixed vocabulary only: no raw path, query string, header or body ever reaches the log.
            # 499: no response was sent (the caller went away or the service was stopping).
            log.info("%s %s %s %s %s", source, method, _route_label(scope["path"]), status[0] or 499,
                     principal[0] or "-")

    async def _route(self, scope: Scope, receive: Receive, send: Send, headers: dict[bytes, bytes],
                     source: str, principal: list) -> None:
        path, method = scope["path"], scope["method"]
        if path == "/healthz":
            if method not in ("GET", "HEAD"):
                return await _reply(send, 405, "method_not_allowed", [(b"allow", b"GET, HEAD"), CLOSE])
            return await _reply(send, 200, None, body={"status": "ok"})
        # Everything below that is refused also closes the connection, so a refused client
        # cannot keep a slot by dripping the rest of its request.
        if path != "/mcp":
            return await _reply(send, 404, "not_found", [CLOSE])
        if method != "POST":
            return await _reply(send, 405, "method_not_allowed", [(b"allow", b"POST"), CLOSE])

        if headers.get(b"host", b"").decode("latin-1").lower() not in self._hosts:
            return await _reply(send, 421, "misdirected", [CLOSE])
        origin = headers.get(b"origin")
        if origin is not None:
            try:
                parts = urlsplit(origin.decode("latin-1"))
                valid = parts.scheme in ("http", "https") and parts.netloc.lower() in self._hosts
            except ValueError:
                valid = False
            if not valid or b"origin" in headers[_DUPLICATES]:
                return await _reply(send, 421, "misdirected", [CLOSE])

        # Authentication writes failed attempts to the audit store; keep SQLite off the event loop.
        result = await anyio.to_thread.run_sync(self._gateway.authenticate, _bearer(headers), source)
        if result.reason == "blocked":
            return await _reply(send, 429, "blocked",
                                [(b"retry-after", str(max(1, result.retry_after_s)).encode()), CLOSE])
        if result.principal is None:
            return await _reply(send, 401, "unauthorized", [(b"www-authenticate", b"Bearer"), CLOSE])
        principal[0] = result.principal

        limit = self._server.max_request_bytes
        declared = headers.get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > limit):
            return await _reply(send, 413, "too_large", [CLOSE])
        body = bytearray()
        try:
            with anyio.fail_after(BODY_TIMEOUT_S):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    body += message.get("body", b"")
                    if len(body) > limit:
                        return await _reply(send, 413, "too_large", [CLOSE])
                    if not message.get("more_body"):
                        break
        except TimeoutError:
            return await _reply(send, 408, "timeout", [CLOSE])

        delivered = False
        gone = anyio.Event()

        async def replay() -> dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            await gone.wait()
            return {"type": "http.disconnect"}

        token = _caller.set((result.principal, source))
        try:
            # Stop working for a caller that has gone away: an abandoned call must not keep
            # a host lock until the remote command times out.
            async with anyio.create_task_group() as group:
                async def watch() -> None:
                    while (await receive())["type"] != "http.disconnect":
                        pass
                    gone.set()
                    group.cancel_scope.cancel()

                group.start_soon(watch)
                await self._manager.handle_request(scope, replay, send)
                group.cancel_scope.cancel()
        finally:
            _caller.reset(token)


async def _reply(send: Send, status: int, error: str | None, extra: list[tuple[bytes, bytes]] | None = None,
                 body: dict[str, Any] | None = None) -> None:
    payload = json.dumps(body if body is not None else {"error": error}).encode()
    headers = [*JSON, (b"content-length", str(len(payload)).encode()), *(extra or [])]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})


def _tls_context(config: uvicorn.Config, default: Callable[[], ssl.SSLContext]) -> ssl.SSLContext:
    context = default()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(TLS12_CIPHERS)      # forward secrecy and AEAD only; TLS 1.3 suites are unaffected
    return context


class _Protocol(H11Protocol):
    """Close connections that do not produce a request in time.

    uvicorn only times out idle keep-alive connections after a response; a client that connects
    and stays silent, or drips header bytes, would otherwise hold a connection slot forever.
    """

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        self._arm()

    def on_response_complete(self) -> None:
        super().on_response_complete()
        self._arm()

    def connection_lost(self, exc: Exception | None) -> None:
        self._disarm()
        super().connection_lost(exc)

    def _disarm(self) -> None:
        timer = getattr(self, "_request_deadline", None)
        if timer is not None:
            timer.cancel()

    def _arm(self) -> None:
        self._disarm()
        self._request_deadline = self.loop.call_later(HEADER_TIMEOUT_S, self._expire)

    def _expire(self) -> None:
        # A request whose headers have arrived owns a cycle that is not complete yet.
        waiting = self.cycle is None or self.cycle.response_complete
        if waiting and not self.transport.is_closing():
            self.transport.close()


class _Server(uvicorn.Server):
    """uvicorn re-raises the signal after serving, which would kill the process before the
    audit records of interrupted calls are closed. serve() installs its own handlers instead."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


def uvicorn_config(app: App, server: ServerConfig) -> uvicorn.Config:
    tls: dict[str, Any] = {}
    if server.behind_proxy:
        if not ipaddress.ip_address(server.host).is_loopback:
            raise StartupError("plaintext mode (behind_proxy) is only allowed on a loopback address")
    else:
        tls = {"ssl_certfile": server.tls_cert, "ssl_keyfile": server.tls_key, "ssl_context_factory": _tls_context}
    return uvicorn.Config(
        app, host=server.host, port=server.port, lifespan="off", log_config=None, access_log=False,
        http=_Protocol,
        # uvicorn must not rewrite the peer address from X-Forwarded-For; _source() decides what to trust.
        proxy_headers=False, server_header=False, ws="none", limit_concurrency=MAX_CONNECTIONS,
        timeout_keep_alive=5, timeout_graceful_shutdown=5, **tls,
    )


def _listen(server: ServerConfig) -> socket.socket:
    address = ipaddress.ip_address(server.host)
    sock = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((server.host, server.port))
        sock.listen(128)
        sock.setblocking(False)
    except OSError as exc:
        sock.close()
        raise StartupError(f"cannot listen on {server.host} port {server.port}: {exc.strerror or exc}") from None
    return sock


async def serve(config: Config, gateway: Gateway | None = None,
                started: Callable[[uvicorn.Server], None] | None = None) -> None:
    """Run until SIGTERM/SIGINT. ``gateway`` and ``started`` exist for tests."""
    if config.server is None:
        raise StartupError("config has no [server] section")
    gateway = gateway or Gateway(config)
    pending: set[asyncio.Task] = set()
    listener = None
    try:
        if gateway.audit is None:
            raise StartupError("audit store is unavailable")
        manager = StreamableHTTPSessionManager(
            app=build(gateway, pending), stateless=True, json_response=True,
            # The Host and Origin checks are done by App, before authentication.
            security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
        settings = uvicorn_config(App(gateway, manager, config.server), config.server)
        try:
            settings.load()                 # builds the TLS context: fail here, with a clear message
        except (OSError, ssl.SSLError, ValueError) as exc:
            raise StartupError(f"cannot load the TLS certificate or key: {type(exc).__name__}") from None
        listener = _listen(config.server)
        server = _Server(settings)
        loop = asyncio.get_running_loop()
        handled = []

        def stop() -> None:
            # First signal: stop accepting, let calls finish or be cancelled, close audit records.
            # Second signal: stop waiting for connections.
            if server.should_exit:
                server.force_exit = True
            server.should_exit = True

        for number in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(ValueError, RuntimeError, NotImplementedError):  # not the main thread
                loop.add_signal_handler(number, stop)
                handled.append(number)
        try:
            async with manager.run():
                async with anyio.create_task_group() as tasks:
                    tasks.start_soon(_purge_forever, gateway)
                    if started is not None:
                        started(server)
                    await server.serve(sockets=[listener])
                    tasks.cancel_scope.cancel()
        finally:
            for number in handled:
                loop.remove_signal_handler(number)
    finally:
        await _drain(pending)
        gateway.close()
        if listener is not None:
            listener.close()


class _OwnRecords(logging.Filter):
    """Let through OpsLens and uvicorn records only.

    The MCP SDK logs rejected messages together with their content, some of it through the root
    logger; caller input must not reach the service log.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        return record.name == "opslens" or record.name.startswith(("opslens.", "uvicorn"))


def configure_logging(stream=None) -> None:
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s opslens: %(message)s", "%Y-%m-%dT%H:%M:%S%z"))
    handler.addFilter(_OwnRecords())
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    logging.getLogger("mcp").setLevel(logging.ERROR)
    logging.getLogger("uvicorn").setLevel(logging.WARNING)


def run(config: Config) -> None:
    """Serve over HTTPS until the process is told to stop."""
    configure_logging()
    try:
        anyio.run(serve, config)
    except StartupError as exc:
        print(f"opslens: cannot start HTTP service: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
