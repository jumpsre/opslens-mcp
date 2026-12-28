from typing import Any
import hashlib
import hmac
import time
from contextvars import ContextVar

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations

from .gateway import TOOLS


class Auth:
    def __init__(self, app, cfg, identity):
        self.app, self.cfg, self.identity = app, cfg, identity

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = dict(scope["headers"])
        value = headers.get(b"authorization", b"")
        if value.startswith(b"Bearer ") and len(value) >= 39:
            digest = hashlib.sha256(value[7:]).hexdigest()
            for name, policy in self.cfg["principals"].items():
                if (policy.get("audience") == self.cfg["authority"]
                        and policy.get("expires", 0) > time.time()
                        and hmac.compare_digest(policy.get("sha256", ""), digest)):
                    token = self.identity.set(name)
                    try:
                        return await self.app(scope, receive, send)
                    finally:
                        self.identity.reset(token)
        await send({"type": "http.response.start", "status": 401,
                    "headers": [(b"www-authenticate", b"Bearer")]})
        await send({"type": "http.response.body", "body": b""})


def build(gateway, demo=False):
    identity = ContextVar("principal", default="demo" if demo else "")
    authority = gateway.cfg.get("authority", "localhost")
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                         allowed_hosts=[authority],
                                         allowed_origins=["https://" + authority])

    class StrictServer(FastMCP):
        async def call_tool(self, name, arguments):
            # Check the original JSON before SDK coercion or extra-field removal.
            spec = self.specs.get(name, set())
            if (name not in TOOLS or set(arguments) != spec
                    or any(type(v) is not str for v in arguments.values())):
                return await gateway.call(identity.get(), name, invalid=True)
            return await super().call_tool(name, arguments)

    app = StrictServer("OpsLens", stateless_http=True, json_response=True,
                       max_request_body_size=16384, transport_security=security)
    app.specs = {}
    descriptions = {
        "list_hosts": "List authorized host aliases",
        "list_services": "List registered services, not running state",
        "list_connections": "Known established TCP peers, host scope only",
        "list_listeners": "Known local TCP listeners",
        "get_service_config": "Declared upstream aliases from approved fields",
        "get_service_status": "Current systemd state of a registered service",
        "get_host_info": "Linux uptime and inventory failure domain",
        "get_cpu_info": "CPU count and one-minute load in thousandths",
        "get_memory_info": "Total and available memory in KiB",
        "get_disk_info": "Root filesystem size and available bytes",
    }

    def add(action):
        async def inventory() -> dict[str, Any]:
            return await gateway.call(identity.get(), action)

        async def query(host_id: str) -> dict[str, Any]:
            return await gateway.call(identity.get(), action, host_id=host_id)

        async def service(host_id: str, service_id: str) -> dict[str, Any]:
            return await gateway.call(identity.get(), action, host_id=host_id, service_id=service_id)

        fn = inventory if action == "list_hosts" else query
        if action in ("get_service_config", "get_service_status"):
            fn = service
        app.specs[action] = set(fn.__annotations__) - {"return"}
        app.tool(name=action, description=descriptions[action],
                 annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))(fn)

    for action in TOOLS:
        add(action)
    return app if demo else Auth(app.streamable_http_app(), gateway.cfg, identity)
