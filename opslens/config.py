"""Load and validate the local OpsLens host inventory."""

import hashlib
import ipaddress
import os
import re
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .pathpolicy import normalize


class ConfigError(ValueError):
    """Configuration cannot be read safely or fails validation."""


@dataclass(frozen=True)
class HostConfig:
    host_id: str
    address: str
    port: int
    user: str
    identity_file: str
    known_hosts: str
    sudo: bool
    sensitivity: str
    tool_groups: tuple[str, ...]
    labels: Mapping[str, str]
    read_paths: tuple[str, ...]
    log_paths: tuple[str, ...]


@dataclass(frozen=True)
class ServerConfig:
    host: str
    port: int
    tls_cert: str | None
    tls_key: str | None
    behind_proxy: bool = False
    allowed_hosts: tuple[str, ...] = ()
    max_request_bytes: int = 262144
    auth_fail_limit: int = 10
    auth_fail_window_s: int = 60
    auth_block_s: int = 300


@dataclass(frozen=True)
class Principal:
    name: str
    digest: str
    expires: date | None = None
    hosts: tuple[str, ...] = ()
    select: tuple[Mapping[str, str], ...] = ()
    tool_groups: tuple[str, ...] | None = None
    min_sensitivity: str = "standard"
    calls_per_minute: int | None = None


@dataclass(frozen=True)
class Config:
    state_dir: str
    evidence_retention_days: int
    audit_retention_days: int
    calls_per_minute: int
    global_concurrency: int
    connect_timeout_s: int
    hosts: Mapping[str, HostConfig]
    digest: str
    server: ServerConfig | None = None
    principals: Mapping[str, Principal] = field(default_factory=lambda: MappingProxyType({}))


_DEFAULT_GROUPS = ["inventory", "resources", "processes", "services", "network"]
_GROUPS = _DEFAULT_GROUPS + ["files", "logs", "runtime", "cluster", "security"]
_HOST_DEFAULTS = {
    "port": 22,
    "user": "opslens-ro",
    "identity_file": "~/.ssh/opslens_ro_ed25519",
    "known_hosts": "~/.config/opslens/known_hosts",
    "sudo": False,
    "sensitivity": "standard",
    "tool_groups": _DEFAULT_GROUPS,
    "labels": {},
    "read_paths": [],
    "log_paths": [],
}


def _table(value: object, name: str, keys: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"Expected table for {name}")
    if keys is not None:
        for key in value:
            if key not in keys:
                raise ConfigError(f"Unknown key {name}.{key}")
    return value


def _integer(value: object, name: str, maximum: int, minimum: int = 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ConfigError(f"Invalid {name}")
    return value


def _matches(value: object, pattern: str) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _path(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.startswith(("/", "~/")) or "\0" in value:
        raise ConfigError(f"Invalid {name}")
    try:
        return str(Path(value).expanduser())
    except RuntimeError:
        raise ConfigError(f"Cannot expand {name}") from None


def _host_settings(value: object, name: str) -> dict[str, Any]:
    settings = _table(value, name, set(_HOST_DEFAULTS) | {"address"}).copy()
    for key, item in settings.items():
        field = f"{name}.{key}"
        if key == "address":
            if not _matches(item, r"[0-9A-Fa-f:.]{2,45}"):
                raise ConfigError(f"Invalid {field}")
            try:
                settings[key] = str(ipaddress.ip_address(item))
            except ValueError:
                raise ConfigError(f"Invalid {field}") from None
        elif key == "port":
            _integer(item, field, 65535)
        elif key == "user":
            if not _matches(item, r"[a-z_][a-z0-9_-]{0,31}"):
                raise ConfigError(f"Invalid {field}")
        elif key in ("identity_file", "known_hosts"):
            settings[key] = _path(item, field)
        elif key == "sudo":
            if type(item) is not bool:
                raise ConfigError(f"Invalid {field}")
        elif key == "sensitivity":
            if item not in ("standard", "restricted", "metadata_only"):
                raise ConfigError(f"Invalid {field}")
        elif key == "tool_groups":
            if not isinstance(item, list) or any(group not in _GROUPS for group in item):
                raise ConfigError(f"Invalid {field}")
            settings[key] = tuple(item)
        elif key == "labels":
            labels = _table(item, field)
            for label, text in labels.items():
                if not _matches(label, r"[A-Za-z0-9_.-]{1,32}"):
                    raise ConfigError(f"Invalid {field} key")
                if not _matches(text, r"[A-Za-z0-9_.:-]{1,64}"):
                    raise ConfigError(f"Invalid {field}.{label}")
            settings[key] = MappingProxyType(labels)
        elif key in ("read_paths", "log_paths"):
            if (not isinstance(item, list) or len(item) > 64
                    or any(not _matches(path, r"/[^\x00]{0,255}") or ".." in path.split("/")
                           for path in item)):
                raise ConfigError(f"Invalid {field}")
            settings[key] = tuple(normalize(path) for path in item)
    return settings


def _server(value: object) -> ServerConfig:
    limits = {
        "max_request_bytes": (1024, 4194304),
        "auth_fail_limit": (1, 1000),
        "auth_fail_window_s": (1, 3600),
        "auth_block_s": (1, 86400),
    }
    settings = _table(value, "server", {
        "listen", "tls_cert", "tls_key", "behind_proxy", "allowed_hosts", *limits,
    })
    listen = settings.get("listen")
    if not _matches(listen, r"([0-9.]{7,15}|\[[0-9A-Fa-f:]{2,39}\]):[0-9]{1,5}"):
        raise ConfigError("Invalid server.listen")
    host, port = listen.rsplit(":", 1)
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        raise ConfigError("Invalid server.listen") from None
    port_number = _integer(int(port), "server.listen port", 65535)
    proxy = settings.get("behind_proxy", False)
    if type(proxy) is not bool:
        raise ConfigError("Invalid server.behind_proxy")
    if proxy:
        if not address.is_loopback:
            raise ConfigError("server.behind_proxy requires loopback server.listen")
        if "tls_cert" in settings or "tls_key" in settings:
            raise ConfigError("server.behind_proxy forbids server.tls_cert and server.tls_key")
        cert = key = None
    else:
        cert = _path(settings.get("tls_cert"), "server.tls_cert")
        key = _path(settings.get("tls_key"), "server.tls_key")

    allowed = settings.get("allowed_hosts", [])
    if (not isinstance(allowed, list) or len(allowed) > 16
            or any(not _matches(item, r"[A-Za-z0-9.\[\]:-]{1,255}") for item in allowed)):
        raise ConfigError("Invalid server.allowed_hosts")
    overrides = {
        name: _integer(settings[name], f"server.{name}", maximum, minimum)
        for name, (minimum, maximum) in limits.items() if name in settings
    }
    return ServerConfig(str(address), port_number, cert, key, proxy, tuple(allowed), **overrides)


def _principal(name: str, value: object, hosts: Mapping[str, HostConfig]) -> Principal:
    if not _matches(name, r"[a-z][a-z0-9_.-]{0,63}"):
        raise ConfigError(f"Invalid principals name {name!r}")
    prefix = f"principals.{name}"
    settings = _table(value, prefix, {
        "digest", "expires", "hosts", "select", "tool_groups", "min_sensitivity", "calls_per_minute",
    })
    digest = settings.get("digest")
    if not _matches(digest, r"[0-9a-f]{64}"):
        raise ConfigError(f"Invalid {prefix}.digest")
    expires = None
    if "expires" in settings:
        raw = settings["expires"]
        if not _matches(raw, r"[0-9]{4}-[0-9]{2}-[0-9]{2}"):
            raise ConfigError(f"Invalid {prefix}.expires")
        try:
            expires = date.fromisoformat(raw)
        except ValueError:
            raise ConfigError(f"Invalid {prefix}.expires") from None

    scope = settings.get("hosts", [])
    if (not isinstance(scope, list) or len(scope) > 1000
            or (scope != ["*"] and any(not isinstance(item, str) or item not in hosts for item in scope))):
        raise ConfigError(f"Invalid {prefix}.hosts")
    selectors = settings.get("select", [])
    if not isinstance(selectors, list) or len(selectors) > 32:
        raise ConfigError(f"Invalid {prefix}.select")
    for selector in selectors:
        labels = _table(selector, f"{prefix}.select")
        if not labels or any(not _matches(text, r"[A-Za-z0-9_.:-]{1,64}") for text in labels.values()):
            raise ConfigError(f"Invalid {prefix}.select")

    groups = settings.get("tool_groups")
    if groups is not None and (not isinstance(groups, list) or any(group not in _GROUPS for group in groups)):
        raise ConfigError(f"Invalid {prefix}.tool_groups")
    sensitivity = settings.get("min_sensitivity", "standard")
    if sensitivity not in ("standard", "restricted", "metadata_only"):
        raise ConfigError(f"Invalid {prefix}.min_sensitivity")
    rate = settings.get("calls_per_minute")
    if rate is not None:
        _integer(rate, f"{prefix}.calls_per_minute", 6000)
    return Principal(
        name=name, digest=digest, expires=expires, hosts=tuple(scope),
        select=tuple(MappingProxyType(item) for item in selectors),
        tool_groups=None if groups is None else tuple(groups),
        min_sensitivity=sensitivity, calls_per_minute=rate,
    )


def _principals(value: object, hosts: Mapping[str, HostConfig]) -> Mapping[str, Principal]:
    entries = _table(value, "principals")
    if len(entries) > 500:
        raise ConfigError("Too many principals")
    principals = {}
    digests = set()
    for name, settings in entries.items():
        principal = _principal(name, settings, hosts)
        if principal.digest in digests:
            raise ConfigError(f"Duplicate principals.{name}.digest")
        digests.add(principal.digest)
        principals[name] = principal
    return MappingProxyType(principals)


def load(path: str | os.PathLike) -> Config:
    try:
        with Path(path).expanduser().open("rb") as stream:
            # Inspect the same open file whose bytes are parsed and audited.
            if os.fstat(stream.fileno()).st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ConfigError("Unsafe config file permissions: group or other writable")
            raw = stream.read()
    except (OSError, RuntimeError):
        raise ConfigError("Cannot read config file") from None
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ConfigError("Invalid config TOML") from None

    _table(data, "config", {"opslens", "limits", "defaults", "hosts", "server", "principals"})
    app = _table(data.get("opslens", {}), "opslens",
                 {"state_dir", "evidence_retention_days", "audit_retention_days"})
    limits = _table(data.get("limits", {}), "limits",
                    {"calls_per_minute", "global_concurrency", "connect_timeout_s"})
    defaults = _table(data.get("defaults", {}), "defaults")
    inherited = _host_settings(_HOST_DEFAULTS | defaults, "defaults")
    hosts = {}
    for host_id, values in _table(data.get("hosts"), "hosts").items():
        if not _matches(host_id, r"[a-z][a-z0-9_-]{0,47}"):
            raise ConfigError(f"Invalid host_id {host_id!r}")
        settings = inherited | _host_settings(values, f"hosts.{host_id}")
        if "address" not in settings:
            raise ConfigError(f"Missing hosts.{host_id}.address")
        hosts[host_id] = HostConfig(host_id=host_id, **settings)

    return Config(
        state_dir=_path(app.get("state_dir", "~/.local/state/opslens"), "state_dir"),
        evidence_retention_days=_integer(app.get("evidence_retention_days", 30),
                                         "evidence_retention_days", 3650),
        audit_retention_days=_integer(app.get("audit_retention_days", 180), "audit_retention_days", 3650),
        calls_per_minute=_integer(limits.get("calls_per_minute", 120), "calls_per_minute", 6000),
        global_concurrency=_integer(limits.get("global_concurrency", 5), "global_concurrency", 50),
        connect_timeout_s=_integer(limits.get("connect_timeout_s", 5), "connect_timeout_s", 60),
        hosts=MappingProxyType(hosts),
        digest=hashlib.sha256(raw).hexdigest(),
        server=_server(data["server"]) if "server" in data else None,
        principals=_principals(data.get("principals", {}), hosts),
    )
