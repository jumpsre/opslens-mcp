"""Load and validate the local OpsLens host inventory."""

import hashlib
import ipaddress
import os
import re
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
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
class Config:
    state_dir: str
    evidence_retention_days: int
    audit_retention_days: int
    calls_per_minute: int
    global_concurrency: int
    connect_timeout_s: int
    hosts: Mapping[str, HostConfig]
    digest: str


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


def _integer(value: object, name: str, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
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

    _table(data, "config", {"opslens", "limits", "defaults", "hosts"})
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
    )
