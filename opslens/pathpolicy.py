"""Lexical authorization for requested and resolved remote paths."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import HostConfig


class PathDenied(Exception):
    """The path is outside the tool's authorized scope."""


_PREFIXES = ("/proc", "/sys", "/dev", "/run/secrets")
_SEGMENTS = {".ssh", ".gnupg", ".aws", ".kube", ".docker", "secrets"}
_NAMES = {
    "shadow", "shadow-", "gshadow", "gshadow-", "master.passwd", ".pgpass", ".netrc",
    ".my.cnf", ".htpasswd", "htpasswd", ".git-credentials", ".dockercfg", "credentials",
    "credentials.json", "kubeconfig", "admin.conf", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
}
_KEY_EXTENSIONS = {"pem", "key", "p12", "pfx", "jks", "keystore", "kdbx", "ppk", "keytab", "gpg"}


def normalize(path: str) -> str:
    collapsed = re.sub(r"/+", "/", path)
    return collapsed if collapsed == "/" else collapsed.removesuffix("/")


def _within(path: str, prefix: str) -> bool:
    return path == prefix or prefix == "/" or path.startswith(prefix + "/")


def is_listable(path: str) -> bool:
    path = normalize(path)
    return (not any(_within(path, prefix) for prefix in _PREFIXES)
            and _SEGMENTS.isdisjoint(path.casefold().split("/")))


def is_secret_path(path: str) -> bool:
    name = path.rstrip("/").rsplit("/", 1)[-1].casefold()
    return (
        not is_listable(path)
        or name in _NAMES
        or not _KEY_EXTENSIONS.isdisjoint(name.split(".")[1:])
        or name.endswith(("_rsa", "_ed25519", "_key", "_dsa", "_ecdsa"))
        or "secret" in name
    )


def check(host: HostConfig, tool: str, path: str) -> str:
    if (not isinstance(path, str) or not re.fullmatch(r"/[A-Za-z0-9_.@+,:=/-]{1,255}", path)
            or any(part in (".", "..") for part in path.split("/"))):
        raise PathDenied

    path = normalize(path)
    if tool == "read_config":
        prefixes = host.read_paths
    elif tool in ("read_log", "summarize_access_log"):
        prefixes = host.log_paths
    elif tool == "list_directory":
        prefixes = host.read_paths + host.log_paths
    else:
        raise PathDenied

    if path == "/" or not any(_within(path, normalize(prefix)) for prefix in prefixes if prefix):
        raise PathDenied
    if tool == "list_directory":
        if not is_listable(path):
            raise PathDenied
    elif is_secret_path(path):
        raise PathDenied
    return path
