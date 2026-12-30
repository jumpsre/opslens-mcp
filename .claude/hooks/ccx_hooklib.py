"""Shared helpers for ccx Claude Code hooks (standard library only)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_PROTECTED = ("main", "master")


def read_event() -> dict:
    try:
        data = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def decide(decision: str, reason: str) -> None:
    """Emit a PreToolUse permission decision (deny | ask) and exit."""
    json.dump({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                      "permissionDecision": decision,
                                      "permissionDecisionReason": f"[ccx] {reason}"}}, sys.stdout)
    sys.exit(0)


def git(cwd: Path, *args: str) -> str | None:
    try:
        proc = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, timeout=5,
                              env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


def repo_root(path: Path) -> Path | None:
    start = path if path.is_dir() else path.parent
    while not start.exists() and start != start.parent:
        start = start.parent
    out = git(start, "rev-parse", "--show-toplevel")
    return Path(out) if out else None


def current_branch(root: Path) -> str | None:
    out = git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
    return out or None


def protected_branches(root: Path) -> tuple[str, ...]:
    cfg = root / ".ccx" / "config.yaml"
    if not cfg.is_file():
        return DEFAULT_PROTECTED
    try:
        import yaml  # optional; fall back to defaults without it
        data = yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}
        branches = data.get("protected_branches")
        if isinstance(branches, list) and all(isinstance(b, str) for b in branches) and branches:
            return tuple(branches)
    except Exception:
        pass
    return DEFAULT_PROTECTED


SECRET_CONTENT = [
    ("openai_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_secret_key", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}")),
]
# Quoted literal assigned to a credential-like name; placeholders are allowed.
ASSIGNMENT = re.compile(r"(?i)\b[\w.-]*(password|passwd|secret|api_?key|access_?token|auth_?token)[\w.-]*"
                        r"[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']")
PLACEHOLDER = re.compile(r"(?i)example|dummy|changeme|placeholder|xxx|redacted|your[_-]|<|\$\{|\{\{|test|fake|sample")


def find_secret(text: str) -> str | None:
    for name, pattern in SECRET_CONTENT:
        if pattern.search(text):
            return name
    for match in ASSIGNMENT.finditer(text):
        if not PLACEHOLDER.search(match.group(2)):
            return "credential_assignment"
    return None
