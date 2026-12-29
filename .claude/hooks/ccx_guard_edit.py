#!/usr/bin/env python3
"""PreToolUse(Edit|Write|MultiEdit|NotebookEdit) guard.

deny: secret files (by name, case-insensitive, also through symlinks), content containing credentials,
      ccx runtime state, tracked files on protected branches.
ask:  files that control the guards themselves (ccx hooks, .claude/settings*.json, .ccx/config.yaml).
"""
from __future__ import annotations

import fnmatch
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ccx_hooklib import current_branch, decide, find_secret, git, protected_branches, read_event, repo_root  # noqa: E402

SECRET_FILES = (".env", ".env.*", "*.env", ".envrc", "*.pem", "*.key", "id_rsa*", "id_dsa*", "id_ecdsa*",
                "id_ed25519*", "credentials*", "*.p12", "*.pfx", "*.jks", "*.keystore", ".npmrc", ".pypirc",
                ".netrc", "_netrc", ".git-credentials", "secrets.yaml", "secrets.yml", "secrets.json",
                "secrets.toml", "service-account*.json", "*.kdbx")
EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")
GUARD_CONTROL = (".claude/hooks/ccx_*", ".claude/settings.json", ".claude/settings.local.json", ".ccx/config.yaml")
RUNTIME = (".ccx/state/", ".ccx/locks/", ".ccx/runs/", ".ccx/backups/")


def is_secret_name(name: str) -> bool:
    lower = name.lower()
    if lower.endswith(EXAMPLE_SUFFIXES):
        return False
    return any(fnmatch.fnmatchcase(lower, pat) for pat in SECRET_FILES)


def main() -> None:
    event = read_event()
    tool = event.get("tool_name")
    if tool not in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        return
    tool_input = event.get("tool_input") or {}
    raw = tool_input.get("file_path") or tool_input.get("notebook_path")
    if not raw:
        return
    cwd = Path(event.get("cwd") or ".")
    path = Path(os.path.expanduser(str(raw)))
    path = path if path.is_absolute() else cwd / path
    resolved = Path(os.path.realpath(path))

    for candidate in {path.name, resolved.name}:
        if is_secret_name(candidate):
            decide("deny", f"{candidate} looks like a secret file; secrets must not be written by agents")

    content = "\n".join(str(tool_input.get(k, "")) for k in ("content", "new_string", "new_source"))
    for edit in tool_input.get("edits") or []:
        if isinstance(edit, dict):
            content += "\n" + str(edit.get("new_string", ""))
    secret = find_secret(content)
    if secret:
        decide("deny", f"content contains what looks like a credential ({secret}); use an env var or placeholder")

    root = repo_root(resolved)
    if root is None:
        return
    try:
        rel = resolved.relative_to(Path(os.path.realpath(root))).as_posix()
    except ValueError:
        return
    if rel.startswith(RUNTIME):
        decide("deny", "ccx runtime state is managed by the ccx CLI only")
    branch = current_branch(root)
    if branch in protected_branches(root):
        if git(root, "check-ignore", "-q", "--no-index", rel) is None:
            decide("deny", f"branch '{branch}' is protected; create a feature branch before editing tracked files")
    if any(fnmatch.fnmatchcase(rel, pat) for pat in GUARD_CONTROL):
        decide("ask", f"{rel} controls the ccx safety guards; confirm this change")


if __name__ == "__main__":
    main()
