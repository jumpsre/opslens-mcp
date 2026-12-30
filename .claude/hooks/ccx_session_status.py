#!/usr/bin/env python3
"""SessionStart hook: give Claude a one-line ccx task summary when the project uses ccx."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path


def main() -> None:
    try:
        event = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        event = {}
    root = Path(event.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or ".")
    if not (root / ".ccx").is_dir():
        return
    try:
        proc = subprocess.run(["ccx", "--root", str(root), "--json", "status"], capture_output=True,
                              text=True, timeout=10)
        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return
    tasks = data.get("tasks", []) if isinstance(data, dict) else []
    if not tasks:
        return
    counts = Counter(t.get("state", "?") for t in tasks)
    attention = [t["id"] for t in tasks if t.get("state") in ("BLOCKED", "NEEDS_HUMAN", "SCOPE_VIOLATION", "FAILED", "INTERRUPTED")]
    summary = "ccx tasks: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    if attention:
        summary += f". Needs attention: {', '.join(attention)} (use the project-status skill)."
    json.dump({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": summary}}, sys.stdout)


if __name__ == "__main__":
    main()
