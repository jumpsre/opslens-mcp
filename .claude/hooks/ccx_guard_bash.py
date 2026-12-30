#!/usr/bin/env python3
"""PreToolUse(Bash) guard: block permission bypasses, destructive deletes and writes to protected branches;
ask before pushes and production operations.

The command is tokenized with shlex and split into segments (&&, ||, ;, |, newlines). Each segment is analysed
with the working directory and branch it would run in (tracking `cd`, `git -C`, and branch switches), wrappers
such as sudo/env/command and `bash -c '...'` are unwrapped, and every segment is checked: deny wins over ask.
"""
from __future__ import annotations

import os
import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ccx_hooklib import current_branch, decide, git, protected_branches, read_event, repo_root  # noqa: E402

BYPASS = re.compile(r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|"
                    r"danger-full-access|--yolo\b|--dangerously-bypass-hook-trust")
SEPARATORS = {"&&", "||", ";", "|", "&", "|&", ";;", "(", ")"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
WRAPPERS = {"sudo", "doas", "env", "command", "exec", "nohup", "time", "nice", "builtin", "xargs", "timeout",
            "stdbuf", "ionice", "caffeinate"}
WRAPPER_POSITIONAL = {"timeout": 1}  # e.g. `timeout 60 cmd`
WRAPPER_ARG_OPTS = {"-u", "-g", "-n", "-C", "-p", "-U"}
GIT_ARG_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix",
                "--config-env", "--list-cmds"}
HOME_TARGETS = {"~", "~/", "~/*", "$HOME", "$HOME/", "$HOME/*", "${HOME}", "${HOME}/", "${HOME}/*"}
ROOT_TARGETS = {"/", "/*", "/.", "//"}
PRODUCTION = {
    "kubectl": ({"apply", "delete", "create", "replace", "patch", "scale", "rollout", "drain", "cordon",
                 "edit", "set", "label", "annotate", "taint", "expose"}, "kubectl change"),
    "helm": ({"install", "upgrade", "uninstall", "rollback", "delete"}, "helm release change"),
    "terraform": ({"apply", "destroy", "import", "taint"}, "infrastructure change"),
    "tofu": ({"apply", "destroy", "import"}, "infrastructure change"),
    "pulumi": ({"up", "destroy"}, "infrastructure change"),
    "twine": ({"upload"}, "package publish"),
    "cargo": ({"publish"}, "package publish"),
    "gem": ({"push"}, "package publish"),
    "poetry": ({"publish"}, "package publish"),
    "npm": ({"publish", "unpublish", "deprecate"}, "package publish"),
    "pnpm": ({"publish"}, "package publish"),
    "yarn": ({"publish", "npm"}, "package publish"),
}
SSH_ARG_OPTS = set("bceilmopBDEFIJLOPQRSwW")
SSH_LOCAL_OPTS = set("VQ")  # print version / query algorithms: ssh exits while parsing options, before any config
# The hook sees text before shell expansion: only plain tokens can be trusted to reach ssh unchanged.
SSH_PLAIN_TOKEN = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+$")
CLOUD_VERB = re.compile(r"^(delete|create|put|update|terminate|deploy|modify|remove|start|stop|run|set|apply|"
                        r"attach|detach|reboot|rm|mv|sync|add-iam|remove-iam)")


class Verdict:
    def __init__(self) -> None:
        self.deny: list[str] = []
        self.ask: list[str] = []


HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
SUBSTITUTION = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")


def strip_heredocs(command: str) -> str:
    """Drop heredoc bodies: they are data (commit messages, file contents), not commands."""
    lines, out, i = command.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        for match in HEREDOC.finditer(line):
            end = match.group(2)
            while i < len(lines) and lines[i].strip() != end:
                i += 1
            i += 1  # skip the terminator
    return "\n".join(out)


def substitutions(command: str) -> list[str]:
    return [m.group(1) if m.group(1) is not None else m.group(2) for m in SUBSTITUTION.finditer(command)]


def tokenize(command: str) -> list[str]:
    command = strip_heredocs(command.replace("\r\n", "\n")).replace("\\\n", " ")
    lexer = shlex.shlex(command.replace("\n", " ; "), posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:  # unbalanced quotes: fall back to whitespace splitting (more matches, never fewer)
        return command.replace("\n", " ; ").split()


def segments(tokens: list[str]) -> list[list[str]]:
    out: list[list[str]] = [[]]
    for tok in tokens:
        if tok in SEPARATORS or set(tok) <= set(";&|()"):
            out.append([])
        else:
            out[-1].append(tok)
    return [s for s in out if s]


def strip_wrappers(seg: list[str]) -> list[str]:
    i = 0
    while i < len(seg):
        tok = seg[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            i += 1
            continue
        name = os.path.basename(tok.lstrip("\\")).lower()
        if name in WRAPPERS:
            i += 1
            while i < len(seg) and seg[i].startswith("-"):
                i += 2 if seg[i] in WRAPPER_ARG_OPTS else 1
            i += WRAPPER_POSITIONAL.get(name, 0)
            continue
        break
    rest = seg[i:]
    if rest:
        # Command names are case-insensitive on macOS's default filesystem (GIT == git).
        rest = [os.path.basename(rest[0].lstrip("\\")).lower()] + rest[1:]
    return rest


def ssh_local_only(args: list[str]) -> bool:
    """True if the options before the host include -V or -Q, which make ssh exit without connecting."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--" or not a.startswith("-") or a == "-" or not SSH_PLAIN_TOKEN.match(a):
            return False
        for k, letter in enumerate(a[1:], 1):
            if letter in SSH_LOCAL_OPTS:
                return True  # -Q's value needs no check: any value prints a list or fails, never connects
            if letter in SSH_ARG_OPTS:
                if k == len(a) - 1:
                    i += 1  # the value is the next argument
                    if i < len(args) and not SSH_PLAIN_TOKEN.match(args[i]):
                        return False
                break
        i += 1
    return False


def branch_exists(root: Path, name: str) -> bool:
    return any(git(root, "rev-parse", "--verify", "--quiet", ref) is not None
               for ref in (f"refs/heads/{name}", f"refs/remotes/origin/{name}"))


def moves_branch(root: Path | None, rest: list[str]) -> bool:
    """`git reset` moves the branch unless it only (un)stages paths."""
    if set(rest) & {"--hard", "--soft", "--mixed", "--keep", "--merge"}:
        return True
    if "--" in rest or root is None:
        return False
    positional = [a for a in rest if not a.startswith("-")]
    if len(positional) != 1:
        return False
    target = positional[0]
    if (root / target).exists():
        return False
    return git(root, "rev-parse", "--verify", "--quiet", f"{target}^{{commit}}") is not None


class Analyzer:
    def __init__(self, cwd: Path) -> None:
        self.cwd = cwd
        self.verdict = Verdict()
        self.branch_override: dict[str, str] = {}  # repo root -> branch switched to earlier in this command

    def repo_state(self, where: Path) -> tuple[Path | None, str | None, tuple[str, ...]]:
        root = repo_root(where)
        if root is None:
            return None, None, ("main", "master")
        branch = self.branch_override.get(str(root)) or current_branch(root)
        return root, branch, protected_branches(root)

    def run(self, command: str, cwd: Path, depth: int = 0) -> None:
        if depth < 3:
            for inner in substitutions(command):
                self.run(inner, cwd, depth + 1)
        for seg in segments(tokenize(command)):
            cwd = self.segment(seg, cwd, depth)

    def segment(self, seg: list[str], cwd: Path, depth: int) -> Path:
        words = strip_wrappers(seg)
        if not words:
            return cwd
        cmd, args = words[0], words[1:]
        if cmd in ("claude", "codex", "npx") and any(BYPASS.search(a) for a in args):
            self.verdict.deny.append("permission/sandbox bypass flags are forbidden by project policy")
        if cmd in ("cd", "pushd"):
            target = next((a for a in args if not a.startswith("-")), "~")
            target = os.path.expanduser(target.replace("$HOME", "~").replace("${HOME}", "~"))
            return (cwd / target).resolve() if not os.path.isabs(target) else Path(target)
        if cmd in SHELLS and depth < 3:
            for idx, a in enumerate(args):
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                    if idx + 1 < len(args):
                        self.run(args[idx + 1], cwd, depth + 1)
                    break
            return cwd
        if cmd == "eval" and depth < 3:
            self.run(" ".join(args), cwd, depth + 1)
            return cwd
        if cmd == "rm":
            self.check_rm(args)
        elif cmd == "git":
            self.check_git(args, cwd)
        elif cmd in PRODUCTION:
            verbs, label = PRODUCTION[cmd]
            positional = [a for a in args if not a.startswith("-")]
            if positional and positional[0] in verbs:
                self.verdict.ask.append(f"{label} requires explicit user approval")
        elif cmd == "docker":
            positional = [a for a in args if not a.startswith("-")]
            if positional[:1] in (["push"], ["login"]) or positional[:2] == ["compose", "push"]:
                self.verdict.ask.append("image publish requires explicit user approval")
        elif cmd == "gh":
            self.check_gh(args)
        elif cmd in ("aws", "gcloud", "az"):
            self.check_cloud(cmd, args)
        elif cmd == "ssh":
            if not ssh_local_only(args):
                self.verdict.ask.append("remote host access requires explicit user approval")
        elif cmd in ("scp", "rsync") and any(re.match(r"^[^/\s]+:", a) for a in args if not a.startswith("-")):
            self.verdict.ask.append("copying to/from a remote host requires explicit user approval")
        elif cmd == "ccx" and args[:1] == ["approve"] or (cmd == "ccx" and "approve" in args[:3]):
            self.verdict.ask.append("ccx approvals must be confirmed by the user")
        return cwd

    def check_rm(self, args: list[str]) -> None:
        letters, longs, targets, end = set(), set(), [], False
        for a in args:
            if end or not a.startswith("-") or a == "-":
                targets.append(a)
            elif a == "--":
                end = True
            elif a.startswith("--"):
                longs.add(a)
            else:
                letters.update(a[1:])
        recursive = "r" in letters or "R" in letters or "--recursive" in longs
        home = os.path.expanduser("~")
        for t in targets:
            norm = t.rstrip("/") or "/"
            if recursive and (t in ROOT_TARGETS or norm == "/" or t in HOME_TARGETS or norm == home
                              or t in (home + "/*",)):
                self.verdict.deny.append("recursive deletion of / or the home directory is forbidden")
                return

    def check_git(self, args: list[str], cwd: Path) -> None:
        where = cwd
        i = 0
        while i < len(args) and args[i].startswith("-"):
            opt = args[i]
            if opt in GIT_ARG_OPTS and i + 1 < len(args):
                if opt in ("-C", "--git-dir", "--work-tree"):
                    target = os.path.expanduser(args[i + 1])
                    where = (where / target).resolve() if not os.path.isabs(target) else Path(target)
                    if opt == "--git-dir" and where.name == ".git":
                        where = where.parent
                i += 2
                continue
            if opt.startswith(("--git-dir=", "--work-tree=")):
                target = os.path.expanduser(opt.split("=", 1)[1])
                where = (where / target).resolve() if not os.path.isabs(target) else Path(target)
                if opt.startswith("--git-dir=") and where.name == ".git":
                    where = where.parent
            if opt.startswith("-C") and len(opt) > 2:
                path = opt[2:].lstrip("=")
                where = (where / path).resolve() if not os.path.isabs(path) else Path(path)
            i += 1
        if i >= len(args):
            return
        sub, rest = args[i], args[i + 1:]
        root, branch, protected = self.repo_state(where)
        on_protected = branch in protected

        if sub in ("switch", "checkout") and root is not None:
            new = None
            for j, a in enumerate(rest):
                if a in ("-c", "-C", "-b", "-B", "--create", "--force-create", "--orphan") and j + 1 < len(rest):
                    new = rest[j + 1]
                    if a in ("-C", "-B", "--force-create") and new in protected:
                        self.verdict.deny.append(f"force-recreating protected branch '{new}' is reserved for the user")
                    break
            if new is None and "--" not in rest:
                cand = [a for a in rest if not a.startswith("-")]
                # `git checkout README.md` restores a file; only an existing branch name switches branches.
                if len(cand) == 1 and branch_exists(root, cand[0]):
                    new = cand[0]
            if new:
                self.branch_override[str(root)] = new
            return
        if sub == "fetch":
            for spec in (a.lstrip("+") for a in rest if ":" in a and not a.startswith("-")):
                if spec.partition(":")[2].removeprefix("refs/heads/") in protected:
                    self.verdict.deny.append("fetching into a protected branch is reserved for the user")
            return
        if sub == "push":
            self.check_push(rest, branch, protected)
            return
        if sub == "update-ref":
            refs = [a for a in rest if not a.startswith("-")]
            if refs and refs[0].removeprefix("refs/heads/") in protected:
                self.verdict.deny.append(f"updating protected branch ref {refs[0]} is reserved for the user")
            return
        if sub == "branch":
            opts = {a for a in rest if a.startswith("-")}
            names = [a for a in rest if not a.startswith("-")]
            if opts & {"-f", "--force", "-D", "-d", "--delete", "-m", "-M", "--move", "-c", "-C"} and set(names) & set(protected):
                self.verdict.deny.append("modifying protected branches is reserved for the user")
            return
        if not on_protected:
            return
        if sub in ("commit", "cherry-pick", "revert", "am"):
            self.verdict.deny.append(f"current branch '{branch}' is protected; create a feature branch first")
        elif sub in ("merge", "rebase") and not set(rest) & {"--abort", "--quit"}:
            self.verdict.deny.append(f"current branch '{branch}' is protected; create a feature branch first")
        elif sub == "reset" and moves_branch(root, rest):
            self.verdict.deny.append(f"resetting protected branch '{branch}' is reserved for the user")
        elif sub == "pull":
            self.verdict.ask.append(f"git pull updates protected branch '{branch}'; confirm")

    def check_push(self, rest: list[str], branch: str | None, protected: tuple[str, ...]) -> None:
        value_opts = {"--repo", "-o", "--push-option", "--receive-pack", "--exec"}
        positional, flags, skip = [], set(), False
        for a in rest:
            if skip:
                skip = False
                continue
            if a.startswith("-"):
                flags.add(a.split("=")[0])
                if a in value_opts:
                    skip = True
                continue
            positional.append(a)
        if flags & {"--all", "--mirror", "--branches"}:
            self.verdict.deny.append("pushing all branches is reserved for the user")
            return
        refspecs = positional[1:]
        targets: list[str | None] = []
        if not refspecs:
            targets.append(branch)
        for spec in refspecs:
            spec = spec.lstrip("+")
            src, _, dst = spec.partition(":")
            target = dst if dst else src
            if target in ("HEAD", "@", ""):
                target = branch
            targets.append(target.removeprefix("refs/heads/") if target else target)
        if any(t in protected for t in targets if t):
            self.verdict.deny.append(f"pushing to protected branches {sorted(protected)} is reserved for the user")
        else:
            self.verdict.ask.append("git push publishes code to a remote; confirm this push")

    def check_gh(self, args: list[str]) -> None:
        pos = [a for a in args if not a.startswith("-")]
        if pos[:2] in (["release", "create"], ["pr", "merge"], ["repo", "delete"], ["release", "delete"]):
            self.verdict.ask.append("GitHub release/merge/delete requires explicit user approval")
        elif pos[:1] == ["api"]:
            method = None
            for j, a in enumerate(args):
                if a in ("-X", "--method") and j + 1 < len(args):
                    method = args[j + 1].upper()
                elif a.startswith("--method="):
                    method = a.split("=", 1)[1].upper()
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                self.verdict.ask.append("mutating GitHub API call requires explicit user approval")

    def check_cloud(self, cmd: str, args: list[str]) -> None:
        positional = []
        skip = False
        for a in args:
            if skip:
                skip = False
                continue
            if a.startswith("-"):
                skip = "=" not in a and cmd == "aws"  # aws global options take a value
                continue
            positional.append(a)
        ops = positional[1:2] if cmd == "aws" else positional
        if any(CLOUD_VERB.match(op) for op in ops):
            self.verdict.ask.append("cloud resource change requires explicit user approval")


def main() -> None:
    event = read_event()
    if event.get("tool_name") != "Bash":
        return
    command = str((event.get("tool_input") or {}).get("command", ""))
    cwd = Path(event.get("cwd") or ".")
    analyzer = Analyzer(cwd)
    analyzer.run(command, cwd)
    if analyzer.verdict.deny:
        decide("deny", analyzer.verdict.deny[0])
    if analyzer.verdict.ask:
        decide("ask", analyzer.verdict.ask[0])


if __name__ == "__main__":
    main()
