"""Read-only onboarding checks. Remote text never becomes a check detail."""

import re
from dataclasses import dataclass
from typing import Literal

from opslens import catalog
from opslens.config import Config, ConfigError
from opslens.executor import ExecResult, Transport, ssh_transport

_PRIVILEGED = set(b"root wheel sudo admin docker disk lxd shadow".split())
_SUDO_DIRS = {
    "ss": ("/sbin", "/bin", "/usr/sbin", "/usr/bin"),
    "passwd": ("/bin", "/usr/bin"),
    "lslogins": ("/bin", "/usr/bin"),
    "cvtsudoers": ("/bin", "/usr/bin"),
    "sshd": ("/sbin", "/usr/sbin"),
    "find": ("/bin", "/usr/bin"),
    "docker": ("/bin", "/usr/bin", "/usr/local/bin"),
}
_ALLOWED = {
    (directory + "/" + " ".join(catalog.render(key))).encode()
    for key, entry in catalog.ENTRIES.items() if entry.sudo
    for directory in _SUDO_DIRS[entry.argv[0]]
}
_SUDO_CHECKS = (
    ("net.listen_sudo", "sudo-listeners", "list_listeners"),
    ("net.conn_sudo", "sudo-connections", "list_connections"),
    ("cron.users_sudo", "sudo-crontabs", "get_scheduled_tasks"),
    ("ctr.docker_sudo", "sudo-docker", "list_containers"),
    ("acct.lslogins_sudo", "sudo-logins", "get_accounts"),
    ("acct.pwstatus_sudo", "sudo-pwstatus", "get_accounts"),
    ("sudo.rules_sudo", "sudo-sudoers", "get_sudo_rules"),
    ("ssh.effective_sudo", "sudo-sshd", "get_sshd_config"),
)


@dataclass(frozen=True)
class Check:
    name: str
    status: Literal["PASS", "FAIL", "WARN"]
    detail: str


def _error(result: ExecResult) -> str | None:
    if result.failure in ("connect", "auth", "host_key"):
        return result.failure
    if result.timed_out:
        return "Command timed out"
    if result.truncated:
        return "Incomplete output"
    if result.failure or result.exit_code != 0:
        return "Command failed"
    return None


def _home(result: ExecResult, user: str) -> str | None:
    lines = result.stdout.splitlines()
    if _error(result) or len(lines) != 1:
        return None
    fields = lines[0].split(b":")
    if len(fields) != 7 or fields[0] != user.encode() or not fields[6].startswith(b"/"):
        return None
    try:
        home = fields[5].decode("ascii")
        catalog.render("check.home", home=home)
    except ValueError:
        return None
    return home


def _groups(result: ExecResult) -> Check:
    groups = result.stdout.split()
    if (error := _error(result)) or not groups:
        return Check("groups", "FAIL", error or "Cannot determine groups")
    if _PRIVILEGED.intersection(groups):
        return Check("groups", "FAIL", "Privileged group membership")
    return Check("groups", "PASS", "No privileged groups")


def _log_groups(result: ExecResult) -> Check:
    groups = result.stdout.split()
    if _error(result) or not groups:
        return Check("log-groups", "WARN", "Cannot determine log groups")
    if b"adm" in groups:
        return Check("log-groups", "PASS", "The adm group provides journal and log file access")
    detail = "Missing adm group (normal on RHEL). Most files under /var/log may be unreadable."
    if b"systemd-journal" not in groups:
        detail += " Missing systemd-journal group as well. read_journal unavailable."
    return Check("log-groups", "WARN", detail)


def _permissions(result: ExecResult) -> Check:
    mode = re.fullmatch(rb"([0-7]{1,4}):[^:\r\n]+:[^:\r\n]+", result.stdout.strip())
    if (error := _error(result)) or not mode:
        return Check("home", "FAIL", error or "Cannot determine permissions")
    if int(mode[1], 8) & 0o022:
        return Check("home", "FAIL", "Group or others can write home directory")
    return Check("home", "PASS", "Home directory permissions safe")


def _denied(result: ExecResult) -> bool:
    return (result.exit_code == 1 and not (result.truncated or result.timed_out or result.failure)
            and any(msg in result.stderr.lower() for msg in (b"a password is required", b"not allowed")))


def _sudo_access(name: str, tool: str, program: str, result: ExecResult) -> Check:
    if _denied(result):
        reason = "Sudo denied or Docker not installed" if program == "docker" else "Sudo denied"
        return Check(name, "WARN", f"{reason}, {tool} will use reduced access")
    if (program == "passwd" and result.exit_code not in (None, 0, 127)
            and not (result.failure or result.timed_out or result.truncated)):
        return Check(name, "PASS", "passwd -S -a not supported on this host")
    if (program in {"docker", "lslogins", "cvtsudoers", "sshd"}
            and result.exit_code == 127
            and not (result.failure or result.timed_out or result.truncated)):
        program = "Docker" if program == "docker" else program
        return Check(name, "PASS", f"{program} not installed")
    if error := _error(result):
        return Check(name, "FAIL", error)
    return Check(name, "PASS", f"Sudo available for {tool}")


def _sudo_rules(result: ExecResult, enabled: bool) -> Check:
    detail = "Sudo not configured"
    if enabled:
        detail += ". Set sudo = false for this host to avoid failed sudo records in the target's auth log."
    missing = Check("sudo-rules", "WARN" if enabled else "PASS", detail)
    unsafe = Check("sudo-rules", "FAIL", "Sudo rule outside approved catalog")
    listing = result.stdout.strip()
    if result.truncated or result.timed_out or result.failure:
        return Check("sudo-rules", "FAIL", "Incomplete sudo listing")
    if re.fullmatch(rb"User \S+ is not allowed to run sudo on \S+", listing):
        return missing
    if not listing and (_denied(result) or result.exit_code in (0, 127)
                        or (result.exit_code == 1 and not result.stderr.strip())):
        return missing
    if error := _error(result):
        return Check("sudo-rules", "FAIL", error)

    # Ignore Defaults only before the standard C-locale command heading.
    heading = re.search(rb"(?m)^User \S+ may run the following commands on \S+:$", listing)
    if heading:
        prefix = listing[:heading.start()].strip()
        if prefix and (not prefix.startswith(b"Matching Defaults entries for ")
                       or re.search(rb"(?m)^[ \t]*\(|\bNOPASSWD\b", prefix)):
            return unsafe
        listing = listing[heading.end():].strip()
    if not listing:
        return missing
    # A command list can wrap onto indented continuation lines.
    rules = re.split(rb"\n[ \t]*(?=\()", listing)
    for rule in rules:
        header, _, commands = rule.partition(b":")
        if not re.fullmatch(rb"\(root\)\s+NOPASSWD", header) or not commands[:1].isspace():
            return unsafe
        # Split first so an escaped comma leaves an unmatched backslash and fails the lookup.
        for command in commands.split(b","):
            normalized = b" ".join(command.split())
            if re.sub(rb"\\(.)", rb"\1", normalized) not in _ALLOWED:
                return unsafe
    return Check("sudo-rules", "PASS", "Only approved sudo commands")


async def check_host(config: Config, host_id: str, transport: Transport = ssh_transport) -> list[Check]:
    host = config.hosts.get(host_id)
    if host is None:
        raise ConfigError("Unknown host_id")

    async def run(key: str, **params: str) -> ExecResult:
        entry = catalog.ENTRIES[key]
        argv = catalog.render(key, **params)
        try:
            return await transport(host, argv, sudo=entry.sudo, timeout_s=entry.timeout_s,
                                   max_bytes=entry.max_bytes, config=config)
        except OSError:
            return ExecResult(None, b"", b"", False, False, "connect")

    if error := _error(await run("host.uname")):
        return [Check("connect", "FAIL", error)]
    checks = [Check("connect", "PASS", "Connected and host key verified")]
    home = _home(await run("check.passwd", user=host.user), host.user)
    if home:
        checks.append(Check("account", "PASS", "Home and login shell identified"))
    else:
        checks.append(Check("account", "FAIL", "Invalid or unavailable account record"))
    groups = await run("check.groups")
    checks.append(_groups(groups))
    if home:
        checks.append(_permissions(await run("check.home", home=home)))
    else:
        checks.append(Check("home", "FAIL", "Home directory unavailable"))
    # Audit account privileges even when privileged queries are disabled.
    checks.append(_sudo_rules(await run("check.sudo_list"), host.sudo))
    if host.sudo:
        for key, name, tool in _SUDO_CHECKS:
            checks.append(_sudo_access(name, tool, catalog.ENTRIES[key].argv[0], await run(key)))
    checks.append(_log_groups(groups))
    return checks
