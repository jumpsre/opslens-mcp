"""Extract selected global sshd settings without resolving Includes."""

import re
import shlex

REPEATABLE_KEYS = frozenset({
    "port", "listenaddress", "allowusers", "allowgroups", "denyusers", "denygroups",
    "authorizedkeysfile", "subsystem",
})
ALGORITHM_KEYS = frozenset({
    "ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
})
SSHD_KEYS = REPEATABLE_KEYS | ALGORITHM_KEYS | {
    "addressfamily", "permitrootlogin", "passwordauthentication", "permitemptypasswords",
    "pubkeyauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication",
    "hostbasedauthentication", "gssapiauthentication", "usepam", "authenticationmethods",
    "maxauthtries", "maxsessions", "maxstartups", "logingracetime", "clientaliveinterval",
    "clientalivecountmax", "x11forwarding", "allowtcpforwarding", "allowagentforwarding",
    "gatewayports", "permittunnel", "permituserenvironment", "strictmodes", "ignorerhosts",
    "usedns", "loglevel", "banner", "protocol",
}


def _parse(text: str, *, config: bool) -> dict:
    settings: dict = {}
    for line in text.split("\n"):
        match = re.match(r"\s*([^\s=#]+)(?:\s*=\s*|\s+|$)", line)
        if not match:
            continue
        key = match[1].lower()
        if config and key == "match":
            break
        if key not in SSHD_KEYS or (key in settings and key not in REPEATABLE_KEYS):
            continue
        value = line[match.end():].strip()
        if config:
            try:
                parts = shlex.split(value, comments=True)
            except ValueError:
                continue
            value = " ".join(parts)
        else:
            parts = value.split()
        if not value or "\0" in value:
            continue
        if key in REPEATABLE_KEYS:
            # Subsystem arguments and ListenAddress routing domains belong to the same entry.
            entries = [value] if key in {"subsystem", "listenaddress"} else parts
            settings.setdefault(key, []).extend(entries)
        elif key in ALGORITHM_KEYS:
            settings[key] = [item.strip() for item in value.split(",") if item.strip()]
        else:
            settings[key] = value
    return settings


def parse_effective(text: str) -> dict:
    return _parse(text, config=False)


def parse_config_file(text: str) -> dict:
    return _parse(text, config=True)
