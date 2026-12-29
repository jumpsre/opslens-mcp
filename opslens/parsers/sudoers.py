"""Convert cvtsudoers JSON to rules and summaries before tool-level truncation."""

import json

from . import ParseError

_PREFIXES = {
    "username": "", "usergroup": "%", "nonunixgroup": "%:", "netgroup": "+",
    "userid": "#", "usergid": "%#", "nonunixgid": "%:#",
    "hostname": "", "networkaddr": "", "command": "", "group": "%",
}
_ALIASES = {
    "useralias": "User_Aliases", "hostalias": "Host_Aliases",
    "runasalias": "Runas_Aliases", "cmndalias": "Cmnd_Aliases",
}


def _list(value: object) -> list:
    if not isinstance(value, list):
        raise ParseError("Invalid sudoers list")
    return value


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise ParseError("Invalid sudoers object")
    return value


class _InvalidMember(ParseError):
    """A malformed alias member can fall back to its alias name."""


class _Members:
    def __init__(self, data: dict):
        self.aliases = {key: _object(data.get(name, {})) for key, name in _ALIASES.items()}
        if "Cmnd_Aliases" not in data:
            self.aliases["cmndalias"] = _object(data.get("Command_Aliases", {}))
        # Limit repeated expansion of the same alias from untrusted input.
        self.remaining = 8 * 1024 * 1024

    def charge(self, size: int) -> None:
        self.remaining -= size
        if self.remaining < 0:
            raise ParseError("Sudoers expansion too large")

    def expand(self, items: list, depth: int = 0, negate: bool = False) -> list[str]:
        result = []
        for item in _list(items):
            if isinstance(item, str):
                item = {"username": item}
            if not isinstance(item, dict):
                raise _InvalidMember("Invalid sudoers member")
            member = item
            negative = negate ^ (member.get("negated") is True)
            for kind, value in member.items():
                if kind not in _PREFIXES and kind not in self.aliases:
                    continue
                if type(value) not in (str, int):
                    raise _InvalidMember("Invalid sudoers member")
                name = str(value)
                if kind in self.aliases and depth < 2:
                    nested = self.aliases[kind].get(name)
                    if isinstance(nested, list) and nested:
                        try:
                            result.extend(self.expand(nested, depth + 1, negative))
                        except _InvalidMember:
                            pass  # Keep the alias name when its definition is unusable.
                        else:
                            break
                self.charge(len(name) + 32)
                result.append(("!" if negative else "") + _PREFIXES.get(kind, "") + name)
                break
            else:
                raise _InvalidMember("Unknown sudoers member")
        return result


def _defaults(entries: list, members: _Members) -> list[str]:
    defaults = []
    for entry in _list(entries):
        binding = members.expand(_object(entry).get("Binding", []))
        prefix = ", ".join(binding) + ": " if binding else ""
        for option in _list(entry.get("Options", [])):
            for name, value in _object(option).items():
                if name == "operation":
                    continue
                if isinstance(value, bool):
                    rendered = name if value else "!" + name
                elif isinstance(value, list) and all(isinstance(v, str) for v in value):
                    rendered = name + "=" + " ".join(value)
                elif isinstance(value, (str, int, float)):
                    rendered = name + "=" + str(value)
                else:
                    raise ParseError("Invalid sudoers default")
                members.charge(len(prefix) + len(rendered))
                defaults.append(prefix + rendered)
    return defaults


def parse_cvtsudoers(text: str) -> dict:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise ParseError("Invalid sudoers JSON") from None
    members = _Members(_object(data))
    defaults = _defaults(data.get("Defaults", []), members)
    rules = []
    unrestricted: dict[str, None] = {}
    nopasswd_unrestricted: dict[str, None] = {}
    for spec in _list(data.get("User_Specs", [])):
        principals = members.expand(_object(spec).get("User_List", []))
        hosts = members.expand(spec.get("Host_List", []))
        has_all = False
        has_nopasswd_all = False
        for command in _list(spec.get("Cmnd_Specs", [])):
            run_as = members.expand(_object(command).get("runasusers", [])) or ["root"]
            commands = members.expand(command.get("Commands", []))
            nopasswd = any(_object(opt).get("authenticate") is False
                           for opt in _list(command.get("Options", [])))
            rules.append({
                "principals": principals, "hosts": hosts, "run_as": run_as,
                "commands": commands, "nopasswd": nopasswd,
            })
            if "ALL" in commands:
                has_all = True
                has_nopasswd_all |= nopasswd
        if has_all:
            unrestricted.update(dict.fromkeys(principals))
        if has_nopasswd_all:
            nopasswd_unrestricted.update(dict.fromkeys(principals))
    return {
        "rules": rules, "defaults": defaults, "unrestricted": list(unrestricted),
        "nopasswd_unrestricted": list(nopasswd_unrestricted),
    }
