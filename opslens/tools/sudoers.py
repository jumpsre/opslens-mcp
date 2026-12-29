"""Read sudo policy with summaries computed before response limits."""

from collections.abc import Callable

from ..parsers import sudoers
from . import ToolContext, ToolError
from .inventory import _redact
from .processes import parse_listing


async def get_sudo_rules(ctx: ToolContext) -> dict:
    if not ctx.host or not ctx.host.sudo:
        raise ToolError("PERMISSION_DENIED", "sudo_rule")
    entry = "sudo.rules_sudo"
    result = await ctx.run(entry)
    if ctx.is_permission_denied(result):
        raise ToolError("PERMISSION_DENIED", "sudo_rule")
    data = parse_listing(ctx, entry, result, "rules", sudoers.parse_cvtsudoers)
    data["total_count"] = len(data["rules"])

    truncated = set()

    def limit(values: list, size: int, field: str) -> list:
        if len(values) > size:
            truncated.add(field)
        return values[:size]

    def strings(values: list[str], count: int, length: int, field: str,
                redact: Callable[[str], str]) -> list[str]:
        output = []
        for value in limit(values, count, field):
            safe = redact(value)
            if len(value) > length or len(safe) > length:
                truncated.add(field)
            output.append(safe[:length])
        return output

    data["rules"] = limit(data["rules"], 500, "rules")
    for rule in data["rules"]:
        for key, size in (("principals", 100), ("hosts", 50), ("run_as", 50)):
            rule[key] = _redact(ctx, limit(rule[key], size, f"rules[].{key}"))
        rule["commands"] = strings(rule["commands"], 200, 500, "rules[].commands", ctx.redact_cmdline)
    data["defaults"] = strings(data["defaults"], 100, 300, "defaults", ctx.redact_text)
    for key in ("unrestricted", "nopasswd_unrestricted"):
        data[key] = _redact(ctx, limit(data[key], 200, key))
    for field in sorted(truncated):
        ctx.gap("TRUNCATED", "Sudo policy output truncated.", field)
    return data


HANDLERS = {"get_sudo_rules": get_sudo_rules}
