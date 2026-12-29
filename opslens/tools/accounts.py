"""Local account inventory and privileged password status."""

from ..parsers import ParseError, accounts
from . import ToolContext
from .inventory import _failure, _redact
from .processes import PARSE_ERRORS, optional_mapping, parse_listing

_STATUS_FIELD = "accounts[].password_empty"
_STATUS_DETAIL = ("sudo rule for 'lslogins -p -a --export' is not available; "
                  "password status cannot be determined")


async def _groups(ctx: ToolContext) -> dict:
    def parse(text: str) -> dict:
        groups, skipped = accounts.parse_group(text)
        if not groups:
            raise ParseError("Empty group database")
        if skipped:
            ctx.gap("PARSE_FAILED", "Malformed group rows skipped.", "privileged_groups")
        return groups

    groups = await optional_mapping(ctx, "acct.group", "privileged_groups", parse)
    # Only GID 0 can be identified without a host-specific group database.
    return groups or {"root": {"gid": 0, "members": []}}


async def _password_status(ctx: ToolContext) -> dict | None:
    if not ctx.host or not ctx.host.sudo:
        ctx.gap("PERMISSION_DENIED", _STATUS_DETAIL, _STATUS_FIELD)
        return None

    entry = "acct.lslogins_sudo"
    result = await ctx.run(entry)
    code = _failure(ctx, entry, result)
    if code:
        ctx.gap(code, _STATUS_DETAIL, _STATUS_FIELD)
        return None
    try:
        logins, skipped = accounts.parse_lslogins(result.stdout.decode())
    except PARSE_ERRORS:
        logins, skipped = {}, 0
    if skipped or not logins:
        ctx.gap("PARSE_FAILED", "Password status records could not be parsed.", _STATUS_FIELD)
    return logins or None


async def get_accounts(ctx: ToolContext) -> dict:
    entry = "acct.passwd"
    rows, skipped = parse_listing(ctx, entry, await ctx.run(entry), "accounts", accounts.parse_passwd)
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed account rows skipped.", "accounts")
    data = accounts.build_accounts(rows, await _groups(ctx), await _password_status(ctx))
    for field, limit in (("accounts", 2000), ("uid0_accounts", 100)):
        if len(data[field]) > limit:
            ctx.gap("TRUNCATED", "Account list truncated.", field)
            del data[field][limit:]
    for members in data["privileged_groups"].values():
        if len(members) > 500:
            ctx.gap("TRUNCATED", "Group membership limited to 500 entries.", "privileged_groups")
            del members[500:]
    return _redact(ctx, data)


HANDLERS = {"get_accounts": get_accounts}
