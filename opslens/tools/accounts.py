"""Local account inventory and privileged password status."""

from ..parsers import ParseError, accounts
from . import ToolContext
from .inventory import _failure, _redact
from .processes import PARSE_ERRORS, optional_mapping, parse_listing

_STATUS_FIELD = "accounts[].password_empty"
_STATUS_DETAIL = ("sudo rule for 'lslogins -p -a --export --time-format=iso' is not available; "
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


async def _account_data(ctx: ToolContext, rows: list[dict], groups: dict) -> dict:
    if not ctx.host or not ctx.host.sudo:
        ctx.gap("PERMISSION_DENIED", _STATUS_DETAIL, _STATUS_FIELD)
        return accounts.build_accounts(rows, groups, None)

    entry = "acct.lslogins_sudo"
    result = await ctx.run(entry)
    failure = _failure(ctx, entry, result)
    logins = None
    if failure:
        if not ctx.is_unsupported(result):
            code = "PERMISSION_DENIED" if failure == "PERMISSION_DENIED" else "UNSUPPORTED"
            detail = _STATUS_DETAIL if code == "PERMISSION_DENIED" else "lslogins is unavailable."
            ctx.gap(code, detail, _STATUS_FIELD)
            return accounts.build_accounts(rows, groups, None)
    else:
        try:
            logins, skipped, discarded = accounts.parse_lslogins(result.stdout.decode())
        except PARSE_ERRORS:
            logins = None
        if not logins:
            ctx.gap("UNSUPPORTED", "Password status records could not be parsed.", _STATUS_FIELD)
            return accounts.build_accounts(rows, groups, None)
        if skipped:
            ctx.gap("PARSE_FAILED", "Malformed password status rows skipped.", _STATUS_FIELD)
        if discarded:
            ctx.gap("UNSUPPORTED", "Password change dates could not be interpreted.",
                    "accounts[].password_last_change")

        entry = "acct.lslogins_version"
        result = await ctx.run(entry)
        if not _failure(ctx, entry, result):
            version = accounts.parse_lslogins_version(result.stdout.decode(errors="replace"))
            if version is not None and version < (2, 38):
                return accounts.build_accounts(rows, groups, logins, legacy=True)

    entry = "acct.pwstatus_sudo"
    result = await ctx.run(entry)
    failure = _failure(ctx, entry, result)
    pwstatus = None
    if not failure:
        try:
            pwstatus = accounts.parse_pwstatus(result.stdout.decode())
        except PARSE_ERRORS:
            failure = "UNSUPPORTED"

    data = accounts.build_accounts(rows, groups, logins, pwstatus=pwstatus)
    if not data["password_status_available"]:
        ctx.gap("UNSUPPORTED", "lslogins is not installed and passwd -S -a is unavailable.", _STATUS_FIELD)
        if failure == "PERMISSION_DENIED" and rows:
            ctx.gap(failure, "Permission to run passwd -S -a was denied.", _STATUS_FIELD)
    elif failure and any(row["password_empty"] is None for row in data["accounts"]):
        code = "PERMISSION_DENIED" if failure == "PERMISSION_DENIED" else "UNSUPPORTED"
        ctx.gap(code, "lslogins cannot distinguish empty and disabled passwords on this host. "
                "passwd -S -a is unavailable.", _STATUS_FIELD)
    return data


async def get_accounts(ctx: ToolContext) -> dict:
    entry = "acct.passwd"
    rows, skipped = parse_listing(ctx, entry, await ctx.run(entry), "accounts", accounts.parse_passwd)
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed account rows skipped.", "accounts")
    data = await _account_data(ctx, rows, await _groups(ctx))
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
