"""Bounded file inventories from independent find commands."""

from ..parsers import privfiles
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import PARSE_ERRORS


def _decode_record(line: bytes) -> str:
    try:
        return line.decode()
    except UnicodeDecodeError:
        # The find parsers reject NUL anywhere in a record.
        return "\0"


def _missing_directories_only(stderr: bytes) -> bool:
    lines = stderr.strip().splitlines()
    return bool(lines) and all(b"No such file or directory" in line for line in lines)


async def list_privileged_files(ctx: ToolContext) -> dict:
    data = {}
    failures = []
    searches = (("setid", privfiles.parse_setid), ("world_writable", privfiles.parse_world_writable))
    for field, parse in searches:
        entry = "priv." + field
        result = await ctx.run(entry)
        output = result.stdout
        code = _failure(ctx, entry, result)
        denied = b"Permission denied" in result.stderr
        if denied:
            ctx.gap("PERMISSION_DENIED", "some directories could not be searched; the list may be incomplete",
                    field)
        if code in ("TIMEOUT", "TRUNCATED"):
            ctx.gap(code, "File search incomplete.", field)
            output = output[:output.rfind(b"\n") + 1]
        elif denied or _missing_directories_only(result.stderr):
            code = None
        elif code and not output:
            code = "UNSUPPORTED"
            ctx.gap(code, "File search unavailable.", field)
        try:
            rows, skipped = parse("\n".join(map(_decode_record, output.split(b"\n"))))
        except PARSE_ERRORS:
            rows, skipped = [], 1
        if skipped:
            ctx.gap("PARSE_FAILED", "Malformed file entries skipped.", field)
        if not rows and (code or skipped):
            failures.append(code or "UNSUPPORTED")
        if len(rows) > 1000:
            ctx.gap("TRUNCATED", "File list limited to 1000 entries.", field)
        data[field + "_count"] = len(rows)
        data[field] = rows[:1000]

    if len(failures) == 2:
        if "TIMEOUT" in failures:
            raise ToolError("TIMEOUT")
        raise ToolError("UNSUPPORTED")
    return _redact(ctx, data)


HANDLERS = {"list_privileged_files": list_privileged_files}
