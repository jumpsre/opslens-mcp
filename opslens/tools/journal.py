"""Read a bounded service or kernel journal window."""

from .. import textio
from . import ToolContext, ToolError
from .inventory import _failure


async def read_journal(ctx: ToolContext) -> dict:
    args = ctx.arguments
    source = args.get("source", "unit")
    unit = args.get("unit")
    if (source == "unit") != ("unit" in args):
        raise ToolError("INVALID_ARGUMENT")

    priority = args.get("priority", "info")
    minutes = args.get("since_minutes", 60)
    if source == "unit":
        entry = "log.journal_unit"
        result = await ctx.run(entry, priority=priority, minutes=minutes, unit=unit)
    else:
        entry = "log.journal_kernel"
        result = await ctx.run(entry, priority=priority, minutes=minutes)

    stderr = result.stderr.lower()
    if b"insufficient permissions" in stderr or b"not seeing messages from other users" in stderr:
        raise ToolError("PERMISSION_DENIED", "journal_group")

    code = _failure(ctx, entry, result)
    output = result.stdout
    if code == "TRUNCATED":
        ctx.gap(code, "Journal output truncated.", "lines")
        output = textio.strip_partial_lines(output, first=False, last=True)
    elif code and not (code == "UNSUPPORTED" and result.exit_code == 1 and not output):
        raise ToolError(code)
    try:
        text, _ = textio.decode(output)
    except textio.BinaryData:
        raise ToolError("UNSUPPORTED", "binary_file") from None
    lines = [ctx.redact_text(line) for line in text.splitlines()[-5000:]]
    selected, matched, truncated = textio.select_lines(
        lines, args.get("contains"), args.get("max_lines", 200)
    )
    return {
        "source": source, "unit": unit, "priority": priority, "since_minutes": minutes,
        "scanned_lines": len(lines), "matched_lines": matched, "lines": selected,
        "truncated": result.truncated or len(lines) == 5000 or truncated,
    }


HANDLERS = {"read_journal": read_journal}
