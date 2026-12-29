"""Read authorized remote files and directory metadata."""

from .. import pathpolicy, textio
from ..executor import ExecResult
from ..parsers import files
from . import ToolContext, ToolError
from .inventory import _failure, _redact
from .processes import PARSE_ERRORS, parse_listing

_CONFIG_LIMIT = 262144
_LOG_LIMIT = 1048576


async def _run(ctx: ToolContext, entry: str, path: str) -> ExecResult:
    result = await ctx.run(entry, path=path)
    code = _failure(ctx, entry, result)
    if code == "TIMEOUT":
        raise ToolError(code)
    if b"Permission denied" in result.stderr or code == "PERMISSION_DENIED":
        raise ToolError("PERMISSION_DENIED", "file_mode")
    if code == "TRUNCATED":
        if entry == "dir.list":
            return result  # parse_listing retains complete records and marks the gap.
        if entry == "file.realpath":
            raise ToolError("DENIED")
        raise ToolError("UNSUPPORTED")
    if code:
        if result.exit_code == 1 and (entry == "file.realpath" or b"No such file" in result.stderr):
            raise ToolError("UNSUPPORTED", "not_found")
        raise ToolError(code)
    return result


async def _inspect(ctx: ToolContext, tool: str) -> tuple[str, dict]:
    if ctx.host is None:
        raise ToolError("DENIED")
    try:
        path = pathpolicy.check(ctx.host, tool, ctx.arguments["path"])
        result = await _run(ctx, "file.realpath", path)
        # Remove only the command's delimiter. Further whitespace belongs to the path.
        resolved = pathpolicy.check(ctx.host, tool, result.stdout.removesuffix(b"\n").decode("ascii"))
        result = await _run(ctx, "file.stat", resolved)
    except (pathpolicy.PathDenied, ValueError):
        raise ToolError("DENIED") from None

    try:
        metadata = files.parse_stat(result.stdout.decode())
    except PARSE_ERRORS:
        raise ToolError("UNSUPPORTED") from None
    directory = tool == "list_directory"
    if metadata.pop("type") != ("directory" if directory else "file"):
        raise ToolError("UNSUPPORTED", "not_directory" if directory else "not_regular_file")
    return resolved, metadata


def _paths(ctx: ToolContext, resolved: str) -> dict:
    return _redact(ctx, {"path": ctx.arguments["path"], "resolved_path": resolved})


async def _read(ctx: ToolContext, resolved: str, entry: str, size: int) -> tuple[str, str, bool]:
    data = (await _run(ctx, entry, resolved)).stdout
    limit = _LOG_LIMIT if entry == "file.tail" else _CONFIG_LIMIT
    # A file can grow between stat and the bounded read.
    truncated = size > limit or len(data) >= limit
    if truncated:
        data = textio.strip_partial_lines(data, first=entry == "file.tail", last=entry == "file.head")
    try:
        text, encoding = textio.decode(data)
        return text, encoding, truncated
    except textio.BinaryData:
        raise ToolError("UNSUPPORTED", "binary_file") from None


async def read_config(ctx: ToolContext) -> dict:
    resolved, metadata = await _inspect(ctx, "read_config")
    if "content" in ctx.withheld:
        ctx.gap("WITHHELD_BY_POLICY", "file content is not returned for hosts with sensitivity=restricted",
                "content")
        truncated = metadata["size_bytes"] > _CONFIG_LIMIT
        content = encoding = line_count = None
    else:
        text, encoding, truncated = await _read(ctx, resolved, "file.head", metadata["size_bytes"])
        content = ctx.redact_text(text)
        # Replacing many short values can expand the text beyond the response schema.
        if len(content) > 400000:
            ctx.gap("TRUNCATED", "Redacted content limited to 400000 characters.", "content")
            content = content[:400000]
        line_count = len(content.splitlines())
    return {
        **_paths(ctx, resolved), **_redact(ctx, metadata), "truncated": truncated,
        "content": content, "encoding": encoding, "line_count": line_count,
    }


async def read_log(ctx: ToolContext) -> dict:
    resolved, metadata = await _inspect(ctx, "read_log")
    text, encoding, truncated = await _read(ctx, resolved, "file.tail", metadata["size_bytes"])
    lines = [ctx.redact_text(line) for line in textio.tail_lines(text, drop_first_partial=False)]
    selected, matched, _ = textio.select_lines(
        lines, ctx.arguments.get("contains"), ctx.arguments.get("max_lines", 200)
    )
    return {
        **_paths(ctx, resolved), "size_bytes": metadata["size_bytes"], "mtime": metadata["mtime"],
        "encoding": encoding, "scanned_lines": len(lines), "matched_lines": matched,
        "lines": selected, "truncated": truncated or matched > len(selected),
    }


async def list_directory(ctx: ToolContext) -> dict:
    resolved, _ = await _inspect(ctx, "list_directory")
    result = await _run(ctx, "dir.list", resolved)
    rows, skipped = parse_listing(ctx, "dir.list", result, "entries", files.parse_dir_list)
    if skipped:
        ctx.gap("PARSE_FAILED", "Malformed directory entries skipped.", "entries")
    rows.sort(key=lambda row: row["name"])
    if len(rows) > 1000:
        ctx.gap("TRUNCATED", "Directory list limited to 1000 entries.", "entries")
    entries = _redact(ctx, rows[:1000])
    for entry in entries:
        entry["name"] = entry["name"][:255]
    return {**_paths(ctx, resolved), "total_count": len(rows), "entries": entries}


HANDLERS = {"read_config": read_config, "list_directory": list_directory, "read_log": read_log}
