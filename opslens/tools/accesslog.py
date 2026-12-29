"""Return aggregate traffic statistics from an authorized log tail."""

from collections import Counter

from ..parsers import accesslog
from . import ToolContext, ToolError
from .files import _inspect, _paths, _read
from .inventory import _redact


async def summarize_access_log(ctx: ToolContext) -> dict:
    resolved, metadata = await _inspect(ctx, "summarize_access_log")
    size = metadata["size_bytes"]
    text, _, truncated = await _read(ctx, resolved, "file.tail", size)
    try:
        summary = accesslog.summarize(text, ctx.arguments.get("top", 10), redactor=ctx.redact_text)
    except accesslog.FormatUnsupported:
        raise ToolError("UNSUPPORTED", "log_format_unsupported") from None

    # Method names are the only output keys derived from the log.
    methods: Counter[str] = Counter()
    for method, count in summary.pop("methods").items():
        methods[ctx.redact_text(method)] += count
    # Paths were already redacted before grouping and applying the length limit.
    paths = summary.pop("top_paths")
    return {
        **_paths(ctx, resolved), "size_bytes": size, "truncated": truncated,
        **_redact(ctx, summary), "top_paths": paths, "methods": dict(methods),
    }


HANDLERS = {"summarize_access_log": summarize_access_log}
