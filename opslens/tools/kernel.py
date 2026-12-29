"""Collect fixed kernel parameters and system-wide file counters."""

from dataclasses import replace

from ..parsers import kernel
from . import ToolContext, ToolError
from .processes import parse_listing
from .resources import _read


async def get_kernel_params(ctx: ToolContext) -> dict:
    result = await ctx.run("kern.sysctl")
    # sysctl can return a nonzero status for keys absent on this kernel.
    if result.stdout.strip() and not ctx.timed_out(result) and not ctx.is_unsupported(result):
        result = replace(result, exit_code=0)
    params = parse_listing(ctx, "kern.sysctl", result, "params", kernel.parse_sysctl)
    if not any(params.values()):
        raise ToolError("UNSUPPORTED")
    for key, value in params.items():
        if value is not None:
            params[key] = ctx.redact_text(value)[:300]
    thp = await _read(ctx, "kern.thp", kernel.parse_thp, "transparent_hugepage")
    counters = await _read(ctx, "kern.file_nr", kernel.parse_file_nr, "open_files")
    return {
        "params": params,
        "transparent_hugepage": thp,
        "open_files": counters or {"allocated": None, "max": None},
    }


HANDLERS = {"get_kernel_params": get_kernel_params}
