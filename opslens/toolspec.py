"""Frozen tool metadata and validation for the input schema subset."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True)
class ToolSpec:
    name: str
    group: str
    description: str
    input_schema: Mapping[str, Any]


def _host_schema(*, required: tuple[str, ...] = (), **properties: Any) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["host_id", *required],
        "properties": {
            "host_id": {"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,47}$"},
            **properties,
        },
    }


_SPECS = (
    ToolSpec(
        "list_hosts",
        "inventory",
        "List the managed hosts you are allowed to inspect, with their labels (environment, system, "
        "data centre), sensitivity level and enabled tool groups. Call this first; every other tool "
        "needs a host_id from this list. Reads local configuration only and does not contact any host.",
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "label": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9_.-]{1,32}=[A-Za-z0-9_.:-]{1,64}$",
                    "description": "Optional filter in key=value form, for example system=orders.",
                },
            },
        },
    ),
    ToolSpec(
        "get_host_facts",
        "inventory",
        "Basic facts about one host: hostname, OS release, kernel, architecture, uptime, virtualization "
        "type, CPU count, total memory, time-sync status and interface addresses. Use it to confirm a "
        "host matches the deployment material before deeper checks.",
        _host_schema(),
    ),
    ToolSpec(
        "get_resource_usage",
        "resources",
        "Current CPU and memory utilisation of one host: load averages, CPU "
        "busy/user/system/iowait/steal percentages measured over a short sampling interval, memory and "
        "swap. This is a point-in-time sample; do not conclude capacity trends from a single call.",
        _host_schema(),
    ),
    ToolSpec(
        "get_disk_usage",
        "resources",
        "Space and inode usage for every real filesystem mounted on one host (pseudo filesystems such "
        "as proc, sysfs, tmpfs and overlay are omitted), including filesystem type and whether it is "
        "mounted read-only.",
        _host_schema(),
    ),
    ToolSpec(
        "list_processes",
        "processes",
        "Running processes on one host, sorted by CPU or memory, with owner, resource use, run time, "
        "owning systemd unit and the command line (secrets redacted; null on restricted hosts). "
        "total_count is the number of matching processes before the limit is applied. Use name to "
        "filter by a substring of the program name or command line.",
        _host_schema(
            sort={"enum": ["cpu", "mem"], "description": "Default cpu."},
            limit={"type": "integer", "minimum": 1, "maximum": 200, "description": "Default 30."},
            name={
                "type": "string",
                "pattern": "^[A-Za-z0-9_.@:/-]{1,64}$",
                "description": "Case-insensitive substring filter, applied by OpsLens after collection.",
            },
        ),
    ),
    ToolSpec(
        "list_services",
        "services",
        "systemd services on one host with load/active/sub state and whether they are enabled at boot. "
        "scope=running (default) lists active services, failed lists failed ones, all lists every "
        "loaded service. Software started outside systemd does not appear here; cross-check with "
        "list_processes and list_listeners.",
        _host_schema(
            scope={"enum": ["running", "failed", "all"], "description": "Default running."},
        ),
    ),
    ToolSpec(
        "get_service_detail",
        "services",
        "Details of one systemd service: state, boot enablement, unit file path, main PID, start "
        "command (secrets redacted), run-as user, working directory, restart policy and count, "
        "open-file limit, memory and task usage, dependencies. Environment variable values are never "
        "returned, only their names.",
        _host_schema(
            required=("unit",),
            unit={
                "type": "string",
                "pattern": "^[A-Za-z0-9][A-Za-z0-9_@.:-]{0,119}\\.service$",
                "description": "Unit name as returned by list_services, for example nginx.service.",
            },
        ),
    ),
    ToolSpec(
        "list_listeners",
        "network",
        "Every listening TCP and UDP socket on one host with bind address, port and, where permitted, "
        "the owning process, user and systemd unit. This is the ground truth for checking which ports a "
        "deployment really exposes. attribution=full means every socket was matched to a process; "
        "partial or none means the read-only account lacks the sudo rule, and unattributed sockets have "
        "null process fields. scope tells whether the socket is reachable from other hosts "
        "(all_interfaces, specific) or only locally (loopback).",
        _host_schema(
            protocol={"enum": ["all", "tcp", "udp"], "description": "Default all."},
        ),
    ),
)

TOOL_SPECS: Mapping[str, ToolSpec] = MappingProxyType({spec.name: spec for spec in _SPECS})


def _validate(value: Any, schema: Mapping[str, Any], path: str) -> list[str]:
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(value, dict):
            return [f"{path}: expected object"]
        errors = [f"{path}: missing {key}" for key in schema.get("required", ()) if key not in value]
        properties = schema["properties"]
        for key, item in value.items():
            if key in properties:
                errors.extend(_validate(item, properties[key], f"{path}.{key}"))
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected field")
        return errors
    if kind == "integer":
        if type(value) is not int:
            return [f"{path}: expected integer"]
        if value < schema.get("minimum", value) or value > schema.get("maximum", value):
            return [f"{path}: out of range"]
    if kind == "string":
        if not isinstance(value, str):
            return [f"{path}: expected string"]
        # All frozen patterns are anchored. Python's $ alone also matches before a final newline.
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            return [f"{path}: does not match pattern"]
    if "enum" in schema and value not in schema["enum"]:
        return [f"{path}: invalid choice"]
    return []


def validate_arguments(tool: str, arguments: Any) -> list[str]:
    spec = TOOL_SPECS.get(tool)
    if spec is None:
        return ["Unknown tool"]
    return _validate(arguments, spec.input_schema, "$args")
