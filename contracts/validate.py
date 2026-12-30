#!/usr/bin/env python3
"""Contract checker for OpsLens. Standard library only.

Implements the JSON Schema subset the contracts are restricted to:
$ref (relative file), type, enum, const, required, properties,
additionalProperties, items, minItems, maxItems, uniqueItems, minimum, maximum,
minLength, maxLength, pattern (ECMA semantics: a trailing '$' does not match
before a final newline), anyOf.

    python3 contracts/validate.py            # check manifest, examples, config

Implementation tests import `check_result` to validate real tool output.
"""
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCHEMAS = ROOT / "schemas"
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def search(pattern, value):
    """re.search with ECMA 262 anchors: '$' matches only at the very end."""
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + "\\Z"
    return re.search(pattern, value)


def is_type(value, name):
    if name == "integer":
        return type(value) is int
    if name == "number":
        return type(value) in (int, float)
    return isinstance(value, TYPES[name])


def validate(value, schema, base=SCHEMAS, path="$"):
    """Return a list of error strings; empty means valid."""
    if "$ref" in schema:
        target = (base / schema["$ref"]).resolve()
        return validate(value, load(target), target.parent, path)
    errors = []
    if "anyOf" in schema:
        if all(validate(value, s, base, path) for s in schema["anyOf"]):
            errors.append(f"{path}: matches no anyOf branch")
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(is_type(value, n) for n in names):
            return errors + [f"{path}: expected {'/'.join(names)}"]
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", len(value)):
            errors.append(f"{path}: length out of range")
        if "pattern" in schema and not search(schema["pattern"], value):
            errors.append(f"{path}: does not match pattern")
    if type(value) in (int, float):
        if value < schema.get("minimum", value) or value > schema.get("maximum", value):
            errors.append(f"{path}: out of range")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", len(value)):
            errors.append(f"{path}: item count out of range")
        if schema.get("uniqueItems") and any(item in value[:i] for i, item in enumerate(value)):
            errors.append(f"{path}: duplicate items")
        if "items" in schema:
            for i, item in enumerate(value):
                errors += validate(item, schema["items"], base, f"{path}[{i}]")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        errors += [f"{path}: missing {k}" for k in schema.get("required", []) if k not in value]
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in props:
                errors += validate(item, props[key], base, f"{path}.{key}")
            elif extra is False:
                errors.append(f"{path}: unexpected {key}")
            elif isinstance(extra, dict):
                errors += validate(item, extra, base, f"{path}.{key}")
    return errors


def check_result(doc):
    """Validate a full tool response (success envelope or error body)."""
    if isinstance(doc, dict) and "error" in doc:
        return validate(doc, load(SCHEMAS / "error.json"))
    errors = validate(doc, load(SCHEMAS / "envelope.json"))
    if errors:
        return errors
    data_schema = SCHEMAS / "tools" / f"{doc['tool']}.json"
    if not data_schema.exists():
        return [f"$.tool: no data schema for {doc['tool']}"]
    return validate(doc["data"], load(data_schema), data_schema.parent, "$.data")


def check_arguments(tool, arguments):
    """Validate tool arguments against the manifest input schema."""
    for entry in load(ROOT / "tools.json")["tools"]:
        if entry["name"] == tool:
            return validate(arguments, entry["input_schema"], path="$args")
    return [f"unknown tool {tool}"]


def main():
    failures = []
    manifest = load(ROOT / "tools.json")
    failures += [f"tools.json {e}" for e in validate(manifest, load(SCHEMAS / "manifest.json"))]
    names = [t["name"] for t in manifest["tools"]]
    if len(names) != len(set(names)):
        failures.append("tools.json: duplicate tool names")
    for tool in manifest["tools"]:
        if tool["status"] != "frozen":
            continue
        name = tool["name"]
        if not (SCHEMAS / "tools" / f"{name}.json").exists():
            failures.append(f"{name}: missing data schema")
        for kind in ("valid", "invalid"):
            if not (ROOT / "examples" / f"{name}.{kind}.json").exists():
                failures.append(f"{name}: missing {kind} example")
    for example in sorted((ROOT / "examples").glob("*.json")):
        doc = load(example)
        if example.name.endswith(".args.json"):
            for case in doc["valid"]:
                errors = check_arguments(doc["tool"], case)
                failures += [f"{example.name}: valid args rejected: {case} {errors}"] if errors else []
            for case in doc["invalid"]:
                if not check_arguments(doc["tool"], case):
                    failures.append(f"{example.name}: invalid args accepted: {case}")
            continue
        errors = check_result(doc)
        if example.name.endswith(".invalid.json") and not errors:
            failures.append(f"{example.name}: expected to be rejected")
        if example.name.endswith(".valid.json") and errors:
            failures += [f"{example.name}: {e}" for e in errors]
    with open(ROOT / "examples" / "config.example.toml", "rb") as stream:
        config = tomllib.load(stream)
    failures += [f"config.example.toml {e}" for e in validate(config, load(SCHEMAS / "config.json"))]
    with open(ROOT / "examples" / "config.http.example.toml", "rb") as stream:
        config = tomllib.load(stream)
    failures += [f"config.http.example.toml {e}" for e in validate(config, load(SCHEMAS / "config.json"))]
    for line in failures:
        print("FAIL", line)
    print(f"{len(failures)} contract failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
