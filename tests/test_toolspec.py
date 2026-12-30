"""Compare packaged tool definitions and validation with the source contracts."""

import json
import unittest
from dataclasses import asdict
from pathlib import Path

from contracts.validate import check_arguments
from opslens.toolspec import TOOL_SPECS, validate_arguments

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"


class ToolSpecTests(unittest.TestCase):
    def test_frozen_specs(self) -> None:
        manifest = json.loads((CONTRACTS / "tools.json").read_text(encoding="utf-8"))
        fields = ("name", "group", "description", "input_schema")
        expected = {
            tool["name"]: {key: tool[key] for key in fields}
            for tool in manifest["tools"] if tool["status"] == "frozen"
        }
        self.assertEqual(len(expected), 29)
        self.assertEqual({key: asdict(spec) for key, spec in TOOL_SPECS.items()}, expected)

    def test_argument_examples(self) -> None:
        covered = set()
        for path in sorted((CONTRACTS / "examples").glob("*.args.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            tool = doc["tool"]
            covered.add(tool)
            for kind in ("valid", "invalid"):
                for index, args in enumerate(doc[kind]):
                    with self.subTest(file=path.name, kind=kind, index=index):
                        expected = bool(check_arguments(tool, args))
                        self.assertEqual(expected, kind == "invalid")
                        self.assertEqual(bool(validate_arguments(tool, args)), expected)
        self.assertEqual(covered, set(TOOL_SPECS))

    def test_pattern_fields_reject_trailing_newline(self) -> None:
        samples = {"host_id": "app-01", "label": "a=b", "unit": "nginx.service", "name": "java"}
        samples.update(path="/etc/app.conf", contains="error")
        for tool, spec in TOOL_SPECS.items():
            properties = spec.input_schema["properties"]
            patterns = {key: samples[key] for key, rule in properties.items() if "pattern" in rule}
            args = {**patterns, "pid": 1} if tool == "get_process_detail" else patterns
            if "host_ids" in properties:
                args = {"host_ids": ["app-01"]}
                self.assertTrue(validate_arguments(tool, {"host_ids": ["app-01\n"]}))
            self.assertEqual(validate_arguments(tool, args), [], tool)
            for key, value in patterns.items():
                with self.subTest(tool=tool, field=key):
                    self.assertTrue(validate_arguments(tool, {**args, key: value + "\n"}))

    def test_m2_arguments(self) -> None:
        self.assertEqual(validate_arguments("read_journal", {"host_id": "a"}), [])
        for tool, key, maximum in (
            ("get_process_detail", "pid", 4194304), ("read_journal", "since_minutes", 10080),
            ("read_journal", "max_lines", 500), ("list_connections", "limit", 500),
        ):
            for value in (1, maximum, 0, maximum + 1, True, "1", 1.0):
                with self.subTest(tool=tool, field=key, value=value):
                    errors = validate_arguments(tool, {"host_id": "a", key: value})
                    self.assertEqual(bool(errors), type(value) is not int or value not in (1, maximum))
        for path in ("/etc/./app", "/etc/../etc/shadow", "/etc/..", "/" + "x" * 256):
            with self.subTest(path=path):
                self.assertTrue(validate_arguments("read_config", {"host_id": "a", "path": path}))

    def test_access_log_top(self) -> None:
        args = {"host_id": "app-01", "path": "/var/log/nginx/access.log"}
        for top in (1, 50):
            self.assertEqual(validate_arguments("summarize_access_log", {**args, "top": top}), [])
        for top in (-1, 0, 51, True, 1.0, "1", None):
            with self.subTest(top=top):
                self.assertTrue(validate_arguments("summarize_access_log", {**args, "top": top}))

    def test_limit_type_and_bounds(self) -> None:
        for limit in (1, 200):
            self.assertEqual(validate_arguments("list_processes", {"host_id": "a", "limit": limit}), [])
        for limit in (0, -1, 201, True, False, 1.0, "1", None, []):
            with self.subTest(limit=limit):
                self.assertTrue(validate_arguments("list_processes", {"host_id": "a", "limit": limit}))

    def test_unknown_tools_and_invalid_types(self) -> None:
        self.assertTrue(validate_arguments("unknown", {}))
        self.assertTrue(validate_arguments("get_accounts", {}))
        for args in (None, [], "a", 0, False, {"label": 1}):
            with self.subTest(args=args):
                self.assertTrue(validate_arguments("list_hosts", args))
        self.assertTrue(validate_arguments("list_services", {"host_id": "a", "scope": ["all"]}))
