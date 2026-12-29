import json
from dataclasses import replace
from unittest.mock import patch

from opslens import catalog
from test_tools_processes import EXAMPLES, ToolCase, fixture

TOOL = "summarize_access_log"
LOG = "/var/log/nginx/access.log"
ARGS = {"host_id": "plain", "path": LOG}


class AccessLogTests(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        hosts = self.gateway.config.hosts
        for name, host in hosts.items():
            hosts[name] = replace(host, tool_groups=("logs",), log_paths=("/var/log",))

    def prepare(self, output, resolved=LOG, size=124):
        self.respond("file.realpath", (resolved + "\n").encode(), path=LOG)
        stat = fixture("files", "stat", "centos7").replace(b":124:", f":{size}:".encode())
        self.respond("file.stat", stat, path=resolved)
        self.respond("file.tail", output, path=resolved)

    async def test_invalid(self):
        for args in json.loads((EXAMPLES / f"{TOOL}.args.json").read_text())["invalid"]:
            with self.subTest(args=args):
                result = await self.checked(TOOL, args)
                self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
                self.assertEqual(self.calls, [])

    async def test_denied(self):
        for changes in ({"host_id": "restricted"}, {"host_id": "meta"}, {"path": "/var/log2/app.log"},
                        {"path": "/var/log/server.key.bak"}, {"path": "/var/log/id_rsa"}):
            result = await self.checked(TOOL, {**ARGS, **changes})
            self.assertEqual(result["error"]["code"], "DENIED")
            self.assertEqual(self.calls, [])
        self.prepare(b"", "/tmp/access.log")
        result = await self.checked(TOOL, ARGS)
        self.assertEqual(result["error"]["code"], "DENIED")
        self.assertEqual(self.calls, [(catalog.render("file.realpath", path=LOG), False)])

    async def test_summary_only(self):
        log = fixture("accesslog", "nginx", "ubuntu2204").replace(b"id=2", b"password=S3cr3t-EXAMPLE")
        resolved = LOG + ".1"
        self.prepare(log, resolved)
        result = await self.success(TOOL, **ARGS, top=1)
        self.assertFalse(any(sudo for _, sudo in self.calls))
        data = result["data"]
        self.assertEqual(data["resolved_path"], resolved)
        self.assertFalse(data["truncated"])
        self.assertEqual(data["parsed_lines"], 4)
        self.assertEqual(data["top_paths"], [{"path": "/items", "count": 3, "errors_5xx": 1}])
        self.assertEqual(len(data["top_clients"]), 1)
        for value in [*log.decode().splitlines(), "S3cr3t-EXAMPLE", "?", "Example Mobile"]:
            self.assertNotIn(value, str(result))

    async def test_truncated_and_default_top(self):
        log = fixture("accesslog", "nginx")
        self.prepare(b"\xff\x00\n" + b"".join(log.replace(b"GET / ", f"GET /{i} ".encode())
                                            for i in range(11)), size=1048577)
        data = (await self.success(TOOL, **ARGS))["data"]
        self.assertTrue(data["truncated"])
        self.assertEqual(data["parsed_lines"], 44)
        self.assertEqual(data["unparsed_lines"], 0)
        self.assertEqual(len(data["top_paths"]), 10)

    async def test_redact_method_keys_before_storage(self):
        self.prepare(fixture("accesslog", "nginx"))
        with patch("opslens.redact.redact_text", side_effect=lambda s: ("MASK", 1) if s == "GET" else (s, 0)):
            result = await self.success(TOOL, **ARGS)
        self.assertEqual(result["data"]["methods"], {"MASK": 4})

    async def test_errors(self):
        for text, reason in ((b"unknown\n", "log_format_unsupported"), (b"\x00", "binary_file")):
            self.prepare(text)
            result = await self.checked(TOOL, ARGS)
            self.assertEqual(result["error"]["code"], "UNSUPPORTED")
            self.assertEqual(result["error"]["details"]["reason"], reason)
        self.prepare(fixture("accesslog", "httpd"))
        with patch("opslens.redact.redact_text", side_effect=ValueError):
            result = await self.checked(TOOL, ARGS)
        self.assertEqual(result["error"]["code"], "REDACTION_FAILED")
