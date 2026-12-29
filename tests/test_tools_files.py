import json
from dataclasses import replace
from unittest.mock import patch

from opslens import catalog
from test_tools_processes import DISTROS, EXAMPLES, ToolCase, fixture

CONFIG = "/etc/orders/app.conf"
LOG = "/var/log/app.log"
DIR = "/etc/orders"
TOOLS = {"read_config": (CONFIG, "file.head"), "read_log": (LOG, "file.tail"),
         "list_directory": (DIR, "dir.list")}
DIRECTORY = b"directory:4096:755:root:root:1704067200\n"
SECRET = "S3cr3t-EXAMPLE"


class FileTests(ToolCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        hosts = self.gateway.config.hosts
        for name, host in hosts.items():
            hosts[name] = replace(host, tool_groups=("files", "logs"), read_paths=(DIR,),
                                  log_paths=("/var/log",))

    def prepare(self, tool, output=b"", *, resolved=None, stat=None):
        path, entry = TOOLS[tool]
        resolved = resolved or path
        if stat is None:
            stat = DIRECTORY if tool == "list_directory" else fixture("files", "stat", "centos7")
        self.respond("file.realpath", (resolved + "\n").encode(), path=path)
        self.respond("file.stat", stat, path=resolved)
        self.respond(entry, output, path=resolved)

    def assert_commands(self, tool, count, resolved=None):
        path, entry = TOOLS[tool]
        commands = [("file.realpath", path), ("file.stat", resolved or path), (entry, resolved or path)]
        self.assertEqual(self.calls, [(catalog.render(cmd, path=p), False) for cmd, p in commands[:count]])
        self.calls.clear()

    async def failure(self, tool, count, code, reason=None, **args):
        result = await self.checked(tool, {"host_id": "app-01", "path": TOOLS[tool][0], **args})
        self.assert_commands(tool, count)
        self.assertEqual(result["error"]["code"], code)
        self.assertEqual(result["error"].get("details"), {"reason": reason} if reason else None)

    async def test_invalid_arguments(self):
        for tool in TOOLS:
            for args in json.loads((EXAMPLES / f"{tool}.args.json").read_text())["invalid"]:
                with self.subTest(tool=tool, args=args):
                    result = await self.checked(tool, args)
                    self.assertEqual(result["error"]["code"], "INVALID_ARGUMENT")
                    self.assertEqual(self.calls, [])

    async def test_local_denials(self):
        for tool, paths in {
            "read_config": [LOG, "/etc/orders2/app", DIR + "//server.KEY.bak", DIR + "/ssh_host_ed25519_key"],
            "read_log": [CONFIG, "/var/log/id_rsa"],
            "list_directory": ["/etc", DIR + "/.ssh", "/var/log/secrets"],
        }.items():
            for path in paths:
                await self.failure(tool, 0, "DENIED", path=path)
            await self.failure(tool, 0, "DENIED", host_id="meta")
        await self.failure("read_log", 0, "DENIED", host_id="restricted")

    async def test_realpath_failures(self):
        self.respond("file.realpath", code=1, stderr=b"No such file or directory", path=CONFIG)
        await self.failure("read_config", 1, "UNSUPPORTED", "not_found")
        self.respond("file.realpath", code=127, path=CONFIG)
        await self.failure("read_config", 1, "UNSUPPORTED")
        for target in (b"/tmp/app", b"/etc/orders/x.pem", b"/etc/orders/deploy_key",
                       b"/etc/orders/a b", b"/etc/orders/\xff",
                       b"/etc/orders/../app", b"/etc/orders/a\n", b"/etc/orders/a;id", b""):
            with self.subTest(target=target):
                self.respond("file.realpath", target + b"\n", path=CONFIG)
                await self.failure("read_config", 1, "DENIED")
        self.respond("file.realpath", b"/var/log/.ssh\n", path=DIR)
        await self.failure("list_directory", 1, "DENIED")
        self.respond("file.realpath", CONFIG.encode(), path=LOG)
        await self.failure("read_log", 1, "DENIED")

    async def test_stat_failures_before_read_or_withhold(self):
        for tool in ("read_config", "read_log"):
            self.prepare(tool, stat=DIRECTORY)
            await self.failure(tool, 2, "UNSUPPORTED", "not_regular_file")
        await self.failure("read_config", 2, "UNSUPPORTED", "not_regular_file", host_id="restricted")
        self.prepare("list_directory", stat=fixture("files", "stat"))
        await self.failure("list_directory", 2, "UNSUPPORTED", "not_directory")
        self.prepare("read_config", stat=b"malformed")
        await self.failure("read_config", 2, "UNSUPPORTED")

    async def test_permission_and_timeout_stop_at_each_command(self):
        for tool, (path, entry) in TOOLS.items():
            for count, command in enumerate(("file.realpath", "file.stat", entry), 1):
                with self.subTest(tool=tool, command=command):
                    self.prepare(tool)
                    self.respond(command, code=1, stderr=b"Permission denied", path=path)
                    await self.failure(tool, count, "PERMISSION_DENIED", "file_mode")
                    self.respond(command, code=124, path=path)
                    await self.failure(tool, count, "TIMEOUT")

    async def test_resolved_path_for_stat_and_read(self):
        for tool, (path, _) in TOOLS.items():
            resolved = path + ("/actual" if path == DIR else ".actual")
            self.prepare(tool, resolved=resolved)
            result = await self.success(tool, path=path)
            self.assert_commands(tool, 3, resolved)
            self.assertEqual(result["data"]["path"], path)
            self.assertEqual(result["data"]["resolved_path"], resolved)

    async def test_public_key_read(self):
        resolved = DIR + "/ssh_host_ed25519_key.pub"
        self.prepare("read_config", b"example\n", resolved=resolved)
        result = await self.success("read_config", path=CONFIG)
        self.assert_commands("read_config", 3, resolved)
        self.assertEqual(result["data"]["content"], "example\n")

    async def test_restricted_config(self):
        self.prepare("read_config", stat=fixture("files", "stat", "ubuntu2204"))
        result = await self.success("read_config", path=CONFIG, host_id="restricted")
        self.assert_commands("read_config", 2)
        example = json.loads((EXAMPLES / "read_config.restricted.valid.json").read_text())
        self.assertEqual(result["gaps"], example["gaps"])
        self.assertEqual(result["data"], {
            **example["data"], "path": CONFIG, "resolved_path": CONFIG, "size_bytes": 512,
            "owner": "example", "group": "example", "mode": "640", "mtime": "2024-01-01T00:00:00Z",
        })

    async def test_binary_and_undecodable(self):
        for tool in ("read_config", "read_log"):
            for data in (b"abc\0xyz", b"\xff"):
                self.prepare(tool, data)
                await self.failure(tool, 3, "UNSUPPORTED", "binary_file")

    async def test_redaction_failure(self):
        for tool in TOOLS:
            output = fixture("files", "dir-list") if tool == "list_directory" else b"password=example"
            self.prepare(tool, output)
            with patch("opslens.redact.redact_text", side_effect=RuntimeError):
                await self.failure(tool, 3, "REDACTION_FAILED")
        self.assertEqual(self.gateway.audit._db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)

    async def test_redaction_in_response_evidence_and_audit(self):
        for tool, (path, _) in TOOLS.items():
            output = f"password={SECRET}\nport=80".encode()
            if tool == "list_directory":
                output = f"l\t1\t777\ta\tb\t0\tpassword={SECRET}\ttoken={SECRET}\n".encode()
            self.prepare(tool, output)
            result = await self.success(tool, path=path)
            self.assert_commands(tool, 3)
            self.assertGreater(result["redactions"], 0)
            self.assertIn("[REDACTED]", str(result["data"]))
            self.assertNotIn(SECRET, str(result))
            if tool == "read_config":
                self.assertEqual(result["data"]["line_count"], 2)
            db = self.gateway.audit._db
            for query, count in (("SELECT * FROM evidence WHERE request_id=?", 1),
                                 ("SELECT * FROM audit_event WHERE request_id=?", 2)):
                rows = db.execute(query, (result["request_id"],)).fetchall()
                self.assertEqual(len(rows), count)
                self.assertNotIn(SECRET, str([tuple(row) for row in rows]))

    async def test_log_redacts_before_filtering(self):
        self.prepare("read_log", f"password={SECRET}\nnormal\n".encode())
        data = (await self.success("read_log", path=LOG, contains="[redacted]"))["data"]
        self.assertEqual(data["lines"], ["password=[REDACTED]"])
        self.assertEqual((data["scanned_lines"], data["matched_lines"], data["truncated"]), (2, 1, False))

    async def test_log_gb18030_and_limits(self):
        self.prepare("read_log", "错误 ERR1\nok\n错误 err2\n错误 Err3".encode("gb18030"))
        data = (await self.success("read_log", path=LOG, contains="err", max_lines=2))["data"]
        self.assertEqual(data["encoding"], "gb18030")
        self.assertEqual(data["lines"], ["错误 err2", "错误 Err3"])
        self.assertEqual((data["scanned_lines"], data["matched_lines"], data["truncated"]), (4, 3, True))
        self.prepare("read_log", b"line\n" * 201)
        data = (await self.success("read_log", path=LOG))["data"]
        self.assertEqual((len(data["lines"]), data["matched_lines"], data["truncated"]), (200, 201, True))

    async def test_multibyte_cut_before_decoding(self):
        line = "中文\n".encode()
        char = "文".encode()
        head = line + b"x" * (262144 - len(line) - 1) + char
        tail = char + b"x" * (1048576 - len(line) - 3) + b"\n" + line
        for tool, raw, window in (("read_config", head, head[:262144]), ("read_log", tail, tail[-1048576:])):
            previous_size = 1048000 if tool == "read_log" else 262000
            for size in (len(raw), previous_size):
                with self.subTest(tool=tool, stat_size=size):
                    stat = f"regular file:{size}:640:a:b:0\n".encode()
                    self.prepare(tool, window, stat=stat)
                    data = (await self.success(tool, path=TOOLS[tool][0]))["data"]
                    self.assertEqual(data["encoding"], "utf-8")
                    self.assertTrue(data["truncated"])
                    if tool == "read_config":
                        self.assertEqual((data["content"], data["line_count"]), ("中文\n", 1))
                    else:
                        self.assertEqual(data["lines"], ["中文"])
                        self.assertEqual((data["scanned_lines"], data["matched_lines"]), (1, 1))

    async def test_empty_config(self):
        self.prepare("read_config", stat=fixture("files", "stat", "rocky8"))
        data = (await self.success("read_config", path=CONFIG))["data"]
        self.assertEqual((data["content"], data["line_count"], data["truncated"]), ("", 0, False))

    async def test_directory_fixtures_and_malformed_rows(self):
        for distro in DISTROS:
            output = fixture("files", "dir-list", distro) + b"bad\nf\t1\t600\ta\tb\t0\tserver.key\t\n"
            self.prepare("list_directory", output, resolved="/var/log")
            result = await self.success("list_directory", path=DIR, host_id="restricted")
            self.assert_commands("list_directory", 3, "/var/log")
            names = [row["name"] for row in result["data"]["entries"]]
            self.assertEqual(names, sorted(names))
            self.assertIn("server.key", names)
            self.assertEqual(result["data"]["total_count"], 3)
            self.assertEqual([gap["code"] for gap in result["gaps"]], ["PARSE_FAILED"])

    async def test_directory_keeps_private_key_metadata(self):
        self.prepare("list_directory", b"f\t123\t600\ta\tb\t0\tssh_host_ed25519_key\t\n")
        result = await self.success("list_directory", path=DIR)
        self.assert_commands("list_directory", 3)
        entry, = result["data"]["entries"]
        self.assertEqual(entry["name"], "ssh_host_ed25519_key")
        self.assertEqual(entry["mode"], "600")
        self.assertEqual(entry["size_bytes"], 123)

    async def test_directory_sort_before_limit(self):
        output = "".join(f"f\t1\t644\ta\tb\t0\t{i:04}\t\n" for i in range(1000, -1, -1))
        self.prepare("list_directory", output.encode())
        result = await self.success("list_directory", path=DIR)
        self.assertEqual(result["data"]["total_count"], 1001)
        self.assertEqual([row["name"] for row in result["data"]["entries"]], [f"{i:04}" for i in range(1000)])
        self.assertEqual(result["gaps"][0]["code"], "TRUNCATED")

    async def test_exact_byte_limits_keep_edge_lines(self):
        for tool, size in (("read_config", 262144), ("read_log", 1048576)):
            stat = f"regular file:{size}:640:a:b:0\n".encode()
            self.prepare(tool, b"\xef\xbb\xbffirst\nlast", stat=stat)
            data = (await self.success(tool, path=TOOLS[tool][0]))["data"]
            self.assertFalse(data["truncated"])
            if tool == "read_config":
                self.assertEqual(data["content"], "first\nlast")
            else:
                self.assertEqual(data["lines"], ["first", "last"])

    async def test_truncated_transport(self):
        for count, entry in enumerate(("file.realpath", "file.stat", "file.head"), 1):
            self.prepare("read_config")
            self.respond(entry, CONFIG.encode(), truncated=True, path=CONFIG)
            await self.failure("read_config", count, "DENIED" if count == 1 else "UNSUPPORTED")
        self.prepare("list_directory")
        output = fixture("files", "dir-list") + b"partial"
        self.respond("dir.list", output, truncated=True, path=DIR)
        result = await self.success("list_directory", path=DIR)
        self.assert_commands("list_directory", 3)
        self.assertEqual(result["data"]["total_count"], 2)
        self.assertEqual([gap["code"] for gap in result["gaps"]], ["TRUNCATED"])
