import time
import unittest
from pathlib import Path

from contracts.validate import SCHEMAS, load, validate
from opslens.parsers import ParseError
from opslens.parsers.accesslog import FormatUnsupported, summarize

FIXTURES = Path(__file__).parent / "fixtures/accesslog"
SCHEMA = load(SCHEMAS / "tools/summarize_access_log.json")
COMMON = '192.0.2.3 - - [03/Feb/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 3'


class AccessLogTests(unittest.TestCase):
    def checked(self, text, top=10):
        data = summarize(text, top)
        path = "/var/log/example/access.log"
        self.assertEqual(validate(dict(data, path=path, resolved_path=path,
                                       size_bytes=len(text.encode()), truncated=False), SCHEMA), [])
        return data

    def test_combined(self):
        text = (FIXTURES / "ubuntu2204-nginx.txt").read_text()
        data = self.checked(text, 1)
        self.assertEqual(data["format"], "combined")
        self.assertEqual(data["parsed_lines"], 4)
        self.assertEqual(data["unparsed_lines"], 0)
        self.assertEqual(data["first_timestamp"], "03/Feb/2026:12:00:02 +0000")
        self.assertEqual(data["last_timestamp"], "03/Feb/2026:12:02:12 +0000")
        self.assertEqual(data["window_seconds"], 130)
        self.assertEqual(data["requests_per_minute"], {"average": 1.8, "peak": 2})
        self.assertEqual(data["methods"], {"GET": 2, "POST": 1, "OTHER": 1})
        self.assertEqual(data["status_classes"], {"2xx": 1, "3xx": 1, "4xx": 1, "5xx": 1, "other": 0})
        self.assertEqual(data["top_paths"], [dict(path="/items", count=3, errors_5xx=1)])
        self.assertEqual(data["top_clients"], [dict(address="192.0.2.1", count=3)])
        self.assertEqual(len(data["top_status"]), 4)
        self.assertIsNone(data["request_time"])
        self.assertNotIn("id=", repr(data))

    def test_common_and_scanner_traffic(self):
        text = (FIXTURES / "rocky8-httpd.txt").read_text()
        data = self.checked(text)
        self.assertEqual(data["format"], "common")
        self.assertEqual((data["parsed_lines"], data["unparsed_lines"]), (2, 2))
        self.assertEqual(data["methods"], {"HEAD": 1, "OTHER": 1})
        self.assertEqual(data["status_classes"]["other"], 1)
        self.assertEqual(data["window_seconds"], 3)
        self.assertIsNone(data["requests_per_minute"])
        self.assertTrue(issubclass(FormatUnsupported, ParseError))
        with self.assertRaises(FormatUnsupported):
            summarize(text + "truncated")

    def test_custom_combined_and_nearest_rank(self):
        text = (FIXTURES / "rocky8-nginx.txt").read_text()
        data = self.checked(text)
        self.assertEqual(data["top_clients"][0], dict(address="2001:db8::1", count=2))
        self.assertEqual(data["top_status"], [dict(status=200, count=4)])
        self.assertEqual(data["request_time"], dict(p50_ms=20, p95_ms=1050, max_ms=1050))
        mixed = text + (COMMON + "\n") * 4
        self.assertEqual(self.checked(mixed)["format"], "common")
        self.assertEqual(self.checked(mixed)["request_time"], data["request_time"])
        self.assertIsNone(self.checked(mixed + COMMON)["request_time"])
        samples = "\n".join(f"{COMMON} 0.{i:03d}" for i in range(20, 0, -1))
        self.assertEqual(self.checked(samples)["request_time"], dict(p50_ms=10, p95_ms=19, max_ms=20))

    def test_truncated_combined_and_extra_fields(self):
        text = COMMON + ' "-" "incomplete\n' + COMMON + ' "-" "Example" extra 0.123 0.456'
        data = self.checked(text)
        self.assertEqual((data["parsed_lines"], data["unparsed_lines"]), (1, 1))
        self.assertEqual(data["format"], "combined")
        self.assertEqual(data["request_time"]["max_ms"], 123)

    def test_windows(self):
        last = COMMON.replace("12:00:00 +0000", "13:01:00 +0100")
        data = self.checked("\n".join([COMMON, COMMON.replace("12:00:00", "12:00:59"), last]))
        self.assertEqual(data["requests_per_minute"], dict(average=3.0, peak=2))
        for text in ("", COMMON.replace("Feb", "Bad"), last + "\n" + COMMON):
            data = self.checked(text)
            self.assertIsNone(data["window_seconds"])
            self.assertIsNone(data["requests_per_minute"])

    def test_redact_before_truncation_and_grouping(self):
        seen = []

        def redact(path):
            seen.append(path)
            return "/" + "a" * 210

        text = "\n".join(COMMON.replace(" / ", f" /{n}?example=1 ") for n in range(2))
        data = summarize(text, redactor=redact)
        self.assertEqual(seen, ["/0", "/1"])
        self.assertEqual(data["top_paths"], [dict(path="/" + "a" * 199, count=2, errors_5xx=0)])

    def test_mebibyte(self):
        size = 1024 * 1024
        line = COMMON + ' "-" "Example" 0.123\n'
        count = size // (2 * len(line))
        text = (line * count + "192.0.2.1 - - [").ljust(size, "x")
        start = time.monotonic()
        data = self.checked(text)
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual((data["parsed_lines"], data["unparsed_lines"]), (count, 1))
