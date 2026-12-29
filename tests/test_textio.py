import unittest

from opslens.textio import BinaryData, decode, select_lines, tail_lines


class TextIOTests(unittest.TestCase):
    def test_decode(self) -> None:
        self.assertEqual(decode(b""), ("", "utf-8"))
        for encoding in ("utf-8", "gb18030"):
            text = "中文日志\n"
            self.assertEqual(decode(text.encode(encoding)), (text, encoding))
        for data in (b"text\0", b"\xff"):
            with self.subTest(data=data), self.assertRaises(BinaryData):
                decode(data)

    def test_tail(self) -> None:
        for text, lines in (("", []), ("part", ["part"]), ("a\r\n\nb\n", ["a", "", "b"]),
                            ("part\nlast", ["part", "last"])):
            with self.subTest(text=text):
                self.assertEqual(tail_lines(text, drop_first_partial=False), lines)
                self.assertEqual(tail_lines(text, drop_first_partial=True), lines[1:])

    def test_literal_filter_and_order(self) -> None:
        lines = ["A.1", "ab", "a.2", "skip", "A.3"]
        self.assertEqual(select_lines(lines, "a.", 2), (["a.2", "A.3"], 3, True))
        self.assertEqual(select_lines(lines, None, 5), (lines, 5, False))
        self.assertEqual(select_lines(lines, "missing", 1), ([], 0, False))
        self.assertEqual(select_lines([], None, 1), ([], 0, False))
        for limit in (0, -1):
            self.assertEqual(select_lines(lines, None, limit), ([], 5, True))

    def test_character_limit_after_matching(self) -> None:
        line = "文" * 2000
        self.assertEqual(select_lines([line], None, 1), ([line], 1, False))
        self.assertEqual(select_lines([line + "end"], "end", 1), ([line], 1, True))
