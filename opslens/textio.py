"""Strict decoding and line selection for remote text."""

from collections import deque
from collections.abc import Sequence


class BinaryData(ValueError):
    """The input contains NUL or cannot be decoded as supported text."""


def strip_partial_lines(data: bytes, *, first: bool, last: bool) -> bytes:
    """Discard byte fragments at truncated edges before decoding."""
    start = 0
    if first:
        start = data.find(b"\n") + 1
        if not start:
            return b""
    end = data.rfind(b"\n") + 1 if last else len(data)
    return data[start:end]


def decode(data: bytes) -> tuple[str, str]:
    if b"\0" not in data:
        for encoding in ("utf-8", "gb18030"):
            try:
                text = data.decode(encoding)
                if encoding == "utf-8":
                    text = text.removeprefix("\ufeff")
                return text, encoding
            except UnicodeDecodeError:
                continue
    raise BinaryData("Binary or undecodable file.")


def tail_lines(text: str, *, drop_first_partial: bool) -> list[str]:
    """Split decoded text. The legacy flag skips line one; use False after byte trimming."""
    lines = text.splitlines()
    return lines[1:] if drop_first_partial else lines


def select_lines(lines: Sequence[str], contains: str | None, max_lines: int) -> tuple[list[str], int, bool]:
    """Filter already redacted lines before applying output limits."""
    needle = contains.casefold() if contains else ""
    selected: deque[str] = deque(maxlen=max(0, max_lines))
    total = 0
    truncated = False
    for line in lines:
        if needle and needle not in line.casefold():
            continue
        total += 1
        if len(line) > 2000:
            truncated = True
        selected.append(line[:2000])
    return list(selected), total, truncated or total > len(selected)
