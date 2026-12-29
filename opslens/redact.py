"""Mask recognized credentials without reformatting surrounding text."""

import re

_MASK = "[REDACTED]"
_SENSITIVE = re.compile(r"pass|pwd|secret|token|credential|apikey|api_key|access_key|private_key", re.I)
_MYSQL = re.compile(r"^[ \t]*(?:[^\s]*/)?(?:mysql|mysqldump|mysqladmin|mariadb)(?=\s|$)")
_PRIVATE = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9-]+ )*PRIVATE KEY)-----"
    r".*?(?:-----END (?P=label)-----|\Z)", re.S
)

# Search for prefixes only. A non-sensitive assignment can itself contain a URL or another key.
_PREFIX = r"""
    (?P<pem>-----BEGIN[ ])
  | (?P<auth>\bAuthorization[ \t]*:[ \t]*(?:Bearer|Basic)[ \t]+)
  | (?<![\w+.-])[a-z][\w+.-]*://[^\s/:@?\#]*:(?P<url>[^\s/?\#]+)(?=@)
  | (?<![\w.-])(?P<quote>["']?)(?P<key>[\w.-]+)(?P=quote)[ \t]*[=:][ \t]*
  | (?<!\S)(?P<option>--(?!passive\s)[\w.-]+)[ \t]+(?![\s=]|--)
"""
_NORMAL = re.compile(_PREFIX, re.I | re.X)
_MYSQL_PREFIX = re.compile(r"(?P<short>(?<!\S)(?-i:-p)(?=\S))|" + _PREFIX, re.I | re.X)
_QUOTED = re.compile(r'''"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*' ''', re.X)
_WORD = re.compile(r"[^\s,;&}]+")
_ARGUMENT = re.compile(r"\S+")


def _value_span(text: str, start: int, argument: bool) -> tuple[int, int]:
    if block := _PRIVATE.match(text, start):
        return block.span()
    if text.startswith(('"', "'"), start) and (block := _PRIVATE.match(text, start + 1)):
        return block.span()
    if quoted := _QUOTED.match(text, start):
        return start + 1, quoted.end() - 1
    if text.startswith(('"', "'"), start):
        # Truncated quoted values can contain spaces.
        end = text.find("\n", start)
        return start + 1, len(text) if end < 0 else end
    word = (_ARGUMENT if argument else _WORD).match(text, start)
    return word.span() if word else (start, start)


def _redact(text: str, *, command: bool) -> tuple[str, int]:
    prefix = _MYSQL_PREFIX if command and _MYSQL.match(text) else _NORMAL
    parts: list[str] = []
    cursor = copied = count = 0
    while match := prefix.search(text, cursor):
        cursor = match.end()
        if match["pem"]:
            block = _PRIVATE.match(text, match.start())
            if not block:
                continue
            start, end = block.span()
        elif match["url"]:
            start, end = match.span("url")
            cursor = end + 1
        else:
            key = match["key"] or match["option"]
            if key and not _SENSITIVE.search(key):
                continue
            # A shell argument can enclose the whole assignment or header in quotes.
            outer = match.start() - 1
            quoted = _QUOTED.match(text, outer) if outer >= 0 and not match["quote"] else None
            if quoted and quoted.end() > cursor:
                start, end = cursor, quoted.end() - 1
            else:
                argument = match.lastgroup in ("short", "option") or bool(key and key.startswith("-"))
                start, end = _value_span(text, cursor, argument)
        cursor = max(cursor, end)
        if start == end or text[start:end] == _MASK:
            continue
        parts.extend((text[copied:start], _MASK))
        copied = end
        count += 1
    parts.append(text[copied:])
    return "".join(parts), count


def redact_text(text: str) -> tuple[str, int]:
    """Mask credentials in configuration and log text and count replacements."""
    return _redact(text, command=False)


def redact_cmdline(text: str) -> tuple[str, int]:
    """Mask credentials in a command line and count replacements."""
    return _redact(text, command=True)
