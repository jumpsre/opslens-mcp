"""Mask recognized credentials without reformatting surrounding text."""

import re

_MASK = "[REDACTED]"
_SENSITIVE = re.compile(
    r"pass|pwd|secret|token|credential|apikey|accesskey|privatekey|encrypt|cookie|session|signature"
)
_SEPARATORS = str.maketrans("", "", "-_.")
_CLIENTS = {
    "mysql": ("mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump"),
    "password": ("sshpass", "mongo", "mongosh", "mongodump", "mongorestore", "mongoexport", "mongoimport"),
    "redis": ("redis-cli",),
    "curl": ("curl",),
}
_FAMILY = {name: family for family, names in _CLIENTS.items() for name in names}
_PRIVATE = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9-]+ )*PRIVATE KEY)-----"
    r".*?(?:-----END (?P=label)-----|\Z)", re.S
)

# Search for prefixes only. A non-sensitive assignment can itself contain a URL or another key.
_PREFIX = r"""
    (?P<pem>-----BEGIN[ ])
  | (?P<auth>\bAuthorization[ \t]*:[ \t]*(?:Bearer|Basic)[ \t]+)
  | (?P<cookie>\bCookie[ \t]*:[ \t]*[\w.-]+=)
  | (?<![\w+.-])[a-z][\w+.-]*://[^\s/:@?\#]*:(?P<url>[^\s/?\#]+)(?=@)
  | (?<![\w.-])(?P<quote>["']?)(?P<key>[\w.-]+)(?P=quote)[ \t]*[=:][ \t]*
  | (?<!\S)(?P<option>--?(?!-|passive\s)[\w.-]+)[ \t]+(?![\s=]|--)
"""
_NORMAL = re.compile(_PREFIX, re.I | re.X)
# Switch short-option rules at standalone client names, including inside wrappers.
_PROGRAM = (
    r"""(?P<stop>[;|&\n])|(?:^|(?<=[\s"'|;&]))(?:[^\s"'|;&=]*/)?"""
    rf"""(?P<program>(?-i:{'|'.join(_FAMILY)}))(?=[\s"']|$)|"""
)
_SHORT = {
    "": r"(?!)",
    "mysql": r"-p(?=\S)",
    "password": r"-p[ \t]*(?=\S)",
    "redis": r"-a[ \t]*(?=\S)",
    "curl": r"(?:-u[ \t]*|--user(?:=|[ \t]+))(?=\S)",
}
_COMMAND = {
    family: re.compile(_PROGRAM + rf"(?P<short>(?<!\S)(?-i:{option}))|" + _PREFIX, re.I | re.X)
    for family, option in _SHORT.items()
}
_QUOTED = re.compile(r'''"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*' ''', re.X)
_NEXT_COOKIE = re.compile(r"""["']?[ \t]*;[ \t]*(?=[\w.-]+=)""")
_WORD = re.compile(r"[^\s,;&}]+")
_ARGUMENT = re.compile(r"\S+")


def _sensitive_key(key: str) -> bool:
    normalized = key.lower().translate(_SEPARATORS)
    if "auth" in normalized and "author" not in normalized:
        return True
    return bool(_SENSITIVE.search(normalized))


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
    family = ""
    prefix = _COMMAND[family] if command else _NORMAL
    parts: list[str] = []
    next_cookie = -1
    cursor = copied = count = 0
    while match := prefix.search(text, cursor):
        cursor = match.end()
        if command and (match["program"] or match["stop"]):
            family = _FAMILY.get(match["program"], "")
            prefix = _COMMAND[family]
            continue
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
            cookie = bool(match["cookie"]) or match.start() == next_cookie
            if key and not cookie and not _sensitive_key(key):
                continue
            # A shell argument can enclose the whole assignment or header in quotes.
            outer = match.start() - 1
            quoted = None
            if outer >= 0 and not (cookie or match["quote"]):
                quoted = _QUOTED.match(text, outer)
            if quoted and quoted.end() > cursor:
                start, end = cursor, quoted.end() - 1
            else:
                argument = match.lastgroup in ("short", "option") or bool(key and key.startswith("-"))
                start, end = _value_span(text, cursor, argument)
            if cookie and (separator := _NEXT_COOKIE.match(text, end)):
                next_cookie = separator.end()
            if match.lastgroup == "short":
                if end > start and text[end - 1] in "'\"" and text[cursor] not in "'\"":
                    end -= 1
                if family == "curl":
                    colon = text.find(":", start, end)
                    if colon < 0:
                        continue
                    start = colon + 1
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
