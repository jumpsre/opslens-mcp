"""Mask recognized credentials without reformatting surrounding text."""

import re
from collections.abc import Iterator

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
  | (?<![\w.-])(?P<quote>["']?)(?P<key>[\w.-]+)(?P=quote)[ \t]*(?P<sep>[=:])[ \t]*
  | (?<!\S)(?P<option>--?(?!-|passive\s)[\w.-]+)[ \t]+(?![\s=]|--)
"""
_TEXT_PREFIX = r"""
    (?P<user>(?<!\S)(?-i:--user(?:=|[ \t]+)|-u[ \t]+))(?=["']?[^\s:"']+:)
  | (?:^[ \t]*+)?\bAuthorization\b(?P<colon>[ \t]*+:)?[ \t]*+(?P<wrapper>["']?)
    (?P<scheme>Basic|Bearer|Digest|Token)(?=[ \t;"'\r\n]|$)[ \t]*+
  | ^[ \t]*+sentinel[ \t]+(?P<sentinel>auth[-_.]*(?:pass|user))[ \t]+\S++[ \t]++(?=[^\s\#])
  | ^[ \t]*+(?P<line_key>\w[\w.-]*)[ \t]++(?=["']|[^\s=:]\S*+[ \t]*\r?$)
  | <(?P<tag>[\w.-]+)(?P<attrs>(?:\s++[\w.:-]+\s*=\s*(?:"[^"<]*"|'[^'<]*'))*+)\s*/?>
  | \b(?:name|key)\s*=\s*(?P<attr_quote>["'])(?P<attr>[\w.-]+)(?P=attr_quote)
    \s+value\s*=\s*(?=["'])
  |
"""
_NORMAL = re.compile(_TEXT_PREFIX + _PREFIX, re.I | re.X | re.M)
_XML_ATTR = re.compile(r"""([\w.:-]+)\s*=\s*(["'])(.*?)\2""", re.S)
_XML_CONTENT = re.compile(r"\s*+(?P<body>[^<]*)(?=</)")
_YAML_HEADER = re.compile(r"(?P<marker>[|>][+\-1-9]{0,2})?[ \t]*(?:\#[^\n]*)?\r?\n")
_YAML_LINE = re.compile(r"([ \t]*+)([^\r\n]*)\r?(?:\n|$)")
# Do not restart a failed JWT scan at every hyphen inside a long base64url segment.
_TOKEN = re.compile(
    r"(?<!\w)(?:(?<!-)eyJ[\w-]*+\.[\w-]++\.[\w-]++|AKIA[A-Z0-9]{16}|"
    r"(?:ghp_|github_pat_|xox[abprs]-|sk-)[\w-]{12,}+)(?!\w)", re.ASCII
)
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
_HEADER_VALUE = re.compile(r"""[^;"'\r\n]+""")
_DIGEST_VALUE = re.compile(r"[^;\r\n]+")


def _header_span(text: str, match: re.Match[str]) -> tuple[int, int]:
    start = match.end()
    if start == match.end("scheme") or text.startswith((";", "\r", "\n"), start):
        return start, start
    # Quotes may enclose the whole header, the scheme and value, or just the value.
    opening = match.start("wrapper") if match["wrapper"] else match.start() - 1
    if opening >= 0 and (quoted := _QUOTED.match(text, opening)) and quoted.end() > start:
        return start, quoted.end() - 1
    if text.startswith(("'", '"'), start):
        return _value_span(text, start, False)
    # Colon headers in logs can be followed by unrelated fields such as status=200.
    if match["scheme"].lower() == "digest":
        pattern = _DIGEST_VALUE
    elif match["colon"]:
        pattern = _WORD
    else:
        pattern = _HEADER_VALUE
    value = pattern.match(text, start)
    return (start, start + len(value[0].rstrip())) if value else (start, start)


def _sensitive_key(normalized: str) -> bool:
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


def _xml_spans(text: str, tag: re.Match[str]) -> Iterator[tuple[int, int]]:
    attrs = list(_XML_ATTR.finditer(text, *tag.span("attrs")))
    paired = any(attr[1].lower() == "value" for attr in attrs)
    names = {"name", "key"}
    fields = [attr[3] for attr in attrs if attr[1].lower() in names]

    def sensitive(key: str, value: str) -> bool:
        normalized = key.lower().translate(_SEPARATORS)
        if normalized.endswith("key"):
            return not value.startswith("/")
        return _sensitive_key(normalized)

    # Compute both cases once, even for malformed tags with repeated attributes.
    paired_sensitive = any(sensitive(key, "") for key in fields)
    paired_path = any(sensitive(key, "/") for key in fields)
    for attr in attrs:
        name = attr[1].lower()
        if paired and name in names:
            continue
        if name == "value":
            hide = paired_path if attr[3].startswith("/") else paired_sensitive
        else:
            hide = sensitive(name, attr[3])
        if hide:
            yield attr.span(3)
        elif ":" in attr[3] or "=" in attr[3]:
            # Preserve URL and assignment rules. Attribute values cannot contain '<'.
            for start, end in _spans(attr[3], command=False):
                yield attr.start(3) + start, attr.start(3) + end
    if not text.startswith("/>", tag.end() - 2) and sensitive(tag["tag"], ""):
        body = _XML_CONTENT.match(text, tag.end())
        if body and sensitive(tag["tag"], body["body"]):
            start = body.start("body")
            yield start, start + len(body["body"].rstrip())


def _yaml_span(text: str, key_start: int, header: re.Match[str]) -> tuple[int, int] | None:
    line_start = text.rfind("\n", 0, key_start) + 1
    indent = key_start - line_start
    if text[line_start:key_start].strip() not in ("", "-"):
        return None
    cursor = header.end()
    start = end = None
    quote = ""
    while cursor < len(text) and (line := _YAML_LINE.match(text, cursor)):
        cursor = line.end()
        value = line[2]
        if not value:
            continue
        if len(line[1]) <= indent:
            break
        if start is None:
            if not header["marker"]:
                if value.startswith("#"):
                    continue
                # A nested mapping has its own keys, not a scalar password.
                if re.match(r"""["']?[\w.-]+["']?:(?:\s|$)""", value):
                    return None
                if value.startswith(("'", '"')):
                    if quoted := _QUOTED.match(text, line.start(2)):
                        return quoted.start() + 1, quoted.end() - 1
                    quote = value[0]
            start = line.start(2) + len(quote)
        end = line.end(2)
        if quote:
            if value.rstrip().endswith(quote) and end > start:
                return start, line.start(2) + len(value.rstrip()) - 1
            continue
        if not header["marker"] and (comment := re.search(r"(?<!\S)#", value)):
            end = line.start(2) + len(value[:comment.start()].rstrip())
            break
    return (start, end) if start is not None and end is not None else None


def _spans(text: str, *, command: bool) -> Iterator[tuple[int, int]]:
    family = ""
    prefix = _COMMAND[family] if command else _NORMAL
    next_cookie = -1
    cursor = 0
    while match := prefix.search(text, cursor):
        cursor = match.end()
        if command and (match["program"] or match["stop"]):
            family = _FAMILY.get(match["program"], "")
            prefix = _COMMAND[family]
            continue
        if not command and match["tag"]:
            for start, end in _xml_spans(text, match):
                yield start, end
                cursor = max(cursor, end)
            continue
        if not command and match["scheme"]:
            start, end = _header_span(text, match)
        elif not command and match["user"]:
            # Quotes may enclose either the entire pair or only the password.
            if text[cursor] in "'\"":
                start, end = _value_span(text, cursor, True)
                start = text.index(":", start, end) + 1
            else:
                start, end = _value_span(text, text.index(":", cursor) + 1, True)
        elif match["pem"]:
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
            line_key = not command and (match["line_key"] or match["sentinel"])
            if not command:
                key = key or line_key or match["attr"]
            suffix = False
            if key and not cookie:
                if len(key) < 3:
                    continue
                normalized = key.lower().translate(_SEPARATORS)
                suffix = not command and normalized.endswith("key")
                if not suffix and not _sensitive_key(normalized):
                    continue
            # A shell argument can enclose the whole assignment or header in quotes.
            outer = match.start() - 1
            quoted = None
            if outer >= 0 and not (cookie or match["quote"]):
                quoted = _QUOTED.match(text, outer)
            yaml_span = None
            if not command and match["sep"] == ":":
                if header := _YAML_HEADER.match(text, cursor):
                    yaml_span = _yaml_span(text, match.start(), header)
                    if yaml_span is None:
                        continue
            if yaml_span:
                start, end = yaml_span
            elif quoted and quoted.end() > cursor:
                start, end = cursor, quoted.end() - 1
            else:
                argument = match.lastgroup in ("short", "option") or bool(key and key.startswith("-"))
                start, end = _value_span(text, cursor, bool(argument or line_key))
            if suffix and text.startswith("/", start):
                continue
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
        yield start, end


def _redact(text: str, *, command: bool) -> tuple[str, int]:
    parts: list[str] = []
    copied = count = 0
    for start, end in _spans(text, command=command):
        if start == end or text[start:end] == _MASK:
            continue
        parts.extend((text[copied:start], _MASK))
        copied = end
        count += 1
    parts.append(text[copied:])
    return "".join(parts), count


def redact_text(text: str) -> tuple[str, int]:
    """Mask credentials in configuration and log text and count replacements."""
    result, count = _redact(text, command=False)
    result, tokens = _TOKEN.subn(_MASK, result)
    return result, count + tokens


def redact_cmdline(text: str) -> tuple[str, int]:
    """Mask credentials in a command line and count replacements."""
    return _redact(text, command=True)
