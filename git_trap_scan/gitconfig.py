import re
from typing import List, NamedTuple, Optional, Tuple

KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
BACKSLASH = chr(92)
ESCAPES = {"n": chr(10), "t": chr(9), "b": chr(8), BACKSLASH: BACKSLASH, '"': '"'}


class Entry(NamedTuple):
    section: str
    sub: Optional[str]
    key: str
    value: Optional[str]
    line: int


def parse_header(text: str) -> Optional[Tuple[str, Optional[str], str]]:
    """Parse '[name]' or '[name "sub"]' at the start of text; return (name, sub, rest)."""
    i = 1
    while i < len(text) and (text[i].isalnum() or text[i] in "-."):
        i += 1
    name = text[1:i]
    sub: Optional[str] = None
    if i < len(text) and text[i] == " ":
        while i < len(text) and text[i] == " ":
            i += 1
        if i >= len(text) or text[i] != '"':
            return None
        i += 1
        chars: List[str] = []
        while i < len(text) and text[i] != '"':
            if text[i] == BACKSLASH and i + 1 < len(text):
                i += 1
            chars.append(text[i])
            i += 1
        if i >= len(text):
            return None
        i += 1
        sub = "".join(chars)
    elif "." in name:
        name, _, sub = name.partition(".")
    if i >= len(text) or text[i] != "]" or name == "":
        return None
    return name.lower(), sub, text[i + 1:]


def parse_value(rest: str, lines: List[str], index: int) -> Tuple[Optional[str], int]:
    """Read a value that may be quoted, escaped, commented or continued; return (value, next line index)."""
    out: List[str] = []
    space = 0
    quoted = False
    i = 0
    while i < len(rest):
        c = rest[i]
        if c == BACKSLASH:
            if space:
                out.append(" " * space)
                space = 0
            if i + 1 >= len(rest):
                if index + 1 >= len(lines):
                    return None, index + 1
                index += 1
                rest, i = lines[index], 0
                continue
            if rest[i + 1] not in ESCAPES:
                return None, index + 1
            out.append(ESCAPES[rest[i + 1]])
            i += 2
        elif c == '"':
            if space:
                out.append(" " * space)
                space = 0
            quoted = not quoted
            i += 1
        elif c in "#;" and not quoted:
            break
        elif not quoted and c in (" ", chr(9)):
            if out:
                space += 1
            i += 1
        else:
            if space:
                out.append(" " * space)
                space = 0
            out.append(c)
            i += 1
    if quoted:
        return None, index + 1
    return "".join(out), index + 1


def parse_config(text: str) -> Tuple[List[Entry], List[Tuple[int, str]]]:
    entries: List[Entry] = []
    problems: List[Tuple[int, str]] = []
    lines = text.split(chr(10))
    section: Optional[str] = None
    sub: Optional[str] = None
    i = 0
    while i < len(lines):
        number = i + 1
        body = lines[i].lstrip(" " + chr(9))
        i += 1
        while True:
            if body == "" or body.strip() == "" or body[0] in "#;":
                break
            if body[0] == "[":
                header = parse_header(body)
                if header is None:
                    problems.append((number, "a section header is not valid"))
                    break
                section, sub, body = header[0], header[1], header[2].lstrip(" " + chr(9))
                continue
            match = KEY_RE.match(body)
            if section is None or match is None:
                problems.append((number, "a line is not valid git-config syntax"))
                break
            key = match.group(0).lower()
            after = body[match.end():].lstrip(" " + chr(9))
            if after == "" or after.strip() == "" or after[0] in "#;":
                entries.append(Entry(section, sub, key, None, number))
            elif after[0] == "=":
                value, i = parse_value(after[1:], lines, i - 1)
                if value is None:
                    problems.append((number, "a value is not valid git-config syntax"))
                else:
                    entries.append(Entry(section, sub, key, value, number))
            else:
                problems.append((number, "a line is not valid git-config syntax"))
            break
    return entries, problems
