"""Positions in JSON text, which the parsers do not keep: the key path at an offset, and where a
member found by its key path is. A forgiving left-to-right read (comments and trailing commas
allowed) that evaluates nothing.

A text search finds the first ``"strict"`` in a file; a key path (``plugins``, ``3``, ``strict``)
finds the fourth plugin's, so a finding about one entry of a list points at that entry.
"""

from __future__ import annotations

import bisect
from collections.abc import Sequence

MARK = 2048            # characters between the saved states of a cached read
MAX_MEMBER_TEXT = 4 * 1024 * 1024  # larger texts are not searched by key path

_SPACE = " \t\r\n﻿"


def path_at(text: str, end: int, cache: dict[str, object] | None = None) -> list[str]:
    """The key path of the innermost member around offset ``end`` (array indices appended to
    their key: ``args[2]``). With a cache the text is read once, and each lookup resumes from the
    nearest state saved on the way."""
    if cache is None:
        stack: list[list[object]] = []
        _read(text, 0, stack, end)
        return _keys(stack)
    if "json" not in cache:
        marks: list[tuple[int, list[list[object]]]] = [(0, [])]
        _read(text, 0, [], len(text), marks)
        cache["json"], cache["json_at"] = marks, [m[0] for m in marks]
    marks = cache["json"]  # type: ignore[assignment]
    pos, saved = marks[bisect.bisect_right(cache["json_at"], end) - 1]  # type: ignore[arg-type]
    stack = [list(s) for s in saved]
    _read(text, pos, stack, end)
    return _keys(stack)


def member(text: str, keys: Sequence[str]) -> tuple[int, int, int] | None:
    """Offsets of the member at ``keys`` (an object key, or the digits of an array index, per
    level): where its key starts (its value, for an array element), and where its value starts
    and ends. None when the text has no such member."""
    want = [str(k) for k in keys]
    if not want or len(text) > MAX_MEMBER_TEXT:
        return None
    stack: list[list[object]] = []                  # [kind, key or index, where the key starts]
    value_next = True                               # the next token is a value (at the top: the document)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in _SPACE:
            i += 1
            continue
        if c == "/" and text.startswith(("//", "/*"), i):
            i = _comment_end(text, i)
            continue
        if c in "}]":
            if stack:
                stack.pop()
            value_next = False
            i += 1
            continue
        if value_next:
            value_next = False
            if stack and len(stack) == len(want) and all(str(s[1]) == w for s, w in zip(stack, want)):
                top = stack[-1]
                start = top[2] if top[0] == "{" and top[2] is not None else i
                return start, i, _value_end(text, i)  # type: ignore[return-value]
            if c == "{":
                stack.append(["{", None, None])
            elif c == "[":
                stack.append(["[", 0, None])
                value_next = True
            elif c == '"':
                i = _string_end(text, i)
                continue
            else:
                i = _literal_end(text, i)
                continue
            i += 1
            continue
        if c == '"' and stack and stack[-1][0] == "{":
            j = _string_end(text, i)
            stack[-1][1], stack[-1][2] = text[i + 1:j - 1], i
            i = j
            continue
        if c == ":":
            value_next = True
        elif c == "," and stack:
            if stack[-1][0] == "[":
                stack[-1][1] = stack[-1][1] + 1  # type: ignore[operator]
                value_next = True
            else:
                stack[-1][1] = stack[-1][2] = None
        i += 1
    return None


# -- reading -------------------------------------------------------------------------

def _read(text: str, i: int, stack: list[list[object]], end: int,
          marks: list[tuple[int, list[list[object]]]] | None = None) -> None:
    """Read from ``i`` up to ``end``, keeping ``stack`` ([kind, key or index] per open object or
    array). With ``marks``, the reader's state is saved every ``MARK`` characters."""
    n = min(end, len(text))
    next_mark = i + MARK
    while i < n:
        if marks is not None and i >= next_mark:
            marks.append((i, [list(s) for s in stack]))
            next_mark = i + MARK
        c = text[i]
        if c == '"':
            j = _string_end(text, i)
            k = j
            while k < len(text) and text[k] in _SPACE:
                k += 1
            if stack and stack[-1][0] == "{" and k < len(text) and text[k] == ":":
                stack[-1][1] = text[i + 1:j - 1]
            i = j
            continue
        if c == "/" and text.startswith(("//", "/*"), i):
            i = _comment_end(text, i)
            continue
        if c == "{":
            stack.append(["{", None])
        elif c == "[":
            stack.append(["[", 0])
        elif c in "}]":
            if stack:
                stack.pop()
        elif c == "," and stack:
            stack[-1][1] = stack[-1][1] + 1 if stack[-1][0] == "[" else None  # type: ignore[operator]
        i += 1


def _keys(stack: list[list[object]]) -> list[str]:
    out: list[str] = []
    for kind, key in stack:
        if kind == "{" and key is not None:
            out.append(str(key))
        elif kind == "[" and out:
            out[-1] += f"[{key}]"
    return out


def _string_end(text: str, i: int) -> int:
    """Just past the string that opens at ``i``."""
    j = i + 1
    while j < len(text) and text[j] != '"':
        j += 2 if text[j] == "\\" else 1
    return min(j + 1, len(text))


def _comment_end(text: str, i: int) -> int:
    if text.startswith("//", i):
        j = text.find("\n", i)
        return len(text) if j < 0 else j
    j = text.find("*/", i + 2)
    return len(text) if j < 0 else j + 2


def _literal_end(text: str, i: int) -> int:
    j = i
    while j < len(text) and text[j] not in _SPACE and text[j] not in ",:]}/":
        j += 1
    return max(j, i + 1)


def _value_end(text: str, i: int) -> int:
    """Just past the value that starts at ``i``."""
    c = text[i]
    if c == '"':
        return _string_end(text, i)
    if c not in "{[":
        return _literal_end(text, i)
    depth, j = 0, i
    while j < len(text):
        ch = text[j]
        if ch == '"':
            j = _string_end(text, j)
            continue
        if ch == "/" and text.startswith(("//", "/*"), j):
            j = _comment_end(text, j)
            continue
        if ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return len(text)
