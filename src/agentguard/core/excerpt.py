"""Where a finding is, the way a person reads it: the lines of the file it points at, with the
matched characters marked, and the part of the file they sit in (Markdown headings or a code
block, a frontmatter, JSON, YAML or TOML key path, the enclosing Python class and function).

Everything here comes from the scanned file, so it is redacted like any snippet: secrets are
redacted and invisible or control characters made visible. The mark is placed on the raw line
and carried through redaction; a mark that touches a secret covers all of it, so no part of a
secret is ever left outside the redaction.
"""

from __future__ import annotations

import ast
import re

from .artifacts import ArtifactText
from .inventory import Inventory
from .jsonpos import path_at
from .models import Excerpt, ExcerptLine, Finding, Location
from .redact import redact_value
from .secrets import find_secrets
from .textutil import visible_escape

CONTEXT = 2            # lines shown above and below the flagged lines
BLOCK_CONTEXT = 5      # lines shown below a flagged line that opens a block
MAX_FLAGGED = 8        # flagged lines shown; a longer span shows its first ones
WIDTH = 160            # characters of a line without a mark; longer ones are cut
BEFORE = 60            # characters kept before the mark on a long line
AFTER = 80             # characters kept after it
MAX_MATCH = 200        # characters of the mark itself
EXCERPT_BUDGET = 1_000_000  # characters of excerpts one report carries; findings past it (least severe) get none
NEARBY = 8             # lines below a located line searched for its evidence
MIN_NEARBY = 20        # shortest evidence snippet looked for on those lines
MAX_SECTION = 6        # parts of the section path
SECTION_WIDTH = 80     # characters of each part
LONG_LINE = 10_000     # a longer line is searched for secrets only around the mark
SCAN_WINDOW = 3_000    # how far around the mark
MAX_PARSE = 512 * 1024  # larger JSON and Python files get no section path

_ESCAPE = re.compile(r"⟨U\+[0-9A-F]{4,6}⟩")
_JSON_EXT = (".json", ".jsonc", ".json5", ".code-workspace")
_YAML_EXT = (".yml", ".yaml")
_PY_EXT = (".py", ".pyw", ".pyi")


def add_excerpts(findings: list[Finding], inv: Inventory) -> int:
    """Give the findings with a location in a text file their excerpt, in report order (most
    severe first), until the report carries ``EXCERPT_BUDGET`` characters of them. Returns how
    many such findings were left without one."""
    cache: dict[str, dict[str, object]] = {}
    used = left_out = 0
    for f in findings:
        loc = f.location
        at = inv.texts.get(loc.file) if loc is not None else None
        if loc is None or at is None:
            continue
        if used >= EXCERPT_BUDGET:
            left_out += 1
            continue
        ex = build_excerpt(at, loc, str(f.evidence.snippet), cache.setdefault(loc.file, {}), f.risk)
        if ex is not None:
            f.evidence.excerpt = ex
            used += sum(len(s) for s in ex.section) + sum(
                len(line.text) + len(line.match or "") + len(line.after or "") + 8 for line in ex.lines)
    return left_out


def build_excerpt(at: ArtifactText, loc: Location, snippet: str = "", cache: dict[str, object] | None = None,
                  message: str = "") -> Excerpt | None:
    cache = cache if cache is not None else {}
    count = at.index.line_count
    if not at.text or count == 0:
        return None
    first = min(max(loc.start.line, 1), count)
    sc = max(loc.start.column, 1)
    last, ec = first, sc
    if loc.end is not None and loc.end.line >= first:
        last, ec = min(loc.end.line, count), max(loc.end.column, 1)
        if last > first and ec == 1:                # ends where the next line starts
            last -= 1
            ec = len(_line(at, last)) + 1
    exact = last > first or ec > sc
    if not exact:
        last = first

    lines: list[ExcerptLine] = []
    for n in range(max(1, first - CONTEXT), first):
        lines.append(ExcerptLine(line=n, text=_plain(_line(at, n))))
    shown_last = min(last, first + MAX_FLAGGED - 1)
    # A whole snippet (not one cut short) that lies inside a one-line match is the evidence itself:
    # the mark narrows to it (a located value often runs on to the end of its line).
    whole = snippet if snippet and not snippet.endswith("…") and first == last else ""
    below: ExcerptLine | None = None                # the evidence, on a line below one the rule only pointed at
    for n in range(first, shown_last + 1):
        raw = _line(at, n)
        if exact:
            a = min(sc - 1 if n == first else 0, len(raw))
            b = min(max(ec - 1 if n == last else len(raw), a), len(raw))
            if first == last:
                a, b = _balance(raw, *_tidy(raw, a, b))
            before, match, after = _marked(raw, a, b, whole)
            lines.append(ExcerptLine(line=n, text=before, match=match, after=after, flagged=True))
        else:
            pointed = _pointed(raw, n, sc, snippet, message)
            lines.append(pointed)
            if pointed.match is None:
                below = _below(at, n, count, snippet, raw)
    omitted = last - shown_last
    if not omitted:
        # A rule that points at a line opening a block (an MCP server's entry, a YAML mapping)
        # is about the block: show more of it.
        opens = not exact and _line(at, first).rstrip().endswith(("{", "[", "(", ":"))
        upto = last + (BLOCK_CONTEXT if opens else CONTEXT)
        if below is not None:
            upto = max(upto, below.line + 1)
        for n in range(last + 1, min(count, upto) + 1):
            lines.append(below if below is not None and n == below.line else ExcerptLine(line=n, text=_plain(_line(at, n))))
    while lines and _blank(lines[-1]):
        lines.pop()                                 # no blank context lines at the edges
    while lines and _blank(lines[0]):
        lines.pop(0)
    section = _section(at, first, sc, cache)
    if len(section) > MAX_SECTION:                  # the outermost part, then the innermost ones
        section = [section[0], "…", *section[-(MAX_SECTION - 2):]]
    return Excerpt(section=[_part(p) for p in section], lines=lines, omitted=omitted)


# -- lines -----------------------------------------------------------------------

def _line(at: ArtifactText, n: int) -> str:
    start = at.index.line_start(n)
    end = at.text.find("\n", start)
    raw = at.text[start: end if end >= 0 else len(at.text)]
    return raw[:-1] if raw.endswith("\r") else raw


def _render(raw: str, cuts: tuple[int, ...]) -> list[str]:
    """``raw`` redacted and made visible, in pieces split at ``cuts`` (offsets in ``raw``).
    A secret a cut falls inside is moved wholly into the piece the cut starts, so each piece
    is redacted on its own and no secret is split."""
    lo, hi, head, tail = 0, len(raw), "", ""
    if len(raw) > LONG_LINE:
        around = cuts or (0,)
        lo, hi = max(0, min(around) - SCAN_WINDOW), min(len(raw), max(around) + SCAN_WINDOW)
        head, tail = ("…" if lo else ""), ("…" if hi < len(raw) else "")
    window = raw[lo:hi]
    secrets = find_secrets(window)
    edges = [min(max(c - lo, 0), len(window)) for c in cuts]
    for i, c in enumerate(edges):
        for m in secrets:
            if m.start < c < m.end:
                # The mark's start moves back to the secret's start; its end moves forward to the secret's end.
                edges[i] = m.start if i == 0 else m.end
    for i in range(1, len(edges)):
        edges[i] = max(edges[i], edges[i - 1])
    bounds = [0, *edges, len(window)]
    pieces = []
    for a, b in zip(bounds, bounds[1:]):
        out, pos = [], a
        for m in secrets:
            if m.start >= a and m.end <= b:
                out.append(visible_escape(window[pos:m.start]))
                out.append(visible_escape(redact_value(m.value)))
                pos = m.end
        out.append(visible_escape(window[pos:b]))
        pieces.append("".join(out))
    pieces[0] = head + pieces[0]
    pieces[-1] += tail
    return pieces


def _plain(raw: str) -> str:
    return _right(_render(raw, ())[0], WIDTH)


def _tidy(raw: str, a: int, b: int) -> tuple[int, int]:
    """A located value that runs on to the end of its line (as configuration rules report one),
    without the line's trailing comma or semicolon and with its quotes balanced."""
    if b != len(raw) or b - a < 2:
        return a, b
    while b > a + 1 and raw[b - 1] in ",; \t":
        b -= 1
    for q in "\"'":
        if raw[a:b].count(q) % 2:
            if a > 0 and raw[a - 1] == q:
                a -= 1
            elif raw[b - 1] == q:
                b -= 1
    return a, b


def _balance(raw: str, a: int, b: int) -> tuple[int, int]:
    """A match that opens brackets it does not close (``json.dumps(dict(os.environ``), extended
    over the closing brackets that follow it directly."""
    grew = True
    while grew:
        grew = False
        for opener, closer in ("()", "[]", "{}"):
            if b < len(raw) and raw[b] == closer and raw[a:b].count(opener) > raw[a:b].count(closer):
                b += 1
                grew = True
    return a, b


def _marked(raw: str, a: int, b: int, evidence: str = "") -> tuple[str, str, str]:
    before, match, after = _render(raw, (a, b))
    if len(evidence) >= 4 and evidence != match and evidence in match:
        i = match.find(evidence)
        before, match, after = before + match[:i], evidence, match[i + len(evidence):] + after
    return _trim(before, match, after)


def _trim(before: str, match: str, after: str) -> tuple[str, str, str]:
    inner = match.strip(" \t")
    if inner and inner != match:                    # spaces at the edges of a match are not part of it
        lead = len(match) - len(match.lstrip(" \t"))
        before, after = before + match[:lead], match[lead + len(inner):] + after
        match = inner
    if len(match) > MAX_MATCH:
        return _left(before, BEFORE), _right(match, MAX_MATCH), ""
    if len(before) + len(match) + len(after) > WIDTH:
        return _left(before, BEFORE), match, _right(after, AFTER)
    return before, match, after


def _blank(line: ExcerptLine) -> bool:
    return not line.flagged and line.match is None and not line.text.strip()


def _pointed(raw: str, n: int, col: int, snippet: str, message: str = "") -> ExcerptLine:
    """A flagged line the rule gave a position on, not exact characters. Marked, in this order:
    the evidence snippet where it appears on the line; the token at the rule's column (a word,
    path, quoted string or bracketed list); a name the finding's message quotes ('whoami',
    `scripts/run.sh`) where it stands on the line as a whole word. Else the line is shown alone,
    cut around the column when it is long."""
    a = min(col - 1, len(raw))
    before, after = _render(raw, (a,))
    rendered = before + after
    needle = snippet[:-1] if snippet.endswith("…") else snippet
    if len(needle) >= 4 and needle != rendered.strip() and "\n" not in needle:
        at = _occurrence(rendered, needle, len(before) if col > 1 else 0)
        if at >= 0:
            t, m, e = _trim(rendered[:at], needle, rendered[at + len(needle):])
            return ExcerptLine(line=n, text=t, match=m, after=e, flagged=True)
    if col > 1:
        end = _token(raw, a)
        if end > a:
            t, m, e = _marked(raw, a, end)
            return ExcerptLine(line=n, text=t, match=m, after=e, flagged=True)
    named = _named(rendered, message)
    if named is not None:
        at, term = named
        t, m, e = _trim(rendered[:at], term, rendered[at + len(term):])
        return ExcerptLine(line=n, text=t, match=m, after=e, flagged=True)
    if len(rendered) > WIDTH and len(before) > BEFORE:
        return ExcerptLine(line=n, text=_left(before, BEFORE) + _right(after, WIDTH - BEFORE), flagged=True)
    return ExcerptLine(line=n, text=_right(rendered, WIDTH), flagged=True)


# Names a finding's message quotes: anything in backticks, or one word in single or double quotes.
_QUOTED = re.compile(r"`([^`\n]{3,120})`|'([^'\s]{3,80})'|\"([^\"\s]{3,80})\"")


def _named(rendered: str, message: str) -> tuple[int, str] | None:
    """The first name the message quotes that stands on the line as a whole word, and where."""
    for m in _QUOTED.finditer(message):
        term = next(g for g in m.groups() if g)
        at = rendered.find(term)
        while at >= 0:
            if not _joined(rendered, at - 1, term[0]) and not _joined(rendered, at + len(term), term[-1]):
                return at, term
            at = rendered.find(term, at + 1)
    return None


def _joined(text: str, i: int, edge: str) -> bool:
    """Whether the character at ``i`` continues a word that ``edge`` (the term's own end) is part of."""
    word = edge.isalnum() or edge == "_"
    return word and 0 <= i < len(text) and (text[i].isalnum() or text[i] == "_")


def _below(at: ArtifactText, n: int, count: int, snippet: str, raw: str) -> ExcerptLine | None:
    """The evidence snippet on one of the few lines below line ``n``, marked: a rule that points
    at an entry (a tool's name) when its evidence is a value further into it (the description).
    Only a snippet long enough to be the evidence itself, not a short name, and only when the
    located line does not hold it."""
    needle = snippet[:-1] if snippet.endswith("…") else snippet
    if len(needle) < MIN_NEARBY or "\n" in needle or needle in _render(raw, ())[0]:
        return None
    for k in range(n + 1, min(count, n + NEARBY) + 1):
        rendered = _render(_line(at, k), ())[0]
        i = rendered.find(needle)
        if i >= 0:
            t, m, e = _trim(rendered[:i], needle, rendered[i + len(needle):])
            return ExcerptLine(line=k, text=t, match=m, after=e, flagged=True)
    return None


_STOP = frozenset(" \t\"'`,;()[]{}<>")
_PAIRS = {"[": "]", "{": "}", "(": ")", '"': '"', "'": "'", "`": "`"}


def _token(raw: str, i: int) -> int:
    """End of the token starting at ``i``: a quoted string or bracketed group closed on the same
    line, else a run of characters up to a space, quote, bracket or separator; ``i`` when none."""
    if i >= len(raw):
        return i
    opener = raw[i]
    if opener in _PAIRS:
        closer, depth = _PAIRS[opener], 0
        for j in range(i + 1, len(raw)):
            if raw[j] == closer and depth == 0:
                return j + 1
            if opener != closer:
                depth += (raw[j] == opener) - (raw[j] == closer)
        return i
    j = i
    while j < len(raw) and raw[j] not in _STOP:
        j += 1
    return j


def _occurrence(text: str, needle: str, pos: int) -> int:
    """Where ``needle`` is in ``text`` for a rule that pointed at ``pos``: the occurrence that
    covers ``pos``, else the first one after it; -1 when there is none."""
    at = text.find(needle)
    while at >= 0:
        if at + len(needle) > pos:
            return at
        at = text.find(needle, at + 1)
    return -1


def _right(s: str, n: int) -> str:
    """The first ``n`` characters of ``s``, ending in … when cut (never inside a ⟨U+…⟩)."""
    if len(s) <= n:
        return s
    cut = n - 1
    for m in _ESCAPE.finditer(s, max(0, cut - 10), cut + 10):
        if m.start() < cut < m.end():
            cut = m.start()
    return s[:cut] + "…"


def _left(s: str, n: int) -> str:
    """The last ``n`` characters of ``s``, starting with … when cut."""
    if len(s) <= n:
        return s
    cut = len(s) - n + 1
    for m in _ESCAPE.finditer(s, max(0, cut - 10), cut + 10):
        if m.start() < cut < m.end():
            cut = m.end()
    return "…" + s[cut:]


def _part(text: str) -> str:
    return _right(visible_escape(" ".join(text.split())), SECTION_WIDTH)


# -- where in the file ---------------------------------------------------------------

def _section(at: ArtifactText, line: int, col: int, cache: dict[str, object]) -> list[str]:
    path = at.path.lower()
    offset = at.index.line_start(line) + col - 1
    try:
        if at.fm is not None:                       # Markdown
            fm = at.fm
            if fm.has_frontmatter and offset < fm.body_offset:
                keys = _yaml_path(_lines(at, cache), line - 1, fm.fm_line - 1) if line >= fm.fm_line else []
                return ["frontmatter", *keys]
            out = list(at.headings_at(offset))
            fence = next((f for f in at.fence_list if f.start <= offset < f.end), None)
            if fence is not None:
                info = fence.info.split()[0] if fence.info.strip() else ""
                out.append(f"{info} code block" if info else "code block")
            return out
        if path.endswith(_JSON_EXT):
            if len(at.text) > MAX_PARSE:
                return []
            start = offset
            if col == 1:                            # a whole line: what is on it
                text = at.text
                while start < len(text) and text[start] in " \t":
                    start += 1
            return path_at(at.text, start + 1, cache)
        if path.endswith(".toml"):
            return _toml_path(_lines(at, cache), line - 1)
        if path.endswith(_YAML_EXT):
            return _yaml_path(_lines(at, cache), line - 1)
        if path.endswith(_PY_EXT) or at.text.startswith("#!") and "python" in at.text.split("\n", 1)[0]:
            return _python_path(at, line, cache)
    except (RecursionError, MemoryError, ValueError, IndexError):
        return []
    return []


def _lines(at: ArtifactText, cache: dict[str, object]) -> list[str]:
    got = cache.get("lines")
    if got is None:
        got = at.text.split("\n")
        cache["lines"] = got
    return got  # type: ignore[return-value]


_YAML_KEY = re.compile(r"""^(?P<ind>[ ]*)(?P<dash>-[ ]+)?(?P<key>"[^"\n]*"|'[^'\n]*'|[^\s#'"\-?:,\[\]{}][^:#\n]*?)[ ]*:(?:[ ]|$)""")


def _yaml_path(lines: list[str], idx: int, lo: int = 0) -> list[str]:
    """The keys enclosing line ``idx`` by indentation, outermost first (lines before ``lo`` are not read)."""
    if idx >= len(lines):
        return []

    def key_of(m: re.Match[str]) -> str:
        return m.group("key").strip("\"'")

    target = lines[idx]
    m = _YAML_KEY.match(target)
    out: list[str] = []
    if m:
        out.append(key_of(m))
        limit = len(m.group("ind")) + len(m.group("dash") or "")
    else:
        limit = len(target) - len(target.lstrip(" "))
    for j in range(idx - 1, lo - 1, -1):
        s = lines[j]
        body = s.lstrip(" ")
        if not body.strip() or body.startswith("#") or s.startswith(("---", "...")):
            continue
        ind = len(s) - len(body)
        if ind >= limit:
            continue
        m = _YAML_KEY.match(s)
        if m and len(m.group("ind")) + len(m.group("dash") or "") < limit:
            out.append(key_of(m))
        limit = ind
        if limit == 0:
            break
    return out[::-1]


_TOML_TABLE = re.compile(r"^\s*\[\[?\s*([^\[\]]+?)\s*\]\]?\s*(?:#.*)?$")
_TOML_KEY = re.compile(r"""^\s*((?:"[^"]*"|'[^']*'|[A-Za-z0-9_-]+)(?:\s*\.\s*(?:"[^"]*"|'[^']*'|[A-Za-z0-9_-]+))*)\s*=""")
_TOML_PART = re.compile(r"""\s*("[^"]*"|'[^']*'|[A-Za-z0-9_-]+)\s*(?:\.|$)""")


def _dotted(key: str) -> list[str]:
    return [p.strip("\"'") for p in _TOML_PART.findall(key)]


def _toml_path(lines: list[str], idx: int) -> list[str]:
    if idx >= len(lines):
        return []
    out: list[str] = []
    for j in range(idx, -1, -1):
        m = _TOML_TABLE.match(lines[j])
        if m:
            out = _dotted(m.group(1))
            break
    k = _TOML_KEY.match(lines[idx])
    return out + (_dotted(k.group(1)) if k else [])


def _python_path(at: ArtifactText, line: int, cache: dict[str, object]) -> list[str]:
    defs = cache.get("defs")
    if defs is None:
        defs = []
        if len(at.text) <= MAX_PARSE:
            try:
                tree = ast.parse(at.text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                tree = None
            if tree is not None:
                defs = [(n.lineno, n.end_lineno or n.lineno, f"class {n.name}" if isinstance(n, ast.ClassDef) else f"def {n.name}()")
                        for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
                defs.sort(key=lambda d: (d[0], -d[1]))
        cache["defs"] = defs
    return [name for start, end, name in defs if start <= line <= end]  # type: ignore[union-attr]
