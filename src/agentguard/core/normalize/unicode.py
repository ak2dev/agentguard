"""Unicode normalization with an offset map back to the original text, plus
detectors for hidden-Unicode techniques."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

import regex

from ..textutil import TIMEOUT, is_invisible, note_timeout

# Small, conservative confusables fold (Cyrillic/Greek/other → Latin). NFKC
# already handles fullwidth and mathematical alphanumerics.
_CONFUSABLES = {
    # Cyrillic lowercase
    "а": "a", "в": "b", "е": "e", "ё": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
    "к": "k", "м": "m", "н": "h", "т": "t", "ь": "b", "г": "r", "п": "n",
    # Cyrillic uppercase
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S", "Ԁ": "D", "Ԛ": "Q", "Ԝ": "W",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "υ": "u", "τ": "t", "ε": "e",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    # Armenian / Latin extensions / misc
    "օ": "o", "ս": "u", "զ": "q", "ց": "g", "ı": "i", "ȷ": "j", "ℓ": "l", "ɡ": "g", "ʏ": "y",
    "ᴀ": "a", "ᴄ": "c", "ᴏ": "o", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ᴢ": "z",
}

_BIDI_CONTROLS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0xFEFF}
_CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")


def _any_of(codepoints) -> regex.Pattern[str]:  # noqa: ANN001
    return regex.compile("[" + "".join(regex.escape(chr(cp)) for cp in sorted(codepoints)) + "]")


# Character-by-character loops are slow (under Pyodide most of all), so each one below first checks,
# at C speed, whether the text holds a character it is looking for at all.
_NON_ASCII = regex.compile(r"[^\x00-\x7f]")
_TAG_CHAR = _any_of(range(0xE0000, 0xE0080))
_BIDI_CHAR = _any_of(_BIDI_CONTROLS)
_ZERO_WIDTH_CHAR = _any_of(_ZERO_WIDTH)


@dataclass
class Normalized:
    text: str
    omap: list[int]  # omap[i] = original index of normalized char i; omap[len] = len(original)

    def orig(self, i: int) -> int:
        return self.omap[max(0, min(i, len(self.omap) - 1))]


def normalize(original: str) -> Normalized:
    if original.isascii():  # fast path: nothing to fold or strip in pure ASCII
        return Normalized(original, list(range(len(original) + 1)))
    out: list[str] = []
    omap: list[int] = []
    pos = 0
    for m in _NON_ASCII.finditer(original):
        i = m.start()
        if i > pos:  # a run of ASCII, kept as it is (no ASCII character is invisible)
            out.append(original[pos:i])
            omap.extend(range(pos, i))
        pos = i + 1
        ch = original[i]
        if is_invisible(ch):
            continue
        folded = _CONFUSABLES.get(ch)
        if folded is None:
            folded = unicodedata.normalize("NFKC", ch)
            folded = "".join(_CONFUSABLES.get(c, c) for c in folded)
        out.append(folded)
        omap.extend([i] * len(folded))
    if pos < len(original):
        out.append(original[pos:])
        omap.extend(range(pos, len(original)))
    omap.append(len(original))
    return Normalized("".join(out), omap)


# ---------------------------------------------------------------------------
# Detectors (operate on original text)
# ---------------------------------------------------------------------------


@dataclass
class HiddenRun:
    start: int
    end: int
    kind: str
    decoded: str = ""


def tag_character_runs(text: str) -> list[HiddenRun]:
    if text.isascii() or not _TAG_CHAR.search(text):
        return []
    runs: list[HiddenRun] = []
    i, n = 0, len(text)
    while i < n:
        if 0xE0000 <= ord(text[i]) <= 0xE007F:
            j = i
            chars: list[str] = []
            while j < n and 0xE0000 <= ord(text[j]) <= 0xE007F:
                cp = ord(text[j]) - 0xE0000
                if 0x20 <= cp <= 0x7E:
                    chars.append(chr(cp))
                j += 1
            # Emoji subdivision flags (e.g. England/Scotland/Wales) are U+1F3F4 +
            # tag letters + CANCEL TAG; they are legitimate and short.
            is_flag = i > 0 and text[i - 1] == "🏴" and ord(text[j - 1]) == 0xE007F and j - i <= 7
            if not is_flag:
                runs.append(HiddenRun(i, j, "tag", "".join(chars)))
            i = j
        else:
            i += 1
    return runs


def bidi_controls(text: str) -> list[HiddenRun]:
    if text.isascii() or not _BIDI_CHAR.search(text):
        return []
    return [HiddenRun(i, i + 1, f"U+{ord(c):04X}") for i, c in enumerate(text) if ord(c) in _BIDI_CONTROLS]


def _is_word_char(c: str) -> bool:
    return c.isascii() and c.isalnum()


def suspicious_zero_width(text: str) -> list[HiddenRun]:
    """Zero-width characters splitting ASCII words, or in runs of 2+.

    ZWJ inside emoji sequences and ZWNJ/ZWJ between non-Latin letters (Arabic,
    Indic scripts, where they are orthographic) are not reported. A leading BOM
    is not reported here (it is a frontmatter anomaly instead).
    """
    if text.isascii() or not _ZERO_WIDTH_CHAR.search(text):
        return []
    hits: list[HiddenRun] = []
    n = len(text)
    i = 0
    while i < n:
        cp = ord(text[i])
        if cp in _ZERO_WIDTH and not (cp == 0xFEFF and i == 0):
            j = i
            while j < n and ord(text[j]) in _ZERO_WIDTH:
                j += 1
            prev = text[i - 1] if i > 0 else ""
            nxt = text[j] if j < n else ""
            run_len = j - i
            ascii_split = bool(prev) and bool(nxt) and _is_word_char(prev) and _is_word_char(nxt)
            if run_len >= 2 or ascii_split:
                if not (run_len == 1 and cp == 0x200D and not ascii_split):
                    hits.append(HiddenRun(i, j, f"U+{cp:04X}x{run_len}"))
            i = j
        else:
            i += 1
    return hits


_WORD = regex.compile(r"\w{2,}", regex.UNICODE)


def script_of(ch: str) -> str:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    return name.split(" ", 1)[0]


def mixed_script_tokens(text: str) -> list[HiddenRun]:
    if text.isascii():
        return []
    hits: list[HiddenRun] = []
    try:
        matches = list(_WORD.finditer(text, timeout=TIMEOUT))
    except TimeoutError:
        note_timeout()
        return hits
    for m in matches:
        word = m.group(0)
        if word.isascii():
            continue
        scripts = {script_of(c) for c in word if c.isalpha()}
        if "LATIN" in scripts and scripts & set(_CONFUSABLE_SCRIPTS):
            hits.append(HiddenRun(m.start(), m.end(), "+".join(sorted(scripts))))
    return hits
