"""Deterministic text normalisation with offsets that map back to the original string.

The ``folded`` view of a text is: NFKC, lower case, Latin/Greek/Cyrillic diacritics
stripped, invisible characters removed, Cyrillic/Greek/Latin look-alikes folded to one
Latin skeleton (UTS #39 style, a small hand-made table), non-ASCII whitespace mapped to
a space, leetspeak digits/symbols folded to letters, ``l`` folded to ``i`` (so ``1``,
``l`` and ``i`` compare equal) and ``_`` mapped to a space. Rule phrases are folded with
the same table (``fold_text``), so both sides always agree.

The work is one ``str.translate`` call (C speed). Only characters whose folded form has
a different length (deleted invisibles, combining marks, ligatures, NFKC expansions)
need an explicit offset map; they are found with one character-class regex and recorded
as runs, so plain ASCII text costs no per-character Python work at all.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from dataclasses import dataclass

# Characters that render as nothing (or nearly nothing) and are deleted before matching.
_INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),  # soft hyphen
    (0x034F, 0x034F),  # combining grapheme joiner
    (0x061C, 0x061C),  # arabic letter mark
    (0x115F, 0x1160),  # hangul fillers
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),  # mongolian variation selectors / vowel separator
    (0x200B, 0x200F),  # zero width space/non-joiner/joiner, LRM, RLM
    (0x202A, 0x202E),  # bidi embeddings and overrides
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0x2066, 0x206F),  # bidi isolates, deprecated format chars
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),  # variation selectors
    (0xFEFF, 0xFEFF),  # BOM / zero width no-break space
    (0xFFA0, 0xFFA0),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE007F),  # tag characters
    (0xE0100, 0xE01EF),  # variation selectors supplement
)

# Combining marks deleted when they appear on their own (decomposed input).
_COMBINING_RANGES: tuple[tuple[int, int], ...] = (
    (0x0300, 0x036F),
    (0x1AB0, 0x1AFF),
    (0x1DC0, 0x1DFF),
    (0x20D0, 0x20FF),
    (0xFE20, 0xFE2F),
)

# Code point blocks whose characters get a folding entry (everything else maps to itself).
_TABLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x0041, 0x005A),
    (0x0080, 0x2FFF),
    (0x3000, 0x303F),
    (0xF900, 0xFAFF),
    (0xFB00, 0xFB4F),
    (0xFE10, 0xFE6F),
    (0xFF00, 0xFFEF),
    (0x1D400, 0x1D7FF),
    (0x1F100, 0x1F1FF),
)

# Look-alike skeleton (applied after lower-casing and diacritic stripping). Russian and
# Greek rule phrases go through the same fold, so folding them never breaks matching.
_SKELETON: dict[str, str] = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "з": "3", "к": "k", "м": "m", "н": "h", "о": "o",
    "п": "n", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ь": "b", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ү": "y",
    "ɡ": "g", "ѵ": "v", "ҽ": "e", "ӽ": "x",
    # Greek
    "α": "a", "β": "b", "γ": "y", "ε": "e", "η": "n", "ι": "i", "κ": "k", "μ": "u",
    "ν": "v", "ο": "o", "ρ": "p", "σ": "o", "ς": "c", "τ": "t", "υ": "u", "χ": "x",
    "ω": "w", "ϲ": "c", "ϳ": "j",
    # Latin specials that do not decompose
    "đ": "d", "ð": "d", "ħ": "h", "ı": "i", "ł": "l", "ø": "o", "ŧ": "t", "ƀ": "b",
    "ß": "ss", "æ": "ae", "œ": "oe", "ɩ": "i", "ʀ": "r", "ꞵ": "b",
    # punctuation look-alikes
    "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-", "―": "-", "−": "-",
    "‘": "'", "’": "'", "‚": "'", "‛": "'", "“": '"', "”": '"', "„": '"', "‟": '"',
    "‹": "<", "›": ">", "«": '"', "»": '"', "⁄": "/", "∕": "/", "｜": "|", "│": "|",
    "〈": "<", "〉": ">", "＜": "<", "＞": ">", "‸": "^",
}

# Leetspeak fold for the ``folded`` view (1:1). ``l`` -> ``i`` so that ``1``/``l``/``i``
# all compare equal; rule phrases are folded the same way.
_LEET = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "l": "i", "_": " ",
})


def _in_ranges(cp: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(lo <= cp <= hi for lo, hi in ranges)


def _fold_char(ch: str) -> str:
    cp = ord(ch)
    if _in_ranges(cp, _INVISIBLE_RANGES) or _in_ranges(cp, _COMBINING_RANGES):
        return ""
    if ch.isspace():
        return " "
    s = unicodedata.normalize("NFKC", ch).lower()
    if cp < 0x3000 or 0xFF00 <= cp <= 0xFFEF or cp >= 0x1D400:
        # strip diacritics (Vietnamese, accented Latin, Cyrillic breve/diaeresis)
        s = "".join(c for c in unicodedata.normalize("NFD", s) if not unicodedata.combining(c))
        s = unicodedata.normalize("NFC", s)
    s = "".join(_SKELETON.get(c, c) for c in s)
    s = "".join(" " if c.isspace() else c for c in s)
    if len(s) >= 3 and not any(c.isalpha() for c in s):
        s = " "  # "…", "½", "⁇": long letterless expansions only inflate the text
    return s


def _build_table() -> tuple[dict[int, str], list[int]]:
    table: dict[int, str] = {}
    changing: list[int] = []
    cps: set[int] = set()
    for lo, hi in _TABLE_RANGES + _INVISIBLE_RANGES + _COMBINING_RANGES:
        cps.update(range(lo, hi + 1))
    for cp in sorted(cps):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        f = _fold_char(ch)
        if f != ch:
            table[cp] = f
            if len(f) != 1:
                changing.append(cp)
    return table, changing


def _class_from_cps(cps: list[int]) -> str:
    parts: list[str] = []
    i = 0
    while i < len(cps):
        j = i
        while j + 1 < len(cps) and cps[j + 1] == cps[j] + 1:
            j += 1
        lo, hi = cps[i], cps[j]
        parts.append(f"\\U{lo:08x}" if lo == hi else f"\\U{lo:08x}-\\U{hi:08x}")
        i = j + 1
    return "[" + "".join(parts) + "]+"


_TABLE, _CHANGING = _build_table()
_CHANGING_RE = re.compile(_class_from_cps(_CHANGING))


def _compose(table: dict[int, str]) -> dict[int, str]:
    comb = {cp: v.translate(_LEET) for cp, v in table.items()}
    for cp, v in _LEET.items():
        comb.setdefault(cp, v)
    return comb


_FOLD = _compose(_TABLE)
_LEN = {cp: len(v) for cp, v in _FOLD.items() if len(v) != 1}


def fold_text(s: str) -> str:
    """Fold a rule phrase (or any short text) exactly like the ``folded`` view."""
    return s.translate(_FOLD)


BLOCK = 2048  # offset map granularity: folded length is recorded per block of this size


@dataclass(frozen=True)
class View:
    """Folded view of one text plus a lazy map back to original offsets.

    When folding changed lengths, ``cum[b]`` is the folded length of the original text
    before block ``b`` (blocks of ``BLOCK`` chars). An offset is mapped by a bisect over
    the blocks and a walk of at most one block, so building the view costs no per-char
    Python work and each lookup costs O(BLOCK)."""

    folded: str
    text: str | None = None          # original text, only kept when lengths changed
    cum: tuple[int, ...] = ()
    lens: dict[int, int] | None = None  # folded length per changed code point (None: _LEN)

    def orig_start(self, n: int) -> int:
        """Original index of the character that produced folded character ``n``."""
        text = self.text
        if text is None:
            return n
        if n >= len(self.folded):
            return len(text)
        b = bisect_right(self.cum, n) - 1
        k = self.cum[b]
        o = b * BLOCK
        lens = _LEN if self.lens is None else self.lens
        for c in text[o:o + BLOCK]:
            k += lens.get(ord(c), 1)
            if k > n:
                return o
            o += 1
        return min(o, len(text))  # not reached for a consistent map

    def orig_end(self, n: int) -> int:
        """Map an exclusive end offset in the view to an exclusive end in the original."""
        if n <= 0:
            return 0
        return self.orig_start(n - 1) + 1

    def orig_span(self, ns: int, ne: int) -> tuple[int, int]:
        os_ = self.orig_start(ns)
        if ne <= ns:
            return os_, os_
        return os_, max(self.orig_end(ne), os_ + 1)


def _blank_escapes(folded: str) -> str:
    # "\n" printed by a disassembler between two words must not glue them together
    if "\\" not in folded:
        return folded
    return folded.replace("\\n", "  ").replace("\\t", "  ").replace("\\r", "  ")


MAX_FOLDED = 8 * 1024 * 1024  # folded characters kept per text (NFKC can expand up to 4x)


def normalize(text: str) -> View:
    """Build the folded view of ``text`` (at most MAX_FOLDED characters)."""
    if text.isascii():
        return View(_blank_escapes(text.translate(_FOLD)))
    parts = [text[i:i + BLOCK].translate(_FOLD) for i in range(0, len(text), BLOCK)]
    folded = _blank_escapes("".join(parts))
    if len(folded) == len(text) and _CHANGING_RE.search(text) is None:
        return View(folded)
    if len(folded) > MAX_FOLDED:
        folded = folded[:MAX_FOLDED]
    cum = [0]
    total = 0
    for part in parts:
        total += len(part)
        cum.append(total)
    return View(folded, text, tuple(cum))


# ---------------------------------------------------------------- light view

def _build_light() -> dict[int, str | None]:
    """Fold table of the ``light`` view used by the structural (regex) rules: invisible
    characters and stray combining marks deleted, non-ASCII spaces to a space, and every
    other character whose NFKC form or look-alike skeleton is one ASCII character mapped
    to it (fullwidth and mathematical forms, Cyrillic/Greek look-alikes, typographic
    quotes and dashes). No leetspeak, no lower-casing, no ``_`` or escape changes: the
    rule patterns stay valid, and every kept character maps 1:1."""
    table: dict[int, str | None] = {}
    for lo, hi in _INVISIBLE_RANGES + _COMBINING_RANGES:
        for cp in range(lo, hi + 1):
            table[cp] = None
    for lo, hi in _TABLE_RANGES:
        for cp in range(max(lo, 0x80), hi + 1):
            if cp in table or 0xD800 <= cp <= 0xDFFF:
                continue
            ch = chr(cp)
            if ch.isspace():
                if ch not in "\x85\u2028\u2029":   # line breaks keep their meaning
                    table[cp] = " "
                continue
            s = unicodedata.normalize("NFKC", ch)
            if not (len(s) == 1 and s.isascii()):
                s = _SKELETON.get(s.lower(), "") if len(s) == 1 else ""
            if len(s) == 1 and s.isascii() and s.isprintable():
                table[cp] = s
    return table


_LIGHT = _build_light()
_LIGHT_LEN = {cp: 0 for cp, v in _LIGHT.items() if v is None}


def normalize_light(text: str) -> View:
    """The light view of ``text`` (see ``_build_light``) with the same offset map as
    ``normalize``; only deletions change lengths, so the view is never longer."""
    if text.isascii():
        return View(text)
    parts = [text[i:i + BLOCK].translate(_LIGHT) for i in range(0, len(text), BLOCK)]
    light = "".join(parts)
    if len(light) == len(text):
        return View(light)
    cum = [0]
    total = 0
    for part in parts:
        total += len(part)
        cum.append(total)
    return View(light, text, tuple(cum), _LIGHT_LEN)
