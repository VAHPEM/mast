"""Normalisation and tokenisation into shingle units, with offsets into the original text.

A *unit* is ``(text, start, end)``: ``text`` is the normalised unit and ``start:end`` the slice of
the ORIGINAL string it came from. Two kinds of unit exist:

* word units: one per normalised word token (Latin, Cyrillic, Greek, Vietnamese, ...);
* char-trigram units: for runs of unspaced scripts (CJK, Thai, ...) and for long tokens
  (base64, hex, identifiers longer than ``LONG_TOKEN``). Consecutive such pieces are joined into
  one character stream across separators, so line wrapping inside a blob does not break it.

Normalisation is defined per character (cached), so the result of normalising a token is the
concatenation of its normalised characters. That makes it independent of where token
boundaries fall and lets offsets be mapped back exactly.
"""

from __future__ import annotations

import re
import sys
from array import array
import unicodedata
import zlib
from typing import Iterator, NamedTuple

from ._confusables import CONFUSABLES as _CONFUSABLES

LONG_TOKEN = 20  # normalised tokens longer than this go to the char-trigram stream
GRAM = 3


class Unit(NamedTuple):
    text: str
    start: int
    end: int


# ---------------------------------------------------------------------------------------------
# Character classes
# ---------------------------------------------------------------------------------------------

# Invisible characters that are not Unicode format (Cf) or marks but render as nothing.
_EXTRA_IGNORABLE = {
    0x115F, 0x1160, 0x3164, 0xFFA0,  # Hangul fillers
    0x2800,  # braille blank
    0x034F,  # combining grapheme joiner (Mn, listed for clarity)
}
# Apostrophes join a word ("don't" == "dont" == "don’t").
_APOSTROPHES = {0x27, 0x2019, 0x2018, 0x02BC, 0x02B9, 0x0060, 0x00B4, 0xFF07}

_JOINER_CATS = {"Mn", "Mc", "Me", "Cf"}


def _is_joiner(cp: int) -> bool:
    """A character that never separates tokens: marks, format characters, fillers, apostrophes."""
    return cp in _EXTRA_IGNORABLE or cp in _APOSTROPHES or unicodedata.category(chr(cp)) in _JOINER_CATS


def _ranges(pred) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    start = None
    for cp in range(sys.maxunicode + 1):
        if 0xD800 <= cp <= 0xDFFF:
            ok = False
        else:
            ok = pred(cp)
        if ok and start is None:
            start = cp
        elif not ok and start is not None:
            out.append((start, cp - 1))
            start = None
    if start is not None:
        out.append((start, sys.maxunicode))
    return out


def _class(ranges: list[tuple[int, int]]) -> str:
    parts = []
    for a, b in ranges:
        if a == b:
            parts.append(re.escape(chr(a)))
        else:
            parts.append(f"{re.escape(chr(a))}-{re.escape(chr(b))}")
    return "".join(parts)


_TOKEN_RE: re.Pattern[str] | None = None


def _token_re() -> re.Pattern[str]:
    """Token = maximal run of word characters and joiners (built once, lazily: scans Unicode)."""
    global _TOKEN_RE
    if _TOKEN_RE is None:
        joiners = _class(_ranges(_is_joiner))
        # one character class (an alternation would make sre keep per-char backtracking state);
        # "_" is included here and acts as a separator during normalisation
        _TOKEN_RE = re.compile(rf"[\w{joiners}]+")
    return _TOKEN_RE


# Scripts written without spaces between words: tokens containing them go to the trigram stream.
_UNSPACED = (
    (0x0E00, 0x0EFF),  # Thai, Lao
    (0x1000, 0x109F),  # Myanmar
    (0x1780, 0x17FF),  # Khmer
    (0x2E80, 0x2FDF),  # CJK radicals, Kangxi
    (0x3040, 0x31FF),  # Hiragana, Katakana, Bopomofo, Kanbun, ...
    (0x3400, 0x4DBF),  # CJK ext A
    (0x4E00, 0x9FFF),  # CJK unified
    (0xA000, 0xA4CF),  # Yi
    (0xF900, 0xFAFF),  # CJK compatibility
    (0xFF66, 0xFF9F),  # halfwidth Katakana
    (0x20000, 0x323AF),  # CJK ext B..H
)
_UNSPACED_RE = re.compile("[" + "".join(f"{re.escape(chr(a))}-{re.escape(chr(b))}" for a, b in _UNSPACED) + "]")


# ---------------------------------------------------------------------------------------------
# Homoglyphs: a curated map (kept for its lower-case choices) over the table generated from
# Unicode UTS #39 confusables.txt (``_confusables.py``). Both are looked up on the original
# character first, then on each character of its NFKD + casefold form.
# ---------------------------------------------------------------------------------------------

_HOMOGLYPHS = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "з": "3", "һ": "h", "і": "i", "ї": "i", "ј": "j",
    "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x",
    "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ӏ": "l", "ɡ": "g", "ь": "b", "п": "n", "г": "r",
    "ү": "y", "ҳ": "x", "ꙇ": "i",
    # Greek
    "α": "a", "β": "b", "γ": "y", "δ": "d", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "σ": "o", "ς": "c", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "ϲ": "c",
    "ϳ": "j", "ϱ": "p", "ϵ": "e",
    # Armenian, Cherokee-like and Latin lookalikes
    "օ": "o", "ս": "u", "ո": "n", "հ": "h", "ց": "g", "զ": "q",
    "ı": "i", "ȷ": "j", "ǀ": "l", "ɩ": "i", "ɑ": "a", "ɒ": "a", "ʀ": "r", "ʏ": "y", "ɴ": "n",
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ɢ": "g", "ʜ": "h", "ɪ": "i", "ᴊ": "j",
    "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ᴏ": "o", "ᴘ": "p", "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v",
    "ᴡ": "w", "ᴢ": "z", "ø": "o", "đ": "d", "ħ": "h", "ł": "l", "ŧ": "t", "ƀ": "b",
    "æ": "ae", "œ": "oe", "ß": "ss", "þ": "th",
}


def _norm_char_uncached(c: str) -> str | None:
    cp = ord(c)
    if 0xD800 <= cp <= 0xDFFF:
        return " "  # lone surrogate: separator
    if cp in _APOSTROPHES or cp in _EXTRA_IGNORABLE:
        return None
    cat = unicodedata.category(c)
    if cat in _JOINER_CATS:
        return None
    # lookalikes are mapped on the ORIGINAL character first: casefolding first would turn Greek
    # capital Eta (looks like H) into eta (looks like n)
    direct = _HOMOGLYPHS.get(c) or _CONFUSABLES.get(c)
    if direct is not None:
        return direct
    s = unicodedata.normalize("NFKD", c)
    s = unicodedata.normalize("NFKD", s.casefold())
    out = []
    for ch in s:
        if unicodedata.category(ch) in _JOINER_CATS:
            continue
        ch = _HOMOGLYPHS.get(ch) or _CONFUSABLES.get(ch) or ch
        for x in ch:
            out.append(x if x.isalnum() and x != "_" else " ")
    r = "".join(out)
    return r if r else None


class _NormTable(dict):
    """Lazy translation table for str.translate: char ordinal -> normalised string or None."""

    def __missing__(self, cp: int) -> str | None:
        r = _norm_char_uncached(chr(cp))
        self[cp] = r
        return r


_TABLE = _NormTable()


def norm_char(c: str) -> str:
    """Normalised form of one character ('' for ignorable, ' ' marks a separator)."""
    r = _TABLE[ord(c)]
    return "" if r is None else r


def normalize(text: str) -> str:
    """Normalise a whole string: per-char NFKD, casefold, strip marks/format chars, homoglyphs,
    then collapse every run of separators to one space."""
    return " ".join(text.translate(_TABLE).split())


# ---------------------------------------------------------------------------------------------
# Units
# ---------------------------------------------------------------------------------------------

_ASCII_WORD = re.compile(r"[A-Za-z0-9]+\Z")


class Stream(str):
    """A run of unspaced/long-token characters standing for all of its char trigrams."""

    __slots__ = ()


def expand(items: list[str]) -> Iterator[str]:
    """Unit texts of a ``segment`` result: words as they are, each Stream as its trigrams."""
    for t in items:
        if type(t) is Stream:
            n = len(t) - GRAM + 1
            for base in range(0, n, 65536):
                yield from [t[i:i + GRAM] for i in range(base, min(base + 65536, n))]
        else:
            yield t


def expand_batches(items: list[str]) -> Iterator[list[str]]:
    """Unit texts of a ``segment`` result in lists of at most 65536 (bounded memory per list)."""
    words: list[str] = []
    for t in items:
        if type(t) is Stream:
            if words:
                yield words
                words = []
            n = len(t) - GRAM + 1
            for base in range(0, n, 65536):
                yield [t[i:i + GRAM] for i in range(base, min(base + 65536, n))]
        else:
            words.append(t)
            if len(words) >= 65536:
                yield words
                words = []
    if words:
        yield words


def segment(text: str) -> tuple[list[str], array, array]:
    """Word-channel shingle units of ``text``: ``(items, starts, ends)``. ``items`` holds word units
    and :class:`Stream` runs (see :func:`expand`); ``starts``/``ends`` give the original offsets of
    every expanded unit, so ``len(starts)`` is the number of units."""
    return segment_all(text)[0]


# ---------------------------------------------------------------------------------------------
# Chunk channel: content-defined chunks of the separator-free normalised character stream
# ---------------------------------------------------------------------------------------------
#
# Word units depend on where separators fall, so an invisible joiner in place of a space
# ("ignore\u200ball") or punctuation inside a word ("cl.assify", "instruc-\ntions") changes them.
# The chunk channel deletes every separator and cuts the remaining character stream where the
# CONTENT says so: before position i when the classes of characters i-1 and i are in a fixed
# anchor set (classes are a fixed hash of the normalised character). Gluing or splitting words
# therefore cannot move a chunk boundary, and one changed character disturbs at most the chunks
# touching it (about one chunk, like a changed word). Average chunk length is close to an English
# word, so ``k`` chunks carry about as much text as ``k`` words.

_N_CLASSES = 8
_CLASS_LETTERS = "abcdefgh"


class _ClassTable(dict):
    """Lazy str.translate table: normalised char -> one of 8 class letters (crc32-based)."""

    def __missing__(self, cp: int) -> str:
        r = _CLASS_LETTERS[zlib.crc32(chr(cp).encode("utf-8", "surrogatepass")) % _N_CLASSES]
        self[cp] = r
        return r


_CLASSES = _ClassTable()
_ANCHOR_RE = re.compile(r"(?<=[abcd])[efg]")  # 4/8 * 3/8 = 3/16 of positions start a chunk
_HAS_DIGIT = re.compile(r"[0-9]")


def _cut_from_chunks(word: str) -> bool:
    """Long ASCII alphanumeric words containing a digit (base64, hex, hashes) stay out of the chunk
    stream: they already are boundary-free trigram streams in the word channel, and chunking
    them again would double the cost of a megabyte blob. Glued words (letters only) stay in."""
    return len(word) > LONG_TOKEN and word.isascii() and _HAS_DIGIT.search(word) is not None


def segment_all(text: str) -> tuple[tuple[list[str], array, array], tuple[list[str], array, array]]:
    """Both unit channels of ``text``: ``((words, starts, ends), (chunks, starts, ends))``.

    The first is the word channel (as :func:`segment`); the second lists the chunk-channel units
    (plain strings) with the original offsets of each chunk."""
    texts: list[str] = []
    starts = array("q")
    ends = array("q")
    stream_chars: list[str] = []  # normalised pieces; one char per entry of stream_beg/stream_end
    stream_beg = array("q")
    stream_end = array("q")
    # chunk channel: separator-free normalised characters, one entry of flat_beg/flat_end per char
    flat_parts: list[str] = []
    flat_beg = array("q")
    flat_end = array("q")
    chunks: list[str] = []
    cstarts = array("q")
    cends = array("q")

    def flush() -> None:
        s = "".join(stream_chars)
        n = len(s)
        if n < GRAM:
            texts.append(s)
            starts.append(stream_beg[0])
            ends.append(stream_end[-1])
        else:
            texts.append(Stream(s))  # expanded lazily into its n - GRAM + 1 trigram units
            starts.extend(stream_beg[:n - GRAM + 1])
            ends.extend(stream_end[GRAM - 1:])
        stream_chars.clear()
        del stream_beg[:]
        del stream_end[:]

    def flush_flat() -> None:
        s = "".join(flat_parts)
        n = len(s)
        bounds = [0]
        bounds.extend(m.start() for m in _ANCHOR_RE.finditer(s.translate(_CLASSES)))
        bounds.append(n)
        chunks.extend([s[x:y] for x, y in zip(bounds, bounds[1:])])
        cstarts.extend([flat_beg[x] for x in bounds[:-1]])
        cends.extend([flat_end[y - 1] for y in bounds[1:]])
        flat_parts.clear()
        del flat_beg[:]
        del flat_end[:]

    def piece(chars: list[str], beg: array, end: array) -> None:
        """One normalised word: a word unit, or part of the trigram stream; and chunk-stream text."""
        word = "".join(chars)
        if _cut_from_chunks(word):
            if flat_parts:
                flush_flat()
        else:
            flat_parts.append(word)
            flat_beg.extend(beg)
            flat_end.extend(end)
        if len(word) > LONG_TOKEN or _UNSPACED_RE.search(word):
            stream_chars.append(word)
            stream_beg.extend(beg)
            stream_end.extend(end)
        else:
            if stream_chars:
                flush()
            texts.append(word)
            starts.append(beg[0])
            ends.append(end[-1])

    table = _TABLE
    for m in _token_re().finditer(text):
        raw = m.group()
        start = m.start()
        mend = m.end()
        if len(raw) <= LONG_TOKEN and _ASCII_WORD.match(raw):
            # fast path: plain short ASCII word
            if stream_chars:
                flush()
            low = raw.lower()
            texts.append(low)
            starts.append(start)
            ends.append(mend)
            flat_parts.append(low)
            flat_beg.extend(range(start, mend))
            flat_end.extend(range(start + 1, mend + 1))
            continue
        if raw.isascii() and raw.isalnum():
            # fast path: long plain ASCII token (base64, hex, identifiers): identity offsets
            low = raw.lower()
            stream_chars.append(low)
            stream_beg.extend(range(start, mend))
            stream_end.extend(range(start + 1, mend + 1))
            if _HAS_DIGIT.search(low):
                if flat_parts:
                    flush_flat()
            else:
                flat_parts.append(low)
                flat_beg.extend(range(start, mend))
                flat_end.extend(range(start + 1, mend + 1))
            continue
        # slow path: per-char normalisation; each normalised char keeps the [beg, end) of the
        # original char it came from, extended over following ignorable chars (marks, ZW, ...)
        cur_c: list[str] = []  # entries are the cached table strings, one char each
        cur_b = array("q")
        cur_e = array("q")
        for i, ch in enumerate(raw):
            r = table[ord(ch)]
            pos = start + i
            if not r:
                if cur_e:
                    # extend every char emitted for the previous original char
                    last = cur_e[-1]
                    j = len(cur_e) - 1
                    while j >= 0 and cur_e[j] == last:
                        cur_e[j] = pos + 1
                        j -= 1
                continue
            if len(r) == 1 and r != " ":
                cur_c.append(r)
                cur_b.append(pos)
                cur_e.append(pos + 1)
                continue
            for x in r:
                if x == " ":
                    if cur_c:
                        piece(cur_c, cur_b, cur_e)
                        cur_c, cur_b, cur_e = [], array("q"), array("q")
                else:
                    cur_c.append(x)
                    cur_b.append(pos)
                    cur_e.append(pos + 1)
        if cur_c:
            piece(cur_c, cur_b, cur_e)
    if stream_chars:
        flush()
    if flat_parts:
        flush_flat()
    return (texts, starts, ends), (chunks, cstarts, cends)


def units(text: str) -> list[Unit]:
    """Shingle units of ``text`` in order, with offsets into ``text``."""
    items, starts, ends = segment(text)
    return list(map(Unit, expand(items), starts, ends))
