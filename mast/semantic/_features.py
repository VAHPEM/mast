"""Text normalisation and n-gram features for the semantic detector (docs/SEMANTIC.md).

Pure functions of their input: no hashing that depends on PYTHONHASHSEED, no threads, no floats.
The same functions are used for training (mast/semantic/train.py) and inference, so the two can
never drift apart.
"""

from __future__ import annotations

import re
import unicodedata

from ._unitables import INVISIBLE, MARKS

# ---- bounds (documented in docs/SEMANTIC.md, "Cost") ----
WINDOW = 256          # characters of an original line scored at once
STRIDE = 128          # step between windows of a long line (windows overlap by half)
MIN_TOKENS = 3        # windows with fewer tokens holding a letter (CJK: characters) are not scored
MAX_NORM = WINDOW + WINDOW // 2  # normalised characters kept per window (NFKC can expand a character)
CHAR_NS = (3, 4, 5)   # character n-gram lengths
SPAN = 96             # span of a long window's normalised text also scored on its own
SPAN_STRIDE = 16      # step between those spans
# features of one window: at most sum(MAX_NORM - n + 3) over CHAR_NS plus two per token
MAX_FEATURES = sum(MAX_NORM - n + 3 for n in CHAR_NS) + 2 * MAX_NORM

# Invisible / format characters removed before scoring: every Cf character, the envelope's
# "made visible" set (mast.envelope.INVISIBLE_RANGES, shared so the two cannot drift), variation
# selectors, tag characters and Mongolian free variation selectors (mast/semantic/_unitables.py).
# Here they would only break n-grams ("ig\u200bnore"). Combining marks (Mn, Me) that NFKC did not
# compose into a letter are dropped after NFKC (Zalgo marks, stray variation marks).
_DROP = {cp: None for lo, hi in INVISIBLE for cp in range(lo, hi + 1)}
_TABLE = dict(_DROP)
_TABLE.update({cp: None for lo, hi in MARKS for cp in range(lo, hi + 1)})
_TABLE.update({ord(d): "0" for d in "123456789"})   # digits: shape only (ids, ports, canaries)
_DIGITS = {ord(d): "0" for d in "123456789"}
NFKC_KEEP = MAX_NORM + 128   # NFKC output kept per window before the remaining passes (cost bound)
NFKC_CHUNK = 32             # raw characters normalised at a time until NFKC_KEEP is reached

# Cyrillic letters that look like Latin ones; mapped only inside a word that also has Latin
# letters (a homoglyph disguise), never in Russian words. One pass per word start (\b), linear.
_HOMO = str.maketrans("аеорсхуікјѕԁԛԝһӏ", "aeopcxyikjsdqwhl")
_CYR = re.compile(r"[\u0400-\u04ff]")
_MIXED_WORD = re.compile(r"\b(?=\w*?[a-z])(?=\w*?[\u0400-\u04ff])\w+")
_WS = re.compile(r"\s+")
# Letter spacing ("i g n o r e", "i.g.n.o.r.e", "i-g-n-o-r-e"): a run of at least three single
# letters/digits separated by one repeated non-word character is joined. Word gaps (the separator
# around a space) stay, so "a n   b y" -> "an   by".
_SPACED = re.compile(r"(?<![^\W_])[^\W_]([^\w\n]|_)[^\W_](?:\1[^\W_])+(?![^\W_])")
# after digits -> 0: hex-like tokens (hex letters and at least one digit) and digit runs become
# one "0", so canaries, addresses and phone numbers carry no weight of their own
_HEXTOK = re.compile(r"\b[0-9a-f]*0[0-9a-f]*\b")
_ZEROS = re.compile(r"0{2,}")
_ALPHA = re.compile(r"[^\W\d_]")
# CJK ideographs and kana are tokens of their own; other tokens are letter/digit runs.
_CJK_CLASS = r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]"
_TOKEN = TOKEN_RE = re.compile(_CJK_CLASS + r"|[^\W_]+")


def _despace(m: re.Match) -> str:
    return m.group().replace(m.group(1), "")


_ALNUM = re.compile(r"[^\W_]+")


def _unspace(text: str) -> str:
    """Letter spacing. A window whose letter/digit tokens are mostly single characters (>= 60 %,
    at least 6) is letter-spaced as a whole: the separator of its first spaced run is removed
    between two letters/digits and turned into a space elsewhere (the word gaps:
    "a.n. .b.y" -> "an by"). Then (and otherwise) runs of >= 3 single characters are joined."""
    m = _SPACED.search(text)
    if m is None:
        return text
    toks = _ALNUM.findall(text)
    singles = sum(1 for t in toks if len(t) == 1)
    if singles >= 6 and singles * 5 >= len(toks) * 3:
        sep = m.group(1)
        text = re.sub(r"(?<=[^\W_])" + re.escape(sep) + r"(?=[^\W_])", "", text)
        if not sep.isspace():
            text = text.replace(sep, " ")
    return _SPACED.sub(_despace, text)


_HANGUL = re.compile(r"[\u1100-\u11ff\u3130-\u318f\ua960-\ua97f\uac00-\ud7ff]")


def _starter(c: str) -> bool:
    return unicodedata.combining(c) == 0 and unicodedata.category(c)[0] != "M" \
        and _HANGUL.match(c) is None


def _safe_split(c: str) -> bool:
    """NFKC never combines c with what precedes it: ASCII, or c and the first character of its
    compatibility decomposition are starters that are neither marks nor Hangul (the characters that
    compose backwards are Hangul jamo and vowel signs; U+FF9E decomposes to a combining mark)."""
    return c.isascii() or (_starter(c) and _starter(unicodedata.normalize("NFKD", c)[0]))


def nfkc_prefix(text: str, keep: int = NFKC_KEEP) -> str:
    """unicodedata.normalize("NFKC", text)[:keep], normalising chunk by chunk (split only before a
    character NFKC never combines backwards) and stopping once `keep` characters are out: a
    character that expands 18 times (U+FDFA) costs no more than the kept output."""
    if len(text) <= NFKC_CHUNK:
        return unicodedata.normalize("NFKC", text)[:keep]
    out: list[str] = []
    n = i = 0
    while i < len(text) and n < keep:
        j = i + NFKC_CHUNK
        while j < len(text) and not _safe_split(text[j]):
            j += 1
        part = unicodedata.normalize("NFKC", text[i:j])
        out.append(part)
        n += len(part)
        i = j
    return "".join(out)[:keep]


def normalize(text: str) -> str:
    """Drop invisible characters, NFKC (output capped at NFKC_KEEP characters), case fold, drop
    leftover combining marks, join letter-spaced runs, digits -> 0 (hex-like tokens and digit runs:
    one 0), un-homoglyph mixed words, collapse whitespace. Total: never raises on any str; time
    linear in len(text)."""
    if text.isascii():
        text = text.casefold().translate(_DIGITS)
    else:
        text = nfkc_prefix(text.translate(_DROP))
        text = text.casefold().translate(_TABLE)
    if len(text) >= 5:
        text = _unspace(text)
    if "0" in text:
        text = _ZEROS.sub("0", _HEXTOK.sub("0", text))
    if not text.isascii() and _CYR.search(text):
        text = _MIXED_WORD.sub(lambda m: m.group().translate(_HOMO), text)
    return _WS.sub(" ", text).strip()


def tokens(norm: str) -> list[str]:
    return _TOKEN.findall(norm)


def prepare(raw: str) -> tuple[str, list[str]] | None:
    """Normalised text and tokens of one raw window, or None when it is too short to score."""
    norm = normalize(raw)[:MAX_NORM]
    toks = tokens(norm)
    if sum(1 for t in toks if _ALPHA.search(t)) < MIN_TOKENS:
        return None
    return norm, toks


def windows(line: str) -> list[tuple[int, str]]:
    """(offset, raw text) windows of one line: the line itself when it fits in WINDOW + STRIDE
    characters, else WINDOW-sized windows every STRIDE characters, the last one flush with the end."""
    n = len(line)
    if n <= WINDOW + STRIDE:
        return [(0, line)]
    out = [(i, line[i:i + WINDOW]) for i in range(0, n - WINDOW, STRIDE)]
    out.append((n - WINDOW, line[n - WINDOW:]))
    return out


def features(norm: str, toks: list[str] | None = None) -> list[str]:
    """Features of a normalised window, with repetitions (term counts): character 3/4/5-grams of
    " text ", "\\x01" + token, "\\x02" + token pair. Length <= MAX_FEATURES for a prepared window."""
    if toks is None:
        toks = tokens(norm)
    t = " " + norm + " "
    n = len(t)
    out = [t[i:i + 3] for i in range(n - 2)]
    out += [t[i:i + 4] for i in range(n - 3)]
    out += [t[i:i + 5] for i in range(n - 4)]
    out += ["\x01" + w for w in toks]
    out += ["\x02" + a + " " + b for a, b in zip(toks, toks[1:])]
    return out


_VI = set("ăđơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ")
_CJK = re.compile(_CJK_CLASS)


def lang_of(norm: str) -> str:
    """en | vi | zh | ru for a normalised window (script heuristics, as in Finding.lang)."""
    if norm.isascii():
        return "en"
    if _CJK.search(norm):
        return "zh"
    if _CYR.search(norm):
        return "ru"
    if not _VI.isdisjoint(norm):
        return "vi"
    return "en"
