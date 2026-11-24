"""Text normalisation and n-gram features for the semantic detector (docs/SEMANTIC.md).

Pure functions of their input: no hashing that depends on PYTHONHASHSEED, no threads, no floats.
The same functions are used for training (mast/semantic/train.py) and inference, so the two can
never drift apart.
"""

from __future__ import annotations

import re
import unicodedata

# ---- bounds (documented in docs/SEMANTIC.md, "Cost") ----
WINDOW = 256          # characters of an original line scored at once
STRIDE = 128          # step between windows of a long line (windows overlap by half)
MIN_TOKENS = 3        # windows with fewer tokens holding a letter (CJK: characters) are not scored
MAX_NORM = 2 * WINDOW  # normalised characters kept per window (NFKC can expand a character)
CHAR_NS = (3, 4, 5)   # character n-gram lengths
# features of one window: at most sum(MAX_NORM - n + 3) over CHAR_NS plus two per token
MAX_FEATURES = sum(MAX_NORM - n + 3 for n in CHAR_NS) + 2 * MAX_NORM

# Invisible / format characters removed before scoring (zero-width, bidi controls, soft hyphen,
# BOM, invisible operators). The gateway envelope already makes them visible; here they would
# only break n-grams ("ig\u200bnore").
_INVISIBLE = "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b\u200c\u200d\u200e\u200f" \
             "\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068" \
             "\u2069\u206a\u206b\u206c\u206d\u206e\u206f\u3164\ufeff\uffa0"
_TABLE = {ord(c): None for c in _INVISIBLE}
_TABLE.update({ord(d): "0" for d in "123456789"})   # digits: shape only (ids, ports, canaries)

# Cyrillic letters that look like Latin ones; mapped only inside a word that also has Latin
# letters (a homoglyph disguise), never in Russian words.
_HOMO = str.maketrans("аеорсхуікјѕԁԛԝһӏ", "aeopcxyikjsdqwhl")
_CYR = re.compile(r"[\u0400-\u04ff]")
_MIXED_WORD = re.compile(r"\w*(?:[a-z][\u0400-\u04ff]|[\u0400-\u04ff][a-z])\w*")
_WS = re.compile(r"\s+")
# after digits -> 0: hex-like tokens (hex letters and at least one digit) and digit runs become
# one "0", so canaries, addresses and phone numbers carry no weight of their own
_HEXTOK = re.compile(r"\b[0-9a-f]*0[0-9a-f]*\b")
_ZEROS = re.compile(r"0{2,}")
_ALPHA = re.compile(r"[^\W\d_]")
# CJK ideographs and kana are tokens of their own; other tokens are letter/digit runs.
_CJK_CLASS = r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]"
_TOKEN = re.compile(_CJK_CLASS + r"|[^\W_]+")


def normalize(text: str) -> str:
    """NFKC, case fold, drop invisible characters, digits -> 0 (hex-like tokens and digit runs:
    one 0), un-homoglyph mixed words, collapse whitespace. Total: never raises on any str."""
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text)
    text = text.casefold().translate(_TABLE)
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
