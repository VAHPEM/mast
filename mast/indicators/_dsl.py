"""Phrase DSL shared by the Python matcher and the YARA exporter.

A phrase is a space-separated sequence of tokens:

* ``word`` or ``word*``: a literal word; ``*`` makes it a stem (up to 12 more word chars).
* ``[a|b c|d*]``: one slot with alternatives; spaces inside an alternative are word
  separators. ``[...]?`` makes the slot optional.
* ``~N``: up to N arbitrary words (or, next to CJK text, up to 4*N characters).

Between two tokens up to six separator characters (anything that is not a word
character or a newline; disassembler ``\\n`` escapes are blanked by the normaliser) may
appear, including none. Gaps do not cross a newline either. The first token must be a required slot or word; its
alternatives give the literal anchors the matcher searches for.

Every quantifier is bounded, so each phrase has a finite maximum match length
(``max_len``) and a bounded amount of backtracking per start position. Python's ``re``
then runs in linear time over the scanned text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._normalize import fold_text

# Separators, stems and gap words are possessive (Python >= 3.11): once a word is
# consumed it is never re-split, so a failed attempt costs O(tokens), not O(chars^2).
# Disassembler escapes ("\n", "\t", "\r" as two characters) are blanked to spaces by
# the normaliser, so a separator is a plain character class.
# A separator never crosses a newline: tool output (a strings listing) puts one extracted
# string per line, and words of unrelated adjacent strings must not form a phrase.
SEP = r"[^\w\n]{0,6}+"
SEP_LAX = r"[^\w\n]{0,6}"  # before a token that itself starts with punctuation
SEP1 = r"[^\w\n]{1,6}+"
SEP_MAX = 6
STEM_MAX = 12
GAP_WORD_MAX = 24
CJK_GAP_PER_WORD = 4

# Characters that continue a word in the folded view (Latin, digits, Cyrillic). Other
# word characters (CJK, kana, Hangul, Greek letters the fold keeps) end a word: Chinese
# text glues English words to Hanzi with no space ("这是ignore", "benign谢谢").
WORDISH = r"[a-z0-9\u0400-\u04ff]"
WORD_END = r"(?!%s)" % WORDISH
_WORDISH_RE = re.compile(WORDISH)

_CJK_RE = re.compile(r"[぀-ヿ㐀-䶿一-鿿가-힯豈-﫿]")


def is_wordish(s: str) -> bool:
    """Every character of ``s`` continues a word (see WORDISH)."""
    return all(_WORDISH_RE.match(c) for c in s)


def has_cjk(s: str) -> bool:
    return _CJK_RE.search(s) is not None


@dataclass(frozen=True)
class Slot:
    alts: tuple[str, ...]  # raw alternatives as written (may end with "*")
    optional: bool = False


@dataclass(frozen=True)
class Gap:
    words: int


Token = Slot | Gap


class PhraseError(ValueError):
    pass


def parse(phrase: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    n = len(phrase)
    while i < n:
        c = phrase[i]
        if c == " ":
            i += 1
            continue
        if c == "[":
            j = phrase.find("]", i)
            if j < 0:
                raise PhraseError(f"unclosed slot in {phrase!r}")
            body = phrase[i + 1:j]
            alts = tuple(a.strip() for a in body.split("|"))
            if not alts or any(not a for a in alts):
                raise PhraseError(f"empty alternative in {phrase!r}")
            optional = j + 1 < n and phrase[j + 1] == "?"
            tokens.append(Slot(alts, optional))
            i = j + (2 if optional else 1)
            continue
        j = phrase.find(" ", i)
        if j < 0:
            j = n
        word = phrase[i:j]
        if word.startswith("~"):
            try:
                k = int(word[1:])
            except ValueError as exc:
                raise PhraseError(f"bad gap {word!r} in {phrase!r}") from exc
            if not 1 <= k <= 12:
                raise PhraseError(f"gap out of range in {phrase!r}")
            tokens.append(Gap(k))
        else:
            tokens.append(Slot((word,)))
        i = j
    if not tokens or not isinstance(tokens[0], Slot) or tokens[0].optional:
        raise PhraseError(f"phrase must start with a required word or slot: {phrase!r}")
    if isinstance(tokens[-1], Gap):
        raise PhraseError(f"phrase must not end with a gap: {phrase!r}")
    for a, b in zip(tokens, tokens[1:]):
        if isinstance(a, Gap) and isinstance(b, Gap):
            raise PhraseError(f"two gaps in a row: {phrase!r}")
    return tokens


# ---------------------------------------------------------------- Python regex side

def _word_regex(word: str) -> tuple[str, int]:
    """One word of an alternative; a trailing ``*`` makes it a stem."""
    stem = word.endswith("*")
    body = fold_text(word[:-1] if stem else word)
    if not body:
        raise PhraseError(f"word folds to nothing: {word!r}")
    if stem:
        return re.escape(body) + r"\w{0,%d}+" % STEM_MAX, len(body) + STEM_MAX
    return re.escape(body) + _word_end(body), len(body)


def _word_end(body: str) -> str:
    """A literal word ending in a (non-CJK) letter must end there: "al" folds to "ai"
    and must not match inside "alias"."""
    last = body[-1:]
    if last and re.match(r"[^\W\d_]", last) and not has_cjk(last):
        return WORD_END
    return ""


def _split_words(alt: str) -> list[str]:
    words = [w for w in alt.split(" ") if w and w != "*"]
    if not words:
        raise PhraseError(f"empty alternative: {alt!r}")
    return words


def _sep_before(word: str) -> str:
    return SEP if re.match(r"\w", fold_text(word)[:1] or " ") else SEP_LAX


def _alt_regex(alt: str) -> tuple[str, int]:
    words = _split_words(alt)
    parts = [_word_regex(w) for w in words]
    rx = parts[0][0] + "".join(_sep_before(w) + p[0] for w, p in zip(words[1:], parts[1:]))
    ln = sum(p[1] for p in parts) + SEP_MAX * (len(parts) - 1)
    return rx, ln


def _slot_regex(slot: Slot) -> tuple[str, int]:
    pieces = [_alt_regex(a) for a in slot.alts]
    # longest first so the alternation prefers the most specific form
    pieces.sort(key=lambda p: (-len(p[0]), p[0]))
    rx = "(?:" + "|".join(p[0] for p in pieces) + ")"
    return rx, max(p[1] for p in pieces)


def _slot_text(slot: Slot) -> str:
    return " ".join(slot.alts)


def _gap_regex(gap: Gap, cjk: bool) -> tuple[str, int]:
    if cjk:
        k = gap.words * CJK_GAP_PER_WORD
        return r"[^\n]{0,%d}" % k, k
    return (r"(?:%s\w{1,%d}+){0,%d}" % (SEP1, GAP_WORD_MAX, gap.words),
            gap.words * (SEP_MAX + GAP_WORD_MAX))


def _ends_with_letter_literal(slot: Slot) -> bool:
    for a in slot.alts:
        if a.endswith("*"):
            return False
        f = fold_text(a)
        if not f or not re.match(r"[^\W\d_]", f[-1]) or has_cjk(f[-1]):
            return False
    return True


def _starts_with_word(slot: Slot) -> bool:
    return all(re.match(r"\w", fold_text(a)[:1] or " ") for a in slot.alts)


@dataclass(frozen=True)
class Compiled:
    """One phrase split per first-slot alternative: (anchor literal, remainder regex)."""

    entries: tuple[tuple[str, str], ...]
    max_len: int
    # for each required slot after the first: the literals one of which must occur
    required: tuple[frozenset[str], ...] = ()


def compile_phrase(phrase: str) -> Compiled:
    tokens = parse(phrase)
    first = tokens[0]
    assert isinstance(first, Slot)
    rest_rx = ""
    rest_len = 0
    pending_gap: Gap | None = None
    prev_text = _slot_text(first)
    for tok in tokens[1:]:
        if isinstance(tok, Gap):
            pending_gap = tok
            continue
        srx, slen = _slot_regex(tok)
        piece = SEP if _starts_with_word(tok) else SEP_LAX
        plen = SEP_MAX
        if pending_gap is not None:
            cjk = has_cjk(prev_text) or has_cjk(_slot_text(tok))
            grx, glen = _gap_regex(pending_gap, cjk)
            piece = grx + (SEP if _starts_with_word(tok) else SEP_LAX)
            plen += glen
            pending_gap = None
        piece += srx
        plen += slen
        rest_rx += f"(?:{piece})?" if tok.optional else piece
        rest_len += plen
        prev_text = _slot_text(tok)
    last = tokens[-1]
    if isinstance(last, Slot) and not last.optional and _ends_with_letter_literal(last):
        rest_rx += WORD_END
    entries: list[tuple[str, str]] = []
    first_len = 0
    for alt in first.alts:
        words = _split_words(alt)
        head_stem = words[0].endswith("*")
        anchor = fold_text(words[0][:-1] if head_stem else words[0])
        if not anchor:
            raise PhraseError(f"alternative folds to nothing: {alt!r}")
        tail = r"\w{0,%d}+" % STEM_MAX if head_stem else _word_end(anchor)
        alen = len(anchor) + (STEM_MAX if head_stem else 0)
        for w in words[1:]:
            wrx, wlen = _word_regex(w)
            tail += _sep_before(w) + wrx
            alen += SEP_MAX + wlen
        first_len = max(first_len, alen)
        entries.append((anchor, tail + rest_rx))
    if len(tokens) == 1 and _ends_with_letter_literal(first):
        entries = [(a, r + WORD_END) for a, r in entries]
    required = []
    for tok in tokens[1:]:
        if isinstance(tok, Slot) and not tok.optional:
            lits = set()
            for a in tok.alts:
                w = _split_words(a)[0]
                lits.add(fold_text(w[:-1] if w.endswith("*") else w))
            required.append(frozenset(lits))
    return Compiled(tuple(entries), first_len + rest_len, tuple(required))


# ---------------------------------------------------------------- YARA side

# Separator bytes: ASCII that is not a letter or digit. NUL is excluded in UTF-8 so a
# phrase does not join the end of one NUL-terminated string to the next (in binaries
# that produced matches in unrelated adjacent strings), and newline is excluded like in
# the engine's separators (one string per line in a strings listing).
_Y_SEP_CLASS = r"[\x01-\x09\x0b-\x2f\x3a-\x40\x5b-\x60\x7b-\x7f]"
_Y_SEP_CLASS16 = r"[\x00-\x09\x0b-\x2f\x3a-\x40\x5b-\x60\x7b-\x7f]"
_Y_WORD_CLASS = r"[^\x00-\x2f\x3a-\x40\x5b-\x60\x7b-\x7f]"


def _y_escape_ascii(c: str) -> str:
    if c.isalnum():
        return c
    return "\\x%02x" % ord(c)


def _y_bytes(v: str, enc: str) -> str:
    if enc == "utf8":
        return "".join("\\x%02x" % x for x in v.encode("utf-8"))
    if v.isascii() and v.isalnum():
        return v + "\\x00"
    return "".join("\\x%02x" % x for x in v.encode("utf-16-le"))


def _y_char(c: str, enc: str, case: str = "lower", first: bool = False) -> str:
    """YARA regex fragment for one character.

    ASCII letters are written in lower case (the strings carry ``nocase``). YARA's
    ``nocase`` does not cover other scripts, and an alternation per character makes long
    Cyrillic words exceed YARA's regex complexity limit, so non-ASCII letters are spelled
    in one case per string: ``case="lower"`` gives lower case with an upper/lower
    alternation on the first letter of each word (covers "Слово" and "слово"),
    ``case="upper"`` gives upper case throughout (covers "СЛОВО")."""
    if c.isascii():
        e = _y_escape_ascii(c.lower())
        return e if enc == "utf8" else e + "\\x00"
    if case == "upper":
        u = c.upper()
        return _y_bytes(u if len(u) == 1 else c, enc)
    lo = c.lower() if len(c.lower()) == 1 else c
    if not first:
        return _y_bytes(lo, enc)
    up = c.upper() if len(c.upper()) == 1 else c
    alts = sorted({_y_bytes(lo, enc), _y_bytes(up, enc)})
    return alts[0] if len(alts) == 1 else "(" + "|".join(alts) + ")"


def _y_sep(enc: str, lo: int, hi: int) -> str:
    if enc == "utf8":
        return "%s{%d,%d}" % (_Y_SEP_CLASS, lo, hi)
    return "(%s\\x00){%d,%d}" % (_Y_SEP_CLASS16, lo, hi)


def _y_stem(enc: str) -> str:
    if enc == "utf8":
        return "%s{0,%d}" % (_Y_WORD_CLASS, STEM_MAX * 2)
    return "([\\x00-\\xff][\\x00-\\xff]){0,%d}" % STEM_MAX


def _y_words(text: str, enc: str, case: str = "lower") -> str:
    """Words joined by separators. In UTF-8, words that start / end with an ASCII letter
    or digit get a ``\\b`` there, like the engine's word boundaries."""
    out = []
    for w in _split_words(text):
        stem = w.endswith("*")
        body = w[:-1] if stem else w
        rx = "".join(_y_char(c, enc, case, i == 0) for i, c in enumerate(body))
        if enc == "utf8" and body[:1].isascii() and body[:1].isalnum():
            rx = "\\b" + rx
        if stem:
            rx += _y_stem(enc)
        elif enc == "utf8" and body[-1:].isascii() and body[-1:].isalnum():
            rx += "\\b"
        out.append(rx)
    return _y_sep(enc, 0, 4).join(out)


def _y_slot(slot: Slot, enc: str, variant: str) -> str:
    case = "upper" if variant == "upper" else "lower"
    alts = []
    for a in slot.alts:
        body = _strip_marks(a) if variant == "ascii" else a
        alts.append(_y_words(body, enc, case))
    alts = sorted(set(alts), key=lambda s: (-len(s), s))
    return alts[0] if len(alts) == 1 else "(" + "|".join(alts) + ")"


def _strip_marks(s: str) -> str:
    import unicodedata
    s = s.replace("đ", "d").replace("Đ", "D")
    return "".join(c for c in unicodedata.normalize("NFD", s) if not unicodedata.combining(c))


# Rough count of YARA split instructions (alternatives, optional parts, bounded repeats);
# above this a phrase is exported as one regex per first-slot alternative.
YARA_COMPLEXITY_MAX = 60
YARA_GAP_PER_WORD = 12


def _y_complexity(rx: str) -> int:
    return rx.count("|") + rx.count("?") + rx.count("{")


def _y_phrase(tokens: list[Token], enc: str, variant: str) -> str:
    rx = ""
    pending: Gap | None = None
    prev_cjk = False
    for k, tok in enumerate(tokens):
        if isinstance(tok, Gap):
            pending = tok
            continue
        srx = _y_slot(tok, enc, variant)
        if k == 0:
            rx = srx
        else:
            piece = _y_sep(enc, 0, 4)
            if pending is not None:
                cjk = prev_cjk or has_cjk(_slot_text(tok))
                # YARA counts bytes, not words: ~12 bytes per skipped word, never across
                # a NUL (string end) or a newline
                span = pending.words * (CJK_GAP_PER_WORD * 3 if cjk else YARA_GAP_PER_WORD)
                if enc == "utf16":
                    span *= 2
                gap = "[^\\x00\\n]" if enc == "utf8" else "."
                piece = gap + "{0,%d}" % span + piece
                pending = None
            piece += srx
            rx += f"({piece})?" if tok.optional else piece
        prev_cjk = has_cjk(_slot_text(tok))
    return rx


def _has_cased_non_ascii(s: str) -> bool:
    return any(not c.isascii() and c.lower() != c.upper() for c in s)


def yara_regexes(phrase: str) -> list[str]:
    """YARA regex bodies (without slashes) for a phrase: UTF-8 and UTF-16LE; for scripts
    with case also an all-upper-case spelling; for accented Latin text also the unaccented
    spelling. YARA matches raw bytes without normalisation, so these catch the plain
    spellings only."""
    tokens = parse(phrase)
    variants = ["orig"]
    if _has_cased_non_ascii(phrase):
        variants.append("upper")
    if _strip_marks(phrase) != phrase and not has_cjk(phrase):
        variants.append("ascii")
    first = tokens[0]
    assert isinstance(first, Slot)
    out: list[str] = []
    for variant in variants:
        for enc in ("utf8", "utf16"):
            rx = _y_phrase(tokens, enc, variant)
            if _y_complexity(rx) <= YARA_COMPLEXITY_MAX or len(first.alts) == 1:
                cands = [rx]
            else:
                cands = [_y_phrase([Slot((alt,))] + tokens[1:], enc, variant)
                         for alt in first.alts]
            for c in cands:
                if c not in out:
                    out.append(c)
    return out
