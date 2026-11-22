"""Marking tainted spans in text, and the exact inverse.

Marked form of a span::

    ⟦untrusted-quote src=<first source>[+<n more>] token=<8 hex>⟧<escaped content>⟦/untrusted-quote token=<same>⟧

One random token per ``mark_text`` call. Escaping guarantees that the only ``⟦``/``⟧`` characters in
the output are those of real markers:

* inside a span: ``⟦ ⟧ 〚 〛``, control characters (except TAB and LF), format characters (zero-width,
  bidi, tag characters, soft hyphen, ...), line/paragraph separators, surrogates, private use,
  variation selectors and invisible fillers become a visible ``\\u{XXXX}``; the literal
  ``untrusted-quote`` (any case) is rendered with U+2010 instead of the hyphen; a backslash that
  starts ``\\u{`` is itself escaped, so decoding is unambiguous;
* outside spans (trusted text) only ``⟦``, ``⟧`` and a backslash that starts ``\\u{`` are escaped.
"""

from __future__ import annotations

import re
import secrets
import sys
import unicodedata
from typing import Iterable

from .store import Span

OPEN = "\u27e6"  # ⟦
CLOSE = "\u27e7"  # ⟧
_HY = "\u2010"

_ESCAPE_CATS = {"Cc", "Cf", "Zl", "Zp", "Cs", "Co"}
_ESCAPE_EXTRA = {
    0x27E6, 0x27E7, 0x301A, 0x301B,  # marker brackets and their lookalikes
    0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800,  # invisible joiner / fillers
    *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0),  # variation selectors
    *range(0x180B, 0x1810),  # Mongolian free variation selectors / vowel separator
}
_KEEP = {0x09, 0x0A}

_CONTENT_RE: re.Pattern[str] | None = None


def _content_re() -> re.Pattern[str]:
    global _CONTENT_RE
    if _CONTENT_RE is None:
        ranges: list[tuple[int, int]] = []
        start = None
        for cp in range(sys.maxunicode + 2):
            ok = cp <= sys.maxunicode and cp not in _KEEP and (
                cp in _ESCAPE_EXTRA or unicodedata.category(chr(cp)) in _ESCAPE_CATS)
            if ok and start is None:
                start = cp
            elif not ok and start is not None:
                ranges.append((start, cp - 1))
                start = None
        cls = "".join(
            f"\\U{a:08x}" if a == b else f"\\U{a:08x}-\\U{b:08x}" for a, b in ranges)
        _CONTENT_RE = re.compile(
            r"\\(?=u\{)|(?i:untrusted)[-\u2010](?i:quote)|[" + cls + "]")
    return _CONTENT_RE


_OUTSIDE_RE = re.compile(r"\\(?=u\{)|[\u27e6\u27e7]")
_DECODE_CONTENT_RE = re.compile(r"\\u\{([0-9A-F]{4,6})\}|(?i:untrusted)\u2010(?i:quote)")
_DECODE_OUTSIDE_RE = re.compile(r"\\u\{([0-9A-F]{4,6})\}")
_SRC_OK = re.compile(r"[A-Za-z0-9._:#/@=~\-]")
_MARK_RE = re.compile(
    "\u27e6untrusted-quote src=([^\\s\u27e6\u27e7]+) token=([0-9a-f]{8})\u27e7"
    "([^\u27e6\u27e7]*)"
    "\u27e6/untrusted-quote token=\\2\u27e7")


def _esc(c: str) -> str:
    return "\\u{%04X}" % ord(c)


def _content_sub(m: re.Match[str]) -> str:
    s = m.group()
    if len(s) == 1:
        return _esc(s)
    # untrusted-quote / untrusted‐quote, letters kept as written
    head, sep, tail = s[:9], s[9], s[10:]
    return head + (_HY if sep == "-" else _esc(_HY)) + tail


def escape_content(s: str) -> str:
    return _content_re().sub(_content_sub, s)


def escape_outside(s: str) -> str:
    return _OUTSIDE_RE.sub(lambda m: _esc(m.group()), s)


def _chr(m: re.Match[str]) -> str:
    cp = int(m.group(1), 16)
    return chr(cp) if cp <= sys.maxunicode else m.group()


def _decode_content_sub(m: re.Match[str]) -> str:
    if m.group(1) is not None:
        return _chr(m)
    s = m.group()
    return s[:9] + "-" + s[10:]


def _decode_outside_sub(m: re.Match[str]) -> str:
    return _chr(m)


def _render_src(sources: tuple[str, ...]) -> str:
    first = sources[0] if sources else "unknown"
    out = "".join(c if _SRC_OK.match(c) else _esc(c) for c in first) or "unknown"
    if len(sources) > 1:
        out += f"+{len(sources) - 1}"
    return out


def _check_spans(text: str, spans: Iterable[Span]) -> list[Span]:
    ordered = sorted(spans, key=lambda s: (s.start, s.end))
    prev_end = 0
    for s in ordered:
        if not (isinstance(s.start, int) and isinstance(s.end, int)):
            raise ValueError(f"span offsets must be int: {s!r}")
        if s.start < prev_end or s.start >= s.end or s.end > len(text) or s.start < 0:
            raise ValueError(f"spans must be non-empty, inside the text and non-overlapping: {s!r}")
        prev_end = s.end
    return ordered


def mark_text(text: str, spans: list[Span], *, style: str = "markers", token: str | None = None) -> str:
    """Wrap each span of ``text`` in untrusted-quote markers (see module docstring).

    ``token`` may be given for reproducible output (8 lowercase hex digits); default is random.
    """
    if style != "markers":
        raise ValueError(f"unknown style {style!r} (supported: 'markers')")
    if token is None:
        token = secrets.token_hex(4)
    elif not re.fullmatch(r"[0-9a-f]{8}", token):
        raise ValueError("token must be 8 lowercase hex digits")
    out: list[str] = []
    pos = 0
    for s in _check_spans(text, spans):
        out.append(escape_outside(text[pos:s.start]))
        out.append(f"{OPEN}untrusted-quote src={_render_src(tuple(s.sources))} token={token}{CLOSE}")
        out.append(escape_content(text[s.start:s.end]))
        out.append(f"{OPEN}/untrusted-quote token={token}{CLOSE}")
        pos = s.end
    out.append(escape_outside(text[pos:]))
    return "".join(out)


def unmark_text(marked: str) -> str:
    """Exact inverse of :func:`mark_text`: ``unmark_text(mark_text(t, s)) == t``."""
    out: list[str] = []
    pos = 0
    for m in _MARK_RE.finditer(marked):
        out.append(_DECODE_OUTSIDE_RE.sub(_decode_outside_sub, marked[pos:m.start()]))
        out.append(_DECODE_CONTENT_RE.sub(_decode_content_sub, m.group(3)))
        pos = m.end()
    out.append(_DECODE_OUTSIDE_RE.sub(_decode_outside_sub, marked[pos:]))
    return "".join(out)


def iter_marked(marked: str):
    """Yield ``(token, src, start, end)`` for each marker pair in ``marked`` (offsets of content)."""
    for m in _MARK_RE.finditer(marked):
        yield m.group(2), m.group(1), m.start(3), m.end(3)
