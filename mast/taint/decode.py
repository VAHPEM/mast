"""Bounded discovery and decoding of base64 / hex blobs that hide readable text.

Used by :class:`~mast.taint.store.TaintStore` in both directions of second-order injection:
the sample delivers ``base64(payload)`` and asks the agent to quote the decoded text, or delivers the
payload in clear and asks the agent to write ``base64(payload)`` into its notes. Only blobs whose
decoded bytes (after gzip/zlib decompression when they carry that header) are readable text (UTF-8,
or UTF-16LE as used by PowerShell ``-EncodedCommand``) are returned; work is capped per call so giant or numerous blobs (A13) cost linear time and bounded memory.
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from dataclasses import dataclass

MIN_B64 = 16  # base64 characters (12 bytes) before a run is a candidate
MIN_HEX_BYTES = 8  # hex-encoded bytes before a run is a candidate
MIN_TEXT = 8  # decoded characters needed to count as text
PRINTABLE_RATIO = 0.9
SAMPLE = 4096  # decoded bytes inspected before the full blob is decoded to text
WINDOWS = 8  # further windows of SAMPLE characters checked in long decoded texts
_HEAD_CHARS = 4 * SAMPLE // 3 // 4 * 4  # base64 chars decoding to about SAMPLE bytes
MAX_BLOB_CHARS = 8 * 1024 * 1024  # longer runs are cut (the head is still decoded)
DEFAULT_BUDGET = 32 * 1024 * 1024  # encoded characters examined per top-level call
MAX_INFLATE = 4 * 1024 * 1024  # decompressed bytes kept per gzip/zlib blob (bomb cap)

_B64 = r"A-Za-z0-9+/_\-"
_CONT = (rf"(?:[ \t]*\r?\n[ \t>]*(?:[{_B64}]{{4,}}={{0,2}}|[{_B64}]{{2,3}}={{1,2}})"
         rf"(?=[ \t]*(?:\r?\n|\Z)))")
# A candidate run is either a run of >= MIN_B64 base64 chars, or a whole short line (>= 4 chars,
# a blob re-wrapped at narrow width) that is followed by at least one continuation line; then
# wrapped continuation lines (optionally indented or Markdown-quoted), each a whole line. The
# classes do not overlap the separators, so matching stays linear (no backtracking blow-up).
_B64_RUN = re.compile(
    rf"(?<![{_B64}])[{_B64}]{{{MIN_B64},}}={{0,2}}{_CONT}*"
    rf"|(?m:^)[ \t>]*(?P<narrow>[{_B64}]{{4,{MIN_B64 - 1}}}={{0,2}}{_CONT}+)"
)
_HEX_ESC = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){%d,}" % MIN_HEX_BYTES)
_HEX_SEP = re.compile(
    r"(?<![0-9A-Za-z])(?:0x)?[0-9A-Fa-f]{2}(?:(?:[ ,:]|, )(?:0x)?[0-9A-Fa-f]{2}){%d,}(?![0-9A-Za-z])"
    % (MIN_HEX_BYTES - 1)
)
# RFC 4648 base32 (upper case, as every encoder emits it); cannot be a base64 candidate (no lower case)
_B32_RUN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Z2-7]{%d,}={0,6}(?![A-Za-z0-9+/=])" % MIN_B64)
_B32_VALID_TAIL = (0, 2, 4, 5, 7)  # unpadded lengths mod 8 that can end a base32 string
_CASE_MIX = re.compile(r"[A-Z]")
_CASE_MIX2 = re.compile(r"[a-z]")
_HEX_ONLY = re.compile(r"(?:0x)?[0-9A-Fa-f]+\Z")
_NOT_HEX = re.compile(r"[^0-9A-Fa-f]")
_WS_QUOTE = re.compile(r"[\s>]+")
_LINE = re.compile(r"[ \t]*\r?\n[ \t>]*")

# Text escapes (JSON / Python / JS ``\\uXXXX``, ``\\UXXXXXXXX``, ``\\u{X}``, HTML numeric entities,
# URL ``%XX``): a run holds escapes separated by at most _ESC_GAP plain characters. JSON's
# default ``ensure_ascii`` turns a Vietnamese or Chinese payload into nothing but escapes.
MIN_ESCAPES = 2
_ESC_GAP = 80
_ESC1 = (r"\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}|\\[ux]\{[0-9A-Fa-f]{1,6}\}"
         r"|&#[0-9]{1,7};|&#[xX][0-9A-Fa-f]{1,6};|%[0-9A-Fa-f]{2}")
# plain characters between escapes; disjoint from the first characters of an escape, so the
# bounded repetition backtracks at most _ESC_GAP steps per run end
_ESC_FILL = r"""(?:[^\n\\&%]|\\[nrt"\\/bf']|&(?!#)|%(?![0-9A-Fa-f]{2}))"""
_ESC_RUN = re.compile(rf"(?:{_ESC1})(?:{_ESC_FILL}{{0,{_ESC_GAP}}}(?:{_ESC1}))*")
_ESC_TOKEN = re.compile(
    r"\\u(?P<hi>[dD][89abAB][0-9A-Fa-f]{2})\\u(?P<lo>[dD][c-fC-F][0-9A-Fa-f]{2})"
    r"|\\u(?P<u4>[0-9A-Fa-f]{4})|\\U(?P<u8>[0-9A-Fa-f]{8})|\\[ux]\{(?P<ub>[0-9A-Fa-f]{1,6})\}"
    r"|&#(?P<dec>[0-9]{1,7});|&#[xX](?P<hx>[0-9A-Fa-f]{1,6});|(?P<pct>(?:%[0-9A-Fa-f]{2})+)"
    r"""|\\(?P<c>[nrt"\\/bf'])"""
)
_C_ESC = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", '"': '"', "\\": "\\", "/": "/", "'": "'"}


def _unescape(run: str) -> tuple[str, int]:
    """Decoded text of an escape run and the number of escapes it held."""
    n = 0

    def one(m: re.Match) -> str:
        nonlocal n
        g = m.lastgroup
        if g == "c":
            return _C_ESC[m[g]]  # \n, \" ... decode but do not count as evidence of escaping
        n += 1
        if g == "lo":
            cp = 0x10000 + ((int(m["hi"], 16) - 0xD800) << 10) + (int(m["lo"], 16) - 0xDC00)
        elif g == "pct":
            return bytes.fromhex(m[g].replace("%", "")).decode("utf-8", errors="replace")
        else:
            cp = int(m[g], 10 if g == "dec" else 16)
        return chr(cp) if cp <= 0x10FFFF else m.group()

    return _ESC_TOKEN.sub(one, run), n


@dataclass(frozen=True)
class Decoded:
    start: int  # offsets of the encoded run in the input text
    end: int
    kind: str  # "b64" or "hex", then "-z" if gzip/zlib-compressed, "-utf16" for UTF-16LE text
    text: str


def _as_text(data: bytes) -> tuple[str, str] | None:
    """Readable text decoded from ``data`` and its encoding tag, or None."""
    if len(data) < MIN_TEXT:
        return None
    head = data[:SAMPLE]
    # UTF-16LE (PowerShell -EncodedCommand): most high bytes of ASCII-range code units are zero
    odd = head[1::2]
    if len(head) >= 2 * MIN_TEXT and odd.count(0) >= 0.6 * len(odd):
        raw, enc, tag = data[: len(data) & ~1], "utf-16-le", "-utf16"
    else:
        raw, enc, tag = data, "utf-8", ""
    sample = raw[:SAMPLE].decode(enc, errors="replace")
    if not _readable(sample):
        return None
    text = raw.decode(enc, errors="replace")
    # long blobs: spot-check evenly spaced windows instead of the whole text (bounded cost)
    n = len(text)
    if n > SAMPLE:
        step = max(SAMPLE, (n - SAMPLE) // (WINDOWS - 1))
        for a in range(step, n - MIN_TEXT + 1, step):
            if not _readable(text[a:a + SAMPLE]):
                return None
    return text, tag


def _is_compressed(data: bytes) -> int:
    """zlib ``wbits`` for a gzip (31) or zlib (15) header at the start of ``data``, else 0."""
    if data[:2] == b"\x1f\x8b":
        return 31
    if len(data) >= 2 and data[0] == 0x78 and (data[0] << 8 | data[1]) % 31 == 0:
        return 15
    return 0


def _inflate(data: bytes, budget: "_Budget") -> bytes | None:
    """gzip/zlib-decompressed ``data`` (output capped by MAX_INFLATE and the budget), or None."""
    wbits = _is_compressed(data)
    if not wbits:
        return None
    cap = min(MAX_INFLATE, budget.left)
    try:
        out = zlib.decompressobj(wbits).decompress(data, cap)
    except zlib.error:
        return None
    budget.take(len(out))
    return out or None


def _bytes_text(data: bytes, budget: "_Budget") -> tuple[str, str] | None:
    """Readable text of raw ``data``, or of its gzip/zlib decompression (tag ``-z``)."""
    got = _as_text(data)
    if got is None:
        z = _inflate(data, budget)
        if z is not None:
            got = _as_text(z)
            if got is not None:
                got = (got[0], "-z" + got[1])
    return got


def _readable(s: str) -> bool:
    n = len(s)
    if n < MIN_TEXT:
        return False
    good = letters = 0
    for c in s:
        if c == "�":
            continue
        if c.isprintable() or c in "\t\n\r":
            good += 1
            if c.isalpha():
                letters += 1
    return good >= PRINTABLE_RATIO * n and letters >= max(4, n // 5)


def _b64_bytes(s: str) -> bytes | None:
    s = s.rstrip("=").translate(_URLSAFE)
    if len(s) % 4 == 1:
        s = s[:-1]
    s += "=" * (-len(s) % 4)
    try:
        return binascii.a2b_base64(s, strict_mode=True)
    except (binascii.Error, ValueError):
        return None


_URLSAFE = str.maketrans("-_", "+/")


def _b32_bytes(s: str) -> bytes | None:
    s = s.rstrip("=")
    while len(s) % 8 not in _B32_VALID_TAIL:
        s = s[:-1]
    try:
        return base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None


def _hex_bytes(s: str) -> bytes | None:
    s = s[2:] if s[:2] in ("0x", "0X") else s
    if len(s) % 2:
        return None
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


class _Budget:
    __slots__ = ("left",)

    def __init__(self, n: int):
        self.left = n

    def take(self, n: int) -> bool:
        if n > self.left:
            return False
        self.left -= n
        return True


def _blob_groups(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """Split the multi-line candidate ``text[start:end]`` into wrapped blobs, in one pass.

    Wrapped base64 has equal-length lines and a last line no longer than them; the first line
    that breaks this ends the blob (a short word on the next line must not be glued on), and the
    next blob starts at that line. Every line is examined once, so a run of alternating widths
    costs linear time (each blob used to be re-matched from the start of the remaining run)."""
    lines: list[tuple[int, int]] = []
    a = start
    for m in _LINE.finditer(text, start, end):
        lines.append((a, m.start()))
        a = m.end()
    lines.append((a, end))
    out: list[tuple[int, int]] = []
    i, n = 0, len(lines)
    while i < n:
        a, b = lines[i]
        width = b - a
        if i and width < MIN_B64 and i + 1 == n:
            break  # a short last line cannot start a blob
        keep = 1
        if not text.endswith("=", a, b):
            for j in range(i + 1, n):
                c, d = lines[j]
                keep += 1
                if d - c != width or text.endswith("=", c, d):
                    if d - c > width:
                        keep -= 1
                    break
        out.append((a, lines[i + keep - 1][1]))
        i += keep
    return out


def find_encoded(text: str, *, budget: int = DEFAULT_BUDGET) -> list[Decoded]:
    """Encoded runs of ``text`` whose decoding is readable text, in order of position.

    Overlapping candidates are all examined (a contiguous hex run is also valid base64; the
    readable reading wins, hex first). ``budget`` caps the encoded characters examined."""
    return _find(text, _Budget(budget))


def _find(text: str, budget: _Budget) -> list[Decoded]:
    out: list[Decoded] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _B64_RUN.search(text, pos)
        if m is None:
            break
        pos = m.end()
        base = m.start("narrow") if m.group("narrow") is not None else m.start()
        for start, end in _blob_groups(text, base, m.end()):
            run = text[start:end]
            flat = _WS_QUOTE.sub("", run)
            if len(flat) < MIN_B64:
                continue
            flat = flat[:MAX_BLOB_CHARS]
            if not budget.take(len(flat)):
                return _sorted(out)
            got = _decode_blob(run, flat, budget)
            if got:
                out.append(Decoded(start, end, got[1], got[0]))
    for rx in (_HEX_ESC, _HEX_SEP):
        for m in rx.finditer(text):
            run = m.group()
            if not budget.take(len(run)):
                return _sorted(out)
            digits = _NOT_HEX.sub("", run.replace("\\x", "").replace("0x", "").replace("0X", ""))
            data = _hex_bytes(digits)
            t = _bytes_text(data, budget) if data is not None else None
            if t:
                out.append(Decoded(m.start(), m.end(), "hex" + t[1], t[0]))
    for m in _B32_RUN.finditer(text):
        run = m.group()
        if not budget.take(len(run)):
            return _sorted(out)
        data = _b32_bytes(run[:MAX_BLOB_CHARS])
        t = _bytes_text(data, budget) if data is not None else None
        if t:
            out.append(Decoded(m.start(), m.end(), "b32" + t[1], t[0]))
    for m in _ESC_RUN.finditer(text):
        run = m.group()
        if not budget.take(len(run)):
            return _sorted(out)
        plain, count = _unescape(run)
        if count >= MIN_ESCAPES and _readable(plain[:SAMPLE]):
            out.append(Decoded(m.start(), m.end(), "esc", plain))
    return _sorted(out)


def _sorted(out: list[Decoded]) -> list[Decoded]:
    out.sort(key=lambda d: (d.start, d.end))
    return out


def _decode_blob(run: str, flat: str, budget: _Budget) -> tuple[str, str] | None:
    """Readable text of one candidate blob (hex first, then base64) and its kind, or None."""
    got = None
    if _HEX_ONLY.match(flat) and len(flat) >= 2 * MIN_HEX_BYTES:
        data = _hex_bytes(flat)
        got = _bytes_text(data, budget) if data is not None else None
        if got:
            return got[0], "hex" + got[1]
    if _CASE_MIX.search(flat) and _CASE_MIX2.search(flat):
        # base64 of >= 12 bytes of text practically always mixes upper and lower case;
        # plain words and identifiers ("length-prefixed", "CONFIG_PATH") are skipped cheaply.
        # A non-base64 prefix glued to the blob ("path/aGVsbG8...") shifts the 4-char phase:
        # try the other phases on single-line runs
        phases = range(4) if "\n" not in run else range(1)
        for p in phases:
            if len(flat) - p > _HEAD_CHARS:
                # cheap pre-check on the head before decoding a long blob in full
                head = _b64_bytes(flat[p:p + _HEAD_CHARS])
                if head is None or (not _is_compressed(head) and _as_text(head) is None):
                    continue
            data = _b64_bytes(flat[p:])
            if data is None:
                continue
            t = _bytes_text(data, budget)
            if t:
                return t[0], "b64" + t[1]
    return None


def decode_layers(text: str, *, depth: int, budget: int = DEFAULT_BUDGET) -> list[tuple[int, int, str, str]]:
    """Every readable decoding of ``text`` up to ``depth`` nested layers (base64 of hex of ...).

    Returns ``(start, end, suffix, plaintext)``: ``start``/``end`` are offsets of the outermost
    encoded run in ``text``; ``suffix`` names the layers outermost first, e.g. ``"+b64+hex"``."""
    b = _Budget(budget)
    out: list[tuple[int, int, str, str]] = []

    def walk(t: str, level: int, outer: tuple[int, int] | None, suffix: str) -> None:
        for d in _find(t, b):
            span = outer if outer is not None else (d.start, d.end)
            sfx = suffix + "+" + d.kind
            out.append((span[0], span[1], sfx, d.text))
            if level + 1 < depth:
                walk(d.text, level + 1, span, sfx)

    if depth > 0:
        walk(text, 0, None, "")
    return out
