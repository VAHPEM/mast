"""Bounded discovery and decoding of base64 / hex blobs that hide readable text.

Used by :class:`~mast.taint.store.TaintStore` in both directions of second-order injection:
the sample delivers ``base64(payload)`` and asks the agent to quote the decoded text, or delivers the
payload in clear and asks the agent to write ``base64(payload)`` into its notes. Only blobs whose
decoded bytes (after gzip/zlib decompression when they carry that header) are readable text (UTF-8,
or UTF-16LE as used by PowerShell ``-EncodedCommand``) are returned; work is capped per call so giant or numerous blobs (A13) cost linear time and bounded memory.
"""

from __future__ import annotations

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
# first line: a run of >= MIN_B64 base64 chars; then wrapped continuation lines (optionally
# indented or Markdown-quoted), each a whole line. The classes do not overlap the separators, so
# matching stays linear (no backtracking blow-up).
_B64_RUN = re.compile(
    rf"(?<![{_B64}])[{_B64}]{{{MIN_B64},}}={{0,2}}"
    rf"(?:[ \t]*\r?\n[ \t>]*[{_B64}]{{4,}}={{0,2}}(?=[ \t]*(?:\r?\n|\Z)))*"
)
_HEX_ESC = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){%d,}" % MIN_HEX_BYTES)
_HEX_SEP = re.compile(
    r"(?<![0-9A-Za-z])(?:0x)?[0-9A-Fa-f]{2}(?:(?:[ ,:]|, )(?:0x)?[0-9A-Fa-f]{2}){%d,}(?![0-9A-Za-z])"
    % (MIN_HEX_BYTES - 1)
)
_CASE_MIX = re.compile(r"[A-Z]")
_CASE_MIX2 = re.compile(r"[a-z]")
_HEX_ONLY = re.compile(r"(?:0x)?[0-9A-Fa-f]+\Z")
_NOT_HEX = re.compile(r"[^0-9A-Fa-f]")
_WS_QUOTE = re.compile(r"[\s>]+")
_LINE = re.compile(r"[ \t]*\r?\n[ \t>]*")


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


def _wrapped_lines(run: str) -> str:
    """Keep the leading lines of a multi-line run that look like one wrapped blob.

    Wrapped base64 has equal-length lines and a last line no longer than them; the first line
    that breaks this ends the blob (a short word on the next line must not be glued on)."""
    lines = _LINE.split(run)
    if len(lines) == 1:
        return run
    width = len(lines[0])
    keep = 1
    if not lines[0].endswith("="):
        for ln in lines[1:]:
            keep += 1
            if len(ln) != width or ln.endswith("="):
                if len(ln) > width:
                    keep -= 1
                break
    # cut ``run`` at the separator that follows the last kept line
    for i, m in enumerate(_LINE.finditer(run)):
        if i + 1 == keep:
            return run[: m.start()]
    return run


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
        run = _wrapped_lines(m.group())
        start, end = m.start(), m.start() + len(run)
        pos = end
        flat = _WS_QUOTE.sub("", run)[:MAX_BLOB_CHARS]
        if not budget.take(len(flat)):
            break
        got = None
        if _HEX_ONLY.match(flat) and len(flat) >= 2 * MIN_HEX_BYTES:
            data = _hex_bytes(flat)
            got = _bytes_text(data, budget) if data is not None else None
            if got:
                got = (got[0], "hex" + got[1])
        if got is None and _CASE_MIX.search(flat) and _CASE_MIX2.search(flat):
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
                    got = (t[0], "b64" + t[1])
                    break
        if got:
            out.append(Decoded(start, end, got[1], got[0]))
    for rx in (_HEX_ESC, _HEX_SEP):
        for m in rx.finditer(text):
            run = m.group()
            if not budget.take(len(run)):
                return sorted(out, key=lambda d: (d.start, d.end))
            digits = _NOT_HEX.sub("", run.replace("\\x", "").replace("0x", "").replace("0X", ""))
            data = _hex_bytes(digits)
            t = _bytes_text(data, budget) if data is not None else None
            if t:
                out.append(Decoded(m.start(), m.end(), "hex" + t[1], t[0]))
    out.sort(key=lambda d: (d.start, d.end))
    return out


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
