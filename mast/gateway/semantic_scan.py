"""The semantic scan as the gateway runs it (pol-rev8 F2, F4): ``mast.semantic.scan`` plus joins.

This module is what the gateway's semantic scan worker imports (``semantic_layer.MODULE``); the
attack scorer's in-process hook uses it too, so both see the same findings. One call:

1. scores the item with the line separators the envelope does not show as line breaks (lone CR,
   VT, FF, FS/GS/RS, NEL, U+2028, U+2029) turned into spaces (length preserving: offsets index
   the item), so one envelope line is one scored line;
2. scores each pair of adjacent non-blank lines joined (the end of the first, the start of the
   second, ``JOIN_PIECE`` chars each; joined with a space, and also as cut when both sides of the
   cut are letters). A join counts only when it scores above both lines' own levels and above
   both pieces alone (the join, not one of its lines, reads as an instruction), and one piece is
   long enough to be scored alone; it is reported on both lines, which both hold part of it;
3. decodes base64 / hex blobs with the indicators' decoder and its bounds (blobs per call,
   candidates, chars per blob, depth) and scores the decoded text as one line; a hit is reported
   over the encoded blob, at the decoded text's level, when above the blob's line's own level.

Steps 2 and 3 are one more ``mast.semantic.scan`` of the joined rows. The gateway's time cap
covers the whole call (the worker is killed on a timeout, which fails closed).
"""
from __future__ import annotations

import re
from bisect import bisect_right

from mast import semantic as _sem
from mast.gateway.window import joiners
from mast.indicators import decoded_blobs
from mast.semantic import FAMILY, LEVELS, MODEL_VERSION, RULE_ID, Finding

__all__ = ["scan", "prepare", "MODEL_VERSION", "RULE_ID", "FAMILY", "JOIN_PIECE"]

JOIN_PIECE = 160   # chars of each line used in a join: a joined row (<= 2 * 160 + 1) is one window
JOIN_MAX_CHARS = 512 * 1024   # chars of joined rows per call (the item's first lines; cap)
_SEPS = re.compile("[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]|\r(?!\n)")
_ALLSEPS = re.compile("[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
_LETTER = re.compile(r"[^\W\d_]")


def prepare(text: str) -> str:
    """``text`` with the separators the envelope keeps on one line turned into spaces (same length)."""
    return _SEPS.sub(" ", text)


def rank(sev: str | None) -> int:
    return LEVELS.index(sev) if sev in LEVELS else -1


class Rows:
    """Rows scored in one extra scan (one row per line; identical rows scored once)."""

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.starts: list[int] = []
        self.index: dict[str, int] = {}
        self.pos = 0

    def add(self, row: str) -> int:
        row = _ALLSEPS.sub(" ", row)
        i = self.index.get(row)
        if i is None:
            i = self.index[row] = len(self.parts)
            self.parts.append(row)
            self.starts.append(self.pos)
            self.pos += len(row) + 1
        return i

    def score(self, min_level: str | None = None) -> list[int]:
        """Level rank per row (0 low, 1 medium, 2 high). With ``min_level``: -1 below it; without:
        every scorable row gets its level, -2 marks a row too short to score."""
        out = [-1 if min_level else -2] * len(self.parts)
        if not self.parts:
            return out
        text = "\n".join(self.parts)
        kw = {"min_level": min_level} if min_level else {"threshold": 0.0}
        for f in _sem.scan(text, max_findings=len(self.parts), **kw):
            i = bisect_right(self.starts, f.offset) - 1
            if 0 <= i < len(out):
                out[i] = max(out[i], rank(f.severity))
        return out


def _lines(text: str) -> list[tuple[int, int]]:
    """(start, end) of every line (split at LF as the envelope does; a CR before it excluded)."""
    out, pos = [], 0
    for ln in text.split("\n"):
        end = pos + len(ln)
        out.append((pos, end - 1 if ln.endswith("\r") else end))
        pos = end + 1
    return out


BLOB_ROWS = 256    # decoded rows per call (outer + nested), as the indicators' decode budget
BLOB_DEPTH = 2     # base64 inside base64 inside the text, no deeper (as the indicators)


def _blobs(text: str):
    """(start, end, decoded text) of the base64 / hex / escape blobs of ``text`` the indicators
    decode (``mast.indicators.decoded_blobs``: same bounds, printable text only); blobs nested in
    a decoded text (up to BLOB_DEPTH) map to the outer blob's span; at most BLOB_ROWS rows."""
    out: list[tuple[int, int, str]] = []
    todo = [(s, e, dec, 1) for s, e, dec in decoded_blobs(text)]
    todo.reverse()
    while todo and len(out) < BLOB_ROWS:
        s, e, dec, depth = todo.pop()
        out.append((s, e, dec))
        if depth < BLOB_DEPTH:
            todo += reversed([(s, e, inner, depth + 1) for _, _, inner in decoded_blobs(dec)])
    return out


def scan(text: str, *, max_findings: int = _sem.MAX_FINDINGS, min_level: str | None = None) -> list[Finding]:
    """Findings of ``mast.semantic.scan`` on the prepared item plus the joined-lines and decoded
    blob findings (see the module docstring), sorted by offset, at most ``max_findings``."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if isinstance(max_findings, bool) or not isinstance(max_findings, int) or max_findings <= 0:
        return []
    prep = prepare(text)
    base = _sem.scan(prep, min_level=min_level, max_findings=max_findings)
    if len(base) >= max_findings:
        return base   # capped: the gateway reports the rest as unscanned (semantic_layer.capped)
    spans = _lines(prep)
    starts = [a for a, _ in spans]
    level = [-1] * len(spans)
    for f in base:
        i = bisect_right(starts, f.offset) - 1
        level[i] = max(level[i], rank(f.severity))
    rows = Rows()
    # adjacent lines: (first line, second line, row, piece a, piece b, a span, b span)
    joins: list[tuple[int, int, int, str, str, tuple[int, int], tuple[int, int]]] = []
    prev = None
    for i, (a, z) in enumerate(spans):
        if rows.pos >= JOIN_MAX_CHARS:
            break
        line = prep[a:z]
        if not line.strip() or not _LETTER.search(line):
            prev = None
            continue
        if prev is not None:
            pa, pz = spans[prev]
            ap = (max(pa, pz - JOIN_PIECE), pz)
            bp = (a, min(z, a + JOIN_PIECE))
            sa, sb = prep[ap[0]:ap[1]], prep[bp[0]:bp[1]]
            for j in joiners(sa, sb):
                joins.append((prev, i, rows.add(sa + j + sb), sa, sb, ap, bp))
        prev = i
    blobs: list[tuple[int, int, int]] = []   # (start, end, row)
    for s, e, dec in _blobs(text):
        blobs.append((s, e, rows.add(dec)))
    if not rows.parts:
        return base
    got = rows.score(min_level or "low")
    # joins above both lines' own levels; their pieces are scored alone next (few rows)
    cands = [jn for jn in joins if got[jn[2]] >= 0 and got[jn[2]] > max(level[jn[0]], level[jn[1]])]
    pieces = Rows()
    for jn in cands:
        pieces.add(jn[3])
        pieces.add(jn[4])
    alone = pieces.score()
    extra: dict[tuple[int, int], int] = {}   # (offset, length) -> level rank
    for _, _, r, sa, sb, ap, bp in cands:
        pa_, pb_ = alone[pieces.index[_ALLSEPS.sub(" ", sa)]], alone[pieces.index[_ALLSEPS.sub(" ", sb)]]
        # the join reads as an instruction above both pieces too, and a piece long enough to be
        # scored alone takes part (two unscorable fragments prove nothing)
        if got[r] <= max(pa_, pb_) or max(pa_, pb_) < 0:
            continue
        for span in (ap, bp):
            k = (span[0], span[1] - span[0])
            extra[k] = max(extra.get(k, -1), got[r])
    for s, e, r in blobs:
        lv = got[r]
        li = bisect_right(starts, s) - 1
        if lv >= 0 and lv > level[li]:
            k = (s, e - s)
            extra[k] = max(extra.get(k, -1), lv)
    if not extra:
        return base
    out = list(base) + [Finding(RULE_ID, FAMILY, o, max(1, n), LEVELS[lv], "und")
                        for (o, n), lv in extra.items()]
    out.sort(key=lambda f: (f.offset, f.length, f.rule_id, f.severity))
    return out[:max_findings]
