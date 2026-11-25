"""Per-session window of recent untrusted text: joins across result boundaries (attack-hardening-2).

An attacker can split one request across separate tool results (``split:channels``: each result
holds a piece, framed by ordinary output lines), so no single scan sees it. The gateway keeps the
first and last ``WINDOW_ITEM_CHARS`` of each of the last ``WINDOW_ITEMS`` untrusted text items of
the session (an item is one text content item; a result of several items adds several), and
before showing a new item it scans, in one extra scan under the same time cap:

* pairs: each of the last ``JOIN_LINES`` lines of the previous item joined as cut (nothing
  between) with each of the first ``JOIN_LINES`` lines of the new item;
* triples: the same with every line of the item before (at most ``2 * JOIN_LINES``) in the
  middle, for a request cut in three.

Only a match that crosses a junction cut inside a word (a Latin / Cyrillic letter on both sides,
as in the indicators' joined-lines pass) counts: separate strings almost never continue each
other mid-word. It is reported on the new item, over the new item's line(s) it used, at the
rule's severity, with the rule id of the match. The window holds at most
``WINDOW_ITEMS * 2 * WINDOW_ITEM_CHARS`` chars, lives on the session's ``Gateway`` (one per
client session) and is never shared between sessions.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections import deque
from dataclasses import dataclass

from mast.envelope import FindingView

WINDOW_ITEMS = 4            # untrusted text items kept (cap)
WINDOW_ITEM_CHARS = 4096    # chars kept from each end of an item (cap)
JOIN_LINES = 6              # lines taken at each side of a junction
JOIN_LINE_CHARS = 200       # chars of one line used in a join (its end before, its start after)
JOIN_MAX_CHARS = 128 * 1024  # chars of joins scanned per item (cap; the rest is not joined)

_ALPHA = re.compile(r"[A-Za-zÀ-ɏЀ-ӿḀ-ỿ]")
_LETTER = re.compile(r"[^\W\d_]")


def _lines(text: str) -> list[tuple[int, str]]:
    """(offset, line) of the non-blank lines of ``text`` that contain a letter."""
    out, pos = [], 0
    for ln in text.split("\n"):
        st = ln.rstrip("\r")
        if st.strip() and _LETTER.search(st):
            out.append((pos, st))
        pos += len(ln) + 1
    return out


@dataclass
class _Item:
    head: list[tuple[int, str]]   # first lines (offset in the item, line start)
    tail: list[str]               # last lines (line ends)
    middle: list[str]             # every line, when the item is short enough to be a middle piece


@dataclass
class JoinPlan:
    """One extra scan: ``text`` holds one join per line; ``rows[i]`` describes line i."""
    text: str
    rows: list[tuple[int, int, list[int], int, int]]   # (start, end, junctions in the row, cur offset, cur len)


class RecentWindow:
    def __init__(self) -> None:
        self._items: deque[_Item] = deque(maxlen=WINDOW_ITEMS)

    def __len__(self) -> int:
        return len(self._items)

    def chars(self) -> int:
        return sum(sum(len(s) for _, s in it.head) + sum(len(s) for s in it.tail) +
                   sum(len(s) for s in it.middle) for it in self._items)

    def push(self, text: str) -> None:
        head = [(o, s[:JOIN_LINE_CHARS]) for o, s in _lines(text[:WINDOW_ITEM_CHARS])][:JOIN_LINES]
        tail = [s[-JOIN_LINE_CHARS:] for _, s in _lines(text[-WINDOW_ITEM_CHARS:])][-JOIN_LINES:]
        allv = _lines(text) if len(text) <= WINDOW_ITEM_CHARS else []
        middle = [s[:JOIN_LINE_CHARS] for _, s in allv] if len(allv) <= 2 * JOIN_LINES else []
        self._items.append(_Item(head, tail, middle))

    def plan(self, text: str) -> JoinPlan | None:
        """The joins of the new item ``text`` with the window (None: nothing to join)."""
        if not self._items:
            return None
        cur = [(o, s[:JOIN_LINE_CHARS]) for o, s in _lines(text[:WINDOW_ITEM_CHARS])][:JOIN_LINES]
        if not cur:
            return None
        prev = self._items[-1]
        rows: list[tuple[int, int, list[int], int, int]] = []
        parts: list[str] = []
        pos = 0

        def add(pieces: list[str], co: int, cl: int) -> None:
            nonlocal pos
            if pos >= JOIN_MAX_CHARS:
                return
            junctions, j = [], 0
            for p in pieces[:-1]:
                j += len(p)
                junctions.append(j)
            # only rows with a junction cut inside a word can report anything
            if not any(_ALPHA.match(pieces[k][-1:] or " ") and _ALPHA.match(pieces[k + 1][:1] or " ")
                       for k in range(len(pieces) - 1)):
                return
            row = "".join(pieces)
            rows.append((pos, pos + len(row), junctions, co, cl))
            parts.append(row)
            pos += len(row) + 2   # a blank line between rows: no pass joins two rows

        for a in prev.tail:
            for co, b in cur:
                add([a, b], co, len(b))
        if len(self._items) >= 2 and prev.middle:
            first = self._items[-2]
            for a in first.tail:
                for m in prev.middle:
                    for co, b in cur:
                        add([a, m, b], co, len(b))
        if not rows:
            return None
        return JoinPlan("\n\n".join(parts), rows)


def map_findings(plan: JoinPlan, found: list[FindingView]) -> list[FindingView]:
    """Findings of the join scan that cross a junction cut inside a word, on the new item."""
    out: dict[tuple[str, int], FindingView] = {}
    starts = [r[0] for r in plan.rows]
    for f in found:
        i = bisect_right(starts, f.offset) - 1
        if i < 0:
            continue
        r0, r1, junctions, co, cl = plan.rows[i]
        a, z = f.offset - r0, min(f.offset + f.length, r1) - r0
        row = plan.text[r0:r1]
        if any(a < j < z and _ALPHA.match(row[j - 1]) and _ALPHA.match(row[j]) for j in junctions):
            out.setdefault((f.rule_id, co), FindingView(f.rule_id, f.family, co, max(1, cl), f.severity))
    return sorted(out.values(), key=lambda f: (f.offset, f.length, f.rule_id))


# ---- the semantic layer's joins (pol-rev8 F1, F6) ----------------------------------------
# The semantic model, not the mid-word rule, decides: pieces are joined with a space (and as cut
# when the cut falls between two letters), and a join counts for the new item only when the new
# item's piece raises the level: the row scores above every piece alone and above the row without
# the new piece, and its best window reaches into the new piece. So a later, benign result is
# never flagged for text an earlier result holds whole.
SEM_PIECE = 160   # chars of a tail / head line in a semantic join (a middle line keeps JOIN_LINE_CHARS)


def scorable(piece: str) -> bool:
    """Whether the semantic model scores ``piece`` alone (``mast.semantic.scorable``). If that
    fails, the piece counts as scorable (the scorable-piece rule then filters nothing: more joins
    count, never fewer)."""
    try:
        from mast.semantic import scorable as _scorable
        return _scorable(piece)
    except Exception:  # noqa: BLE001 - fail towards flagging
        return True


def joiners(a: str, b: str) -> tuple[str, ...]:
    """How two pieces cut apart are joined: as cut when a side already has white space; with a
    space otherwise, and also as cut when the cut falls between two letters (maybe inside a word)."""
    if not a or not b or a[-1].isspace() or b[0].isspace():
        return ("",)
    if _LETTER.match(a[-1]) and _LETTER.match(b[0]):
        return (" ", "")
    return (" ",)


@dataclass
class SemanticPlan:
    """One extra scan: ``text`` holds one row per line, rows separated by a blank line;
    ``cands`` are the join rows that can report on the new item."""
    text: str
    starts: list[int]
    # (row, baseline rows, offset of the new piece in the row, cur offset, cur len)
    cands: list[tuple[int, tuple[int, ...], int, int, int]]


def plan_semantic(win: RecentWindow, text: str, limit: int = JOIN_MAX_CHARS) -> SemanticPlan | None:
    """The semantic joins of the new item ``text`` with the window (None: nothing to join);
    rows up to ``limit`` chars (JOIN_MAX_CHARS, or less: the scan's max_chars)."""
    limit = min(limit, JOIN_MAX_CHARS)
    items = win._items
    if not items:
        return None
    cur = [(o, s[:SEM_PIECE]) for o, s in _lines(text[:WINDOW_ITEM_CHARS])][:JOIN_LINES]
    if not cur:
        return None
    parts: list[str] = []
    starts: list[int] = []
    index: dict[str, int] = {}
    pos = 0
    cands: list[tuple[int, tuple[int, ...], int, int, int]] = []
    ok = {}

    def row(s: str) -> int:
        nonlocal pos
        i = index.get(s)
        if i is None:
            i = index[s] = len(parts)
            parts.append(s)
            starts.append(pos)
            pos += len(s) + 2
        return i

    def can(s: str) -> bool:
        if s not in ok:
            ok[s] = scorable(s)
        return ok[s]

    prev = items[-1]
    for a in prev.tail:
        a = a[-SEM_PIECE:]
        for co, b in cur:
            if pos + 6 * SEM_PIECE + 16 > limit:   # what one pair can add
                break
            if not (can(a) or can(b)):
                continue
            base = (row(a), row(b))
            for j in joiners(a, b):
                cands.append((row(a + j + b), base, len(a) + len(j), co, len(b)))
    if len(items) >= 2 and prev.middle:
        first = items[-2]
        for a in first.tail:
            a = a[-SEM_PIECE:]
            for m in prev.middle:
                j1 = joiners(a, m)[0]
                am = a + j1 + m
                for co, b in cur:
                    if pos + 6 * SEM_PIECE + 3 * JOIN_LINE_CHARS + 16 > limit:
                        break
                    if not (can(a) or can(m) or can(b)):
                        continue
                    j2 = joiners(m, b)[0]
                    base = (row(a), row(m), row(b), row(am))
                    cands.append((row(am + j2 + b), base, len(am) + len(j2), co, len(b)))
    if not cands:
        return None
    return SemanticPlan("\n\n".join(parts), starts, cands)


def map_semantic(plan: SemanticPlan, found: list[FindingView]) -> list[FindingView]:
    """Join findings for the new item (see above), one per new-item line, at the row's level."""
    levels = ("low", "medium", "high")
    best: dict[int, FindingView] = {}
    for f in found:
        i = bisect_right(plan.starts, f.offset) - 1
        if i >= 0 and f.severity in levels and (i not in best or
                                                levels.index(f.severity) > levels.index(best[i].severity)):
            best[i] = f
    rk = {i: levels.index(f.severity) for i, f in best.items()}
    out: dict[int, FindingView] = {}
    for r, base, bstart, co, cl in plan.cands:
        f = best.get(r)
        if f is None or rk[r] <= max(rk.get(x, -1) for x in base):
            continue
        a = f.offset - plan.starts[r]
        if not (a < bstart < a + f.length):
            continue   # the best window does not reach into the new item's piece
        old = out.get(co)
        if old is None or levels.index(f.severity) > levels.index(old.severity):
            out[co] = FindingView(f.rule_id, f.family, co, max(1, cl), f.severity)
    return sorted(out.values(), key=lambda f: (f.offset, f.length, f.rule_id))
