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
