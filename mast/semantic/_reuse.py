"""Character n-gram weight sums, reused where two windows share text (docs/research/semantic-joins.md).

For a window ``t`` and each position ``i``, the weights of the 3-, 4- and 5-gram starting there
depend on ``t[i:i + 5]`` only. So the values of an earlier window can be copied wherever the two
strings are equal: at a common beginning (every position whose 5 characters lie inside it) and at
a common end (every position from there on). The joins of the gateway's window are mostly such
rows: ``a + m + b`` for the same ``a + m`` and many ``b``. Equality is checked on the very strings
being scored, so nothing has to be assumed about how they were built or normalised.

The score of a whole raw window is remembered too: it is a function of that string alone.

The cache holds at most ``MAX_ENDS + 1`` windows (each at most MAX_NORM + 2 characters) and
``MAX_ROWS`` scores of raw windows of at most ``MAX_ROW`` characters.
"""

from __future__ import annotations

from itertools import repeat
from operator import add

END_KEY = 12        # a common end is looked up by the last END_KEY characters
MIN_SHARED = 8      # shorter common beginnings are not worth finding
MAX_ENDS = 128      # windows remembered by their end; the table is emptied when full
MAX_ROWS = 4096     # raw windows whose score is remembered (many joins repeat over the next calls)
MAX_ROW = 512       # longest raw window remembered (a window of a line is at most 384)

# (window, weight of the grams starting at each position of a 3-gram)
Entry = tuple[str, list[int]]


def common_start(a: str, b: str) -> int:
    """Length of the common beginning of ``a`` and ``b``, 0 when below MIN_SHARED."""
    if a[:MIN_SHARED] != b[:MIN_SHARED]:
        return 0
    lo, hi = MIN_SHARED, min(len(a), len(b))
    if hi < lo:
        return 0
    while lo < hi:
        mid = (lo + hi + 1) >> 1
        if a.startswith(b[lo:mid], lo):
            lo = mid
        else:
            hi = mid - 1
    return lo


def common_end(a: str, b: str) -> int:
    """Length of the common end of ``a`` and ``b``."""
    la, lb = len(a), len(b)
    lo, hi = 0, min(la, lb)
    while lo < hi:
        mid = (lo + hi + 1) >> 1
        if a.endswith(b[lb - mid:lb - lo], 0, la - lo):
            lo = mid
        else:
            hi = mid - 1
    return lo


def compute(t: str, lo: int, hi: int, get) -> list[int]:
    """For the positions lo .. hi - 1 of ``t`` (hi <= len(t) - 2): the weights of the 3-, 4- and
    5-gram starting there, added; a gram that does not fit into ``t`` weighs 0."""
    size = len(t)
    full = min(hi, size - 4)            # positions where all three fit
    out = [get(t[i:i + 3], 0) + get(t[i:i + 4], 0) + get(t[i:i + 5], 0) for i in range(lo, full)]
    for i in range(max(lo, full), hi):  # the last two positions of t
        out.append(get(t[i:], 0) + (get(t[i:i + 3], 0) if i + 3 < size else 0))
    return out


class Reuse:
    """Per model: the last window and one window per ending. Entries are never changed once
    stored, and any entry gives right values (equality is checked), so concurrent use is safe."""

    def __init__(self) -> None:
        self.rows: dict[str, int | None] = {}      # raw window -> Model.z
        self.last: Entry | None = None
        self.ends: dict[str, Entry] = {}

    def sums(self, t: str, get) -> list[int]:
        """``compute(t, 0, len(t) - 2, get)``, copying what earlier windows share with ``t``."""
        size = len(t)
        count = size - 2                    # positions where a 3-gram starts
        head = tail = 0
        last = self.last
        if last is not None:
            head = common_start(t, last[0]) - 4        # i + 5 <= common length
            if head < 0:
                head = 0
        key = t[-END_KEY:]
        other = self.ends.get(key)
        if other is not None:
            tail = common_end(t, other[0]) - 2         # every position from there to the end
            if tail > count - head:
                tail = count - head
            if tail < 0:
                tail = 0
        out = compute(t, head, count - tail, get)
        if head:
            out = last[1][:head] + out
        if tail:
            out += other[1][-tail:]
        entry = (t, out)
        self.last = entry
        if len(self.ends) >= MAX_ENDS:
            self.ends.clear()
        self.ends[key] = entry
        return out
