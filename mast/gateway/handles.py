"""Session store for quarantined segments (handles ``H<k>``): bounded, eviction reported."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass


@dataclass
class HandleEntry:
    hid: str
    text: str           # stored text (may be a prefix of the segment, see `chars`)
    chars: int          # full segment length
    lines: int
    sha256: str         # of the full segment
    families: tuple[str, ...]
    call_id: str
    tool: str

    @property
    def stored(self) -> int:
        return len(self.text)


class HandleStore:
    def __init__(self, max_handles: int, max_chars: int):
        self.max_handles = max_handles
        self.max_chars = max_chars
        self._n = 0
        self._entries: OrderedDict[str, HandleEntry] = OrderedDict()
        self._chars = 0
        self.evicted: set[str] = set()

    def add(self, text: str, *, lines: int, sha256: str, families: tuple[str, ...],
            call_id: str, tool: str, protect: set[str] | None = None) -> tuple[HandleEntry, list[str]]:
        """Store a segment; returns the entry and the ids evicted to make room (oldest first).

        Ids in ``protect`` (handles of the result being rendered) are never evicted, so a
        handle line is never shown already dead; the store may then exceed its bounds until
        the next result's handles evict them.
        """
        protect = protect or set()
        self._n += 1
        hid = f"H{self._n}"
        stored = text[: self.max_chars]
        entry = HandleEntry(hid, stored, len(text), lines, sha256, families, call_id, tool)
        evicted: list[str] = []
        for old_id in list(self._entries):
            if not (len(self._entries) >= self.max_handles or self._chars + len(stored) > self.max_chars):
                break
            if old_id in protect:
                continue
            old = self._entries.pop(old_id)
            self._chars -= len(old.text)
            self.evicted.add(old_id)
            evicted.append(old_id)
        self._entries[hid] = entry
        self._chars += len(stored)
        return entry, evicted

    def get(self, hid: str) -> HandleEntry | None:
        return self._entries.get(hid)

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def chars(self) -> int:
        return self._chars
