"""Privacy-preserving fingerprint store of untrusted text and the span scanner."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import struct
import sys
import tempfile
from array import array
from collections import Counter
from dataclasses import dataclass

from .decode import decode_layers
from .normalize import expand, segment

FORMAT = "mast.taint"
VERSION = 1
_HASH_BYTES = 8
_UNIT_BYTES = 8
_HASH_CHUNK = 65536  # shingles hashed per batch
_CHUNK = 4096  # hashes per saved record


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    sources: tuple[str, ...]
    shingles: int


def _merge(spans: list[Span]) -> list[Span]:
    """Merge overlapping or touching spans (input sorted by start); sources keep first-seen order."""
    out: list[Span] = []
    for s in spans:
        if out and s.start <= out[-1].end:
            p = out[-1]
            srcs = p.sources + tuple(x for x in s.sources if x not in p.sources)
            out[-1] = Span(p.start, max(p.end, s.end), srcs, p.shingles + s.shingles)
        else:
            out.append(s)
    return out


class TaintStore:
    """Set of keyed shingle hashes of everything delivered as untrusted, with their sources.

    Only ``BLAKE2b(key=salt, k normalised units)`` truncated to 64 bits is kept; the text itself is
    never stored. ``k`` units form one shingle; ``scan`` reports runs of at least ``min_run``
    consecutive matching shingles (that is at least ``k + min_run - 1`` units).

    Encoded second-order quotes: ``add`` also fingerprints readable base64/hex payloads hidden in
    the text (under ``source + "+b64"`` etc.), and ``scan`` decodes base64/hex runs of the scanned
    text and reports the whole encoded run when its plaintext is tainted. ``decode_depth`` nested
    layers are followed (0 disables decoding).
    """

    decode_depth: int = 2

    def __init__(self, *, k: int = 8, min_run: int = 3, salt: bytes | None = None):
        if not isinstance(k, int) or isinstance(k, bool) or k < 1:
            raise ValueError("k must be a positive integer")
        if not isinstance(min_run, int) or isinstance(min_run, bool) or min_run < 1:
            raise ValueError("min_run must be a positive integer")
        if salt is None:
            salt = secrets.token_bytes(32)
        if not isinstance(salt, (bytes, bytearray)) or not 1 <= len(salt) <= 64:
            raise ValueError("salt must be 1..64 bytes")
        self.k = k
        self.min_run = min_run
        self._salt = bytes(salt)
        self._sources: list[str] = []
        self._source_ids: dict[str, int] = {}
        # hash -> source id (int) or tuple of source ids when several sources share a shingle
        self._map: dict[int, int | tuple[int, ...]] = {}

    # -- hashing -------------------------------------------------------------------------------

    def _hashes(self, items: list[str], n_units: int) -> array:
        """Keyed 64-bit hash of every k-unit shingle: BLAKE2b over the k keyed unit digests.

        ``items``/``n_units`` come from :func:`segment`. Returned as ``array('Q')`` (each digest
        read little-endian); work lists are chunked so memory stays a few bytes per unit."""
        k = self.k
        n = n_units - k + 1
        out = array("Q")
        if n <= 0:
            return out
        key = self._salt
        blake = hashlib.blake2b
        # hash each distinct unit once (keyed), then each shingle over its k unit digests
        cache: dict[str, bytes] = {}
        buf = bytearray()
        for t in expand(items):
            d = cache.get(t)
            if d is None:
                d = blake(t.encode("utf-8"), key=key, digest_size=_UNIT_BYTES).digest()
                cache[t] = d
            buf += d
        del cache
        mv = memoryview(buf)
        w = _UNIT_BYTES * k
        step = _UNIT_BYTES * _HASH_CHUNK
        for base in range(0, _UNIT_BYTES * n, step):
            top = min(base + step, _UNIT_BYTES * n)
            out.frombytes(b"".join([
                blake(mv[o:o + w], key=key, digest_size=_HASH_BYTES, person=b"shingle").digest()
                for o in range(base, top, _UNIT_BYTES)
            ]))
        mv.release()
        if sys.byteorder == "big":
            out.byteswap()
        return out

    # -- public API ----------------------------------------------------------------------------

    def add(self, text: str, *, source: str) -> int:
        """Fingerprint ``text`` as delivered by ``source``; returns the number of new shingles."""
        if not isinstance(text, str):
            raise TypeError("text must be str")
        if not isinstance(source, str) or not source:
            raise ValueError("source must be a non-empty string")
        before = len(self._map)
        self._add_plain(text, self._sid(source))
        for _, _, suffix, plain in decode_layers(text, depth=self.decode_depth):
            self._add_plain(plain, self._sid(source + suffix))
        return len(self._map) - before

    def _sid(self, source: str) -> int:
        sid = self._source_ids.get(source)
        if sid is None:
            sid = len(self._sources)
            self._sources.append(source)
            self._source_ids[source] = sid
        return sid

    def _add_plain(self, text: str, sid: int) -> None:
        m = self._map
        items, starts, _ = segment(text)
        for h in self._hashes(items, len(starts)):
            cur = m.get(h)
            if cur is None:
                m[h] = sid
            elif isinstance(cur, int):
                if cur != sid:
                    m[h] = (cur, sid)
            elif sid not in cur:
                m[h] = cur + (sid,)

    def scan(self, text: str) -> list[Span]:
        """Spans of ``text`` (original offsets) made of >= min_run consecutive stored shingles."""
        if not isinstance(text, str):
            raise TypeError("text must be str")
        if not self._map:
            return []
        spans = self._scan_plain(text)
        layers = decode_layers(text, depth=self.decode_depth)
        if not layers:
            return spans
        for start, end, _, plain in layers:
            inner = self._scan_plain(plain)
            if inner:
                srcs: list[str] = []
                for sp in inner:
                    srcs.extend(x for x in sp.sources if x not in srcs)
                spans.append(Span(start, end, tuple(srcs), sum(sp.shingles for sp in inner)))
        return _merge(sorted(spans, key=lambda sp: (sp.start, sp.end)))

    def _scan_plain(self, text: str) -> list[Span]:
        units_text, starts, ends = segment(text)
        hs = self._hashes(units_text, len(starts))
        m = self._map
        k = self.k
        # runs of consecutive matching shingle indices (match flags as bytes, runs found by re)
        flags = bytes(map(m.__contains__, hs))
        runs = [(r.start(), r.end() - 1) for r in re.finditer(rb"\x01{%d,}" % self.min_run, flags)]
        if not runs:
            return []
        # merge runs whose unit ranges overlap or are separated by at most k units: a quote
        # edited in a few places stays one span (the edited words are marked too: fail-safe)
        groups: list[list[tuple[int, int]]] = [[runs[0]]]
        for r in runs[1:]:
            prev_last_unit = groups[-1][-1][1] + k - 1
            if r[0] - prev_last_unit - 1 <= k:
                groups[-1].append(r)
            else:
                groups.append([r])
        spans = []
        for g in groups:
            a, d = g[0][0], g[-1][1]
            counts: Counter[int] = Counter()
            nsh = 0
            for (x, y) in g:
                for idx in range(x, y + 1):
                    nsh += 1
                    v = m[hs[idx]]
                    if isinstance(v, int):
                        counts[v] += 1
                    else:
                        counts.update(v)
            # most frequent first; ties: earliest delivered source first
            names = sorted(counts, key=lambda s: (-counts[s], s))
            start = min(starts[a:d + k])
            end = max(ends[a:d + k])
            spans.append(Span(start, end, tuple(self._sources[s] for s in names), nsh))
        # offsets of merged groups can touch/overlap only through shared chars of trigram units
        return _merge(spans)

    def __len__(self) -> int:
        return len(self._map)

    @property
    def sources(self) -> tuple[str, ...]:
        return tuple(self._sources)

    # -- persistence ---------------------------------------------------------------------------

    def save(self, path: str) -> None:
        """Write JSON lines: a header, then records of base64-packed 64-bit hashes per source.

        Contains the salt, parameters, source names and keyed hashes; never input text.
        """
        by_source: dict[int, list[int]] = {i: [] for i in range(len(self._sources))}
        for h, v in self._map.items():
            if isinstance(v, int):
                by_source[v].append(h)
            else:
                for sid in v:
                    by_source[sid].append(h)
        header = {
            "format": FORMAT,
            "version": VERSION,
            "k": self.k,
            "min_run": self.min_run,
            "hash": "blake2b-64-keyed",
            "salt": self._salt.hex(),
            "sources": self._sources,
        }
        d = os.path.dirname(os.path.abspath(path))
        fd, tmp = tempfile.mkstemp(prefix=".taint-", dir=d)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(header, ensure_ascii=True) + "\n")
                for sid, hs in by_source.items():
                    hs.sort()
                    for c in range(0, len(hs), _CHUNK):
                        chunk = hs[c:c + _CHUNK]
                        blob = array("Q", chunk)
                        if sys.byteorder == "little":
                            blob.byteswap()
                        blob = blob.tobytes()
                        f.write(json.dumps({"s": sid, "h": base64.b64encode(blob).decode("ascii")}) + "\n")
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @classmethod
    def load(cls, path: str) -> "TaintStore":
        with open(path, encoding="utf-8") as f:
            lines = iter(f)
            try:
                header = json.loads(next(lines))
            except StopIteration:
                raise ValueError(f"{path}: empty taint store") from None
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}: bad header: {e}") from None
            if not isinstance(header, dict) or header.get("format") != FORMAT:
                raise ValueError(f"{path}: not a mast.taint store")
            if header.get("version") != VERSION:
                raise ValueError(f"{path}: unsupported version {header.get('version')!r}")
            try:
                store = cls(k=header["k"], min_run=header["min_run"], salt=bytes.fromhex(header["salt"]))
                sources = header["sources"]
                if not isinstance(sources, list) or not all(isinstance(s, str) and s for s in sources):
                    raise ValueError("bad sources")
            except (KeyError, TypeError, ValueError) as e:
                raise ValueError(f"{path}: bad header: {e}") from None
            for s in sources:
                if s in store._source_ids:
                    raise ValueError(f"{path}: duplicate source {s!r}")
                store._source_ids[s] = len(store._sources)
                store._sources.append(s)
            m = store._map
            for lineno, line in enumerate(lines, 2):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    sid = rec["s"]
                    blob = base64.b64decode(rec["h"], validate=True)
                    if not isinstance(sid, int) or not 0 <= sid < len(sources) or len(blob) % _HASH_BYTES:
                        raise ValueError("bad record")
                except (json.JSONDecodeError, KeyError, TypeError, ValueError) as e:
                    raise ValueError(f"{path}:{lineno}: bad record: {e}") from None
                for (h,) in struct.iter_unpack(">Q", blob):
                    cur = m.get(h)
                    if cur is None:
                        m[h] = sid
                    elif isinstance(cur, int):
                        if cur != sid:
                            m[h] = (cur, sid)
                    elif sid not in cur:
                        m[h] = cur + (sid,)
        return store
