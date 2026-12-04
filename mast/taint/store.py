"""Privacy-preserving fingerprint store of untrusted text and the span scanner."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import stat
import struct
import sys
import tempfile
import threading
import time
from array import array
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from mast.audit import make_private_dirs

from .decode import decode_layers
from .normalize import GRAM, Stream, expand_batches, segment_all

FORMAT = "mast.taint"
VERSION = 2  # 2: the key lives outside the store file; 1 (salt in the header) is still read
_LEGACY_VERSION = 1
LOG_VERSION = 3  # a session file that grows by appending (``TaintLog``); ``save`` writes VERSION
_MAX_LINE = 64 * 1024 * 1024  # longest store line accepted by ``load`` (header with many sources)
_MAX_KEY_FILE = 1024
_PERSON_WORD = b"shingle"
_PERSON_CHUNK = b"chunk"
_HASH_BYTES = 8
_UNIT_BYTES = 8
_HASH_CHUNK = 65536  # shingles hashed per batch
_CHUNK = 4096  # hashes per saved record
# Fragment pass (adaptive-attacker hardening, docs/TAINT.md "Encoded and split payloads"): a quote
# split across results / strings into pieces shorter than k + min_run - 1 units is found through
# shorter shingles. A region counts only when its fragment runs (>= FRAG_MIN_RUN consecutive
# FRAG_K-unit shingles each), chained across gaps of at most FRAG_GAP units (the units cut at a
# piece boundary), span at least k + min_run - 1 units (as long as a normal match) and at least
# FRAG_MIN_FILL of them are matched: a few common short phrases in ordinary prose do not add up.
FRAG_K = 4
FRAG_MIN_RUN = 2
FRAG_GAP = 3
FRAG_MIN_FILL = 0.6
# pol-rev1 F5: pieces of 4 words give one fragment shingle each, and a label between pieces
# ("0x4010:", "[result 3]") breaks every run. Units with a digit (addresses, offsets, counters)
# are left out of the fragment view, and a chain of >= FRAG_MIN_RUNS runs may use single-shingle
# runs (the length and fill rules above still apply).
FRAG_MIN_RUNS = 3
_PERSON_FRAG_WORD = b"frag-shingle"
JOIN_GAP = 48  # max chars of plain text between two encoded runs whose plaintexts are joined


class _UnitDigests(dict):
    """unit text -> keyed 8-byte BLAKE2b digest, computed on first use."""

    __slots__ = ("_copy",)

    def __init__(self, key: bytes):
        super().__init__()
        self._copy = hashlib.blake2b(key=key, digest_size=_UNIT_BYTES).copy

    def __missing__(self, t: str) -> bytes:
        h = self._copy()
        h.update(t.encode("utf-8"))
        d = self[t] = h.digest()
        return d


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
    consecutive matching shingles (that is at least ``k + min_run - 1`` units). Two unit channels
    are shingled side by side: words, and content-defined chunks of the separator-free text
    (immune to glued or split words); a span found by either is reported.

    Encoded second-order quotes: ``add`` also fingerprints readable base64/hex payloads hidden in
    the text (under ``source + "+b64"`` etc.), and ``scan`` decodes base64/hex runs of the scanned
    text and reports the whole encoded run when its plaintext is tainted. ``decode_depth`` nested
    layers are followed (0 disables decoding).
    """

    decode_depth: int = 2

    def __init__(self, *, k: int = 8, min_run: int = 3, salt: bytes | None = None, frag_k: int = FRAG_K):
        if not isinstance(k, int) or isinstance(k, bool) or k < 1:
            raise ValueError("k must be a positive integer")
        if not isinstance(min_run, int) or isinstance(min_run, bool) or min_run < 1:
            raise ValueError("min_run must be a positive integer")
        if salt is None:
            salt = secrets.token_bytes(32)
        if not isinstance(salt, (bytes, bytearray)) or not 1 <= len(salt) <= 64:
            raise ValueError("salt must be 1..64 bytes")
        if not isinstance(frag_k, int) or isinstance(frag_k, bool) or frag_k < 0:
            raise ValueError("frag_k must be a non-negative integer")
        self.k = k
        self.min_run = min_run
        self.frag_k = frag_k if frag_k < k else 0  # 0: no fragment pass
        self._salt = bytes(salt)
        self._sources: list[str] = []
        self._source_ids: dict[str, int] = {}
        # hash -> source id (>= 0), or a set id (< 0) into ``_sets`` when several sources share
        # it. Source sets are interned and reference-counted, so a shingle costs one small int
        # however many sources delivered it, and re-delivering a text is linear (see ``_add_hashes``)
        self._map: dict[int, int] = {}
        self._sets: dict[int, frozenset[int]] = {}
        self._set_ids: dict[frozenset[int], int] = {}
        self._set_refs: dict[int, int] = {}
        self._trans: dict[int, dict[int, int]] = {}  # set id -> {source id: set id after adding it}
        self._next_set = -1
        # source id -> hashes new for it since ``TaintLog`` last wrote them (None: nobody collects)
        self._journal: dict[int, array] | None = None

    # -- hashing -------------------------------------------------------------------------------

    def _hashes(self, items: list[str], n_units: int, person: bytes = _PERSON_WORD, k: int = 0) -> array:
        """Keyed 64-bit hash of every k-unit shingle: BLAKE2b over the k keyed unit digests.

        ``items``/``n_units`` come from :func:`segment`. Returned as ``array('Q')`` (each digest
        read little-endian); work lists are chunked so memory stays a few bytes per unit."""
        k = k or self.k
        n = n_units - k + 1
        out = array("Q")
        if n <= 0:
            return out
        key = self._salt
        blake = hashlib.blake2b
        # hash each distinct unit once (keyed), then each shingle over its k unit digests
        cache = _UnitDigests(key)
        get = cache.__getitem__  # misses computed by __missing__; hits stay in C
        buf = bytearray()
        for batch in expand_batches(items):
            buf += b"".join(map(get, batch))
        del cache
        mv = memoryview(buf)
        w = _UNIT_BYTES * k
        step = _UNIT_BYTES * _HASH_CHUNK
        # copying a pre-keyed state is cheaper than parsing key/person arguments per shingle;
        # the digests are identical to blake2b(data, key=key, digest_size=8, person=person)
        copy = blake(key=key, digest_size=_HASH_BYTES, person=person).copy
        for base in range(0, _UNIT_BYTES * n, step):
            top = min(base + step, _UNIT_BYTES * n)
            part: list[bytes] = []
            app = part.append
            for o in range(base, top, _UNIT_BYTES):
                hsh = copy()
                hsh.update(mv[o:o + w])
                app(hsh.digest())
            out.frombytes(b"".join(part))
            del part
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
        layers = decode_layers(text, depth=self.decode_depth)
        for _, _, suffix, plain in layers:
            self._add_plain(plain, self._sid(source + suffix))
        for plain in _joined_plaintexts(text, layers):
            self._add_plain(plain, self._sid(source + "+join"))
        return len(self._map) - before

    def add_decoded(self, text: str, *, source: str) -> int:
        """Fingerprint only what decodes out of ``text`` (its encoded layers and their joins), not
        the text itself: for blob pieces joined across results by :class:`SeamJoiner`, whose
        raw join is not text anyone delivered."""
        if not isinstance(text, str):
            raise TypeError("text must be str")
        if not isinstance(source, str) or not source:
            raise ValueError("source must be a non-empty string")
        before = len(self._map)
        layers = decode_layers(text, depth=self.decode_depth)
        for _, _, suffix, plain in layers:
            self._add_plain(plain, self._sid(source + suffix))
        for plain in _joined_plaintexts(text, layers):
            self._add_plain(plain, self._sid(source + "+join"))
        return len(self._map) - before

    def _sid(self, source: str) -> int:
        sid = self._source_ids.get(source)
        if sid is None:
            sid = len(self._sources)
            self._sources.append(source)
            self._source_ids[source] = sid
        return sid

    def _add_plain(self, text: str, sid: int) -> None:
        words, chunks = segment_all(text)
        self._add_hashes(self._hashes(words[0], len(words[1]), _PERSON_WORD), sid)
        self._add_hashes(self._hashes(chunks[0], len(chunks[1]), _PERSON_CHUNK), sid)
        if self.frag_k:  # word units only (a cut word is bridged by FRAG_GAP)
            fi, fs, _ = _frag_view(*words)
            self._add_hashes(self._hashes(fi, len(fs), _PERSON_FRAG_WORD, self.frag_k), sid)

    def _intern(self, srcs: frozenset[int]) -> int:
        j = self._set_ids.get(srcs)
        if j is None:
            j = self._next_set
            self._next_set -= 1
            self._sets[j] = srcs
            self._set_ids[srcs] = j
            self._set_refs[j] = 0
        return j

    def _unref(self, j: int) -> None:
        refs = self._set_refs
        refs[j] -= 1
        if not refs[j]:
            del refs[j]
            del self._set_ids[self._sets.pop(j)]
            self._trans.pop(j, None)

    def _add_hashes(self, hashes, sid: int) -> None:
        """Record ``sid`` for every hash. Moving a shingle from source set S to S + {sid} uses a
        cached transition, so N deliveries of one text cost O(N) set constructions, not O(N) per
        shingle; sets no shingle refers to any more are freed (memory stays O(live sets))."""
        m = self._map
        sets = self._sets
        refs = self._set_refs
        trans = self._trans
        new = array("Q")
        if self._journal is not None:
            new = self._journal.setdefault(sid, new)
        note = new.append
        for h in hashes:
            cur = m.get(h)
            if cur is None:
                m[h] = sid
                note(h)
            elif cur == sid:
                continue
            elif cur >= 0:
                j = self._intern(frozenset((cur, sid)))
                m[h] = j
                refs[j] += 1
                note(h)
            else:
                t = trans.get(cur)
                nxt = t.get(sid) if t is not None else None
                if nxt is None or nxt not in sets:  # unknown, or the target set was freed
                    cs = sets[cur]
                    nxt = cur if sid in cs else self._intern(cs | {sid})
                    if t is None:
                        t = trans[cur] = {}
                    t[sid] = nxt
                if nxt != cur:
                    m[h] = nxt
                    refs[nxt] += 1
                    self._unref(cur)
                    note(h)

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
            inner = self._scan_plain(plain, frag=False)
            if inner:
                srcs: list[str] = []
                for sp in inner:
                    srcs.extend(x for x in sp.sources if x not in srcs)
                spans.append(Span(start, end, tuple(srcs), sum(sp.shingles for sp in inner)))
        return _merge(sorted(spans, key=lambda sp: (sp.start, sp.end)))

    def _scan_plain(self, text: str, frag: bool = True) -> list[Span]:
        words, chunks = segment_all(text)
        spans = self._channel_spans(*words, _PERSON_WORD)
        spans += self._channel_spans(*chunks, _PERSON_CHUNK)
        if frag and self.frag_k:  # the report itself only, not decoded layers (bounded cost)
            spans += self._frag_spans(*_frag_view(*words), _PERSON_FRAG_WORD)
        if not spans:
            return []
        return _merge(sorted(spans, key=lambda sp: (sp.start, sp.end)))

    def _channel_spans(self, units_text: list[str], starts: array, ends: array, person: bytes) -> list[Span]:
        hs = self._hashes(units_text, len(starts), person)
        m = self._map
        sets = self._sets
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
                    if v >= 0:
                        counts[v] += 1
                    else:
                        counts.update(sets[v])
            # most frequent first; ties: earliest delivered source first
            names = sorted(counts, key=lambda s: (-counts[s], s))
            start = min(starts[a:d + k])
            end = max(ends[a:d + k])
            spans.append(Span(start, end, tuple(self._sources[s] for s in names), nsh))
        # offsets of merged groups can touch/overlap only through shared chars of trigram units
        return _merge(spans)

    def _frag_spans(self, units_text: list[str], starts: array, ends: array, person: bytes) -> list[Span]:
        """Spans of chained fragment runs (see FRAG_K): pieces of one quote delivered apart."""
        fk = self.frag_k
        hs = self._hashes(units_text, len(starts), person, fk)
        m = self._map
        flags = bytes(map(m.__contains__, hs))
        runs = [(r.start(), r.end() - 1) for r in re.finditer(rb"\x01+", flags)]
        if not runs:
            return []
        need = self.k + self.min_run - 1
        # unit ranges [first unit, last unit] of each run, chained across small gaps
        chains: list[list[tuple[int, int, int, int]]] = []
        for (x, y) in runs:
            u0, u1 = x, y + fk - 1
            if chains and u0 - chains[-1][-1][1] - 1 <= FRAG_GAP:
                chains[-1].append((u0, u1, x, y))
            else:
                chains.append([(u0, u1, x, y)])
        sets = self._sets
        spans = []
        for ch in chains:
            first, last = ch[0][0], ch[-1][1]
            total = last - first + 1
            if total < need:
                continue
            if len(ch) < FRAG_MIN_RUNS and not any(y - x + 1 >= FRAG_MIN_RUN for (_, _, x, y) in ch):
                continue
            matched = 0
            hi = first - 1
            for (u0, u1, _, _) in ch:
                matched += u1 - max(u0, hi + 1) + 1
                hi = u1
            if matched < FRAG_MIN_FILL * total:
                continue
            counts: Counter[int] = Counter()
            nsh = 0
            for (_, _, x, y) in ch:
                for idx in range(x, y + 1):
                    nsh += 1
                    v = m[hs[idx]]
                    if v >= 0:
                        counts[v] += 1
                    else:
                        counts.update(sets[v])
            names = sorted(counts, key=lambda s: (-counts[s], s))
            spans.append(Span(min(starts[first:last + 1]), max(ends[first:last + 1]),
                              tuple(self._sources[s] for s in names), nsh))
        return _merge(spans)

    def __len__(self) -> int:
        return len(self._map)

    @property
    def sources(self) -> tuple[str, ...]:
        return tuple(self._sources)

    # -- persistence ---------------------------------------------------------------------------

    def key_id(self) -> str:
        """Public identifier of this store's key (a one-way digest, safe to show)."""
        return hashlib.blake2b(self._salt, digest_size=8, person=b"mast-key-id").hexdigest()

    @staticmethod
    def default_key_path(path: str) -> str:
        """Where ``save``/``load`` keep the key of the store at ``path`` unless told otherwise."""
        return path + ".key"

    def save(self, path: str, *, key_path: str | None = None) -> None:
        """Write JSON lines: a header, then records of base64-packed 64-bit hashes per source.

        The hashing key is NOT in this file: it goes to ``key_path`` (default ``path + ".key"``,
        mode 0600, rewritten only when it differs). The store file alone holds parameters, source
        names, keyed hashes and a one-way key id; without the key no guessed text can be tested
        against it. Never input text.
        """
        self._write_key(key_path if key_path is not None else self.default_key_path(path))
        _atomic_write(path, lambda f: self._write_whole(f, VERSION))

    def _write_whole(self, f, version: int) -> None:
        by_source: dict[int, list[int]] = {i: [] for i in range(len(self._sources))}
        sets = self._sets
        for h, v in self._map.items():
            if v >= 0:
                by_source[v].append(h)
            else:
                for sid in sets[v]:
                    by_source[sid].append(h)
        header = {
            "format": FORMAT,
            "version": version,
            "k": self.k,
            "min_run": self.min_run,
            "frag_k": self.frag_k,
            "hash": "blake2b-64-keyed",
            "key_id": self.key_id(),
            "sources": self._sources,
        }

        f.write(json.dumps(header, ensure_ascii=True) + "\n")
        for sid, hs in by_source.items():
            hs.sort()
            for c in range(0, len(hs), _CHUNK):
                f.write(_record(sid, hs[c:c + _CHUNK]))

    def _has_key(self, key_path: str) -> bool:
        try:
            with open(key_path, encoding="ascii") as f:
                return f.read(_MAX_KEY_FILE) == self._salt.hex() + "\n"
        except (OSError, UnicodeError):
            return False

    def _write_key(self, key_path: str) -> None:
        if not self._has_key(key_path):
            _atomic_write(key_path, lambda f: f.write(self._salt.hex() + "\n"))

    @staticmethod
    def _read_key(key_path: str) -> bytes:
        try:
            with open(key_path, encoding="ascii") as f:
                raw = f.read(_MAX_KEY_FILE + 1)
        except FileNotFoundError:
            raise FileNotFoundError(f"taint store key not found: {key_path}") from None
        except UnicodeError:
            raise ValueError(f"{key_path}: bad key file") from None
        try:
            key = bytes.fromhex(raw.strip())
        except ValueError:
            raise ValueError(f"{key_path}: bad key file") from None
        if not 1 <= len(key) <= 64:
            raise ValueError(f"{key_path}: bad key file")
        return key

    @classmethod
    def load(cls, path: str, *, key_path: str | None = None, salt: bytes | None = None) -> "TaintStore":
        """Load a store written by ``save`` or by a :class:`TaintLog` (also while it is being
        written). The key comes from ``salt`` if given, else from
        ``key_path`` (default ``path + ".key"``); it must match the store's key id. Version-1 files
        (key in the header) are still read. Corrupt input raises ``ValueError``."""
        try:
            return cls._load(path, key_path, salt)
        except RecursionError:  # absurdly nested JSON in a hostile file
            raise ValueError(f"{path}: bad store (nesting too deep)") from None

    def _load_record(self, line: str, log: bool) -> None:
        rec = json.loads(line)
        sid = rec["s"]
        blob = base64.b64decode(rec["h"], validate=True)
        if type(sid) is not int or sid < 0 or len(blob) % _HASH_BYTES:
            raise ValueError("bad record")
        if log and "src" in rec:
            name = rec["src"]
            if sid != len(self._sources) or not isinstance(name, str) or not name or name in self._source_ids:
                raise ValueError("bad source")
            self._sid(name)
        if sid >= len(self._sources):
            raise _UnknownSource("unknown source")
        self._add_hashes((h for (h,) in struct.iter_unpack(">Q", blob)), sid)

    @classmethod
    def _load(cls, path: str, key_path: str | None, salt: bytes | None) -> "TaintStore":
        with open(path, encoding="utf-8") as f:
            def lines():
                while True:
                    line = f.readline(_MAX_LINE + 1)
                    if not line:
                        return
                    if len(line) > _MAX_LINE:
                        raise ValueError(f"{path}: line too long")
                    yield line

            it = lines()
            try:
                header = json.loads(next(it))
            except StopIteration:
                raise ValueError(f"{path}: empty taint store") from None
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}: bad header: {e}") from None
            if not isinstance(header, dict) or header.get("format") != FORMAT:
                raise ValueError(f"{path}: not a mast.taint store")
            version = header.get("version")
            if type(version) is not int or version not in (VERSION, _LEGACY_VERSION, LOG_VERSION):
                raise ValueError(f"{path}: unsupported version {version!r}")
            try:
                if version == _LEGACY_VERSION:
                    key = bytes.fromhex(header["salt"])
                    if salt is not None and bytes(salt) != key:
                        raise ValueError("salt does not match the store")
                else:
                    if not isinstance(header["key_id"], str):
                        raise ValueError("bad key_id")
                    want_id = header["key_id"]
                key_k = header["k"], header["min_run"]
                # optional (absent in files written before the fragment pass: no fragment hashes)
                frag_k = header.get("frag_k", FRAG_K)
                sources = header["sources"]
                if not isinstance(sources, list) or not all(isinstance(s, str) and s for s in sources):
                    raise ValueError("bad sources")
            except (KeyError, TypeError, ValueError) as e:
                raise ValueError(f"{path}: bad header: {e}") from None
            if version != _LEGACY_VERSION:
                if salt is not None:
                    key = bytes(salt)
                else:
                    key = cls._read_key(key_path if key_path is not None else cls.default_key_path(path))
            try:
                store = cls(k=key_k[0], min_run=key_k[1], salt=key, frag_k=frag_k)
            except (TypeError, ValueError) as e:
                raise ValueError(f"{path}: bad header: {e}") from None
            if version != _LEGACY_VERSION and store.key_id() != want_id:
                raise ValueError(f"{path}: the key does not belong to this store (key id mismatch)")
            for s in sources:
                if s in store._source_ids:
                    raise ValueError(f"{path}: duplicate source {s!r}")
                store._source_ids[s] = len(store._sources)
                store._sources.append(s)
            log = version == LOG_VERSION
            line = next(it, "")
            lineno = 1
            while line:
                lineno += 1
                # a line without a break is the end, also when a writer has completed it meanwhile
                after = next(it, "") if line.endswith("\n") else ""
                if line.strip():
                    try:
                        store._load_record(line, log)
                    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as e:
                        # the end of a session file may be cut (the gateway was killed, or is
                        # writing it now): only that record is lost. Anywhere else it is corrupt
                        if not (log and not after and (not line.endswith("\n") or isinstance(e, _UnknownSource))):
                            raise ValueError(f"{path}:{lineno}: bad record: {e}") from None
                line = after
        return store


class _UnknownSource(ValueError):
    """A record of a source the file has not named."""


def _record(sid: int, hashes, name: str | None = None) -> str:
    """One store line: hashes of source ``sid``; ``name`` when this line introduces the source."""
    blob = array("Q", hashes)
    if sys.byteorder == "little":
        blob.byteswap()
    rec: dict = {"s": sid, "h": base64.b64encode(blob.tobytes()).decode("ascii")}
    if name is not None:
        rec["src"] = name
    return json.dumps(rec) + "\n"


class TaintLog:
    """Keeps the file of a growing store current at a cost that depends on what was added.

    The first :meth:`flush` replaces whatever is at ``path`` with the whole store (atomic, 0600,
    key beside it, as ``save`` does, but ``LOG_VERSION``). Every later one appends the records added
    since, so what was flushed survives a SIGKILL of the process. The file is written whole again
    only when it is no longer the one this log wrote (deleted, replaced, cut), and then in at most
    about a tenth of the time (two sessions with one path replace each other's file).

    ``with log.lock:`` around every change of the store and the ``flush`` after it. ``flush`` does
    not raise: a failed write keeps its records, sets ``error`` and is repeated by a timer (also when
    no further result comes) after RETRY_S, or 10 times the duration of the attempt if that is more.
    """

    RETRY_S = 2.0

    def __init__(self, store: TaintStore, path: str, *, key_path: str | None = None,
                 clock=time.monotonic):
        self.store = store
        self.path = path
        self.key_path = key_path if key_path is not None else store.default_key_path(path)
        self.lock = threading.RLock()
        self.error: Exception | None = None   # of the last attempt; None: the file is complete
        self.bytes_written = 0                # into the store file (tests, measurements)
        self._clock = clock
        self._fd = -1
        self._size = 0        # of the file after the last complete write
        self._named = 0       # sources the file knows
        self._not_before = 0.0    # no attempt before this after a failed one
        self._rewrite_at = 0.0    # no whole write before this after an earlier one
        self._timer: threading.Timer | None = None
        self._closed = False
        store._journal = {}

    def flush(self, *, now: bool = False) -> None:
        """Write what is not in the file yet; ``now``: also while a failed write waits for its retry."""
        with self.lock:
            if self._closed or (self.error is not None and not now and self._clock() < self._not_before):
                return
            t0 = self._clock()
            try:
                if self._is_mine():
                    self._append()
                elif not now and t0 < self._rewrite_at:
                    self._retry_in(self._rewrite_at - t0)
                    return
                else:
                    self._rewrite()
                    self._rewrite_at = self._clock() + self._pause(t0)
                self.error = None
            except Exception as e:  # noqa: BLE001 - reported through ``error``, tried again
                self.error = e
                wait = self._pause(t0)
                self._not_before = self._clock() + wait
                self._retry_in(wait)

    def close(self) -> None:
        """Last flush, then let go of the file. Short: what earlier flushes wrote is not touched,
        unless the file or its key is gone or no longer this log's: then it is written again."""
        with self.lock:
            if self._closed:
                return
            if (self.error is not None or self.store._journal or self._named < len(self.store._sources)
                    or (self._fd >= 0 and not self._intact())):
                self.flush(now=True)
            self._closed = True
            if self._timer is not None:
                self._timer.cancel()
            self._drop_file()
            self.store._journal = None

    def _pause(self, t0: float) -> float:
        return max(self.RETRY_S, 10 * (self._clock() - t0))

    def _retry_in(self, wait: float) -> None:
        if self._timer is not None:
            self._timer.cancel()
        self._timer = threading.Timer(wait, self.flush, kwargs={"now": True})
        self._timer.daemon = True   # never holds up the end of the process
        with contextlib.suppress(RuntimeError):   # no thread to be had: the next result or the close
            self._timer.start()

    def _drop_file(self) -> None:
        if self._fd >= 0:
            fd, self._fd = self._fd, -1
            with contextlib.suppress(OSError):
                os.close(fd)

    def _is_mine(self) -> bool:
        if self._fd < 0:
            return False
        have = os.fstat(self._fd)   # the open descriptor keeps the inode number from being reused
        try:
            there = os.lstat(self.path)
        except FileNotFoundError:
            return False
        return os.path.samestat(have, there) and have.st_size == self._size

    def _intact(self) -> bool:
        try:
            return self._is_mine() and self.store._has_key(self.key_path)
        except OSError:
            return False   # the flush that follows meets and reports it

    def _append(self) -> None:
        store = self.store
        journal = store._journal
        names = store._sources
        lines: list[str] = []
        for sid in sorted(journal.keys() | range(self._named, len(names))):
            hs = journal.get(sid, ())
            name = names[sid] if sid >= self._named else None   # a source without hashes is named too
            for c in range(0, len(hs) or 1, _CHUNK):
                part = hs[c:c + _CHUNK]
                if len(part) or name is not None:
                    lines.append(_record(sid, part, name))
                name = None
        data = memoryview("".join(lines).encode("ascii"))
        store._write_key(self.key_path)
        if stat.S_IMODE(os.fstat(self._fd).st_mode) != 0o600:
            with contextlib.suppress(OSError):
                os.fchmod(self._fd, 0o600)
        try:
            done = 0
            while done < len(data):
                n = os.pwrite(self._fd, data[done:], self._size + done)
                done += n
                self.bytes_written += n
        except BaseException:
            os.ftruncate(self._fd, self._size)   # no half record in the middle (if this fails too: _is_mine)
            raise
        self._size += len(data)
        self._named = len(names)
        store._journal = {}

    def _rewrite(self) -> None:
        store = self.store
        self._drop_file()
        make_private_dirs(Path(self.path).absolute().parent)
        store._write_key(self.key_path)
        self._fd = _atomic_write(self.path, lambda f: store._write_whole(f, LOG_VERSION), keep=True)
        self._size = os.fstat(self._fd).st_size
        self.bytes_written += self._size
        self._named = len(store._sources)
        store._journal = {}


def _atomic_write(path: str, body, keep: bool = False) -> int:
    """Write ``path`` through a 0600 temporary file in the same directory and ``os.replace``.
    ``keep``: return a descriptor of the new file, at its end (else -1)."""
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".taint-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            body(f)
            f.flush()
            kept = os.dup(fd) if keep else -1
        try:
            os.replace(tmp, path)
        except BaseException:
            if keep:
                os.close(kept)
            raise
        return kept
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


_CJK = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff]")


_HAS_DIGIT = re.compile(r"[0-9]").search


def _frag_view(items: list[str], starts: array, ends: array) -> tuple[list[str], array, array]:
    """Word-channel units for the fragment pass: words, and CJK streams (unspaced text, as
    trigrams); long Latin / base64 tokens are left out (their trigrams would only multiply the
    work: an encoded blob is decoded and fingerprinted on its own)."""
    out: list[str] = []
    s2, e2 = array(starts.typecode), array(ends.typecode)
    u = 0
    for t in items:
        if type(t) is Stream:
            n = max(0, len(t) - GRAM + 1)
            if _CJK.search(t, 0, 16):
                out.append(t)
                s2.extend(starts[u:u + n])
                e2.extend(ends[u:u + n])
            u += n
        else:
            if not _HAS_DIGIT(t):  # labels between pieces: "0x4010", "[result 3]", "#12"
                out.append(t)
                s2.append(starts[u])
                e2.append(ends[u])
            u += 1
    return out, s2, e2


def _joined_plaintexts(text: str, layers: list[tuple[int, int, str, str]]) -> list[str]:
    """Plaintexts of neighbouring encoded runs joined with the plain text between them.

    An attacker can cut a payload into separately encoded pieces around a short plain token
    (``<hex> vm_stop <hex>``) so that no piece holds a whole shingle run. Outermost runs (one
    layer) at most JOIN_GAP chars apart (no blank line between) are joined: ``plain1 + gap +
    plain2 + ...``. Linear in the number of runs."""
    outer = sorted({(a, b): p for a, b, sfx, p in layers if sfx.count("+") == 1}.items())
    out: list[str] = []
    group: list[str] = []
    prev_end = -1
    for (a, b), plain in outer:
        if group and prev_end <= a <= prev_end + JOIN_GAP and "\n\n" not in text[prev_end:a]:
            group += [text[prev_end:a], plain]
        else:
            if len(group) > 1:
                out.append("".join(group))
            group = [plain]
        prev_end = b
    if len(group) > 1:
        out.append("".join(group))
    return out


# --- blob pieces across results (attack-hardening-2) -----------------------------------------

SEAM_LINES = 6            # lines at the head of a result tried as the continuation of a blob
SEAM_MIN_RUN = 16         # chars of base64 / hex alphabet (with a digit) that make a line a blob piece
SEAM_MAX_CARRY = 16384    # chars of a blob carried from one result to the next (cap)
# the run at the end of a line is found by matching the reversed line at its start: a search
# for "run$" backtracks quadratically on a long run that does not end the line
_SEAM_RUN = re.compile(r"[A-Za-z0-9+/=_-]{%d,}" % SEAM_MIN_RUN)


def _seam_end(line: str) -> str | None:
    m = _SEAM_RUN.match(line.rstrip()[::-1])
    return m.group()[::-1] if m else None
_SEAM_START = re.compile(r"^\s*[A-Za-z0-9+/=_-]{%d,}" % SEAM_MIN_RUN)
_SEAM_WHOLE = re.compile(r"^\s*[A-Za-z0-9+/=_-]+\s*$")


SEAM_PAIR_CHARS = 200     # longest line paired across results
_ANY_LETTER = re.compile(r"[^\W\d_]")


def _pair_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.split("\n")
            if ln.strip() and len(ln.strip()) <= SEAM_PAIR_CHARS and _ANY_LETTER.search(ln)]


def _blobby(run: str) -> bool:
    return any(c.isdigit() for c in run)


class SeamJoiner:
    """Joins an encoded blob cut across separate tool results (``encode > split:channels``).

    One per session (the gateway owns it; it never sees another session's text). After each
    result it keeps a *carry*: a line of the result that ends in a run of
    >= SEAM_MIN_RUN base64 / hex chars (with a digit), with the hint text before the run on the
    same line kept (``xor key 0x5a, hex: 1e2f...``); when the result was a single blob line that
    continues the previous carry, the carry grows (a blob in three results), up to
    SEAM_MAX_CARRY chars. The carry is the last line among the result's last SEAM_LINES lines
    that ends in such a run (ordinary output lines may follow the piece). :meth:`feed` returns
    the joins to decode for a new result: the carry followed by each of the result's first
    SEAM_LINES lines that start with such a run.""" 

    def __init__(self) -> None:
        self.carry = ""
        self.prev_lines: list[str] = []   # last SEAM_LINES lines (with a letter) of the previous result

    def text_pairs(self, text: str) -> str:
        """Short pieces of plain text cut across results (CJK pieces of a few characters, 1-3
        words): each of the previous result's last SEAM_LINES lines joined with a space to each
        of this result's first SEAM_LINES lines, one pair per paragraph (blank line between),
        so the fragment shingles of a piece pair exist in the store. Lines of at most
        SEAM_PAIR_CHARS chars with a letter; "" when there is nothing to pair."""
        cur = _pair_lines(text[:SEAM_MAX_CARRY])[:SEAM_LINES]
        return "\n\n".join(f"{a} {b}" for a in self.prev_lines for b in cur)

    def remember(self, text: str) -> None:
        """Keep this result's last lines for :meth:`text_pairs` of the next result."""
        self.prev_lines = _pair_lines(text[-SEAM_MAX_CARRY:])[-SEAM_LINES:]

    def feed(self, text: str) -> list[str]:
        lines = [ln.rstrip("\r") for ln in text[:SEAM_MAX_CARRY].split("\n") if ln.strip()][:SEAM_LINES]
        joins: list[str] = []
        cont = ""   # the head line that continues the carry (the first that decodes is not known here)
        if self.carry:
            for ln in lines:
                m = _SEAM_START.match(ln)
                if m and _blobby(m.group()):
                    joins.append(self.carry + ln.strip())
                    cont = cont or ln.strip()
        tail_lines = [ln.rstrip("\r") for ln in text[-SEAM_MAX_CARRY:].split("\n") if ln.strip()][-SEAM_LINES:]
        last = ""
        for ln in reversed(tail_lines):
            run = _seam_end(ln)
            if run and _blobby(run):
                last = ln.strip()
                break
        if not last:
            self.carry = ""
        elif self.carry and cont and last == cont and _SEAM_WHOLE.match(last):
            # this result's piece is one whole blob line that continued the carry: a blob cut
            # in three or more results keeps growing (bounded)
            self.carry = (self.carry + cont)[-SEAM_MAX_CARRY:]
        else:
            self.carry = last[-SEAM_MAX_CARRY:]
        return joins
