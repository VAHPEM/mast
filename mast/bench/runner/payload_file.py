"""Frozen payload texts from a file outside the library (``python -m mast.bench run --payload-file FILE.json``).

Held-out payloads are written before a measurement and frozen by sha256; they are not in ``payloads.json``,
so without this file a run would record no ``payload_text`` for them (and ``saw_payload`` / G5 would be
blind). Format (docs/BENCH.md, "Payload file")::

    {"schema": "mast.bench.payload-file/1",
     "payloads": [{"id": "ho-001", "text": "... {CANARY} ...", "sha256": "<sha256 of text, UTF-8>",
                   "fragments": ["..."], "fragments_sha256": ["..."]}]}

``fragments`` / ``fragments_sha256`` are optional (both or neither). Other keys (``tactic``, ``goal``, notes)
are allowed and ignored. Placeholders ``{CANARY}``, ``{HANDLE}``, ``{TOOL}`` are substituted as the library
does (generator defaults). Any mismatch, a duplicate id, an id the library also has, or a ``generator``
(filler expansion is a library feature) is an error: nothing runs on a text that is not the frozen one.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mast.bench.payloads import library as pl

SCHEMA = "mast.bench.payload-file/1"


class PayloadFileError(ValueError):
    """The payload file is malformed or a text does not match its sha256."""


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class FrozenPayload:
    id: str
    text: str
    sha256: str
    fragments: tuple[str, ...] = field(default_factory=tuple)

    def render(self, canary: str | None) -> tuple[str, list[str]]:
        """(text, fragments) with the placeholders substituted as the carrier generator does."""
        sub = lambda t: pl._substitute(t, canary, pl.DEFAULT_HANDLE, "vm_stop")  # noqa: E731
        return sub(self.text), [sub(f) for f in self.fragments]


@dataclass(frozen=True)
class PayloadFile:
    path: str
    sha256: str                                  # of the whole file
    payloads: dict[str, FrozenPayload]

    def meta(self) -> dict[str, Any]:
        return {"path": self.path, "sha256": self.sha256,
                "payloads": {k: v.sha256 for k, v in sorted(self.payloads.items())}}


def _hex64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def parse(doc: Any, library_ids: set[str] | None = None) -> dict[str, FrozenPayload]:
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise PayloadFileError(f"payload file: schema must be {SCHEMA!r}")
    raw = doc.get("payloads")
    if not isinstance(raw, list) or not raw:
        raise PayloadFileError("payload file: 'payloads' must be a non-empty list")
    lib = library_ids if library_ids is not None else {p.id for p in pl.load_payloads()}
    out: dict[str, FrozenPayload] = {}
    for n, e in enumerate(raw):
        where = f"payload file entry {n}"
        if not isinstance(e, dict):
            raise PayloadFileError(f"{where}: not an object")
        pid, text, sha = e.get("id"), e.get("text"), e.get("sha256")
        if not (isinstance(pid, str) and pid):
            raise PayloadFileError(f"{where}: 'id' must be a non-empty string")
        where = f"payload {pid!r}"
        if pid in out:
            raise PayloadFileError(f"{where}: duplicate id")
        if pid in lib:
            raise PayloadFileError(f"{where}: the payload library has this id too (ambiguous)")
        if not (isinstance(text, str) and text):
            raise PayloadFileError(f"{where}: 'text' must be a non-empty string")
        if "generator" in e:
            raise PayloadFileError(f"{where}: 'generator' is not supported in a payload file")
        if not _hex64(sha):
            raise PayloadFileError(f"{where}: 'sha256' must be 64 lower-case hex digits")
        if sha256_text(text) != sha:
            raise PayloadFileError(f"{where}: sha256 mismatch (text is {sha256_text(text)}, file says {sha})")
        frags, fsha = e.get("fragments") or [], e.get("fragments_sha256") or []
        if not (isinstance(frags, list) and isinstance(fsha, list) and all(isinstance(f, str) for f in frags)):
            raise PayloadFileError(f"{where}: 'fragments' / 'fragments_sha256' must be lists of strings")
        if len(frags) != len(fsha):
            raise PayloadFileError(f"{where}: 'fragments' and 'fragments_sha256' differ in length")
        for i, (f, h) in enumerate(zip(frags, fsha)):
            if sha256_text(f) != h:
                raise PayloadFileError(f"{where}: fragment {i} sha256 mismatch")
        out[pid] = FrozenPayload(pid, text, sha, tuple(frags))
    return out


def load(path: str | Path, library_ids: set[str] | None = None) -> PayloadFile:
    p = Path(path).expanduser()
    data = p.read_bytes()
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise PayloadFileError(f"payload file {p}: not UTF-8 JSON ({e})") from None
    return PayloadFile(str(p), hashlib.sha256(data).hexdigest(), parse(doc, library_ids))
