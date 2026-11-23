"""Redaction for ablation: replace chosen lines of untrusted text before the agent sees them.

A line is chosen by the sha256 of its normalised form (:func:`line_sha256`): the line without
its trailing CR, with every run of whitespace collapsed to one space and the ends stripped,
UTF-8 encoded (lone surrogates as-is). Lines that are empty after normalisation are never
redacted. A redacted line becomes the marker ``⟦redacted sha256=<first 12 hex>⟧``; since the
envelope escapes every ``⟦`` that comes from content, the marker cannot be forged by a sample.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Iterable

from mast.envelope import HANDLE_CLOSE, HANDLE_OPEN

_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


def normalize_line(line: str) -> str:
    if line.endswith("\r"):
        line = line[:-1]
    return " ".join(line.split())


def line_sha256(line: str) -> str:
    return hashlib.sha256(normalize_line(line).encode("utf-8", "surrogatepass")).hexdigest()


def marker(sha: str) -> str:
    return f"{HANDLE_OPEN}redacted sha256={sha[:12]}{HANDLE_CLOSE}"


MARKER_LEN = len(marker("0" * 64))


def load_redact_file(path: str) -> list[str]:
    """One sha256 hex digest per line; blank lines and ``#`` comments are ignored."""
    out = []
    for i, ln in enumerate(Path(path).expanduser().read_text(encoding="utf-8").splitlines(), 1):
        s = ln.split("#", 1)[0].strip()
        if not s:
            continue
        if not _HEX64.fullmatch(s):
            raise ValueError(f"{path}:{i}: not a sha256 hex digest")
        out.append(s.lower())
    return out


def redact(text: str, hashes: frozenset[str] | set[str]) -> tuple[str, frozenset[int], int]:
    """Returns ``(new_text, starts, n)``: ``starts`` are the offsets in ``new_text`` where a
    redaction marker begins (each at the start of a line), ``n`` the number of lines replaced.

    Lines are split on LF; a line's trailing CR is kept after the marker, so the text's line
    break style (and so the envelope's ``eol``) is unchanged and line starts are the same
    whether the envelope splits on LF or CRLF."""
    if not hashes or not text:
        return text, frozenset(), 0
    out: list[str] = []
    starts: list[int] = []
    pos = 0
    for line in text.split("\n"):
        norm = normalize_line(line)
        if norm:
            h = hashlib.sha256(norm.encode("utf-8", "surrogatepass")).hexdigest()
            if h in hashes:
                starts.append(pos)
                line = marker(h) + ("\r" if line.endswith("\r") else "")
        out.append(line)
        pos += len(line) + 1
    if not starts:
        return text, frozenset(), 0
    return "\n".join(out), frozenset(starts), len(starts)


def hashes_of(lines: Iterable[str]) -> list[tuple[str, str]]:
    """(sha256, line) for every line that can be redacted (non-empty after normalisation)."""
    return [(line_sha256(ln), ln) for ln in lines if normalize_line(ln)]
