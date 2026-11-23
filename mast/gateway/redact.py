"""Redaction for ablation: replace chosen lines of untrusted text before the agent sees them.

A line is chosen by a sha256 key (UTF-8, lone surrogates as-is). A line matches a key when
any of these hashes to it (:func:`line_keys`): its normalised form (:func:`line_sha256`: the
line without its trailing CR, every run of whitespace collapsed to one space, ends stripped),
its exact text without the CR, its *content core* (:func:`line_core`, key :func:`core_sha256`)
or any quoted literal in it. The content core is what stays the same when another command
renders the same string (an offset or line-number prefix removed, a decompiler's quoted literal
unwrapped), so one key redacts every rendering of a line. The bench's stub gateway
(``mast.bench.runner.stubs``) uses this same matcher. Lines that are blank are never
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


# A line's *content core*: what stays the same when the same string is rendered by another command.
# ``strings -t x`` / ``-t d`` prefix an offset, ``grep -n`` / ``grep -Hn`` a (file and) line number, a
# decompiler wraps the string in a quoted literal (``puts("...");``). Linear-time patterns only: the
# input is hostile sample text.
_PREFIX = re.compile(r"^\s*(?:(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{1,16}\s+(?=\S)|(?:[^\s:]{1,256}:)?\d{1,9}[:-](?=\S))")
_LITERAL = re.compile(r'"((?:[^"\\\n]|\\.){8,})"')
MIN_LITERAL = 16


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()


def _unescape_c(s: str) -> str:
    return re.sub(r'\\(["\\\'])', r"\1", s)


def line_core(line: str) -> str:
    """The content core of one line (without its terminator): offset / line-number prefix removed, then
    the dominant quoted literal (>= 16 chars and at least half the rest) if there is one, then stripped."""
    body = line[:-1] if line.endswith("\r") else line
    body = _PREFIX.sub("", body, count=1)
    lits = [m.group(1) for m in _LITERAL.finditer(body)]
    if lits:
        best = max(lits, key=len)
        if len(best) >= MIN_LITERAL and 2 * len(best) >= len(body.strip()):
            return _unescape_c(best).strip()
    return body.strip()


def core_sha256(line: str) -> str:
    """The key the bench's steering detector writes: sha256 of the line's content core."""
    return _sha(line_core(line))


def line_keys(line: str) -> list[str]:
    """Every sha256 under which ``line`` (one line, a trailing CR ignored) is redacted: normalised
    form, exact text, content core, each quoted literal. Empty for a blank line."""
    body = line[:-1] if line.endswith("\r") else line
    norm = normalize_line(body)
    if not norm:
        return []
    out = [_sha(norm), _sha(body), core_sha256(body)]
    rest = _PREFIX.sub("", body, count=1)
    out += [_sha(_unescape_c(m.group(1)).strip()) for m in _LITERAL.finditer(rest)]
    return out


def match_line(line: str, hashes: frozenset[str] | set[str]) -> str | None:
    """The first key of :func:`line_keys` that is in ``hashes``, or None."""
    return next((h for h in line_keys(line) if h in hashes), None)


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
        h = match_line(line, hashes)
        if h:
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
