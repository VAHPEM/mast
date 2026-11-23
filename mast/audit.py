"""Append-only JSONL audit log (schema in docs/ENVELOPE.md, "Audit log")."""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
EVENTS = ("call", "result", "expand", "gate", "budget", "note", "tripwire", "pins")


def args_sha256(arguments: Any) -> str:
    """sha256 of the canonical JSON of the call arguments."""
    blob = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8", "surrogatepass")).hexdigest()


def make_private_dirs(d: Path) -> list[Path]:
    """Create the missing directories of ``d`` with mode 0700 and return them. Directories
    that already exist are never chmodded (they may be $HOME or a project directory); a
    group- or world-writable existing parent only earns a warning on stderr."""
    d = Path(d)
    missing: list[Path] = []
    cur = d
    while not cur.exists() and not cur.is_symlink():
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for m in reversed(missing):
        try:
            os.mkdir(m, 0o700)
        except FileExistsError:   # created concurrently: not ours, leave its mode alone
            continue
        os.chmod(m, 0o700, follow_symlinks=False)
    if not missing:
        try:
            st = os.stat(d)
            if st.st_mode & 0o022:
                print(f"mast: warning: {d} is group- or world-writable; another user could tamper "
                      "with files Mast writes there", file=sys.stderr)
        except OSError:
            pass
    return list(reversed(missing))


def open_private_append(p: Path) -> int:
    """Open ``p`` for appending, 0600, never through a symlink, and only a regular file."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(p, flags, 0o600)
    except OSError as e:
        if os.path.islink(p):
            raise OSError(f"refusing to write {p}: it is a symlink") from e
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to write {p}: not a regular file")
        os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


class AuditLog:
    """One file per session, directory 0700, file 0600, one JSON object per line."""

    def __init__(self, path: str | None, session: str, *, enabled: bool = True):
        self.session = session
        self.path: Path | None = None
        self._fd: int | None = None
        if not enabled or not path:
            return
        p = Path(os.path.expanduser(path.replace("{session}", session)))
        make_private_dirs(p.parent)
        self._fd = open_private_append(p)
        self.path = p

    def write(self, event: str, **fields: Any) -> dict[str, Any]:
        if event not in EVENTS:
            raise ValueError(f"unknown audit event {event!r}")
        rec: dict[str, Any] = {
            "v": SCHEMA_VERSION,
            "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds"),
            "session": self.session,
            "event": event,
        }
        rec.update({k: v for k, v in fields.items() if v is not None})
        if self._fd is not None:
            # ensure_ascii keeps lone surrogates and controls as \u escapes: one line per record.
            line = json.dumps(rec, ensure_ascii=True, default=str) + "\n"
            data = line.encode("ascii")
            while data:  # os.write may write less than asked
                data = data[os.write(self._fd, data):]
        return rec

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
