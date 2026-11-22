"""Append-only JSONL audit log (schema in docs/ENVELOPE.md, "Audit log")."""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
EVENTS = ("call", "result", "expand", "gate", "budget", "note")


def args_sha256(arguments: Any) -> str:
    """sha256 of the canonical JSON of the call arguments."""
    blob = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8", "surrogatepass")).hexdigest()


class AuditLog:
    """One file per session, directory 0700, file 0600, one JSON object per line."""

    def __init__(self, path: str | None, session: str, *, enabled: bool = True):
        self.session = session
        self.path: Path | None = None
        self._fd: int | None = None
        if not enabled or not path:
            return
        p = Path(os.path.expanduser(path.replace("{session}", session)))
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(p.parent, 0o700)
        except OSError:
            pass
        self._fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.chmod(p, 0o600)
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
