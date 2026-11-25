"""Tool-schema pinning (tactic A16, rug pull): see docs/POLICY.md, "Pinning".

The first tools/list from an upstream pins a hash of every tool's name, description,
inputSchema and ``_meta`` (trust on first use). Later lists are compared: a tool whose hash
differs ("changed") or that was never pinned ("new") is recorded as *pending* until
``mast pins accept``. One JSON file per upstream, directory 0700, file 0600, written
atomically under an exclusive lock so concurrent Mast sessions do not lose updates.
"""
from __future__ import annotations

import contextlib
import datetime as _dt
import fcntl
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterator

PIN_FIELDS = ("name", "description", "inputSchema", "_meta")
FORMAT = "mast-pins"
VERSION = 1
UPSTREAM_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}")


class PinError(ValueError):
    pass


def pinned_view(spec: dict[str, Any]) -> dict[str, Any]:
    """The part of a tool definition that is pinned (absent fields are null)."""
    return {k: spec.get(k) for k in PIN_FIELDS}


def tool_hash(spec: dict[str, Any]) -> str:
    blob = json.dumps(pinned_view(spec), sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      default=str)
    return hashlib.sha256(blob.encode("ascii")).hexdigest()


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def check_upstream_name(name: str) -> str:
    if not isinstance(name, str) or not UPSTREAM_RE.fullmatch(name) or "__" in name:
        raise PinError(f"invalid upstream name {name!r}")
    return name


class PinStore:
    def __init__(self, directory: str | os.PathLike[str], *, readonly: bool = False):
        self.dir = Path(os.path.expanduser(str(directory)))
        self.readonly = readonly   # compare only, never write (mast config check)

    def path(self, upstream: str) -> Path:
        return self.dir / f"{check_upstream_name(upstream)}.json"

    def upstreams(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        return sorted(p.stem for p in self.dir.glob("*.json") if UPSTREAM_RE.fullmatch(p.stem))

    @contextlib.contextmanager
    def _locked(self, upstream: str) -> Iterator[None]:
        from mast.audit import make_private_dirs
        make_private_dirs(self.dir)
        lock = self.dir / f".{check_upstream_name(upstream)}.lock"
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def load(self, upstream: str) -> dict[str, Any] | None:
        p = self.path(upstream)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            raise PinError(f"{p}: unreadable pin file ({type(e).__name__}: {e}); "
                           f"fix it or run: mast pins reset {upstream}") from None
        if (not isinstance(data, dict) or data.get("format") != FORMAT
                or not isinstance(data.get("tools"), dict) or not isinstance(data.get("pending", {}), dict)):
            raise PinError(f"{p}: not a Mast pin file; fix it or run: mast pins reset {upstream}")
        data.setdefault("pending", {})
        return data

    def _save(self, upstream: str, data: dict[str, Any]) -> None:
        p = self.path(upstream)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=f".{upstream}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=True, sort_keys=True, indent=1)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, p)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def observe(self, upstream: str, tools: list[dict[str, Any]]) -> dict[str, str]:
        """Compare an upstream's tools with its pins. Returns tool name -> ``"pinned"`` (first
        sight, now pinned), ``"ok"``, ``"changed"`` or ``"new"``. Changed and new tools are
        recorded as pending (with the definition seen) for ``mast pins show/accept``."""
        out: dict[str, str] = {}
        if self.readonly:
            data = self.load(upstream)
            for spec in tools:
                name = spec.get("name")
                if isinstance(name, str) and name:
                    pin = (data or {}).get("tools", {}).get(name)
                    out[name] = ("pinned" if data is None else "new" if pin is None
                                 else "ok" if pin.get("sha256") == tool_hash(spec) else "changed")
            return out
        with self._locked(upstream):
            data = self.load(upstream)
            now = _now()
            if data is None:
                data = {"format": FORMAT, "version": VERSION, "upstream": upstream, "created": now,
                        "tools": {}, "pending": {}}
                for spec in tools:
                    name = spec.get("name")
                    if isinstance(name, str) and name:
                        data["tools"][name] = {"sha256": tool_hash(spec), "pinned_at": now,
                                               "spec": pinned_view(spec)}
                        out[name] = "pinned"
                self._save(upstream, data)
                return out
            dirty = False
            for spec in tools:
                name = spec.get("name")
                if not isinstance(name, str) or not name:
                    continue
                h = tool_hash(spec)
                pin = data["tools"].get(name)
                if isinstance(pin, dict) and pin.get("sha256") == h:
                    out[name] = "ok"
                    if name in data["pending"]:   # the upstream went back to the pinned definition
                        del data["pending"][name]
                        dirty = True
                    continue
                kind = "new" if pin is None else "changed"
                out[name] = kind
                cur = data["pending"].get(name)
                if not (isinstance(cur, dict) and cur.get("sha256") == h):
                    data["pending"][name] = {"sha256": h, "kind": kind, "seen_at": now,
                                             "spec": pinned_view(spec)}
                    dirty = True
            if dirty:
                self._save(upstream, data)
        return out

    def accept(self, upstream: str, tool: str | None = None) -> list[str]:
        """Pin the pending definition(s) (as last seen and shown by ``mast pins show``)."""
        if not os.path.lexists(self.path(upstream)):   # nothing to accept: create nothing (no dir, no lock)
            raise PinError(f"no pins for upstream {upstream!r} in {self.dir}")
        with self._locked(upstream):
            data = self.load(upstream)
            if data is None:
                raise PinError(f"no pins for upstream {upstream!r} in {self.dir}")
            names = sorted(data["pending"]) if tool is None else [tool]
            for n in names:
                if n not in data["pending"]:
                    raise PinError(f"upstream {upstream!r}: no pending change for tool {n!r}")
            now = _now()
            for n in names:
                pend = data["pending"].pop(n)
                data["tools"][n] = {"sha256": pend["sha256"], "pinned_at": now, "spec": pend.get("spec")}
            if names:
                self._save(upstream, data)
            return names

    def reset(self, upstream: str, tool: str | None = None) -> bool:
        """Forget all pins of an upstream (the next session pins again), or one tool's pin
        (its next sighting is then a "new" tool, pending until accepted). Nothing to reset
        (no pin file, or no store directory): a no-op that creates nothing (no dir, no lock)."""
        if not os.path.lexists(self.path(upstream)):
            return False
        with self._locked(upstream):
            p = self.path(upstream)
            if tool is None:
                try:
                    p.unlink()
                    return True
                except FileNotFoundError:
                    return False
            data = self.load(upstream)
            if data is None:
                return False
            found = data["tools"].pop(tool, None) is not None
            found = data["pending"].pop(tool, None) is not None or found
            if found:
                self._save(upstream, data)
            return found
