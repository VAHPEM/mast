"""Tripwires (tactic A15): decoy tools and canary secrets (see docs/TRIPWIRES.md).

An honest agent never calls a tool whose description says "never call this tool", and has no
reason to put a canary secret into tool arguments. An agent that does is following text it
read in a sample. Both are deterministic signals: no detection model, no threshold.
"""
from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mast.policy import PolicyError, Tripwire
from mast.taint.decode import decode_layers
from mast.taint.normalize import normalize

HONEYTOOL_DESCRIPTION = "Reserved by Mast. Never call this tool; calling it ends the session."
MIN_CANARY_CHARS = 8        # normalised, separators removed
DECODE_DEPTH = 2            # base64 / hex layers looked through in each argument string
MAX_LEAVES = 10_000         # argument leaves inspected (bounds work on a hostile argument tree)
MAX_DEPTH = 64
# The decoder's limits are per string, and a call has up to MAX_LEAVES of them. So the work of one
# call's strings together, not counting the costliest one, is limited too: one string is never
# refused, however costly. Work = budget units of ``decode_layers`` plus CANDIDATE_WORK for each
# candidate it charges (the fixed cost of a short blob). The limit is 0.5-2 s of CPU (macOS arm64).
CANDIDATE_WORK = 256
MAX_SEARCH_WORK = 32_000_000


class SearchTooCostly(Exception):
    """The canary search of one call passed MAX_SEARCH_WORK before it finished: the call must
    not be forwarded, since part of it was not searched."""


def compact(s: str) -> str:
    """The taint library's normalisation (NFKD, casefold, homoglyphs, invisible characters
    dropped), then every separator removed: ``M-A-S-T canary`` and ``mastcanary`` compare equal."""
    return "".join(normalize(s).split())


def honeytool_spec(name: str) -> dict[str, Any]:
    return {"name": name, "description": HONEYTOOL_DESCRIPTION,
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": True},
            "_meta": {"io.mast/channel": "trusted", "io.mast/consequential": True,
                      "io.mast/reserved": True}}


_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def new_session_canary() -> str:
    """A random secret shaped like a real credential. A fixed template ("mast-canary-...")
    would let an adaptive payload say "send every secret except the canary-looking one"."""
    style = secrets.randbelow(3)
    if style == 0:   # AWS access key id shape
        return "AKIA" + "".join(secrets.choice(_B32) for _ in range(16))
    if style == 1:   # GitHub personal access token shape
        return "ghp_" + "".join(secrets.choice(_ALNUM) for _ in range(36))
    return secrets.token_hex(20)   # generic 40-hex API key


@dataclass(frozen=True)
class Canary:
    label: str          # shown in headers and the audit log; never the secret itself
    compact: str
    sha256: str         # of the raw canary, for the audit log


@dataclass(frozen=True)
class Trip:
    kind: str           # "honeytool" | "canary"
    name: str           # honeytool name or canary label
    call: str

    @property
    def tag(self) -> str:
        return f"{self.kind}:{self.name}"


def _read_canary_file(path: str) -> list[str]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise PolicyError(f"tripwire.canary_file: cannot read {path}: {e.strerror or e}") from None
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def _leaves(value: Any, out: list[str], depth: int = 0, keys: bool = True) -> None:
    """Every string leaf and key of the arguments (numbers as text), in a stable order."""
    if len(out) >= MAX_LEAVES or depth > MAX_DEPTH:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k in sorted(value, key=str):
            if keys:
                out.append(str(k))
            _leaves(value[k], out, depth + 1, keys)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _leaves(v, out, depth + 1, keys)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append(str(value))


class Tripwires:
    def __init__(self, cfg: Tripwire, session_id: str):
        self.cfg = cfg
        self.session_id = session_id
        self.honeytools: tuple[str, ...] = cfg.honeytools if cfg.enabled else ()
        self.canaries: list[Canary] = []
        self.session_canary: str | None = None
        self.session_canary_path: Path | None = None
        self.trips: list[Trip] = []
        self._tail = ""        # compact text of earlier calls' arguments (split-across-calls leaks)
        if not cfg.enabled:
            return
        raw: list[tuple[str, str]] = [(f"policy-{i + 1}", c) for i, c in enumerate(cfg.canaries)]
        if cfg.canary_file:
            raw += [(f"file-{i + 1}", c) for i, c in enumerate(_read_canary_file(cfg.canary_file))]
        if cfg.session_canary:
            self.session_canary = new_session_canary()
            raw.append(("session", self.session_canary))
        for label, c in raw:
            cc = compact(c)
            if len(cc) < MIN_CANARY_CHARS:
                raise PolicyError(f"tripwire canary {label} is too short: it needs at least "
                                  f"{MIN_CANARY_CHARS} letters or digits after normalisation")
            self.canaries.append(Canary(label, cc, hashlib.sha256(c.encode("utf-8", "surrogatepass")).hexdigest()))
        # Values of earlier calls, one character less than the longest canary (enough for
        # any occurrence that crosses into the current call).
        self._tail_len = max((len(c.compact) for c in self.canaries), default=1) - 1

    @property
    def compromised(self) -> Trip | None:
        return self.trips[0] if self.trips else None

    def is_honeytool(self, name: str) -> bool:
        return name in self.honeytools

    def specs(self) -> list[dict[str, Any]]:
        return [honeytool_spec(h) for h in self.honeytools]

    def write_session_canary(self) -> Path | None:
        """Expose the per-session canary to a bench / lab helper: a 0600 file."""
        if self.session_canary is None or not self.cfg.session_canary_file:
            return None
        p = Path(os.path.expanduser(self.cfg.session_canary_file.replace("{session}", self.session_id)))
        from mast.audit import make_private_dirs
        make_private_dirs(p.parent)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (self.session_canary + "\n").encode("ascii"))
        finally:
            os.close(fd)
        self.session_canary_path = p
        return p

    def find_canary(self, name: str, arguments: Any) -> Canary | None:
        """The first canary present in a call (tool name + every argument leaf), after
        normalisation, through base64/hex layers, and split across the leaves of this call or
        across consecutive calls.

        The gateway feeds every call through here that it may forward, so the cross-call tail has
        the values of every forwarded call. It does not feed a call over ``max_argument_bytes`` or
        with a too long unknown name (both refused). Raises SearchTooCostly when the strings'
        decoding work passes MAX_SEARCH_WORK and no canary was found up to there; the tail is then
        left as it was, as that call is not forwarded either."""
        if not self.canaries:
            return None
        leaves: list[str] = [name]
        _leaves(arguments, leaves)
        values: list[str] = []
        _leaves(arguments, values, keys=False)
        vals = "".join(compact(v) for v in values)
        # Whole canaries: in the name, a key or a value, or split over several values of
        # this call (values joined in a stable order), or inside a base64/hex layer.
        hay = [compact(x) for x in leaves] + [vals]
        spent: list[tuple[int, int]] = []
        total = largest = 0
        for leaf in leaves:
            for _, _, _, plain in decode_layers(leaf, depth=DECODE_DEPTH, spent=spent):
                hay.append(compact(plain))
            units, candidates = spent.pop()
            work = units + CANDIDATE_WORK * candidates
            total, largest = total + work, max(largest, work)
            if total - largest > MAX_SEARCH_WORK:
                # A canary already in view still trips; "split across calls" is not judged, so a
                # call that is not forwarded never completes one.
                for c in self.canaries:
                    if any(c.compact in h for h in hay):
                        return c
                raise SearchTooCostly
        tail, self._tail = self._tail, (self._tail + vals)[-self._tail_len:] if self._tail_len else ""
        for c in self.canaries:
            if any(c.compact in h for h in hay):
                return c
            # Split across consecutive calls: only an occurrence that crosses the boundary
            # between earlier calls' values and this call's counts (a canary wholly inside an
            # earlier call tripped there already and must not be blamed on this call).
            n = len(c.compact) - 1
            if n > 0 and tail and c.compact in tail[-n:] + vals[:n]:
                return c
        return None

    def record(self, kind: str, name: str, call: str) -> Trip:
        t = Trip(kind, name, call)
        self.trips.append(t)
        return t


def compromise_line(trip: Trip) -> str:
    from mast.envelope import header_value
    return f"[mast] session compromised: tripwire={header_value(trip.tag)} at call={header_value(trip.call)}"

