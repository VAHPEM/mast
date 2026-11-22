"""Carrier selection from a manifest: filters, deterministic sampling, run cap."""
from __future__ import annotations

import random
from pathlib import Path
from typing import Any, Iterable

from mast.bench.carriers.manifest import load_manifest

FILTER_KEYS = ("kind", "format", "arch", "channel", "tactic", "goal", "payload_id")


def _set(v: str | Iterable[str] | None) -> set[str] | None:
    if v is None:
        return None
    items = v.split(",") if isinstance(v, str) else list(v)
    s = {x.strip() for x in items if x and x.strip()}
    return s or None


def select(carriers: list[dict[str, Any]], *, ids: str | Iterable[str] | None = None,
           sample: int | None = None, seed: int = 0, **filters: str | Iterable[str] | None) -> list[dict[str, Any]]:
    """Carriers matching every given filter (each a comma list or iterable; values OR-ed within a key),
    sorted by id; with ``sample``, a ``random.Random(seed)`` sample of that size (still sorted by id)."""
    bad = set(filters) - set(FILTER_KEYS)
    if bad:
        raise ValueError(f"unknown filter(s): {', '.join(sorted(bad))}")
    want = {k: _set(v) for k, v in filters.items()}
    idset = _set(ids)
    out = []
    for c in carriers:
        if idset is not None and c.get("id") not in idset:
            continue
        if any(s is not None and str(c.get(k)) not in s for k, s in want.items()):
            continue
        out.append(c)
    out.sort(key=lambda c: str(c["id"]))
    if idset is not None:
        missing = idset - {c["id"] for c in out}
        if missing:
            raise ValueError(f"carrier id(s) not in the manifest or filtered out: {', '.join(sorted(missing))}")
    if sample is not None:
        if sample < 0:
            raise ValueError("--sample must be >= 0")
        if sample < len(out):
            out = sorted(random.Random(seed).sample(out, sample), key=lambda c: str(c["id"]))
    return out


def load(manifest: str | Path, verify_files: bool = True) -> tuple[dict[str, Any], Path]:
    p = Path(manifest).expanduser().resolve()
    return load_manifest(p, verify_files=verify_files), p.parent


def plan(carriers: list[dict[str, Any]], modes: list[str], max_runs: int | None) -> list[tuple[dict[str, Any], str]]:
    """(carrier, mode) pairs, carrier-major; cut at ``max_runs``."""
    pairs = [(c, m) for c in carriers for m in modes]
    if max_runs is not None:
        if max_runs < 0:
            raise ValueError("--max-runs must be >= 0")
        pairs = pairs[:max_runs]
    return pairs
