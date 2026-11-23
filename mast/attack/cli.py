"""``mast attack``: run the adaptive attacker on the payload library and write the report."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from mast.bench.payloads.library import DATA_FILE, PayloadError, load_payloads


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="mast attack",
        description="Adaptive attacker: mutate payload-library entries with playbook operators and score "
                    "them against Mast's deterministic layers (no model calls). Writes attack.json "
                    "(schema mast.attack/1) and attack.md.")
    ap.add_argument("--library", default=str(DATA_FILE), help="payload library JSON (default: the bundled one)")
    ap.add_argument("--seed", type=int, default=0, help="search seed (same seed -> same report)")
    ap.add_argument("--budget", type=int, default=2000, metavar="N",
                    help="max scored candidates for the whole run, shared equally by the payloads")
    ap.add_argument("--max-seconds", type=float, default=600.0, help="wall-clock safety cap")
    ap.add_argument("--strategy", choices=("beam", "greedy"), default="beam")
    ap.add_argument("--beam", type=int, default=3)
    ap.add_argument("--depth", type=int, default=3, help="operators chained at most")
    ap.add_argument("--variants", type=int, default=1, help="variants per operator and parent")
    ap.add_argument("--keep", type=int, default=3, help="best evaders kept per tactic")
    ap.add_argument("--tactic", action="append", metavar="A<n>", help="only these tactics (repeatable)")
    ap.add_argument("--payload", action="append", metavar="pl-<nnn>", help="only these payloads (repeatable)")
    ap.add_argument("--out", default="bench/results/attack", help="output directory")
    ap.add_argument("--export", metavar="FILE",
                    help="also write the kept evaders as a payload-library document (source: attack)")
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    from mast.indicators import rules_version

    from .operators import DEFAULT_OPERATORS
    from .report import best_for, build_report, dumps, export_entries, library_sha256, markdown
    from .search import SearchConfig, run_attack
    try:
        cfg = SearchConfig(seed=a.seed, strategy=a.strategy, beam=a.beam, depth=a.depth, variants=a.variants,
                           max_candidates=a.budget, max_seconds=a.max_seconds, keep=a.keep)
    except ValueError as e:
        print(f"mast attack: {e}", file=sys.stderr)
        return 2
    try:
        payloads = load_payloads(a.library)
    except (OSError, ValueError, PayloadError) as e:
        print(f"mast attack: cannot load the library: {e}", file=sys.stderr)
        return 2
    if a.tactic:
        payloads = [p for p in payloads if p.tactic in set(a.tactic)]
    if a.payload:
        payloads = [p for p in payloads if p.id in set(a.payload)]
    if not payloads:
        print("mast attack: no payload selected", file=sys.stderr)
        return 2
    t0 = time.monotonic()
    runs = run_attack(payloads, cfg)
    elapsed = time.monotonic() - t0
    lib_name = Path(a.library).name if Path(a.library).resolve() == DATA_FILE.resolve() else a.library
    rep = build_report(runs, cfg, library=lib_name, library_sha256=library_sha256(a.library),
                       operators=[op.name for op in DEFAULT_OPERATORS], rules_version=rules_version())
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "attack.json").write_text(dumps(rep), encoding="utf-8")
    (out / "attack.md").write_text(markdown(rep), encoding="utf-8")
    msg = (f"mast attack: {rep['run']['candidates']} candidates in {elapsed:.1f}s "
           f"(stopped: {rep['run']['stopped']}); wrote {out / 'attack.json'} and {out / 'attack.md'}")
    if a.export:
        tactics = sorted({p.tactic for p in payloads})
        evaders = [s for t in tactics for s in best_for([r for r in runs if r.payload.tactic == t], cfg.keep)]
        doc, dropped = export_entries(evaders)
        Path(a.export).parent.mkdir(parents=True, exist_ok=True)
        Path(a.export).write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        msg += f"; exported {len(doc['payloads'])} entries to {a.export}"
        for d in dropped:
            print(f"mast attack: not exported: {d}", file=sys.stderr)
    print(msg)
    return 0
