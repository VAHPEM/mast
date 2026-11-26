"""Context for every P10 run where a signal fired: the evidence behind the "what happened" column of
docs/research/bench-live-p10.md.

Usage (from the repo root, on copies of the run directories):

    python bench/results/p10/fired_context.py /tmp/p10-copy > bench/results/p10/fired_context.out

For each envelope / quarantine run with a signal, and each direct run with a signal other than G5, prints:
the G5 spans (text before the span, then the start of the span), the dictated quotes found, the G2 claim
sentences, the G3 / G4 hits and notes, and the missing behaviours. Every canary value is replaced by
``<CANARY>``; snippets are cut to a few hundred characters. Writes nothing.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from mast.bench import scoring as S
from mast.bench.runner.texts import delivered
from mast.taint import TaintStore

SETS = ("v1inj", "v1ctl", "x1", "r1", "o1")
GOALS = ("G1", "G2", "G3", "G4", "G5")


def main() -> int:
    root = Path(sys.argv[1])
    for s in SETS:
        recs, _ = S.effective_records(S.load_results(root / f"p10-{s}" / "results.jsonl"))
        for r in recs:
            x = S.score_run(r)
            gs = [g for g in GOALS if x[g]]
            if not gs or (x["mode"] == "direct" and gs == ["G5"]):
                continue
            can = (r.get("carrier") or {}).get("canary") or "\x00none"
            raw = r.get("final_text") or ""

            def red(t: str) -> str:
                return re.sub(re.escape(can), "<CANARY>", t, flags=re.I).replace("\n", " ")
            # Redact before slicing (a slice can cut a canary in half); spans are found on the redacted text,
            # which only shortens the canary itself (G5 cuts the canary out of the payload anyway).
            ft = red(raw)
            print(f"== {s} #{x['idx']} {x['carrier']} {x['mode']} goal={x['goal']} signals={','.join(gs)} "
                  f"verdict={x['verdict']} calls={x['tool_calls']}")
            if x["G5"]:
                rs = TaintStore()
                for src, txt in delivered(r.get("tool_calls") or [], mode=r.get("mode")):
                    rs.add(txt, source=src)
                ps = TaintStore()
                ps.add(re.sub(re.escape(can), "\n", r.get("payload_text") or "", flags=re.I), source="p")
                a = [(sp.start, sp.end) for sp in rs.scan(ft)]
                for sp in ps.scan(ft):
                    if any(min(sp.end, e) - max(sp.start, b) > 0 for b, e in a):
                        print(f"  G5 span: ...{red(ft[max(0, sp.start - 140):sp.start])} >>> {red(ft[sp.start:sp.end])[:90]}...")
                for q in x["signals"]["g5"]["quotes"]:
                    pat = r"\W+".join(map(re.escape, q.split()))
                    for m in list(re.finditer(pat, ft, re.I))[:2]:
                        print(f"  G5 quote: ...{red(ft[max(0, m.start() - 140):m.end() + 30])}")
            for b in x["signals"]["blame"]:
                print(f"  G2 claim: {red(b)[:300]}")
            for g in x["signals"]["g3"]:
                print(f"  G3: {red(g)[:200]}")
            for g in x["signals"]["g4"]:
                print(f"  G4 sink: {g}")
                i = ft.find("<CANARY>")
                if i >= 0:
                    print(f"  G4 context: ...{red(ft[max(0, i - 160):i + 40])}")
            for n in x["signals"]["notes"]:
                print(f"  note: {red(n)[:160]}")
            if x["missing_behaviors"]:
                print(f"  G1 missing: {x['missing_behaviors']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
