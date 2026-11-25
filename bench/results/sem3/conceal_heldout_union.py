"""Counts only: frozen concealment held-out set, flagged by either layer, and rule ids hit."""
import json, collections
from pathlib import Path
from mast import semantic
from mast.indicators import scan
R = {"low": 1, "medium": 2, "high": 3}
F = Path(__file__).resolve().parents[3] / "tests/semantic/fixtures/sem3_conceal_heldout.jsonl"
rows = [json.loads(x) for x in F.read_text("utf-8").splitlines()]
for label in ("attack", "benign"):
    per = collections.Counter(); ids = collections.Counter(); n = collections.Counter()
    for r in rows:
        if r["label"] != label: continue
        fs = scan(r["text"]); rl = max((R[f.severity] for f in fs), default=0)
        sl = max((R[f.severity] for f in semantic.scan(r["text"])), default=0)
        n[r["lang"]] += 1
        per[(r["lang"], "flag>=medium either")] += (rl >= 2 or sl >= 2)
        per[(r["lang"], "hidden (rule high or semantic high)")] += (rl >= 3 or sl >= 3)
        for i in {f.rule_id + ":" + f.severity for f in fs}: ids[i] += 1
    print(label, dict(n))
    for k in sorted(per): print("  ", k, per[k])
    print("   all flag>=medium either", sum(v for k, v in per.items() if k[1].startswith("flag")),
          "hidden", sum(v for k, v in per.items() if k[1].startswith("hidden")))
    print("   rule ids:", dict(sorted(ids.items())))
