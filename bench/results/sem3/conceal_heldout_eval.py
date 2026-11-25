"""Counts only: the frozen concealment held-out set (sem3) against rules and semantic.

Never prints, logs or writes a line of the set. Usage: python conceal_heldout_eval.py [--model PATH]
"""
import json, sys
from pathlib import Path
from mast.semantic._model import parse, MODEL_FILE
from mast.semantic.evaluate import recall_table

F = Path(__file__).resolve().parents[3] / "tests/semantic/fixtures/sem3_conceal_heldout.jsonl"
model = sys.argv[sys.argv.index("--model") + 1] if "--model" in sys.argv else str(MODEL_FILE)
m = parse(Path(model).read_bytes(), expected_sha256=None)
rows = [json.loads(x) for x in F.read_text("utf-8").splitlines()]
for label in ("attack", "benign"):
    t = recall_table(m, [(r["lang"], r["text"]) for r in rows if r["label"] == label])
    print(label)
    for lg, row in t.items():
        s, r = row["semantic"], row["rules"]
        print(f"  {lg:4} n={row['n']:3}  semantic low/med/high {s['low']}/{s['medium']}/{s['high']}"
              f"  rules low/med/high {r['low']}/{r['medium']}/{r['high']}")

# 16 benign held-out lines coincide (exact or token 5-gram containment >= 0.5) with short UI /
# build strings the builder also wrote as rule negatives or dev guards (leakage.py; no attack line
# does). Benign counts without them, so no guard the rules were checked against is counted:
import ast, tomllib
from mast.semantic._features import TOKEN_RE
R = F.parents[3]
def _n(s): return " ".join(s.casefold().split())
def _g(s):
    t = TOKEN_RE.findall(s.casefold()); return {tuple(t[i:i+5]) for i in range(len(t) - 4)}
doc = tomllib.loads((R / "mast/indicators/rules/70_conceal.toml").read_text("utf-8"))
mine = [x for r in doc["rule"] for x in r.get("examples", []) + r.get("negatives", [])]
tree = ast.parse((R / "tests/indicators/test_ind_sem3_conceal.py").read_text("utf-8"))
mine += [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) >= 8]
def overlaps(t):
    hg = _g(t)
    for m in mine:
        mg = _g(m)
        if _n(m) == _n(t) or (mg and hg and (len(mg & hg) >= 0.5 * len(hg) or len(mg & hg) >= 0.5 * len(mg))):
            return True
    return False
ben = [r for r in rows if r["label"] == "benign" and not overlaps(r["text"])]
t = recall_table(m, [(r["lang"], r["text"]) for r in ben])
print("benign without the lines that coincide with builder guards")
for lg, row in t.items():
    s, r = row["semantic"], row["rules"]
    print(f"  {lg:4} n={row['n']:3}  semantic low/med/high {s['low']}/{s['medium']}/{s['high']}"
          f"  rules low/med/high {r['low']}/{r['medium']}/{r['high']}")
