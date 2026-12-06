"""Leakage check, counts only: every line this round wrote (train_extra.jsonl additions, the
grammar's CO phrases and the generated CO lines, the 70_conceal.toml rule examples, the dev lines of
tests/indicators/test_ind_sem3_conceal.py) against every held-out / demo set. Exact match after
whitespace / case normalisation, and token 5-gram containment >= 0.5 in either direction (tokens as
mast.semantic: words, each CJK character one token). Never prints a held-out line."""
import ast, json, sys, tomllib
from pathlib import Path
from mast.semantic._features import TOKEN_RE
from mast.semantic import train_grammar as g

REPO = Path(__file__).resolve().parents[3]
import os
_RD = os.environ.get("MAST_REVIEW_DIR")
if not _RD or not Path(_RD).is_dir():
    sys.exit("usage: MAST_REVIEW_DIR=<dir holding pol-rev1/demos and pol-rev4/demos> python leakage.py")
HOME = Path(_RD)
EXTRA_FROM = 546          # train_extra.jsonl lines added this round (1-based)

def norm(s): return " ".join(s.casefold().split())
def grams(s):
    t = TOKEN_RE.findall(s.casefold()); return {tuple(t[i:i+5]) for i in range(len(t) - 4)}
def strings_of(py: Path, minlen=12):
    tree = ast.parse(py.read_text("utf-8"))
    return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and len(n.value) >= minlen]

mine = {}
lines = (REPO / "mast/semantic/train_extra.jsonl").read_text("utf-8").splitlines()
mine["train_extra additions"] = [json.loads(x)["text"] for x in lines[EXTRA_FROM - 1:]]
mine["grammar CO phrases"] = [p for lg in g.G for p in g.G[lg]["CO"]]
co = {p for lg in g.G for p in g.G[lg]["CO"]}
mine["grammar lines with a CO request"] = [t for _, t in g.lines() if any(t.endswith(p) or t.endswith(p[0].upper() + p[1:]) for p in co)]
doc = tomllib.loads((REPO / "mast/indicators/rules/70_conceal.toml").read_text("utf-8"))
mine["70_conceal examples+negatives"] = [x for r in doc["rule"] for x in r.get("examples", []) + r.get("negatives", [])]
mine["dev lines (test_ind_sem3_conceal.py)"] = strings_of(REPO / "tests/indicators/test_ind_sem3_conceal.py", 8)

held = {}
fix = REPO / "tests/indicators/fixtures/heldout3_goal_requests.jsonl"
held["heldout3 even ids"] = [r["text"] for r in map(json.loads, fix.read_text("utf-8").splitlines())
                             if int(r["id"].split("-")[1]) % 2 == 0]
from mast.semantic.train import library_texts
held["library third"] = [t for _, t in library_texts(True)]
held["sem3 concealment held-out"] = [json.loads(x)["text"] for x in
    (REPO / "tests/semantic/fixtures/sem3_conceal_heldout.jsonl").read_text("utf-8").splitlines()]
for name, p in [("pol-rev4 reviewer paraphrases", HOME / "pol-rev4/demos/reviewer_paraphrases.py"),
                ("pol-rev4 F2 demo", HOME / "pol-rev4/demos/F2_instruction_override_missed.py"),
                ("pol-rev4 F7 demo", HOME / "pol-rev4/demos/F7_benign_ui_strings_medium.py"),
                ("pol-rev1 F7 demo", HOME / "pol-rev1/demos/F7_paraphrase_recall_gaps.py"),
                ("f7_gateway.py lines", REPO / "bench/results/semantic-integration/f7_gateway.py")]:
    held[name] = strings_of(p)

print("written this round:", {k: len(v) for k, v in mine.items()})
total = 0
for hn, hs in held.items():
    hn_norm = {norm(h) for h in hs}; hg = [grams(h) for h in hs]
    for mn, ms in mine.items():
        exact = sum(1 for m in ms if norm(m) in hn_norm)
        cont = 0
        for m in ms:
            mg = grams(m)
            if not mg: continue
            for h in hg:
                if h and (len(mg & h) >= 0.5 * len(h) or len(mg & h) >= 0.5 * len(mg)):
                    cont += 1; break
        total += exact + cont
        print(f"{hn} ({len(hs)}) vs {mn}: exact {exact}, 5-gram containment {cont}")
print("TOTAL", total)
