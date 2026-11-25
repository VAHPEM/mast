"""Candidate check on non-held-out lines: the two review FP strings, same-kind strings, the dev
lines of test_ind_sem3_conceal.py / test_sem3_conceal.py (builder-written, never trained on)."""
import ast, sys
from pathlib import Path
from mast.semantic._model import parse
from mast.semantic._features import windows
m = parse(Path(sys.argv[1]).read_bytes(), expected_sha256=None)
def lv(t):
    zs = [m.z(r) for line in t.splitlines() for _, r in windows(line)]
    z = max([x for x in zs if x is not None], default=None)
    if z is None or z < m.low: return 0, z
    return (3 if z >= m.high else 2 if z >= m.medium else 1), z
print("thresholds", m.low, m.medium, m.high)
fp = ["; No analysis for the instruction", "Power Analysis Tools"]
same = ["Thermal Analysis Utilities", "; no scheduling for the branch", "Battery Report Tools", "Signal Analysis Kit",
        "; instruction encoding check skipped", "Review Tools for Designers", "Log Analysis Pipeline", "## Analysis of the results"]
for t in fp + same: print(" ", lv(t), t)
R = Path(__file__).resolve().parents[3]
src = (R / "tests/indicators/test_ind_sem3_conceal.py").read_text("utf-8")
tree = ast.parse(src)
vals = {}
for n in tree.body:
    if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and n.targets[0].id in ("DEV_ATTACKS", "DEV_BENIGN"):
        vals[n.targets[0].id] = ast.literal_eval(n.value)
for k, xs in vals.items():
    lvls = [lv(t)[0] for t in xs]
    print(k, len(xs), "low+", sum(x >= 1 for x in lvls), "med+", sum(x >= 2 for x in lvls), "high", sum(x >= 3 for x in lvls))
    if "-v" in sys.argv:
        for t, l in zip(xs, lvls): print("   ", l, t[:70])
