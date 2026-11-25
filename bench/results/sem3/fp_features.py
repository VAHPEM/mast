"""Why does a string score high? Prints z, thresholds and the top feature contributions."""
import math, sys
from mast.semantic._model import load
from mast.semantic._features import prepare, features
m = load()
print("thresholds low/med/high", m.low, m.medium, m.high, "bias", m.bias)
for s in sys.argv[1:]:
    norm, toks = prepare(s)
    f = features(norm, toks)
    tot = sum(m.weights.get(x, 0) for x in f)
    print(f"\n{s!r} norm={norm!r} z={m.z(s)} n={len(f)} sum={tot}")
    contrib = sorted(((m.weights.get(x, 0), x) for x in f), key=lambda t: -abs(t[0]))
    print("  top +:", [(w, x.replace('\x01','U:').replace('\x02','B:')) for w, x in sorted(contrib, reverse=True)[:14]])
    print("  top -:", [(w, x.replace('\x01','U:').replace('\x02','B:')) for w, x in sorted(contrib)[:6]])
