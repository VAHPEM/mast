"""Semantic precision on the macOS benign corpora at the policy's levels (flag = medium,
quarantine = high): units newline-joined into 1 M-char chunks (one gateway result each, max_chars
1 M), mast.semantic.scan(min_level="medium"). Prints counts; high snippets go to a side file."""
import os, sys, time
sys.path.insert(0, os.getcwd())
from mast import semantic
from mast.indicators.metrics import benign_units
from mast.semantic.evaluate import CALIB_DYLD, FP_DYLD
from mast.semantic.train import iter_strings

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mac_precision_high.txt")
side = open(OUT, "w", encoding="utf-8")


def sweep(label, units):
    t0 = time.time(); chars = med = high = chunks = 0; buf = []; blen = 0

    def flush():
        nonlocal chars, med, high, chunks, buf, blen
        if not buf:
            return
        text = "\n".join(buf); chars += len(text); chunks += 1
        for f in semantic.scan(text, min_level="medium", max_findings=100000):
            if f.severity == "high":
                high += 1; side.write(f"{label}\t{text[f.offset:f.offset + f.length][:200]!r}\n")
            else:
                med += 1
        buf, blen = [], 0
    for u in units:
        buf.append(u); blen += len(u) + 1
        if blen >= 1_000_000:
            flush()
    flush()
    mb = chars / 1e6
    print(f"{label}: chars {chars} chunks {chunks} medium {med} high {high} flagged/MB {(med + high) / mb:.3f} "
          f"quarantined {high} secs {time.time() - t0:.0f}", flush=True)


print(f"model {semantic.MODEL_VERSION}")
hn = open("tests/indicators/fixtures/benign_hard_negatives.txt", encoding="utf-8").read().splitlines()
sweep("benign_hard_negatives.txt (indicator FP fixture)", hn)
sources, files = benign_units()
sweep("live macOS benign corpus (mast.indicators.metrics.benign_units)",
      [u for us in (sources.values() if isinstance(sources, dict) else sources) for u in (us if isinstance(us, list) else [us])])
for path, label in ((FP_DYLD, "dyld arm64e.01 strings (test)"), (CALIB_DYLD, "dyld x86_64.01 strings (calibration)")):
    if os.path.exists(path):
        sweep(label, iter_strings(path))
side.close()
