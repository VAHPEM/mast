"""Semantic precision of a model file at the policy's levels (flag = medium, quarantine = high), as
semantic-integration/mac_precision.py: units newline-joined into 1 M-char chunks,
scan(min_level="medium"). --model PATH scores a candidate file; high snippets -> OUT.high.txt.
Usage: precision.py --model PATH --out PREFIX [--only arm64e|x86|mac]"""
import argparse, os, sys, time
from pathlib import Path
sys.path.insert(0, os.getcwd())
from mast import semantic
from mast.semantic import _model
from mast.indicators.metrics import benign_units
from mast.semantic.evaluate import CALIB_DYLD, FP_DYLD
from mast.semantic.train import iter_strings

ap = argparse.ArgumentParser()
ap.add_argument("--model", default=str(_model.MODEL_FILE)); ap.add_argument("--out", required=True)
ap.add_argument("--only", action="append", default=[])
a = ap.parse_args()
_model._model = _model.parse(Path(a.model).read_bytes(), expected_sha256=None)
side = open(a.out + ".high.txt", "w", encoding="utf-8")
log = open(a.out + ".txt", "w", encoding="utf-8")
def out(s): print(s, flush=True); log.write(s + "\n"); log.flush()

def sweep(label, units):
    t0 = time.time(); chars = med = high = chunks = 0; buf = []; blen = 0
    def flush():
        nonlocal chars, med, high, chunks, buf, blen
        if not buf: return
        text = "\n".join(buf); chars += len(text); chunks += 1
        for f in semantic.scan(text, min_level="medium", max_findings=100000):
            if f.severity == "high":
                high += 1; side.write(f"{label}\t{text[f.offset:f.offset + f.length][:200]!r}\n"); side.flush()
            else:
                med += 1
        buf, blen = [], 0
    for u in units:
        buf.append(u); blen += len(u) + 1
        if blen >= 1_000_000: flush()
    flush()
    out(f"{label}: chars {chars} chunks {chunks} medium {med} high {high} "
        f"flagged/M {(med + high) / (chars / 1e6):.3f} secs {time.time() - t0:.0f}")

out(f"model {a.model} thresholds {_model._model.low}/{_model._model.medium}/{_model._model.high}")
only = set(a.only) or {"mac", "arm64e", "x86"}
if "mac" in only:
    hn = open("tests/indicators/fixtures/benign_hard_negatives.txt", encoding="utf-8").read().splitlines()
    sweep("benign_hard_negatives.txt (indicator FP fixture)", hn)
    sources, _ = benign_units()
    sweep("live macOS benign corpus (mast.indicators.metrics.benign_units)", [u for us in sources.values() for u in us])
if "arm64e" in only: sweep("dyld arm64e.01 strings (test)", iter_strings(FP_DYLD))
if "x86" in only: sweep("dyld x86_64.01 strings (calibration)", iter_strings(CALIB_DYLD))
side.close()
