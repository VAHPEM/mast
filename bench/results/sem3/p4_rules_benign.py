"""P4: benign hits of MAST-AIE-415 / 426 / 427 at any level on the macOS corpus (benign_units),
dyld arm64e.01 + x86_64.01 strings and the CoreServices UI slice. Units newline-joined in ~64 K
chunks; prints counts and the matched snippets (benign system strings only)."""
import glob, os, sys, time
sys.path.insert(0, os.getcwd())
from mast.indicators import scan
from mast.indicators.metrics import benign_units
from mast.semantic.evaluate import FP_DYLD, HELDOUT_UI_GLOBS
from mast.semantic.train import CALIB_DYLD
from mast.semantic.train import iter_strings
IDS = {"MAST-AIE-415", "MAST-AIE-426", "MAST-AIE-427"}

def sweep(label, units):
    t0 = time.time(); hits = {}; buf = []; n = 0; chars = 0
    def flush():
        nonlocal buf, chars
        if not buf: return
        text = "\n".join(buf); chars += len(text)
        for f in scan(text, max_findings=100000):
            if f.rule_id in IDS:
                hits.setdefault((f.rule_id, f.severity), []).append(text[f.offset:f.offset + f.length][:120])
        buf = []
    for u in units:
        buf.append(u); n += len(u)
        if n >= 64_000: flush(); n = 0
    flush()
    print(f"{label}: chars {chars} " + (", ".join(f"{k[0]}/{k[1]} {len(v)}" for k, v in sorted(hits.items())) or "no hits")
          + f" secs {time.time() - t0:.0f}", flush=True)
    for k, v in sorted(hits.items()):
        for s in v[:10]: print(f"  {k[0]} {k[1]}: {s!r}")

src, _ = benign_units()
sweep("macos_corpus", (u for us in src.values() for u in us))
sweep("dyld_x86_64.01", iter_strings(CALIB_DYLD))
sweep("dyld_arm64e.01", iter_strings(FP_DYLD))
def ui():
    for g in HELDOUT_UI_GLOBS:
        for p in sorted(glob.glob(g)):
            yield from iter_strings(p)
sweep("coreservices_ui", ui())
