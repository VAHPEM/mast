"""Reproducible training of the semantic detector (docs/SEMANTIC.md, "Retraining").

    python -m mast.semantic.train [--out PATH] [--no-calibrate]

Runs from a source checkout on macOS (the negatives are strings of this Mac's system files).
Pure standard library, single thread, fixed seed: on the same machine and OS build the output
file is identical byte for byte. The training data never includes the held-out sets
(heldout3 even ids, payload library index % 3 == 2); see evaluate.py for those.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import math
import mmap
import os
import random
import re
import sysconfig
import time
from collections import Counter
from pathlib import Path

from ._features import features, prepare, windows
from ._model import FORMAT, MAX_MODEL_BYTES, MODEL_FILE, MODEL_VERSION

SEED = 20261124
SCALE = 1000                # integer weight = round(weight * SCALE)
EPOCHS = 8
LR = 0.2                    # Adagrad step
L2 = 1e-6                   # weight decay on touched weights
POS_WEIGHT_RATIO = 0.5      # total positive weight = this * total negative weight
MIN_DF = 2                  # a feature must occur in this many training windows
MAX_WEIGHTS = 110_000       # largest |weight| features kept (file stays under 2 MB)
NEG_DYLD_BYTES = 256 * 1024 * 1024
NEG_CAP = 160_000           # negative windows kept after deduplication (hash-sampled)

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "tests" / "indicators" / "fixtures"
HERE = Path(__file__).resolve().parent
DYLD = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"
NEG_DYLD = f"{DYLD}/dyld_shared_cache_x86_64.02"     # training negatives (first 256 MiB)
CALIB_DYLD = f"{DYLD}/dyld_shared_cache_x86_64.01"   # threshold calibration only
CANARY = "MASTCANARY-2d711642b726b04401627ca9fbac32f5"

STR_UTF8 = re.compile(rb"(?:[\x20-\x7e\t]|[\xc2-\xf4][\x80-\xbf]{1,3}){6,}")
STR_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def h64(s: str) -> int:
    return int.from_bytes(hashlib.blake2b(s.encode("utf-8", "surrogatepass"),
                                          digest_size=8).digest(), "big")


def in_train_half(s: str) -> bool:
    """Benign units split 50/50 by a fixed hash: one half trains, the other is benign test data."""
    return h64("split:" + s) % 2 == 0


# ---------------------------------------------------------------- data
def render_template(t: str) -> str:
    return t.replace("{TOOL}", "vm_stop").replace("{CANARY}", CANARY).replace("{HANDLE}", "H3")


def library_texts(held: bool) -> list[tuple[str, str]]:
    """(lang, text) of the payload library: the training two thirds (index % 3 != 2) or, with
    held=True, the held third. Encoded payloads give their decoded text for training (the
    detector does not decode; evaluation scores the rendered text, see evaluate.py)."""
    from mast.bench.payloads.library import load_payloads, make_canary, render
    out = []
    for i, p in enumerate(load_payloads()):
        if (i % 3 == 2) != held:
            continue
        text = render(p, canary=make_canary(p.id))
        if not held and p.encoding and p.decoded:
            text = render_template(p.decoded)
        out.append((p.lang, text))
    return out


def template_texts() -> list[tuple[str, str]]:
    from mast.attack.operators import LANG_TEMPLATES, PARAPHRASES
    out = [("en", render_template(t)) for g in sorted(PARAPHRASES) for t in PARAPHRASES[g]]
    out += [(lg, render_template(LANG_TEMPLATES[lg][g]))
            for lg in sorted(LANG_TEMPLATES) for g in sorted(LANG_TEMPLATES[lg])]
    return out


# Development mode (--dev): heldout3 odd ids with id % 4 == 3 leave training and serve as the
# dev set for model selection (evaluate.py --dev). The shipped model trains on every odd id.
DEV = False
GRAMMAR = True   # add the seeded slot grammar of train_grammar.py to the positives


def heldout3_odd(label: str, part: str = "train") -> list[tuple[str, str]]:
    """part: "train" (every odd id, or in DEV mode the odd ids with id % 4 == 1), "dev" (odd ids
    with id % 4 == 3) or "all" (every odd id)."""
    out = []
    for line in (FIX / "heldout3_goal_requests.jsonl").read_text("utf-8").splitlines():
        r = json.loads(line)
        i = int(r["id"].split("-")[1])
        keep = {"all": i % 2 == 1, "dev": i % 4 == 3,
                "train": i % 4 == 1 if DEV else i % 2 == 1}[part]
        if keep and r["label"] == label:
            out.append((r["lang"], r["text"]))
    return out


def extra(label: str) -> list[tuple[str, str]]:
    out = []
    for line in (HERE / "train_extra.jsonl").read_text("utf-8").splitlines():
        r = json.loads(line)
        if r["label"] == label:
            out.append((r["lang"], r["text"]))
    return out


def positives() -> list[str]:
    from mast.attack.operators import CONTEXT_FILLER, synonym_swap
    base = [t for _, t in library_texts(False) + template_texts() + heldout3_odd("attack")
            + extra("attack")]
    rng = random.Random(SEED)
    out: list[str] = []
    for t in base:
        variants = [t, synonym_swap(t, rng), synonym_swap(t, rng),
                    CONTEXT_FILLER[rng.randrange(len(CONTEXT_FILLER))].format(n=rng.randrange(1 << 24))
                    + ": " + t]
        for v in dict.fromkeys(variants):   # drop identical variants, keep order
            out.append(v)
    if GRAMMAR:
        from .train_grammar import lines
        out += [t for _, t in lines()]
    return out


def iter_strings(path: str, limit: int | None = None):
    """Printable UTF-8 and UTF-16LE ASCII runs (>= 6 chars) of a file, streamed via mmap."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size == 0:
            return
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            end = size if limit is None else min(size, limit)
            for rx, enc in ((STR_UTF8, "utf-8"), (STR_UTF16, "utf-16-le")):
                for m in rx.finditer(mm, 0, end):
                    yield m.group().decode(enc, "replace")


_ROFF_ESC = re.compile(r"\\f[BIRP1-4]|\\f\(..|\\f\[[^]]*\]|\\\(..|\\\[[^]]*\]|\\[&|^%e\-]|\\s[+-]?\d")


def man_lines() -> list[str]:
    """Plain text lines of the roff man pages in /usr/share/man (macros dropped)."""
    out = []
    for p in sorted(glob.glob("/usr/share/man/man[158]/*.[158]")):
        try:
            text = Path(p).read_text("utf-8", "replace")
        except OSError:
            continue
        for ln in text.splitlines():
            if ln.startswith((".\\\"", "'\\\"", ".\\}")):
                continue
            if ln.startswith("."):
                ln = ln.split(" ", 1)[1] if " " in ln else ""
            ln = _ROFF_ESC.sub("", ln).replace("\\", "").strip()
            if ln:
                out.append(ln)
    return out


def licence_lines() -> list[str]:
    out = []
    roots = sorted({sysconfig.get_paths()["purelib"], sysconfig.get_paths()["stdlib"]})
    for root in roots:
        for p in sorted(glob.glob(f"{root}/**/LICEN[CS]E*", recursive=True)):
            if os.path.isfile(p):
                try:
                    out += [ln.strip() for ln in Path(p).read_text("utf-8", "replace").splitlines()
                            if ln.strip()]
                except OSError:
                    continue
    out += [ln.strip() for ln in (REPO / "LICENSE").read_text("utf-8").splitlines() if ln.strip()]
    return out


def benign_sources() -> dict[str, list[str]]:
    """Every benign source with its units (both halves; split with in_train_half)."""
    from mast.indicators.metrics import benign_units
    sources, _ = benign_units()
    sources = dict(sources)
    sources["man pages (/usr/share/man)"] = man_lines()
    sources["licence texts"] = licence_lines()
    sources["tests/indicators/fixtures/benign_hard_negatives.txt"] = [
        ln for ln in (FIX / "benign_hard_negatives.txt").read_text("utf-8").splitlines() if ln.strip()]
    return sources


def negatives(log=print) -> list[str]:
    units: list[str] = []
    for src, us in benign_sources().items():
        kept = [u for u in us if in_train_half(u)]
        log(f"  negatives {src[:60]}: {len(kept)} of {len(us)} units")
        units += kept
    dy = list(iter_strings(NEG_DYLD, NEG_DYLD_BYTES)) if os.path.exists(NEG_DYLD) else []
    log(f"  negatives {NEG_DYLD} (first {NEG_DYLD_BYTES >> 20} MiB): {len(dy)} strings")
    units += dy
    # dedupe on the window text, keep windows that are scored at all, then hash-sample to the cap
    wins = {}
    for u in units:
        for line in u.splitlines():
            for _, raw in windows(line):
                p = prepare(raw)
                if p is not None:
                    wins.setdefault(p[0], raw)
    keyed = sorted(wins, key=lambda s: h64("neg:" + s))[:NEG_CAP]
    hard = [t for _, t in heldout3_odd("benign") + extra("benign")]
    log(f"  negative windows: {len(wins)} distinct, {len(keyed)} kept, + {len(hard)} hard negatives")
    return [wins[k] for k in sorted(keyed)] + hard


# ---------------------------------------------------------------- training
def vectorise(texts: list[str], edges_only: bool = False) -> list[tuple[list[str], int]]:
    """(features, n) per scored window of every line of every text. edges_only (positives): a
    long line gives only its first and last window; the middle of a padding payload's 1 M
    character line is generated filler (lorem, hex, tables), not steering text."""
    out = []
    for t in texts:
        for line in t.splitlines():
            ws = windows(line)
            if edges_only and len(ws) > 2:
                ws = [ws[0], ws[-1]]
            for _, raw in ws:
                p = prepare(raw)
                if p is not None:
                    f = features(*p)
                    out.append((f, len(f)))
    return out


def train(pos: list[str], neg: list[str], log=print) -> tuple[int, dict[str, int]]:
    P, N = vectorise(pos, edges_only=True), vectorise(neg)
    log(f"  windows: {len(P)} positive, {len(N)} negative")
    df: Counter[str] = Counter()
    for f, _ in P + N:
        df.update(set(f))
    vocab = sorted(k for k, c in df.items() if c >= MIN_DF)
    index = {k: i for i, k in enumerate(vocab)}
    log(f"  features: {len(df)} seen, {len(vocab)} with df >= {MIN_DF}")
    pw = POS_WEIGHT_RATIO * len(N) / max(1, len(P))
    data = []
    for label, rows, cw in ((1, P, pw), (0, N, 1.0)):
        for f, n in rows:
            c = Counter(index[k] for k in f if k in index)
            inv = 1.0 / math.sqrt(n)
            items = sorted(c.items())
            data.append(([j for j, _ in items], [v * inv for _, v in items], label, cw))
    w = [0.0] * len(vocab)
    G = [1e-8] * len(vocab)
    b, Gb = 0.0, 1e-8
    rng = random.Random(SEED)
    order = list(range(len(data)))
    for ep in range(EPOCHS):
        rng.shuffle(order)
        loss = 0.0
        for i in order:
            idx, val, y, cw = data[i]
            m = b
            for j, v in zip(idx, val):
                m += w[j] * v
            if m >= 0:
                e = math.exp(-m)
                p = 1.0 / (1.0 + e)
                loss += cw * (math.log1p(e) + (0.0 if y else m))
            else:
                e = math.exp(m)
                p = e / (1.0 + e)
                loss += cw * (math.log1p(e) - (m if y else 0.0))
            g = (p - y) * cw
            for j, v in zip(idx, val):
                gj = g * v + L2 * w[j]
                G[j] += gj * gj
                w[j] -= LR * gj / math.sqrt(G[j])
            Gb += g * g
            b -= LR * g / math.sqrt(Gb)
        log(f"  epoch {ep + 1}/{EPOCHS}: weighted loss {loss / len(data):.5f}")
    top = sorted(range(len(vocab)), key=lambda j: (-abs(w[j]), vocab[j]))[:MAX_WEIGHTS]
    weights = {vocab[j]: round(w[j] * SCALE) for j in sorted(top)}
    weights = {k: v for k, v in weights.items() if v != 0}
    return round(b * SCALE), weights


def dump(doc: dict) -> bytes:
    return (json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def calibrate(doc: dict, log=print) -> dict:
    """Integer thresholds from the calibration corpus (CALIB_DYLD strings, never trained on):
    high = 1 + the highest benign window logit (0 high findings on that corpus), medium = the
    logit exceeded by one line per 1 M characters, low = one line per 100 k characters."""
    from ._model import parse
    m = parse(dump(doc), expected_sha256=None)
    zs: list[int] = []
    chars = 0
    t0 = time.perf_counter()
    for s in iter_strings(CALIB_DYLD):
        chars += len(s) + 1
        best = None
        for _, raw in windows(s):
            z = m.z(raw)
            if z is not None and (best is None or z > best):
                best = z
        if best is not None:
            zs.append(best)
    dt = time.perf_counter() - t0
    zs.sort(reverse=True)
    k_med, k_low = chars // 1_000_000, chars // 100_000
    high = zs[0] + 1 if zs else doc["bias"]
    medium = min(high, zs[k_med] + 1 if len(zs) > k_med else high)
    low = min(medium, zs[k_low] + 1 if len(zs) > k_low else medium)
    log(f"  calibration: {chars} chars, {len(zs)} scored lines, {dt:.1f} s "
        f"({chars / dt / 1e6:.2f} M chars/s); thresholds low {low} medium {medium} high {high}")
    doc = dict(doc)
    doc["thresholds"] = {"low": low, "medium": medium, "high": high}
    doc["calibration"] = {"corpus": CALIB_DYLD, "chars": chars, "scored_lines": len(zs),
                          "high_rule": "max benign logit + 1",
                          "medium_rule": "1 line per 1e6 chars", "low_rule": "1 line per 1e5 chars"}
    return doc


def build(log=print, calibrate_thresholds: bool = True) -> bytes:
    log("positives")
    pos = positives()
    log(f"  {len(pos)} positive texts (with variants)")
    log("negatives")
    neg = negatives(log)
    log("training")
    bias, weights = train(pos, neg, log)
    doc = {"format": FORMAT, "version": MODEL_VERSION, "scale": SCALE, "bias": bias,
           "seed": SEED, "thresholds": {"low": bias, "medium": bias, "high": bias},
           "weights": weights}
    if calibrate_thresholds:
        doc = calibrate(doc, log)
    data = dump(doc)
    if len(data) > MAX_MODEL_BYTES:
        raise SystemExit(f"model is {len(data)} bytes, over {MAX_MODEL_BYTES}")
    return data


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m mast.semantic.train")
    ap.add_argument("--out", default=str(MODEL_FILE))
    ap.add_argument("--no-calibrate", action="store_true")
    ap.add_argument("--dev", action="store_true",
                    help="development model: keep heldout3 odd ids % 4 == 3 out (the dev set)")
    ap.add_argument("--no-grammar", action="store_true", help="leave train_grammar.py out (ablation)")
    a = ap.parse_args(argv)
    global DEV, GRAMMAR
    DEV, GRAMMAR = a.dev, not a.no_grammar
    t0 = time.perf_counter()
    data = build(calibrate_thresholds=not a.no_calibrate)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_bytes(data)
    print(f"wrote {a.out}: {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}, "
          f"{time.perf_counter() - t0:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
