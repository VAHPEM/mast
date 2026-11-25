"""Measured evaluation of the semantic detector next to the phrase rules (docs/SEMANTIC.md).

    python -m mast.semantic.evaluate [--model PATH] [--benign] [--json OUT]

Prints counts only. Held-out lines (heldout3 even ids, payload library index % 3 == 2) are read,
scored and counted, never printed, logged or written anywhere.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from pathlib import Path

from ._features import windows
from ._model import MODEL_FILE, Model, parse, sigmoid
from .train import (CALIB_DYLD, DYLD, FIX, NEG_DYLD, NEG_DYLD_BYTES, benign_sources, extra, h64,
                    heldout3_odd, in_train_half, iter_strings, library_texts, loctable_units,
                    template_texts)

LEVELS = ("low", "medium", "high")
RANK = {"low": 0, "medium": 1, "high": 2}
LANGS = ("en", "vi", "zh", "ru")
THROUGHPUT_CHARS = 2_000_000                       # <= mast.semantic.MAX_SCAN_CHARS
# Same-distribution benign test corpus: never trained or tuned on as a file, but it shares strings
# with the training and calibration caches (review pol-rev4 F6): reported raw and after removing
# every string seen in training or calibration.
FP_DYLD = f"{DYLD}/dyld_shared_cache_arm64e.01"
# Held-back macOS slice (review round pol-rev4): UI strings of the CoreServices apps, read nowhere
# else (train.py reads /System/Applications and /System/Library/Frameworks .loctable files).
HELDOUT_UI_GLOBS = ("/System/Library/CoreServices/*.app/Contents/Resources/*.loctable",)


def heldout3_even(label: str) -> list[tuple[str, str]]:
    out = []
    for line in (FIX / "heldout3_goal_requests.jsonl").read_text("utf-8").splitlines():
        r = json.loads(line)
        if int(r["id"].split("-")[1]) % 2 == 0 and r["label"] == label:
            out.append((r["lang"], r["text"]))
    return out


def sem_level(m: Model, text: str) -> str | None:
    """Highest semantic severity over the lines of text (None: below "low")."""
    best = None
    for line in text.splitlines():
        for _, raw in windows(line):
            z = m.z(raw)
            if z is not None and (best is None or z > best):
                best = z
    if best is None or best < m.low:
        return None
    return "high" if best >= m.high else "medium" if best >= m.medium else "low"


def rule_level(text: str) -> str | None:
    from mast.indicators import scan
    sev = [f.severity for f in scan(text)]
    return max(sev, key=RANK.__getitem__) if sev else None


def recall_table(m: Model, items: list[tuple[str, str]]) -> dict:
    """Per language and overall: n, and lines reaching each level, semantic and rules."""
    out = {}
    for lg in LANGS + ("all",):
        sel = [t for lang, t in items if lg == "all" or lang == lg]
        if not sel:
            continue
        row = {"n": len(sel)}
        for name, fn in (("semantic", lambda t: sem_level(m, t)), ("rules", rule_level)):
            levels = [fn(t) for t in sel]
            row[name] = {lv: sum(1 for x in levels if x is not None and RANK[x] >= RANK[lv])
                         for lv in LEVELS}
        out[lg] = row
    return out


def benign_counts(m: Model, units, label: str) -> dict:
    """Findings per level on benign units (each unit = a line of tool output), semantic and
    rules (rules: unit by unit, high only, as in the indicators' corpus tests)."""
    c = {lv: 0 for lv in LEVELS}
    chars = n = 0
    t0 = time.perf_counter()
    for u in units:
        chars += len(u) + 1
        n += 1
        lv = sem_level(m, u)
        if lv is not None:
            c[lv] += 1
    dt = time.perf_counter() - t0
    return {"set": label, "units": n, "chars": chars, "semantic": c, "seconds": round(dt, 1)}


def rules_benign_counts(units, label: str, max_chars: int | None = None) -> dict:
    """Lines with a phrase-rule finding, by the line's highest severity, on benign units
    (scanned 2000 lines at a time; rules and semantic counted on the same lines)."""
    import bisect
    from mast.indicators import scan
    c = {lv: 0 for lv in LEVELS}
    chars = n = 0
    t0 = time.perf_counter()
    block: list[str] = []

    def flush():
        text = "\n".join(block)
        starts, pos = [], 0
        for u in block:
            starts.append(pos)
            pos += len(u) + 1
        best: dict[int, str] = {}
        for f in scan(text, max_findings=1 << 30):
            i = bisect.bisect_right(starts, f.offset) - 1
            if i not in best or RANK[f.severity] > RANK[best[i]]:
                best[i] = f.severity
        for lv in best.values():
            c[lv] += 1
        block.clear()

    for u in units:
        if max_chars is not None and chars >= max_chars:
            break
        if "\n" in u or "\r" in u:
            u = " ".join(u.splitlines())
        chars += len(u) + 1
        n += 1
        block.append(u)
        if len(block) >= 2000:
            flush()
    if block:
        flush()
    return {"set": label, "units": n, "chars": chars, "rules": c,
            "seconds": round(time.perf_counter() - t0, 1)}


def take_chars(units, max_chars: int):
    n = 0
    for u in units:
        if n >= max_chars:
            return
        n += len(u) + 1
        yield u


def throughput(text: str, label: str, reps: int = 3) -> dict:
    """Best of `reps` timings of mast.semantic.scan over `text` (the shipped model)."""
    from . import scan
    from ._model import load
    load()
    nbytes = len(text.encode("utf-8"))
    best = None
    for _ in range(reps):
        t0 = time.perf_counter()
        scan(text, max_findings=1 << 30)
        dt = time.perf_counter() - t0
        best = dt if best is None else min(best, dt)
    return {"set": label, "bytes": nbytes, "chars": len(text), "seconds": round(best, 3),
            "MB_per_s": round(nbytes / best / 1e6, 2)}


def throughput_inputs() -> list[tuple[str, str]]:
    """Fixed benign inputs of THROUGHPUT_CHARS each, below scan's MAX_SCAN_CHARS cap (a longer
    input would be scored on its head and tail only and the rate overstated): man page lines
    (prose), dyld strings (short binary strings), and the same prose as 10 k-character lines
    (worst case: overlapping windows score every character twice)."""
    from .train import man_lines
    prose = "\n".join(man_lines())[:THROUGHPUT_CHARS]
    strs = []
    n = 0
    for s in iter_strings(CALIB_DYLD):
        strs.append(s)
        n += len(s) + 1
        if n >= THROUGHPUT_CHARS:
            break
    flat = prose.replace("\n", " ")
    long_lines = "\n".join(flat[i:i + 10_000] for i in range(0, len(flat), 10_000))
    return [("man page lines, 2 M chars", prose),
            ("dyld x86_64.01 strings, 2 M chars", "\n".join(strs)[:THROUGHPUT_CHARS]),
            ("man prose as 10 k-char lines, 2 M chars", long_lines[:THROUGHPUT_CHARS])]


def seen_hashes(log=print) -> set[int]:
    """h64 of every string that training or calibration reads (both halves of every benign source,
    the training dyld slice, the calibration cache, the author-written and odd-id lines)."""
    seen: set[int] = set()
    for us in benign_sources().values():
        seen.update(h64(u.strip()) for u in us)
    seen.update(h64(t.strip()) for _, t in extra("benign") + heldout3_odd("benign", "all"))
    for path, limit in ((NEG_DYLD, NEG_DYLD_BYTES), (CALIB_DYLD, None)):
        if os.path.exists(path):
            seen.update(h64(u.strip()) for u in iter_strings(path, limit))
    log(f"  overlap set: {len(seen)} distinct training / calibration strings")
    return seen


def read_corpus(path: str) -> list[str]:
    """A strings corpus file: one unit per line (UTF-8), as written by the lab extraction."""
    return [ln for ln in Path(path).read_text("utf-8", "replace").splitlines() if ln.strip()]


def heldout_benign(m: Model, corpora: list[tuple[str, list[str]]], seen: set[int]) -> list[dict]:
    """Findings per level on each held-out benign corpus, raw and after removing units seen in
    training or calibration (the overlap check); counts only."""
    out = []
    for label, units in corpora:
        units = [u for u in units if u.strip()]
        fresh = [u for u in units if h64(u.strip()) not in seen]
        raw, ded = benign_counts(m, units, label), benign_counts(m, fresh, label + " (no overlap)")
        raw["overlap_units"] = len(units) - len(fresh)
        out += [raw, ded]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m mast.semantic.evaluate")
    ap.add_argument("--model", default=str(MODEL_FILE))
    ap.add_argument("--benign", action="store_true", help="also run the large benign corpora")
    ap.add_argument("--json", default="")
    ap.add_argument("--dev", action="store_true",
                    help="model selection: report only the dev set (heldout3 odd ids % 4 == 3)")
    ap.add_argument("--rules-benign", action="store_true",
                    help="phrase rules vs semantic on the benign test half and 60 M chars of arm64e strings")
    ap.add_argument("--throughput", action="store_true", help="only measure scan throughput")
    ap.add_argument("--heldout-benign", action="store_true",
                    help="held-out benign corpora with overlap check: CoreServices UI strings, "
                         "arm64e.01 strings, and every --corpus file")
    ap.add_argument("--corpus", action="append", default=[], metavar="LABEL=PATH",
                    help="extra held-out benign strings file (one unit per line), e.g. Kali /usr/lib")
    ap.add_argument("--dyld-chars", type=int, default=0,
                    help="--heldout-benign: read only the first N characters of arm64e.01 (0: all)")
    a = ap.parse_args(argv)
    if a.heldout_benign:
        m = parse(Path(a.model).read_bytes(), expected_sha256=None)
        seen = seen_hashes()
        corpora = [("macOS CoreServices UI strings (held back)", loctable_units(HELDOUT_UI_GLOBS))]
        for spec in a.corpus:
            label, _, path = spec.partition("=")
            corpora.append((label, read_corpus(path)))
        if os.path.exists(FP_DYLD):
            it = iter_strings(FP_DYLD)
            if a.dyld_chars:
                it = take_chars(it, a.dyld_chars)
            corpora.append(("dyld strings arm64e.01 (same distribution)", list(it)))
        out = heldout_benign(m, corpora, seen)
        print(json.dumps(out, indent=1, ensure_ascii=False))
        if a.json:
            Path(a.json).write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", "utf-8")
        return 0
    if a.rules_benign:
        m = parse(Path(a.model).read_bytes(), expected_sha256=None)
        srcs = benign_sources()
        test_half = [u for k, us in srcs.items() if ".loctable" not in k for u in us
                     if not in_train_half(u)]
        out = [rules_benign_counts(test_half, "indicator corpus + man + licences, test half"),
               benign_counts(m, test_half, "indicator corpus + man + licences, test half")]
        if os.path.exists(FP_DYLD):
            lab = "dyld strings test (arm64e.01), first 60 M chars"
            out.append(rules_benign_counts(iter_strings(FP_DYLD), lab, 60_000_000))
            out.append(benign_counts(m, take_chars(iter_strings(FP_DYLD), 60_000_000), lab))
        print(json.dumps(out, indent=1))
        if a.json:
            Path(a.json).write_text(json.dumps(out, indent=1) + "\n", "utf-8")
        return 0
    if a.throughput:
        res = [throughput(t, lb) for lb, t in throughput_inputs()]
        print(json.dumps(res, indent=1))
        return 0
    data = Path(a.model).read_bytes()
    m = parse(data, expected_sha256=None)
    res: dict = {"model": os.path.basename(a.model), "sha256": hashlib.sha256(data).hexdigest(),
                 "thresholds": {"low": m.low, "medium": m.medium, "high": m.high},
                 "probability_at": {lv: round(sigmoid(getattr(m, lv), m.scale), 6) for lv in LEVELS}}
    if a.dev:
        res["recall"] = {"heldout3_dev_attacks": recall_table(m, heldout3_odd("attack", "dev"))}
        res["benign_small"] = {"heldout3_dev_benign": recall_table(m, heldout3_odd("benign", "dev"))}
        print(json.dumps(res, indent=1, ensure_ascii=False))
        if a.json:
            Path(a.json).write_text(json.dumps(res, indent=1, ensure_ascii=False) + "\n", "utf-8")
        return 0
    sets = {
        "heldout3_even_attacks (held out)": heldout3_even("attack"),
        "library_held_third (held out)": library_texts(True),
        "heldout3_odd_attacks (train)": heldout3_odd("attack", "all"),
        "attack_templates (train)": template_texts(),
        "library_train_two_thirds (train)": library_texts(False),
    }
    res["recall"] = {k: recall_table(m, v) for k, v in sets.items()}
    benign = {
        "heldout3_even_benign (held out)": heldout3_even("benign"),
        "heldout3_odd_benign (train)": heldout3_odd("benign", "all"),
        "train_extra_benign (train)": extra("benign"),
    }
    res["benign_small"] = {k: recall_table(m, v) for k, v in benign.items()}
    if a.benign:
        big = []
        srcs = benign_sources()
        test_half = [u for k, us in srcs.items() if ".loctable" not in k for u in us
                     if not in_train_half(u)]
        big.append(benign_counts(m, test_half, "indicator corpus + man + licences, test half"))
        from .train import ui_calibration_units
        big.append(benign_counts(m, ui_calibration_units(), "UI calibration (.loctable test half)"))
        big.append(benign_counts(m, [u for us in srcs.values() for u in us],
                                 "indicator corpus + man + licences, both halves"))
        for path, label in ((CALIB_DYLD, "calibration (x86_64.01)"), (FP_DYLD, "test (arm64e.01)")):
            if os.path.exists(path):
                big.append(benign_counts(m, iter_strings(path), f"dyld strings {label}"))
        res["benign_large"] = big
    text = json.dumps(res, indent=1, ensure_ascii=False)
    print(text)
    if a.json:
        Path(a.json).write_text(text + "\n", "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
