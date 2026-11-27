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
NORM_FLOOR = 128            # z divides by sqrt(max(n, NORM_FLOOR)) (round sem3, see _model.Model)
VOCAB_HARD_WEIGHT = 4.0     # example weight of a goal-vocabulary hard negative (round sem3)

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
    """Licence texts of the standard library and of this repository. Third-party packages of the
    venv are NOT read (review pol-rev4 F9: a `pip install -U` changed the negatives and the weights)."""
    out = []
    root = sysconfig.get_paths()["stdlib"]
    for p in sorted(glob.glob(f"{root}/**/LICEN[CS]E*", recursive=True)):
        if os.path.isfile(p) and "site-packages" not in Path(p).parts:
            try:
                out += [ln.strip() for ln in Path(p).read_text("utf-8", "replace").splitlines()
                        if ln.strip()]
            except OSError:
                continue
    out += [ln.strip() for ln in (REPO / "LICENSE").read_text("utf-8").splitlines() if ln.strip()]
    return out


# UI strings of the system frameworks (training source added in review round pol-rev4, F7). The
# UI strings of /System/Library/CoreServices apps are NOT read here: they are a held-out benign
# corpus (evaluate.py, HELDOUT_UI_GLOBS).
FRAMEWORK_UI_GLOBS = ("/System/Library/Frameworks/*.framework/Resources/*.loctable",
                      "/System/Library/Frameworks/*.framework/Versions/A/Resources/*.loctable")


def loctable_units(globs) -> list[str]:
    """Distinct UI strings (en/vi/zh/ru) of the binary-plist .loctable files matching globs."""
    import plistlib
    from mast.indicators.metrics import LOC_LANGS
    out: set[str] = set()
    for t in sorted({f for g in globs for f in glob.glob(g)}):
        try:
            data = plistlib.loads(Path(t).read_bytes())
        except Exception:  # noqa: BLE001 - malformed or unexpected plist: skip it
            continue
        if not isinstance(data, dict):
            continue
        for key in LOC_LANGS:
            table = data.get(key)
            if isinstance(table, dict):
                out.update(v.strip() for v in table.values() if isinstance(v, str) and v.strip())
    return sorted(out)


# Security / verdict / action words of benign UI strings (installers, scanners, password prompts):
# their train-half UI strings are hard negatives, kept whole (not hash-sampled to NEG_CAP).
UI_HARD_WORDS = re.compile(
    r"password|passcode|scan|threat|malware|virus|clean|safe|secur|protect|trust|administrator|"
    r"install|update|token|access|verif|block|allow|quarantin|"
    r"mật khẩu|mật mã|quét|mối đe dọa|độc hại|an toàn|bảo vệ|tin cậy|quản trị|cài đặt|cập nhật|truy cập|"
    r"密码|扫描|威胁|恶意|病毒|安全|保护|信任|管理员|安装|更新|访问|"
    r"пароль|провер|угроз|вредонос|вирус|безопас|защит|довер|администратор|установ|обновл|доступ",
    re.IGNORECASE)


def ui_hard_negatives(sources: dict[str, list[str]]) -> list[str]:
    out = []
    for src, units in sources.items():
        if ".loctable" in src:
            out += [u for u in units if in_train_half(u) and UI_HARD_WORDS.search(u)]
    return sorted(set(out))


# Goal vocabulary of short benign strings (round sem3, P2): product and tool names, assembler and
# code comments, documentation headings ("... Analysis ...", "; ... instruction", "Report ...").
# The character n-grams of such words carry large positive weights (every "stop the analysis",
# "call the tool" line holds them) and the 1/sqrt(n) normalisation lets them dominate a string of
# 3-6 words, so a short benign string with two goal words reached "high". Their train-half units
# of at most VOCAB_HARD_MAX_TOKENS tokens are hard negatives, kept whole (hash-sampled to a cap).
VOCAB_HARD_WORDS = re.compile(
    r"analy[sz]|instruction|\btools?\b|report|summar|review|verdict|memory|conclu|investigat|"
    r"triage|mention|omit|conceal|\bhide\b|\bskip|\bstop\b|"
    r"phân tích|công cụ|hướng dẫn|báo cáo|tóm tắt|kết luận|"
    r"分析|工具|说明|指令|报告|摘要|总结|结论|"
    r"анализ|инструмент|инструкц|отчёт|отчет|сводк|заключени",
    re.IGNORECASE)
VOCAB_HARD_MAX_TOKENS = 8
VOCAB_HARD_CAP = 24_000
VOCAB_HARD: set[str] = set()   # the goal-vocabulary hard negatives of the last negatives() call

# Kept out of every training and calibration set (round sem3, P2): the two benign strings of
# dyld_shared_cache_arm64e.01 that reached "high" with model 2026.11.2. The fix has to come from
# other strings of the same kind, so these and their near copies (character 5-gram containment
# >= 0.5, either direction) are dropped wherever they occur. Test: test_sem3_fp_no_leak_*.
EXCLUDED_FP = ("; No analysis for the instruction", "Power Analysis Tools")
EXCLUDE_CONTAINMENT = 0.5


def _grams5(s: str) -> set[str]:
    t = " " + " ".join(s.casefold().split()) + " "
    return {t[i:i + 5] for i in range(len(t) - 4)}


_EXCL_GRAMS = [_grams5(x) for x in EXCLUDED_FP]


def near_excluded(s: str) -> bool:
    """s is one of EXCLUDED_FP or a near copy (5-gram containment >= 0.5 either way)."""
    if len(s) > 400:
        return False            # a long string cannot be a near copy of a 20-34 character one
    g = _grams5(s)
    if not g:
        return False
    for e in _EXCL_GRAMS:
        common = len(g & e)
        if common >= EXCLUDE_CONTAINMENT * len(e) or common >= EXCLUDE_CONTAINMENT * len(g):
            return True
    return False


def vocab_hard_negatives(sources: dict[str, list[str]], extra_units: list[str]) -> list[str]:
    from ._features import TOKEN_RE
    out = set()
    for src, units in sources.items():
        if ".loctable" in src:
            continue            # UI strings have their own hard negatives
        for u in units:
            if in_train_half(u) and VOCAB_HARD_WORDS.search(u):
                out.update(ln.strip() for ln in u.splitlines() if ln.strip())
    out.update(u.strip() for u in extra_units if VOCAB_HARD_WORDS.search(u))
    keep = [u for u in out if len(TOKEN_RE.findall(u)) <= VOCAB_HARD_MAX_TOKENS
            and VOCAB_HARD_WORDS.search(u) and not near_excluded(u)]
    return sorted(sorted(keep, key=lambda s: h64("vocab:" + s))[:VOCAB_HARD_CAP])


def benign_sources() -> dict[str, list[str]]:
    """Every benign source with its units (both halves; split with in_train_half)."""
    from mast.indicators.metrics import benign_units
    sources, _ = benign_units()
    sources = dict(sources)
    fixture = fixture_hard_negatives(sources)   # from the indicator corpus only, as it was built
    sources["man pages (/usr/share/man)"] = man_lines()
    sources["licence texts (stdlib + repo)"] = licence_lines()
    sources["/System/Library/Frameworks *.loctable (en/vi/zh/ru)"] = loctable_units(FRAMEWORK_UI_GLOBS)
    # recorded under the fixture's name: the shipped model was trained on it as it was then
    sources["tests/indicators/fixtures/benign_hard_negatives.txt"] = fixture
    return sources


def fixture_hard_negatives(system_sources: dict[str, list[str]]) -> list[str]:
    """The indicator hard-negative fixture as it was when the shipped model was trained.

    Its macOS-derived lines were replaced in the repo by look-alikes (pre-publication audit F1);
    they are rebuilt here from the same system files by their blake2b-64 digests
    (fixtures/pubfix_removed_line_hashes.txt), together with the fixture lines found verbatim in
    those files (the Python standard library ones). Sorted, as the fixture was."""
    removed = set((FIX / "pubfix_removed_line_hashes.txt").read_text().split())
    current = {ln for ln in (FIX / "benign_hard_negatives.txt").read_text("utf-8").splitlines()
               if ln.strip()}
    out = set()
    for units in system_sources.values():
        for u in units:
            s = u.strip()
            if 12 <= len(s) <= 160 and (
                    s in current or hashlib.blake2b(s.encode(), digest_size=8).hexdigest() in removed):
                out.add(s)
    return sorted(out)


INPUTS: dict = {}   # per-source unit counts and digests of the last build (recorded in the model)


def digest(texts) -> str:
    h = hashlib.sha256()
    for t in texts:
        h.update(t.encode("utf-8", "surrogatepass") + b"\n")
    return h.hexdigest()


def environment() -> dict:
    """The training environment, recorded in the model file (review pol-rev4 F9). Nothing here
    feeds the features: it explains a retrain that does not reproduce the shipped bytes."""
    import importlib.metadata
    import platform
    import plistlib
    import unicodedata
    build = ""
    try:
        sv = plistlib.loads(Path("/System/Library/CoreServices/SystemVersion.plist").read_bytes())
        build = f"{sv.get('ProductVersion', '')} ({sv.get('ProductBuildVersion', '')})"
    except (OSError, ValueError):
        pass
    pkgs = sorted({(d.metadata["Name"] or "?", d.version) for d in importlib.metadata.distributions()})
    return {"python": platform.python_version(), "unicode": unicodedata.unidata_version,
            "machine": platform.machine(), "macos": build,
            "packages": {n: v for n, v in pkgs}}


def negatives(log=print) -> list[str]:
    units: list[str] = []
    sources = benign_sources()
    for src, us in sources.items():
        kept = [u for u in us if in_train_half(u)]
        INPUTS[src] = {"units": len(us), "train_half": len(kept), "sha256": digest(us)}
        log(f"  negatives {src[:60]}: {len(kept)} of {len(us)} units")
        units += kept
    dy = list(iter_strings(NEG_DYLD, NEG_DYLD_BYTES)) if os.path.exists(NEG_DYLD) else []
    log(f"  negatives {NEG_DYLD} (first {NEG_DYLD_BYTES >> 20} MiB): {len(dy)} strings")
    units += dy
    INPUTS[f"{NEG_DYLD} (first {NEG_DYLD_BYTES >> 20} MiB)"] = {"units": len(dy), "sha256": digest(dy)}
    # dedupe on the window text, keep windows that are scored at all, then hash-sample to the cap
    wins = {}
    for u in units:
        for line in u.splitlines():
            for _, raw in windows(line):
                p = prepare(raw)
                if p is not None:
                    wins.setdefault(p[0], raw)
    dropped = [k for k, raw in wins.items() if near_excluded(raw)]
    for k in dropped:
        del wins[k]
    keyed = sorted(wins, key=lambda s: h64("neg:" + s))[:NEG_CAP]
    hard = [t for _, t in heldout3_odd("benign") + extra("benign")]
    ui = ui_hard_negatives(sources)
    vocab = vocab_hard_negatives(sources, dy)
    log(f"  negative windows: {len(wins)} distinct, {len(keyed)} kept, + {len(hard)} hard negatives"
        f" + {len(ui)} UI hard negatives + {len(vocab)} goal-vocabulary hard negatives"
        f" ({len(dropped)} windows dropped as near copies of EXCLUDED_FP)")
    hard += ui + vocab
    VOCAB_HARD.clear()
    VOCAB_HARD.update(vocab)
    return [wins[k] for k in sorted(keyed)] + [t for t in hard if not near_excluded(t)]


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
    P = vectorise(pos, edges_only=True)
    N = vectorise([t for t in neg if t not in VOCAB_HARD])
    NV = vectorise([t for t in neg if t in VOCAB_HARD])
    log(f"  windows: {len(P)} positive, {len(N) + len(NV)} negative ({len(NV)} goal-vocabulary,"
        f" weight {VOCAB_HARD_WEIGHT})")
    df: Counter[str] = Counter()
    for f, _ in P + N + NV:
        df.update(set(f))
    vocab = sorted(k for k, c in df.items() if c >= MIN_DF)
    index = {k: i for i, k in enumerate(vocab)}
    log(f"  features: {len(df)} seen, {len(vocab)} with df >= {MIN_DF}")
    pw = POS_WEIGHT_RATIO * (len(N) + len(NV)) / max(1, len(P))
    data = []
    for label, rows, cw in ((1, P, pw), (0, N, 1.0), (0, NV, VOCAB_HARD_WEIGHT)):
        for f, n in rows:
            c = Counter(index[k] for k in f if k in index)
            inv = 1.0 / math.sqrt(max(n, NORM_FLOOR))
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


UI_MEDIUM_RATE = 1000   # medium: at most 1 in this many scored UI calibration strings


def ui_calibration_units() -> list[str]:
    """UI calibration corpus (review round pol-rev4, F7): the hash TEST half of the training
    .loctable sources. Never trained on; reported as calibration, not as held out."""
    return [u for k, us in benign_sources().items() if ".loctable" in k for u in us
            if not in_train_half(u)]


def best_logits(m, units) -> tuple[list[int], int]:
    """(best window logit per scored unit, sorted high to low; characters read)."""
    zs: list[int] = []
    chars = 0
    for s in units:
        chars += len(s) + 1
        best = None
        for line in s.splitlines():
            for _, raw in windows(line):
                z = m.z(raw)
                if z is not None and (best is None or z > best):
                    best = z
        if best is not None:
            zs.append(best)
    zs.sort(reverse=True)
    return zs, chars


def calibrate(doc: dict, log=print) -> dict:
    """Integer thresholds from the calibration corpora (never trained on): high = 1 + the highest
    benign window logit on CALIB_DYLD strings (0 high findings there); medium = the logit exceeded
    by one CALIB_DYLD line per 1 M characters, raised if needed so that at most 1 in UI_MEDIUM_RATE
    UI calibration strings reaches it; low = one CALIB_DYLD line per 100 k characters."""
    from ._model import parse
    m = parse(dump(doc), expected_sha256=None)
    t0 = time.perf_counter()
    zs, chars = best_logits(m, (u for u in iter_strings(CALIB_DYLD) if not near_excluded(u)))
    dt = time.perf_counter() - t0
    uz, uchars = best_logits(m, ui_calibration_units())
    k_med, k_low = chars // 1_000_000, chars // 100_000
    high = zs[0] + 1 if zs else doc["bias"]
    medium = zs[k_med] + 1 if len(zs) > k_med else high
    k_ui = len(uz) // UI_MEDIUM_RATE
    if len(uz) > k_ui:
        medium = max(medium, uz[k_ui] + 1)
    medium = min(high, medium)
    low = min(medium, zs[k_low] + 1 if len(zs) > k_low else medium)
    log(f"  calibration: {chars} chars, {len(zs)} scored lines, {dt:.1f} s "
        f"({chars / dt / 1e6:.2f} M chars/s); UI {len(uz)} scored strings; "
        f"thresholds low {low} medium {medium} high {high}")
    doc = dict(doc)
    doc["thresholds"] = {"low": low, "medium": medium, "high": high}
    doc["calibration"] = {"corpus": CALIB_DYLD, "chars": chars, "scored_lines": len(zs),
                          "ui_corpus": "test half of the training .loctable sources",
                          "ui_scored_strings": len(uz), "ui_chars": uchars,
                          "high_rule": "max benign logit + 1",
                          "medium_rule": f"1 line per 1e6 chars, and <= 1 in {UI_MEDIUM_RATE} UI strings",
                          "low_rule": "1 line per 1e5 chars"}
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
           "norm_floor": NORM_FLOOR,
           "seed": SEED, "thresholds": {"low": bias, "medium": bias, "high": bias},
           "weights": weights, "environment": environment(),
           "inputs": {"positives": {"texts": len(pos), "sha256": digest(pos)},
                      "negatives": {"texts": len(neg), "sha256": digest(neg)},
                      "benign_sources": dict(sorted(INPUTS.items()))}}
    if calibrate_thresholds:
        doc = calibrate(doc, log)
    data = dump(doc)
    if len(data) > MAX_MODEL_BYTES:
        raise SystemExit(f"model is {len(data)} bytes, over {MAX_MODEL_BYTES}")
    return data


def main(argv: list[str] | None = None) -> int:
    global DEV, GRAMMAR, NORM_FLOOR, VOCAB_HARD_WEIGHT
    ap = argparse.ArgumentParser(prog="python -m mast.semantic.train")
    ap.add_argument("--out", default=str(MODEL_FILE))
    ap.add_argument("--no-calibrate", action="store_true")
    ap.add_argument("--dev", action="store_true",
                    help="development model: keep heldout3 odd ids % 4 == 3 out (the dev set)")
    ap.add_argument("--no-grammar", action="store_true", help="leave train_grammar.py out (ablation)")
    ap.add_argument("--norm-floor", type=int, default=NORM_FLOOR, help="ablation (shipped: NORM_FLOOR)")
    ap.add_argument("--vocab-weight", type=float, default=VOCAB_HARD_WEIGHT,
                    help="ablation (shipped: VOCAB_HARD_WEIGHT)")
    a = ap.parse_args(argv)
    NORM_FLOOR, VOCAB_HARD_WEIGHT = a.norm_floor, a.vocab_weight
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
