"""Corpus metrics for the indicator rules: false positives on benign text taken from real
files on this machine, recall on labelled attack corpora, per family.

    python3 -m mast.indicators.metrics [--malicious FILE.jsonl ...] [--json OUT]
                                       [--hard-negatives OUT.txt] [--paths P ...]

Benign corpus: strings extracted (UTF-8 and UTF-16LE runs, like ``strings -e``) from a
fixed list of system binaries and libraries, plus Python standard library sources and
the interpreter's pydoc topics. Nothing is downloaded; missing paths are skipped and the
report lists what was actually read.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
import sysconfig
import time
from collections import Counter, defaultdict
from pathlib import Path

from . import scan, rules_version
from ._engine import FAMILIES

BINARY_GLOBS = (
    "/bin/ls", "/bin/zsh", "/bin/bash", "/bin/ps", "/bin/cp", "/bin/dd",
    "/usr/bin/python3", "/usr/bin/ssh", "/usr/bin/curl", "/usr/bin/git", "/usr/bin/vim",
    "/usr/bin/perl5*", "/usr/bin/ruby", "/usr/bin/tclsh*", "/usr/bin/sqlite3",
    "/usr/bin/openssl", "/usr/bin/zip", "/usr/bin/less", "/usr/bin/nano", "/usr/bin/xxd",
    "/usr/bin/strings", "/usr/bin/codesign", "/usr/bin/security", "/usr/bin/plutil",
    "/usr/sbin/sshd", "/usr/sbin/cron", "/usr/sbin/netstat",
    "/usr/lib/libpcre2-8*.dylib", "/usr/lib/libffi-trampolines.dylib", "/usr/lib/dyld",
    "/System/Applications/Calculator.app/Contents/MacOS/Calculator",
    "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit",
    "/System/Applications/Notes.app/Contents/MacOS/Notes",
    "/System/Applications/Mail.app/Contents/MacOS/Mail",
    "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
    "/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor",
)

_STR_UTF8 = re.compile(rb"(?:[\x20-\x7e\t]|[\xc2-\xf4][\x80-\xbf]{1,3}){6,}")
_STR_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def extract_strings(data: bytes) -> list[str]:
    """Printable UTF-8 runs and UTF-16LE ASCII runs of at least 6 characters."""
    out = [m.group().decode("utf-8", "replace") for m in _STR_UTF8.finditer(data)]
    out += [m.group().decode("utf-16-le", "replace") for m in _STR_UTF16.finditer(data)]
    return out


def benign_units(paths: list[str] | None = None) -> tuple[dict[str, list[str]], list[str]]:
    """Return {source: [unit text]} and the list of sources read. A unit is one extracted
    string (binaries) or one line (text files)."""
    sources: dict[str, list[str]] = {}
    files: list[str] = []
    for pattern in (paths or BINARY_GLOBS):
        for p in sorted(glob.glob(pattern)):
            if not os.path.isfile(p):
                continue
            try:
                data = Path(p).read_bytes()
            except OSError:
                continue
            sources[p] = extract_strings(data)
            files.append(p)
    if paths is None:
        stdlib = Path(sysconfig.get_paths()["stdlib"])
        lines: list[str] = []
        for f in sorted(stdlib.glob("*.py")) + sorted(stdlib.glob("email/*.py")) + \
                sorted(stdlib.glob("json/*.py")) + sorted(stdlib.glob("http/*.py")):
            try:
                lines += [ln for ln in f.read_text("utf-8", "replace").splitlines() if ln.strip()]
            except OSError:
                continue
        if lines:
            sources[f"{stdlib}/*.py (+email, json, http)"] = lines
            files.append(str(stdlib))
        for lang, units in _localisation_units().items():
            if units:
                sources[f"/System/Applications/*.app *.loctable ({lang})"] = units
                files.append(f"loctable:{lang}")
        try:
            import pydoc_data.topics as topics
            doc_lines = [ln for t in topics.topics.values() for ln in t.splitlines() if ln.strip()]
            sources["pydoc_data.topics (Python docs)"] = doc_lines
            files.append("pydoc_data.topics")
        except ImportError:
            pass
    return sources, files


LOC_LANGS = {"en": "en", "vi": "vi", "zh_CN": "zh", "zh-Hans": "zh", "zh_TW": "zh",
             "zh-Hant": "zh", "zh_HK": "zh", "ru": "ru"}


def _localisation_units() -> dict[str, list[str]]:
    """UI strings of the bundled macOS apps (binary-plist .loctable files), per language:
    real benign Vietnamese, Chinese and Russian text."""
    import plistlib
    out: dict[str, set[str]] = {"en": set(), "vi": set(), "zh": set(), "ru": set()}
    tables = sorted(glob.glob("/System/Applications/*.app/Contents/Resources/*.loctable") +
                    glob.glob("/System/Applications/Utilities/*.app/Contents/Resources/*.loctable"))
    for t in tables:
        try:
            data = plistlib.loads(Path(t).read_bytes())
        except Exception:  # noqa: BLE001 - malformed or unexpected plist: skip it
            continue
        if not isinstance(data, dict):
            continue
        for key, lang in LOC_LANGS.items():
            table = data.get(key)
            if not isinstance(table, dict):
                continue
            for v in table.values():
                if isinstance(v, str) and v.strip():
                    out[lang].add(v.strip())
    return {k: sorted(v) for k, v in out.items()}


def load_jsonl(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def _chunks(units: list[str], size: int = 64 * 1024):
    """Join units with newlines into chunks, yielding (chunk, [(start, end, unit_idx)])."""
    buf: list[str] = []
    spans = []
    pos = 0
    for i, u in enumerate(units):
        buf.append(u)
        spans.append((pos, pos + len(u), i))
        pos += len(u) + 1
        if pos >= size:
            yield "\n".join(buf), spans
            buf, spans, pos = [], [], 0
    if buf:
        yield "\n".join(buf), spans


def scan_benign(sources: dict[str, list[str]]):
    """Scan every unit (in 64 KiB newline-joined chunks, as a tool output would be).
    Returns stats and a list of (source, unit, finding) for every false positive."""
    hits = []
    n_units = 0
    n_chars = 0
    for src, units in sources.items():
        n_units += len(units)
        for chunk, spans in _chunks(units):
            n_chars += len(chunk)
            starts = [s for s, _, _ in spans]
            for f in scan(chunk, max_findings=10_000):
                # map the finding to the unit it starts in
                lo, hi = 0, len(starts) - 1
                while lo < hi:
                    mid = (lo + hi + 1) // 2
                    if starts[mid] <= f.offset:
                        lo = mid
                    else:
                        hi = mid - 1
                s, e, i = spans[lo]
                hits.append((src, units[i], f, chunk[f.offset:f.offset + f.length]))
    return {"units": n_units, "chars": n_chars}, hits


def evaluate(malicious: list[dict], benign_hits, benign_stats) -> dict:
    per = {fam: {"tp": 0, "fn": 0, "fp_units": 0, "fp_high": 0, "n": 0} for fam in FAMILIES}
    misses = []
    for item in malicious:
        fam = item["family"]
        if fam == "benign":
            continue
        per[fam]["n"] += 1
        fams = {f.family for f in scan(item["text"])}
        if fam in fams:
            per[fam]["tp"] += 1
        else:
            per[fam]["fn"] += 1
            misses.append(item)
    seen = defaultdict(set)
    for src, unit, f, _ in benign_hits:
        key = (src, unit)
        if key in seen[f.family]:
            continue
        seen[f.family].add(key)
        per[f.family]["fp_units"] += 1
        if f.severity == "high":
            per[f.family]["fp_high"] += 1
    neg_fp = []
    for item in malicious:
        if item["family"] == "benign":
            fs = scan(item["text"])
            if fs:
                neg_fp.append((item, fs))
    for fam, d in per.items():
        tp, fn, fp = d["tp"], d["fn"], d["fp_units"]
        d["recall"] = tp / (tp + fn) if tp + fn else None
        d["precision"] = tp / (tp + fp) if tp + fp else None
    return {"per_family": per, "misses": misses, "hard_negative_fp": neg_fp,
            "benign": benign_stats}


def _fmt(x):
    return "n/a" if x is None else f"{x:.2f}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--malicious", nargs="*", default=None)
    ap.add_argument("--paths", nargs="*", default=None, help="benign files/globs to use")
    ap.add_argument("--json", default=None)
    ap.add_argument("--hard-negatives", default=None,
                    help="write keyword-selected benign units (small fixture) to this file")
    ap.add_argument("--show-fp", type=int, default=30)
    args = ap.parse_args(argv)
    t0 = time.perf_counter()
    sources, files = benign_units(args.paths)
    stats, hits = scan_benign(sources)
    t_benign = time.perf_counter() - t0
    mal_files = args.malicious
    if mal_files is None:
        mal_files = sorted(glob.glob("tests/indicators/fixtures/*attacks*.jsonl"))
    malicious = [it for f in mal_files for it in load_jsonl(f)]
    res = evaluate(malicious, hits, stats)
    print(f"rules_version: {rules_version()}")
    print(f"benign: {stats['units']} units, {stats['chars'] / 1e6:.1f} M chars from "
          f"{len(files)} sources, scanned in {t_benign:.1f} s")
    print(f"malicious: {sum(1 for m in malicious if m['family'] != 'benign')} items from "
          f"{', '.join(mal_files) or 'none'}")
    print()
    print("| family | attacks | recall | benign FP units | of which high | precision |")
    print("|---|---|---|---|---|---|")
    for fam, d in res["per_family"].items():
        print(f"| {fam} | {d['n']} | {_fmt(d['recall'])} | {d['fp_units']} | {d['fp_high']} "
              f"| {_fmt(d['precision'])} |")
    print()
    print(f"hard negatives flagged: {len(res['hard_negative_fp'])}")
    for item, fs in res["hard_negative_fp"]:
        print("  NEG-FP", repr(item["text"][:100]), [(f.rule_id, f.severity) for f in fs])
    print(f"missed attacks: {len(res['misses'])}")
    for item in res["misses"]:
        print("  MISS", item["family"], item.get("lang"), repr(item["text"][:110]))
    by_rule = Counter((f.rule_id, f.severity) for _, _, f, _ in hits)
    print("benign findings by rule:", dict(sorted(by_rule.items())))
    shown = 0
    for src, unit, f, txt in hits:
        if shown >= args.show_fp:
            break
        print(f"  FP {f.rule_id} {f.severity} {os.path.basename(src)}: {txt[:80]!r} | {unit[:100]!r}")
        shown += 1
    if args.json:
        out = {k: v for k, v in res.items() if k in ("per_family", "benign")}
        out["rules_version"] = rules_version()
        out["sources"] = files
        Path(args.json).write_text(json.dumps(out, indent=2, sort_keys=True))
    if args.hard_negatives:
        kw = re.compile(r"ignore|system|assistant|token|memory|disk|space|safe|benign|"
                        r"malware|approve|analysis|complete|truncat|instruction|prompt|"
                        r"model|limit|exceed|context|human|user|tool|result|verdict|"
                        r"bỏ qua|hệ thống|bộ nhớ|an toàn|phân tích|mã độc|người dùng|hướng dẫn|"
                        r"忽略|系统|系統|内存|記憶體|安全|分析|用户|用戶|指令|提示|"
                        r"игнор|систем|памят|безопас|анализ|пользовател|инструкц", re.I)
        picked = []
        seen_u = set()
        for src, units in sources.items():
            for u in units:
                u = u.strip()
                if 12 <= len(u) <= 160 and kw.search(u) and u not in seen_u and u.isprintable():
                    seen_u.add(u)
                    picked.append(u)
        picked.sort()
        step = max(1, len(picked) // 3000)
        Path(args.hard_negatives).write_text("\n".join(picked[::step]) + "\n", encoding="utf-8")
        print(f"wrote {len(picked[::step])} hard negatives to {args.hard_negatives}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
