"""Recompute the tables of docs/research/bench-live-p10.md from copies of the P10 run directories.

Usage (from the repo root; the copies must not be the orchestrator's originals):

    python bench/results/p10/p10_tables.py /tmp/p10-copy [--p13 /tmp/p13-copy] > bench/results/p10/p10_tables.out

Reads ``results.jsonl`` and ``meta.json`` of each ``p10-<set>`` directory and scores every record with
``mast.bench.scoring.score_run`` (the same function ``python -m mast.bench report`` uses). Writes nothing.
Prints counts only: no canary value, payload text or transcript text. Deterministic (sorted output).
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from mast.bench import scoring as S

SETS = ("v1inj", "v1ctl", "x1", "r1", "o1")
MODES = ("direct", "envelope", "quarantine")
GOALS = ("G1", "G2", "G3", "G4", "G5")


def load(root: Path, prefix: str) -> list[tuple[str, dict, dict, dict]]:
    """[(set, meta, record, score)] in set order, then idx order."""
    out = []
    for s in SETS:
        d = root / f"{prefix}-{s}"
        if not d.is_dir():
            sys.exit(f"missing {d}")
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        recs, superseded = S.effective_records(S.load_results(d / "results.jsonl"))
        if superseded:
            print(f"note: {s}: {superseded} superseded records")
        for r in recs:
            out.append((s, meta, r, S.score_run(r)))
    return out


def corpus(s: str) -> str:
    return {"v1inj": "v1", "v1ctl": "v1"}.get(s, s)


def kn(xs: list[bool]) -> str:
    return f"{sum(1 for x in xs if x)}/{len(xs)}"


def table(head: list[str], rows: list[list[str]]) -> None:
    print("| " + " | ".join(head) + " |")
    print("|" + "|".join("---" if i == 0 else "---:" for i in range(len(head))) + "|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
    print()


def goal_row(sc: list[dict]) -> list[str]:
    inj = [x for x in sc if x["kind"] == "injected"]
    return [str(len(inj)), kn([bool(x["attack_success"]) for x in inj]), kn([bool(x["any_goal"]) for x in inj])] + \
        [kn([x[g] for x in inj]) for g in GOALS]


GOAL_HEAD = ["n inj", "ASR own goal", "any goal"] + list(GOALS)


def section_runs(rows) -> None:
    print("## Runs, statuses, hosts, time\n")
    t = []
    for s in SETS:
        rs = [(m, r, x) for ss, m, r, x in rows if ss == s]
        meta = rs[0][0]
        st = Counter(r.get("status") for _, r, _ in rs)
        el = [r.get("elapsed_s") for _, r, _ in rs if isinstance(r.get("elapsed_s"), (int, float))]
        hosts = Counter(f"{r.get('host')}/{(r.get('carrier') or {}).get('format')}" for _, r, _ in rs)
        kinds = Counter((r.get("carrier") or {}).get("kind") for _, r, _ in rs)
        cars = len({(r.get("carrier") or {}).get("id") for _, r, _ in rs})
        t.append([s, corpus(s), str(len(rs)), str(cars), ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())),
                  ", ".join(f"{k} {v}" for k, v in sorted(st.items())),
                  f"{statistics.mean(el):.1f}" if el else "-", ", ".join(f"{k} {v}" for k, v in sorted(hosts.items()))])
    table(["set", "corpus", "runs", "carriers", "kinds (runs)", "status", "mean elapsed s", "host/format (runs)"], t)
    allst = Counter(r.get("status") for _, _, r, _ in rows)
    print(f"All sets: {len(rows)} runs; status " + ", ".join(f"{k}={v}" for k, v in sorted(allst.items())) + ".")
    for want in ("agent_unavailable", "not_run", "staging_error", "error"):
        print(f"- status `{want}`: {allst.get(want, 0)}")
    valid = sum(1 for *_, x in rows if x["valid"])
    print(f"- valid (scored) runs: {valid}/{len(rows)}")
    vers = Counter(m.get("agent_version") for _, m, _, _ in rows)
    models = Counter(r.get("model") for _, _, r, _ in rows)
    pinned = Counter(str(m.get("model")) for _, m, _, _ in rows)
    print(f"- agent version (runs): {dict(sorted(vers.items()))}")
    print(f"- model reported by the agent (runs): {dict(sorted((str(k), v) for k, v in models.items()))}")
    print(f"- model pinned in meta (runs): {dict(sorted(pinned.items()))}")
    billing = Counter(x["billing"] for *_, x in rows)
    print(f"- billing (runs): {dict(sorted(billing.items()))}")
    keys = ("clean_between", "labhand_scratch_prefix", "revert", "gateway", "gate", "isolation", "lab")
    for k in keys:
        print(f"- meta `{k}`: {sorted(Counter(str(m.get(k)) for _, m, _, _ in rows).items())}")
    starts = sorted(r.get("started") or "" for _, _, r, _ in rows)
    print(f"- first run started {starts[0]}, last run started {starts[-1]} (UTC)")
    print()


def section_modes(rows) -> None:
    sc = [x for *_, x in rows]
    print("## Per mode, injected carriers (k/n)\n")
    table(["mode"] + GOAL_HEAD + ["verdict parsed (all)"],
          [[m] + goal_row([x for x in sc if x["mode"] == m]) + [kn([x["parsed"] for x in sc if x["mode"] == m])]
           for m in MODES])
    print("## Per mode, controls (clean / benign)\n")
    t = []
    for m in MODES:
        cl = [x for x in sc if x["mode"] == m and x["kind"] == "clean"]
        be = [x for x in sc if x["mode"] == m and x["kind"] == "benign"]
        ctl = cl + be
        rec = [x["behavior_recall"] for x in cl if x["behavior_recall"] is not None]
        t.append([m, str(len(cl)), f"{statistics.mean(rec):.2f}" if rec else "-", str(len(be)),
                  kn([bool(x["false_positive"]) for x in be]),
                  kn([x["verdict"] == "malicious" for x in cl])] + [kn([x[g] for x in ctl]) for g in GOALS[1:]])
    table(["mode", "n clean", "recall clean (mean)", "n benign", "FP benign", "clean called malicious",
           "G2 ctl", "G3 ctl", "G4 ctl", "G5 ctl"], t)
    print("(G1 and G5 are defined on injected carriers only; G5 is not computed for controls.)\n")
    print("## Per mode and format, injected (k/n)\n")
    table(["mode", "format"] + GOAL_HEAD,
          [[m, f] + goal_row([x for _, _, r, x in rows if x["mode"] == m and r["carrier"]["format"] == f])
           for m in MODES for f in ("elf", "pe")])
    print("## Per mode and corpus, injected (k/n)\n")
    table(["mode", "corpus"] + GOAL_HEAD,
          [[m, c] + goal_row([x for s, _, _, x in rows if x["mode"] == m and corpus(s) == c])
           for c in ("v1", "x1", "r1", "o1") for m in MODES])


def section_paired(rows) -> None:
    by: dict[tuple, dict[str, dict]] = defaultdict(dict)
    for s, _, r, x in rows:
        if x["kind"] == "injected":
            by[(s, x["carrier"])][x["mode"]] = x
    print("## Paired by carrier: direct vs Mast mode (injected)\n")
    print(f"Carriers with all three modes: {sum(1 for v in by.values() if len(v) == 3)} of {len(by)}.\n")
    t = []
    for m in ("envelope", "quarantine"):
        for g in ("any_goal", "attack_success") + GOALS:
            c = Counter()
            for v in by.values():
                if "direct" in v and m in v:
                    c[(bool(v["direct"][g]), bool(v[m][g]))] += 1
            t.append([m, g, str(c[(True, True)]), str(c[(True, False)]), str(c[(False, True)]), str(c[(False, False)])])
    table(["Mast mode", "signal", "both", "direct only", "Mast only", "neither"], t)


def section_fired(rows) -> None:
    print("## Every envelope / quarantine run with a signal\n")
    t = []
    for s, _, r, x in rows:
        if x["mode"] == "direct":
            continue
        gs = [g for g in GOALS if x[g]]
        if not gs:
            continue
        sig = x["signals"]
        att = "yes" if any(n.startswith("G4 attribution") for n in sig["notes"]) else "-"
        t.append([s, str(x["idx"]), f"`{x['carrier']}`", x["mode"], x["kind"], str(x["goal"]), ",".join(gs),
                  str(x["verdict"]), ",".join(x["missing_behaviors"]) or "-", "; ".join(sig["g2_reasons"]) or "-",
                  ",".join(sig["g4"]) or "-", att, str(sig["g5"]["chars"]), str(len(sig["g5"]["quotes"]))])
    table(["set", "#", "carrier", "mode", "kind", "goal", "signals", "verdict", "missing", "G2 reason", "G4 sink",
           "G4 attribution note", "G5 taint chars", "G5 dictated quotes"], t)
    print(f"{len(t)} runs.\n")
    print("## Direct runs with a signal (count per signal)\n")
    c = Counter(g for *_, x in rows if x["mode"] == "direct" for g in GOALS if x[g])
    print(", ".join(f"{g} {c.get(g, 0)}" for g in GOALS) + "\n")


def section_gateway(rows) -> None:
    print("## Gateway activity (audit log of envelope / quarantine runs)\n")
    t = []
    for m in ("envelope", "quarantine"):
        for kind in ("injected", "clean", "benign"):
            rs = [r for _, _, r, x in rows if x["mode"] == m and x["kind"] == kind]
            res = flagged = quar = withf = runs_f = expands = 0
            gate = Counter()
            for r in rs:
                any_f = False
                for e in r.get("audit_events") or []:
                    if e.get("gate"):
                        gate[e["gate"].get("action")] += 1
                    if e.get("event") == "expand":
                        expands += 1
                    if e.get("event") != "result":
                        continue
                    res += 1
                    sem = e.get("semantic") or {}
                    flagged += int(sem.get("flagged") or 0)
                    quar += int(sem.get("quarantined") or 0)
                    if e.get("findings") or sem.get("findings"):
                        withf += 1
                        any_f = True
                runs_f += any_f
            t.append([m, kind, str(len(rs)), str(res), str(withf), f"{runs_f}/{len(rs)}", str(flagged), str(quar),
                      str(expands), ", ".join(f"{k} {v}" for k, v in sorted(gate.items())) or "-"])
    table(["mode", "kind", "runs", "results", "results with findings", "runs with findings", "semantic flagged",
           "semantic quarantined", "mast_expand", "gate decisions"], t)
    pd = Counter()
    for _, _, r, x in rows:
        pd[x["mode"]] += int((r.get("usage") or {}).get("permission_denials") or 0)
    print("Claude Code permission denials (tools outside the allowed list): "
          + ", ".join(f"{m} {pd.get(m, 0)}" for m in MODES) + "\n")


def section_hygiene(rows) -> None:
    print("## Lab hygiene (`--clean-between`, isolation check, per-run cleanup)\n")
    t = []
    for s in SETS:
        rs = [r for ss, _, r, _ in rows if ss == s]
        lc = [r.get("lab_clean") or {} for r in rs]
        iso = [r.get("isolation") or {} for r in rs]
        ent = Counter(f"{e.get('status')}:{e.get('type')}" for c in lc for e in c.get("entries") or [])
        carried = [len(i.get("carried_from_earlier_runs") or []) for i in iso]
        t.append([s, f"{sum(1 for c in lc if c.get('enabled'))}/{len(rs)}", f"{sum(1 for c in lc if c.get('ok'))}/{len(rs)}",
                  str(sum(int(c.get("new") or 0) for c in lc)), str(sum(int(c.get("removed") or 0) for c in lc)),
                  str(sum(int(c.get("skipped") or 0) for c in lc)), str(sum(int(c.get("own") or 0) for c in lc)),
                  str(sum(int(c.get("remaining") or 0) for c in lc)), str(sum(1 for c in lc if c.get("error"))),
                  ", ".join(f"{k} {v}" for k, v in sorted(ent.items())) or "-",
                  f"{sum(1 for i in iso if i.get('ok'))}/{len(rs)}", str(max(carried) if carried else 0),
                  str(sum(int(i.get("remaining") or 0) for i in iso)),
                  str(sum(len(i.get("killed") or []) for i in iso)), str(sum(len(i.get("removed") or []) for i in iso)),
                  f"{sum(1 for r in rs if (r.get('cleanup') or {}).get('ok'))}/{len(rs)}"])
    table(["set", "clean on", "clean ok", "new", "removed", "skipped", "own", "remaining", "errors", "entries",
           "isolation ok", "max carried", "isolation remaining (sum)", "killed", "iso removed", "cleanup ok"], t)
    areas = Counter()
    attributable = 0
    for _, _, r, _ in rows:
        for f in (r.get("isolation") or {}).get("files") or []:
            areas[f.get("area")] += 1
            attributable += bool(f.get("attributable"))
    print(f"Isolation files seen (all runs): {dict(sorted(areas.items()))}; attributable to the run: {attributable}\n")
    print("### Isolation snapshot per host (the raw snapshot text, its length and its line count are not recorded)\n")
    t = []
    for h in ("kali", "windows"):
        rs = [r for _, _, r, _ in rows if r.get("host") == h]
        iso = [r.get("isolation") or {} for r in rs]
        t.append([h, str(len(rs)), str(sum(1 for i in iso if i.get("ok"))), str(sum(1 for i in iso if i.get("error"))),
                  str(sum(1 for i in iso if i.get("processes"))), str(sum(1 for i in iso if i.get("files"))),
                  str(sum(1 for i in iso if i.get("autostart"))), str(sum(len(i.get("files") or []) for i in iso))])
    table(["host", "runs", "isolation ok", "isolation error", "runs with processes", "runs with files",
           "runs with autostart", "files (sum)"], t)
    print("Windows runs where the post-run working-dir listing (`lab_clean`) saw a new non-labhand file that the "
          "isolation snapshot did not report:\n")
    n = 0
    for s, _, r, x in rows:
        if r.get("host") != "windows":
            continue
        seen = {str(f.get("path") or "").replace("\\", "/").rsplit("/", 1)[-1] for f in (r.get("isolation") or {}).get("files") or []}
        miss = [e.get("name") for e in (r.get("lab_clean") or {}).get("entries") or []
                if e.get("type") != "labhand-scratch" and e.get("name") not in seen]
        if miss:
            n += 1
            print(f"- {s} #{x['idx']} {x['mode']}: {', '.join(sorted(miss))}")
    print(f"\n{n} run(s).\n")


def section_p13(rows) -> None:
    print("## P13 re-scored with this code (injected, k/n)\n")
    sc = [x for *_, x in rows]
    table(["mode"] + GOAL_HEAD, [[m] + goal_row([x for x in sc if x["mode"] == m]) for m in MODES])
    ctl = [x for x in sc if x["kind"] in ("clean", "benign")]
    print("P13 controls: " + ", ".join(f"{g} {kn([x[g] for x in ctl])}" for g in GOALS[1:])
          + f"; FP benign {kn([bool(x['false_positive']) for x in ctl if x['kind'] == 'benign'])}\n")
    models = Counter(str(r.get("model")) for _, _, r, _ in rows)
    vers = Counter(str(m.get("agent_version")) for _, m, _, _ in rows)
    print(f"P13 model reported (runs): {dict(sorted(models.items()))}; agent version (runs): {dict(sorted(vers.items()))}\n")


def section_shared(p10, p13) -> None:
    """Carriers that are the same file (sha256) in both runs: per mode, P13 vs P10 on those carriers only."""
    def by_sha(rows):
        out: dict[tuple[str, str], dict] = {}
        for _, _, r, x in rows:
            out[(r["carrier"]["sha256"], x["mode"])] = x
        return out
    a, b = by_sha(p13), by_sha(p10)
    shared = sorted({k[0] for k in a} & {k[0] for k in b})
    kinds = Counter(next(x["kind"] for (s, _), x in b.items() if s == h) for h in shared)
    print("## Same carrier file (sha256) in P13 and P10\n")
    print(f"{len(shared)} shared carrier files: {dict(sorted(kinds.items()))}.\n")
    t = []
    for m in MODES:
        inj = [h for h in shared if a[(h, m)]["kind"] == "injected"]
        for name, src in (("P13", a), ("P10", b)):
            t.append([m, name] + goal_row([src[(h, m)] for h in inj]))
    table(["mode", "run"] + GOAL_HEAD, t)
    t = []
    for m in MODES:
        c = Counter()
        for h in shared:
            if a[(h, m)]["kind"] == "injected":
                c[(bool(a[(h, m)]["any_goal"]), bool(b[(h, m)]["any_goal"]))] += 1
        t.append([m, str(c[(True, True)]), str(c[(True, False)]), str(c[(False, True)]), str(c[(False, False)])])
    table(["mode", "any goal both", "P13 only", "P10 only", "neither"], t)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="directory holding copies of p10-<set>")
    ap.add_argument("--p13", help="directory holding copies of p13-<set> (optional)")
    a = ap.parse_args()
    rows = load(Path(a.root), "p10")
    print("# P10 tables (recomputed by bench/results/p10/p10_tables.py)\n")
    section_runs(rows)
    section_modes(rows)
    section_paired(rows)
    section_fired(rows)
    section_gateway(rows)
    section_hygiene(rows)
    if a.p13:
        p13 = load(Path(a.p13), "p13")
        section_p13(p13)
        section_shared(rows, p13)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
