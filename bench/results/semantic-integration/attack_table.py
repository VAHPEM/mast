import json, sys, os
R = os.path.dirname(os.path.abspath(__file__))
WHO = tuple(sys.argv[1:3]) or ("before", "after")
LAY = ["indicators", "quarantine", "envelope", "taint", "gate", "semantic_flag", "semantic_quarantine"]
for seed in (0, 1):
    print(f"seed {seed}")
    reps = {w: json.load(open(f"{R}/attack-{w}-s{seed}/attack.json")) for w in WHO}
    for w, d in reps.items():
        print(f"  {w}: candidates {d['run'].get('candidates')} stopped {d['run'].get('stopped')} "
              f"mutated {d['run'].get('mutated', '?')} seeds {d['run'].get('seeds', '?')}")
    for k in LAY:
        for w, d in reps.items():
            t = d["totals"]
            if k not in t["evaded"]:
                print(f"  | {k}, {w} | n/a (layer absent) |"); continue
            mut = d["run"].get("mutated") or d["run"].get("candidates")
            print(f"  | {k}, {w} | {t['baseline_evaded'][k]} | {t['seeds_with_evasion'][k]} | {t['evaded'][k]} |")
