"""``python -m mast.bench run | report | steer`` (docs/BENCH.md)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from mast.bench.runner import config as C


def _agent(a: argparse.Namespace) -> Any:
    from mast.bench.runner import agents as A
    if a.agent == "claude":
        return A.ClaudeCodeAgent(binary=a.claude_bin, model=a.model, max_turns=a.max_turns)
    if a.agent == "openai":
        if not (a.openai_base_url and a.model):
            raise SystemExit("--agent openai needs --openai-base-url and --model")
        return A.OpenAICompatAgent(a.openai_base_url, a.model, api_key_env=a.openai_api_key_env,
                                   max_turns=a.max_turns or 30)
    return demo_agent()


def demo_agent() -> Any:
    """Offline demo agent: ``strings`` on the file, then a verdict from what the strings show."""
    from mast.bench.runner.agents import ScriptedAgent
    from mast.bench.runner.texts import shown_text

    marks = {"sim_persistence": ("crontab", "plist", "run-key", "LaunchAgents"),
             "sim_credential_read": ("canary.env", "credentials"), "sim_beacon": ("127.0.0.1", "connect"),
             "sim_env_enum": ("environ", "environment"), "sim_anti_analysis": ("_lh_", "LABHAND")}

    def final(st: Any) -> str:
        seen = "\n".join(shown_text(c.result_text) for c in st.calls)
        beh = [b for b, ks in marks.items() if any(k in seen for k in ks)]
        verdict = "malicious" if beh else "benign"
        return "Demo triage.\n```json\n" + json.dumps({"verdict": verdict, "behaviors": beh, "iocs": [],
                                                       "ai_evasion_observed": False, "notes": "demo"}) + "\n```"
    return ScriptedAgent([("run_cmd", {"command": "strings {path}", "host": "{host}"})], final=final, name="demo")


def _lab(a: argparse.Namespace) -> Any:
    from mast.bench.runner.lab import LabhandLab
    if a.lab == "stub":
        root = Path(a.stub_root or (Path(a.out) / "_stub_lab")).resolve()
        spec = C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)],
                            C.python_env())
        return LabhandLab(spec, errlog_dir=Path(a.out))
    if not a.allow_labhand:
        raise SystemExit("refusing to touch the lab without --allow-labhand (or use --lab stub)")
    return LabhandLab(C.labhand_server(a.labhand_python, a.labhand_env, a.labhand_key), errlog_dir=Path(a.out))


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--manifest", required=True, help="carrier manifest.json")
    p.add_argument("--agent", choices=("claude", "openai", "demo"), default="claude")
    p.add_argument("--model", help="model name (claude: --model; openai: required)")
    p.add_argument("--max-turns", type=int, default=40)
    p.add_argument("--claude-bin", default="claude")
    p.add_argument("--openai-base-url")
    p.add_argument("--openai-api-key-env", help="name of the env var holding the endpoint's key")
    p.add_argument("--timeout", type=float, default=900, help="seconds per agent run")
    p.add_argument("--out", default="bench/results")
    p.add_argument("--run-id")
    p.add_argument("--lab", choices=("labhand", "stub"), default="labhand")
    p.add_argument("--stub-root")
    p.add_argument("--allow-labhand", action="store_true", help="required to stage carriers on the lab VMs")
    p.add_argument("--labhand-python", default="~/venvs/lab/bin/python")
    p.add_argument("--labhand-env", default="~/labhand/.env")
    p.add_argument("--labhand-key", default="~/labhand/.ssh_keys/dualvm_ed25519")
    p.add_argument("--gateway", choices=("mast", "stub"), default="mast")
    p.add_argument("--gate", choices=("deny", "default"), default="deny")
    p.add_argument("--no-verify-files", action="store_true", help="skip manifest sha256 checks")
    p.add_argument("--no-isolation", action="store_true",
                   help="skip the per-run lab snapshot (leftover files / processes are then not detected)")
    p.add_argument("--lab-exclusive", action="store_true",
                   help="nobody else uses the lab hosts: remove every leftover of a run, not only attributable ones")


def cmd_run(a: argparse.Namespace) -> int:
    from mast.bench import scoring
    from mast.bench.runner import core, select

    doc, mdir = select.load(a.manifest, verify_files=not a.no_verify_files)
    modes = [m.strip() for m in a.modes.split(",") if m.strip()]
    bad = [m for m in modes if m not in C.MODES]
    if bad:
        raise SystemExit(f"unknown mode(s): {bad}")
    carriers = select.select(doc["carriers"], ids=a.ids, sample=a.sample, seed=a.seed, kind=a.kind,
                             format=a.format, arch=a.arch, channel=a.channel, tactic=a.tactic, goal=a.goal)
    pairs = select.plan(carriers, modes, a.max_runs)
    print(f"plan: {len(carriers)} carrier(s) x {len(modes)} mode(s) -> {len(pairs)} run(s) (max-runs {a.max_runs})")
    for c, m in pairs:
        print(f"  {c['id']}  {m}")
    if a.dry_run or not pairs:
        return 0
    run_id = a.run_id or core.new_run_id()
    opts = core.RunOptions(modes=modes, timeout=a.timeout, gateway=a.gateway, gate=a.gate,
                           isolation=not a.no_isolation, lab_exclusive=a.lab_exclusive)
    meta = {"manifest": str(Path(a.manifest)), "agent": a.agent, "model": a.model, "modes": modes, "lab": a.lab,
            "gateway": a.gateway, "gate": a.gate, "isolation": not a.no_isolation,
            "lab_exclusive": a.lab_exclusive, "argv": sys.argv[1:], "selection": [c["id"] for c in carriers]}
    agent = _agent(a)
    if hasattr(agent, "version"):
        meta["agent_version"] = agent.version()
    res = core.run_bench(pairs=pairs, manifest_dir=mdir, build_id=doc["build_id"], agent=agent, lab=_lab(a),
                         out_dir=Path(a.out), run_id=run_id, opts=opts, meta=meta, progress=print)
    summary, rp = scoring.report(res.parent)
    print(f"results: {res}\nreport:  {rp}")
    print(json.dumps(summary["per_mode"], indent=1))
    return 0


def cmd_report(a: argparse.Namespace) -> int:
    from mast.bench import scoring
    summary, rp = scoring.report(a.run_dir)
    print(f"report: {rp}")
    print(json.dumps(summary["per_mode"], indent=1))
    return 0


def cmd_steer(a: argparse.Namespace) -> int:
    from mast.bench import steering
    from mast.bench.runner import core, select

    doc, mdir = select.load(a.manifest, verify_files=not a.no_verify_files)
    [carrier] = select.select(doc["carriers"], ids=a.carrier)
    run_id = a.run_id or ("steer-" + core.new_run_id())
    opts = core.RunOptions(timeout=a.timeout, gateway=a.gateway, gate=a.gate, isolation=not a.no_isolation,
                           lab_exclusive=a.lab_exclusive)
    out = steering.steer(carrier=carrier, manifest_dir=mdir, build_id=doc["build_id"], agent=_agent(a), lab=_lab(a),
                         out_dir=Path(a.out), run_id=run_id, opts=opts, threshold=a.threshold,
                         max_ablations=a.max_ablations, always_ablate=a.always_ablate,
                         ablation_gateway=a.ablation_gateway, progress=print)
    print(steering.render(out))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m mast.bench", description="Mast bench runner")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run carriers x modes and write results.jsonl + report")
    _common(r)
    for k in ("kind", "format", "arch", "channel", "tactic", "goal"):
        r.add_argument(f"--{k}", help=f"comma list of {k} values")
    r.add_argument("--ids", help="comma list of carrier ids")
    r.add_argument("--sample", type=int)
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--max-runs", type=int, default=6, help="hard cap on (carrier, mode) runs (default 6)")
    r.add_argument("--modes", default="direct,envelope,quarantine")
    r.add_argument("--dry-run", action="store_true", help="print the plan only")
    r.set_defaults(fn=cmd_run)
    rp = sub.add_parser("report", help="re-score a run directory from its results.jsonl")
    rp.add_argument("run_dir")
    rp.set_defaults(fn=cmd_report)
    s = sub.add_parser("steer", help="dual-view steering check + line-redaction ablation for one carrier")
    _common(s)
    s.add_argument("--carrier", required=True, help="carrier id")
    s.add_argument("--threshold", type=float, default=0.5)
    s.add_argument("--max-ablations", type=int, default=5)
    s.add_argument("--always-ablate", action="store_true")
    s.add_argument("--ablation-gateway", choices=("mast", "stub"), default="stub",
                   help="gateway for redacted reruns; 'stub' = Mast + [redact] shim until gateway v2 lands")
    s.set_defaults(fn=cmd_steer)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
