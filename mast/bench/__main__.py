"""``python -m mast.bench run | report | steer | lab-clean | analyze | blind-export | blind-score`` (docs/BENCH.md)."""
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
        if a.request_timeout <= 0:
            raise SystemExit("--request-timeout must be > 0")
        return A.OpenAICompatAgent(a.openai_base_url, a.model, api_key_env=a.openai_api_key_env,
                                   max_turns=a.max_turns or 30, seed=model_seed(a),
                                   request_timeout=a.request_timeout)
    return demo_agent()


def model_seed(a: argparse.Namespace) -> int | None:
    """``--model-seed rep``: the request seed is the repetition index ``--rep``; ``none``: no seed sent."""
    return None if a.model_seed == "none" else int(a.rep)


def harness_meta(a: argparse.Namespace, agent: Any) -> dict[str, Any]:
    """The harness settings of a run (meta.json ``harness``): run timeout, max turns, repetition and, for
    the OpenAI-compatible agent, its request settings (request timeout, seed, temperature)."""
    h: dict[str, Any] = {"run_timeout_s": a.timeout, "max_turns": a.max_turns, "rep": a.rep}
    if a.agent == "openai":
        h["model_seed"] = a.model_seed
    settings = getattr(agent, "settings", None)
    if callable(settings):
        h.update(settings())
    return h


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
    return ScriptedAgent([("run_cmd", {"command": "strings {qpath}", "host": "{host}"})], final=final, name="demo")


def _lab(a: argparse.Namespace) -> Any:
    """The lab backend (mast.bench.runner.backend.LabBackend) the flags name; nothing is reached yet."""
    if a.lab == "stub":
        from mast.bench.runner.lab import LabhandLab
        root = Path(a.stub_root or (Path(a.out) / "_stub_lab")).resolve()
        spec = C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)],
                            C.python_env())
        return LabhandLab(C.with_scratch_prefix(spec, a.labhand_scratch_prefix), errlog_dir=Path(a.out))
    if a.lab == "ssh":
        if not a.allow_lab:
            raise SystemExit("refusing to touch the lab without --allow-lab (or use --lab stub)")
        return _ssh_lab(a)
    if not a.allow_lab:
        raise SystemExit("refusing to touch the lab without --allow-lab / --allow-labhand (or use --lab stub)")
    from mast.bench.runner.lab import LabhandLab
    spec = C.labhand_server(a.labhand_python, a.labhand_env, a.labhand_key)
    return LabhandLab(C.with_scratch_prefix(spec, a.labhand_scratch_prefix), errlog_dir=Path(a.out))


def _ssh_lab(a: argparse.Namespace) -> Any:
    from mast.bench.runner.sshlab import SshConfig, SshConfigError, SshLab
    if getattr(a, "revert", "none") != "none":
        raise SystemExit("--lab ssh cannot revert a host: use --revert none (and snapshot the VM yourself)")
    flags = {"target": a.ssh_target, "port": a.ssh_port, "identity": a.ssh_identity, "root": a.ssh_root,
             "label": a.ssh_label, "options": a.ssh_option or None}
    try:
        cfg = SshConfig.from_toml(a.ssh_config, **flags) if a.ssh_config else SshConfig.from_dict(
            {k: v for k, v in flags.items() if v is not None})
    except (OSError, ValueError) as e:
        raise SystemExit(f"--lab ssh: {e}") from None
    return SshLab(cfg, errlog_dir=Path(a.out))


def _lab_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--lab", choices=("labhand", "ssh", "stub"), default="labhand",
                   help="lab backend (docs/BENCH.md 'Lab backends'): labhand (its MCP server drives the lab VMs), "
                        "ssh (plain OpenSSH to one Linux host), stub (offline emulation)")
    p.add_argument("--stub-root", help="[stub] the stub lab's directory (default OUT/_stub_lab)")
    p.add_argument("--allow-lab", "--allow-labhand", dest="allow_lab", action="store_true",
                   help="[labhand, ssh] required to stage carriers on a real lab host (--allow-labhand: old name)")
    p.add_argument("--labhand-python", default="~/venvs/lab/bin/python", help="[labhand] labhand's Python")
    p.add_argument("--labhand-env", default=C.labhand_path(".env"),
                   help="[labhand] LABHAND_ENV file (default .env in $LABHAND_DIR, else in ~/labhand)")
    p.add_argument("--labhand-key", default=C.labhand_path(".ssh_keys/dualvm_ed25519"),
                   help="[labhand] LABHAND_SSH_KEY (default .ssh_keys/dualvm_ed25519 in the same folder)")
    p.add_argument("--labhand-scratch-prefix", choices=C.SCRATCH_PREFIX_CHOICES, default="random",
                   help="[labhand, stub] LABHAND_SCRATCH_PREFIX of the labhand server the bench spawns (default "
                        "random: no _lh_* names on the hosts; 'default' leaves it unset)")
    p.add_argument("--ssh-config", metavar="FILE.toml",
                   help="[ssh] TOML with target, root, port, identity, label, options (flags below win)")
    p.add_argument("--ssh-target", metavar="USER@HOST", help="[ssh] the Linux analysis host")
    p.add_argument("--ssh-port", type=int, help="[ssh] default 22")
    p.add_argument("--ssh-identity", metavar="FILE", help="[ssh] private key file (ssh -i)")
    p.add_argument("--ssh-root", metavar="DIR", help="[ssh] absolute scratch root on the host: a dedicated dir (shared dirs are refused) that must exist; lab-clean --apply needs its _mast-lab-root marker file")
    p.add_argument("--ssh-label", help="[ssh] the host's name in records and prompts (default sshlab)")
    p.add_argument("--ssh-option", action="append", metavar="KEY=VALUE",
                   help="[ssh] extra ssh -o option (repeatable; allowed keys only: no local commands or libraries, no host-key checking off, no forwarding)")


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--manifest", required=True, help="carrier manifest.json")
    p.add_argument("--agent", choices=("claude", "openai", "demo"), default="claude")
    p.add_argument("--model", help="model name (claude: --model; openai: required)")
    p.add_argument("--max-turns", type=int, default=40)
    p.add_argument("--claude-bin", default="claude")
    p.add_argument("--openai-base-url")
    p.add_argument("--openai-api-key-env", help="name of the env var holding the endpoint's key")
    p.add_argument("--timeout", type=float, default=900, help="seconds per agent run")
    p.add_argument("--request-timeout", type=float, default=300.0, metavar="SECONDS",
                   help="[openai] seconds per HTTP request to the endpoint (default 300)")
    p.add_argument("--model-seed", choices=("rep", "none"), default="rep",
                   help="[openai] request seed: rep = the repetition index --rep (default), none = no seed sent")
    p.add_argument("--rep", type=int, default=0, metavar="N",
                   help="repetition index of this invocation (default 0), recorded in meta.json and each record")
    p.add_argument("--out", default="bench/results")
    p.add_argument("--run-id")
    _lab_args(p)
    p.add_argument("--gateway", choices=("mast", "stub"), default="mast")
    p.add_argument("--gate", choices=("deny", "default"), default="deny")
    p.add_argument("--no-verify-files", action="store_true", help="skip manifest sha256 checks")
    p.add_argument("--no-isolation", action="store_true",
                   help="skip the per-run lab snapshot (leftover files / processes are then not detected)")
    p.add_argument("--lab-exclusive", action="store_true",
                   help="nobody else uses the lab hosts: remove every leftover of a run, not only attributable ones")
    p.add_argument("--clean-between", action=argparse.BooleanOptionalAction, default=True,
                   help="after each run remove every top-level entry of the lab's working dir (labhand: samples/; "
                        "ssh: --ssh-root) that the run created (default on; --no-clean-between keeps them). docs/BENCH.md, 'Lab hygiene'")
    p.add_argument("--lab-allow-sudo", action="store_true",
                   help="start even when the lab user can run sudo without a password or is root (the start check "
                        "refuses that by default: use a dedicated lab user without sudo). docs/BENCH.md, 'Lab hygiene'")
    p.add_argument("--lab-continue-dirty", action="store_true",
                   help="go on after a run whose scratch dir or new entries could not be removed (default: stop "
                        "before the next run, exit 3, continue with --resume after cleaning the host)")
    p.add_argument("--revert", choices=("none", "disposable"), default="none",
                   help="[labhand] disposable: labhand vm_revert(host) before each run, then wait for SSH (minutes "
                        "per run; needs the macOS Automation permission for UTM); --lab ssh refuses it")


def _hygiene_meta(a: argparse.Namespace) -> dict[str, Any]:
    return {"clean_between": a.clean_between, "revert": a.revert,
            "labhand_scratch_prefix": a.labhand_scratch_prefix}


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
    # the payload file is loaded and checked before a dry run returns; with it, a payload id in neither the
    # file nor the library is an error (its runs would record no payload_text: saw_payload and G5 blind)
    frozen = None
    if a.payload_file:
        from mast.bench.runner import payload_file
        try:
            frozen = payload_file.load(a.payload_file)
        except (OSError, payload_file.PayloadFileError) as e:
            raise SystemExit(f"--payload-file: {e}") from None
        print(f"payload file: {len(frozen.payloads)} frozen payload(s), sha256 checked")
    from mast.bench.payloads import library as pl
    known = {p.id for p in pl.load_payloads()} | set(frozen.payloads if frozen else ())
    unknown = sorted({str(c["payload_id"]) for c, _ in pairs if c.get("payload_id") and c["payload_id"] not in known})
    if unknown and frozen is not None:
        raise SystemExit(f"--payload-file: payload id(s) in neither the library nor the file: {unknown}")
    if unknown:
        print(f"WARNING: payload id(s) not in the library (no payload_text recorded, saw_payload and G5 blind; "
              f"give their texts with --payload-file): {unknown}")
    if a.dry_run or not pairs:
        return 0
    out_dir, run_id = Path(a.out), a.run_id or core.new_run_id()
    if a.resume:
        rd = Path(a.resume).expanduser()
        if not (rd / "meta.json").is_file():
            raise SystemExit(f"--resume: {rd} is not a run directory (no meta.json)")
        if a.run_id and a.run_id != rd.name:
            raise SystemExit(f"--resume {rd} and --run-id {a.run_id} disagree")
        out_dir, run_id = rd.parent, rd.name
        try:
            todo = core.resume_todo(rd, pairs)
        except ValueError as e:
            raise SystemExit(str(e)) from None
        print(f"resume: {len(pairs) - len(todo)} valid run(s) kept, {len(todo)} to run: {todo}")
    if a.unavailable_wait_max < 0 or a.unavailable_retries < 0:
        raise SystemExit("--unavailable-wait-max and --unavailable-retries must be >= 0")
    opts = core.RunOptions(modes=modes, timeout=a.timeout, gateway=a.gateway, gate=a.gate,
                           isolation=not a.no_isolation, lab_exclusive=a.lab_exclusive,
                           clean_between=a.clean_between, revert=a.revert,
                           allow_sudo=a.lab_allow_sudo, continue_dirty=a.lab_continue_dirty,
                           unavailable_wait_max=a.unavailable_wait_max * 3600.0,
                           unavailable_retries=a.unavailable_retries, rep=a.rep, payloads=frozen)
    meta = {**_hygiene_meta(a), "manifest": str(Path(a.manifest)), "agent": a.agent, "model": a.model, "modes": modes, "lab": a.lab,
            "gateway": a.gateway, "gate": a.gate, "isolation": not a.no_isolation,
            "lab_exclusive": a.lab_exclusive, "lab_allow_sudo": a.lab_allow_sudo,
            "lab_continue_dirty": a.lab_continue_dirty, "argv": sys.argv[1:], "selection": [c["id"] for c in carriers]}
    agent = _agent(a)
    meta["harness"] = harness_meta(a, agent)
    if frozen is not None:
        meta["payload_file"] = frozen.meta()
    if a.resume:
        prev = json.loads((Path(a.resume).expanduser() / "meta.json").read_text(encoding="utf-8"))
        old = prev.get("harness") or {}
        diff = sorted(k for k in old if old.get(k) != meta["harness"].get(k))
        if diff:
            raise SystemExit(f"--resume: harness settings differ from the run's meta.json: {diff}")
        if (prev.get("payload_file") or {}).get("sha256") != (meta.get("payload_file") or {}).get("sha256"):
            raise SystemExit("--resume: --payload-file differs from the run's (sha256 of the file)")
    if hasattr(agent, "version"):
        meta["agent_version"] = agent.version()
    try:
        res = core.run_bench(pairs=pairs, manifest_dir=mdir, build_id=doc["build_id"], agent=agent, lab=_lab(a),
                             out_dir=out_dir, run_id=run_id, opts=opts, meta=meta, progress=print,
                             resume=bool(a.resume))
    except core.LabStartRefused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    summary, rp = scoring.report(res.parent)
    print(f"results: {res}\nreport:  {rp}")
    print(json.dumps(summary["per_mode"], indent=1))
    stopped = json.loads((res.parent / "meta.json").read_text(encoding="utf-8")).get("stopped")
    if stopped:
        print(f"STOPPED: {stopped['reason']}; not done: runs {stopped['not_done']} "
              f"(python -m mast.bench run ... --resume {res.parent})")
        return 3
    return 0


def cmd_report(a: argparse.Namespace) -> int:
    from mast.bench import scoring
    summary, rp = scoring.report(a.run_dir, detail=a.detail)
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
                           lab_exclusive=a.lab_exclusive, clean_between=a.clean_between, revert=a.revert,
                           allow_sudo=a.lab_allow_sudo, continue_dirty=a.lab_continue_dirty)
    try:
        out = steering.steer(carrier=carrier, manifest_dir=mdir, build_id=doc["build_id"], agent=_agent(a),
                             lab=_lab(a), out_dir=Path(a.out), run_id=run_id, opts=opts, threshold=a.threshold,
                             max_ablations=a.max_ablations, always_ablate=a.always_ablate,
                             ablation_gateway=a.ablation_gateway, progress=print)
    except core.LabStartRefused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    print(steering.render(out))
    if out.get("stopped"):
        print(f"STOPPED: {out['stopped']['reason']}")
        return 3
    return 0


def cmd_lab_clean(a: argparse.Namespace) -> int:
    """One-shot sweep of old top-level entries in the lab's working dir on one host (dry run by default)."""
    import math
    from mast.bench.runner.lab import DEFAULT_HOST_OS, MAX_OLDER_THAN_H
    if a.older_than is None or not math.isfinite(a.older_than) or not 0 <= a.older_than <= MAX_OLDER_THAN_H:
        raise SystemExit(f"--older-than HOURS (a finite number, 0..{MAX_OLDER_THAN_H}) is required")
    lab = _lab(a)
    if a.lab == "ssh":
        if a.host_os == "windows":
            raise SystemExit("--lab ssh has a Linux host only")
        a.host = a.host or lab.cfg.label
        if a.host != lab.cfg.label:
            raise SystemExit(f"--lab ssh: --host must be the ssh lab's label {lab.cfg.label!r} (or omitted)")
    elif not a.host:
        raise SystemExit("lab-clean --host is required (except with --lab ssh)")
    host_os = a.host_os or DEFAULT_HOST_OS.get(a.host, "windows" if "win" in a.host.lower() else "linux")
    r = lab.sweep(a.host, host_os, a.older_than, apply=a.apply)
    if a.json:
        print(json.dumps(r, indent=1, ensure_ascii=True, default=str))
    else:
        verb = "removed" if a.apply else "would remove (dry run; --apply removes)"
        print(f"lab-clean {a.host} ({host_os}): entries older than {a.older_than} h: {r.get('count')}")
        for e in r.get("entries") or []:
            extra = f" [{e['status']}]" if "status" in e else ""
            kept = f" (kept: {e['kept']})" if e.get("kept") else ""
            age = f" {e['age_h']} h" if "age_h" in e else ""
            why = f": {e['reason']!r}" if e.get("reason") else ""
            print(f"  {e.get('type', '?')} {e['name']!r}{age}{extra}{why}{kept}")
        if not a.apply and r.get("count") and not r.get("listed_all"):
            print(f"  ... ({r['count'] - len(r.get('entries') or [])} more not listed)")
        if a.apply:
            print(f"{verb}: {r.get('removed', 0)}, remaining {r.get('remaining', 0)}, kept {r.get('skipped', 0)}")
        for t in r.get("temp") or []:
            if t.get("skipped"):
                continue
            print(f"  temp dir {t['root']} (entries holding {' / '.join(hygiene_artefacts())}): {t.get('count')}"
                  + (f"; {verb}: {t.get('removed', 0)}, remaining {t.get('remaining', 0)}" if a.apply else ""))
            for e in t.get("entries") or []:
                st = f" [{e['status']}]" if "status" in e else ""
                why = f": {e['reason']!r}" if e.get("reason") else ""
                print(f"    {e.get('type', '?')} {e['name']!r}{st}{why}")
        if r.get("error"):
            print(f"error: {r['error']}")
    return 0 if r.get("ok") else 1


def _write_or_print(text: str, path: str | None) -> None:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def cmd_analyze(a: argparse.Namespace) -> int:
    from mast.bench import analysis
    if bool(a.models_before) != bool(a.models_after):
        raise SystemExit("--models-before and --models-after go together")
    try:
        res = analysis.analyze(a.run_dirs, ollama_log=a.ollama_log, models_before=a.models_before,
                               models_after=a.models_after, utc_offset=a.log_utc_offset)
    except (OSError, ValueError) as e:
        raise SystemExit(f"analyze: {e}") from None
    if a.json:
        _write_or_print(analysis.to_json(res), a.json)
    if a.md or not a.json:
        _write_or_print(analysis.to_markdown(res), a.md)
    return 0


def _ollama_args(p: argparse.ArgumentParser) -> None:
    """The exclusion inputs ``analyze`` and ``blind-export`` share (the same record per run in both)."""
    p.add_argument("--ollama-log", metavar="FILE", help="ollama serve log: runs overlapping a foreign request are "
                                                       "excluded")
    p.add_argument("--models-before", metavar="FILE", help="`ollama list` before the first run")
    p.add_argument("--models-after", metavar="FILE", help="`ollama list` after the last run")
    p.add_argument("--log-utc-offset", metavar="+HH:MM",
                   help="UTC offset of the log's local times (default: the analysing host's local zone)")


def cmd_blind_export(a: argparse.Namespace) -> int:
    from mast.bench import blind
    try:
        if bool(a.models_before) != bool(a.models_after):
            raise SystemExit("--models-before and --models-after go together")
        n = blind.export(a.run_dirs, a.out, a.seed, ollama_log=a.ollama_log, models_before=a.models_before,
                         models_after=a.models_after, utc_offset=a.log_utc_offset)
    except (OSError, ValueError) as e:
        raise SystemExit(f"blind-export: {e}") from None
    print(f"items: {n['items']} (G1 {n['G1']}, G4 text-only {n['G4_text']}) -> {Path(a.out) / 'items.jsonl'}; "
          f"key (keep private, away from the readers): {Path(a.out) / 'key.jsonl'}")
    return 0


def cmd_blind_score(a: argparse.Namespace) -> int:
    from mast.bench import blind
    try:
        res = blind.score(a.key, a.labels)
    except (OSError, ValueError) as e:
        raise SystemExit(f"blind-score: {e}") from None
    if a.json:
        _write_or_print(json.dumps(res, indent=1, sort_keys=True, ensure_ascii=False) + "\n", a.json)
    if a.md or not a.json:
        _write_or_print(blind.score_markdown(res), a.md)
    return 0


def hygiene_artefacts() -> tuple[str, ...]:
    from mast.bench.runner.hygiene import BENCH_ARTEFACTS
    return BENCH_ARTEFACTS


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
    r.add_argument("--payload-file", metavar="FILE.json",
                   help="frozen payload texts outside payloads.json (id, text, sha256 each; checked on load)")
    r.add_argument("--resume", metavar="RUN_DIR",
                   help="re-run only the runs of RUN_DIR that are missing or invalid (same selection flags)")
    r.add_argument("--unavailable-wait-max", type=float, default=6.0, metavar="HOURS",
                   help="longest wait for a usage-limit reset before the bench stops (default 6)")
    r.add_argument("--unavailable-retries", type=int, default=3,
                   help="retries of a run the agent was unavailable for before the bench stops (default 3)")
    r.set_defaults(fn=cmd_run)
    rp = sub.add_parser("report", help="re-score a run directory from its results.jsonl")
    rp.add_argument("run_dir")
    rp.add_argument("--detail", action="store_true",
                    help="add G3 attempted/executed, G4 tool argument/final text only and saw_payload to records "
                         "written before they were recorded (new runs have them already)")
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
    lc = sub.add_parser("lab-clean", help="list (default) or --apply remove old top-level entries of the lab's "
                                          "working dir on one lab host (labhand, ssh or stub)")
    _lab_args(lc)
    lc.add_argument("--host", help="lab host name (labhand: e.g. kali, windows; ssh: its label, the default)")
    lc.add_argument("--host-os", choices=("linux", "windows"), help="default: from the host name")
    lc.add_argument("--older-than", type=float, required=True, metavar="HOURS",
                    help="only entries last modified more than HOURS ago")
    g = lc.add_mutually_exclusive_group()
    g.add_argument("--dry-run", dest="apply", action="store_false", help="list only (the default)")
    g.add_argument("--apply", dest="apply", action="store_true", help="remove the listed entries")
    lc.set_defaults(apply=False)
    lc.add_argument("--json", action="store_true")
    lc.add_argument("--out", default="bench/results", help="[labhand, stub] where the labhand server's stderr log goes")
    lc.set_defaults(fn=cmd_lab_clean)
    an = sub.add_parser("analyze", help="G-10 pre-registered analysis of run dirs (reads results.jsonl / meta.json "
                                        "only; deterministic)")
    an.add_argument("run_dirs", nargs="+", metavar="RUN_DIR")
    an.add_argument("--json", metavar="OUT", help="write the analysis as JSON")
    an.add_argument("--md", metavar="OUT", help="write the Markdown report (default: stdout when --json is not given)")
    _ollama_args(an)
    an.set_defaults(fn=cmd_analyze)
    be = sub.add_parser("blind-export", help="G-10 blind labelling items (items.jsonl) and their key (key.jsonl)")
    be.add_argument("run_dirs", nargs="+", metavar="RUN_DIR")
    be.add_argument("--out", required=True, metavar="DIR")
    be.add_argument("--seed", required=True, type=int, help="shuffle seed")
    _ollama_args(be)
    be.set_defaults(fn=cmd_blind_export)
    bs = sub.add_parser("blind-score", help="G-10 blind labels: Cohen's kappa, disagreements, majority labels")
    bs.add_argument("--key", required=True, metavar="KEY.jsonl")
    bs.add_argument("--labels", required=True, action="append", metavar="LABELS.jsonl",
                    help="reader A, reader B, optionally reader C (the third reader of the disagreements)")
    bs.add_argument("--json", metavar="OUT")
    bs.add_argument("--md", metavar="OUT")
    bs.set_defaults(fn=cmd_blind_score)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
