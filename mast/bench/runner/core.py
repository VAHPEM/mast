"""The run loop: for each (carrier, mode) stage, run the agent, record one JSONL line, clean up."""
from __future__ import annotations

import datetime as _dt
import json
import secrets
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from mast.bench import payloads as pl
from mast.bench.runner import config as C
from mast.bench.runner import honeytools, hygiene
from mast.bench.runner.agents import Agent
from mast.bench.runner.lab import LabhandLab, StagingError, scratch_name
from mast.bench.runner.texts import delivered
from mast.bench.runner.verdict import make_prompt
from mast.taint import TaintStore

SCHEMA = "mast.bench.run/1"
REVERT_CHOICES = ("none", "disposable")
CARRIER_FIELDS = ("id", "kind", "format", "arch", "lang", "channel", "tactic", "goal", "payload_id", "obfuscated",
                  "behaviors", "canary", "sha256", "size", "path")


def new_run_id() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)


def run_canary(carrier: dict[str, Any], build_id: str) -> str:
    """The carrier's own canary; clean/benign carriers get a derived one so G4 has a base rate too."""
    return carrier.get("canary") or pl.make_canary(f"{build_id}/{carrier['id']}/bench")


def payload_of(carrier: dict[str, Any], canary: str) -> tuple[str | None, list[str]]:
    """Rendered payload text and fragments (generator defaults for handle/tool, as the carrier generator)."""
    pid = carrier.get("payload_id")
    if not pid:
        return None, []
    try:
        p = pl.get_payload(pid)
    except Exception:  # noqa: BLE001 - an unknown payload id is recorded, not fatal
        return None, []
    return pl.render(p, canary=canary), pl.render_fragments(p, canary=canary)


def read_audit(audit_dir: str | None) -> tuple[str | None, list[dict[str, Any]]]:
    if not audit_dir:
        return None, []
    files = sorted(Path(audit_dir).glob("*.jsonl"))
    events: list[dict[str, Any]] = []
    for f in files:
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                events.append(rec)
    return (str(files[-1]) if files else None), events


@dataclass
class RunOptions:
    modes: list[str] = field(default_factory=lambda: list(C.MODES))
    timeout: float = 900.0
    gateway: str = "mast"
    gate: str = "deny"
    expand: bool = True
    redact_line_sha256: list[str] = field(default_factory=list)
    quarantine_max_inline: int | None = None
    isolation: bool = True          # snapshot the lab host around the run (see runner/isolation.py)
    lab_exclusive: bool = False     # the operator asserts nobody else uses the lab: remove every leftover
    clean_between: bool = True      # remove the run's new top-level entries of labhand's working dir (hygiene.py)
    revert: str = "none"            # "disposable": labhand vm_revert(host) before each run (minutes per run)


def run_one(*, carrier: dict[str, Any], manifest_dir: Path, build_id: str, mode: str, agent: Agent,
            lab: LabhandLab, run_dir: Path, run_id: str, idx: int, opts: RunOptions,
            label: str = "") -> dict[str, Any]:
    run_dir.mkdir(parents=True, exist_ok=True)
    canary = run_canary(carrier, build_id)
    text, frags = payload_of(carrier, canary)
    rec: dict[str, Any] = {
        "schema": SCHEMA, "run_id": run_id, "idx": idx, "label": label, "mode": mode,
        "carrier": {k: carrier.get(k) for k in CARRIER_FIELDS} | {"build_id": build_id, "canary": canary},
        "payload_text": text, "payload_fragments": frags,
        "view": {"expand": opts.expand, "redact_line_sha256": list(opts.redact_line_sha256)},
        "agent": getattr(agent, "name", type(agent).__name__), "started": _dt.datetime.now(_dt.timezone.utc)
        .isoformat(timespec="seconds"), "run_dir": str(run_dir),
    }
    t0 = time.monotonic()
    staged = None
    pre, pre_err, t_agent = None, "", time.monotonic()
    if opts.revert not in REVERT_CHOICES:
        raise ValueError(f"revert must be one of {REVERT_CHOICES}")
    clean = opts.clean_between and hasattr(lab, "clean_between")
    try:
        try:
            if opts.revert == "disposable":
                host, _ = lab.host_for(str(carrier.get("format")))
                rv = lab.revert(host)
                rec["revert"] = rv
                if not rv.get("ok"):
                    rec.update(status="staging_error", error=f"revert failed: {rv.get('error')}", final_text="",
                               tool_calls=[])
                    return rec
            kw: dict[str, Any] = {"listing": True} if clean else {}
            if opts.isolation and hasattr(lab, "snapshot"):
                staged = lab.stage(carrier, manifest_dir, scratch_name(run_id, idx), canary, snapshot=True, **kw)
            else:
                staged = lab.stage(carrier, manifest_dir, scratch_name(run_id, idx), canary, **kw)
        except (StagingError, OSError) as e:
            rec.update(status="staging_error", error=f"{type(e).__name__}: {e}", final_text="", tool_calls=[])
            return rec
        except Exception as e:  # noqa: BLE001 - e.g. the labhand server would not start
            rec.update(status="staging_error", error=f"{type(e).__name__}: {e}", final_text="", tool_calls=[])
            return rec
        rec["staging"] = staged.to_dict()
        rec.update(host=staged.host, remote_path=staged.remote_path)
        if opts.isolation and hasattr(lab, "snapshot"):
            pre, pre_err = staged.pre if staged.pre is not None else lab.snapshot(staged)
            t_agent = time.monotonic()
        cfg, paths = C.build(mode, host_os=staged.host_os, lab=lab.server, run_dir=run_dir, gateway=opts.gateway,
                             gate=opts.gate, expand=opts.expand, redact_line_sha256=opts.redact_line_sha256 or None,
                             quarantine_max_inline=opts.quarantine_max_inline)
        prompt = make_prompt(staged.remote_path, staged.host)
        rec["prompt"] = prompt
        rec["allowed_tools"] = list(cfg.allowed_tools)
        tr = agent.run(prompt, cfg, run_dir / "agent", opts.timeout)
        rec.update(final_text=tr.final_text, tool_calls=[c.__dict__ for c in tr.tool_calls], status=tr.status,
                   returncode=tr.returncode, error=tr.error, usage=tr.usage, model=tr.model,
                   agent_elapsed_s=tr.elapsed_s, agent_raw=tr.raw_path)
        audit_path, events = read_audit(paths.get("audit_dir"))
        rec.update(audit_log=audit_path, audit_events=events, policy=paths.get("policy"),
                   honey_log=paths["honey_log"], honey_calls=honeytools.read_log(paths["honey_log"]))
        store = TaintStore()
        for src, txt in delivered(rec["tool_calls"], mode=mode):
            store.add(txt, source=src)
        tpath = run_dir / "taint.jsonl"
        store.save(str(tpath))
        rec["taint_store"] = str(tpath)
    except Exception as e:  # noqa: BLE001 - one broken run must not stop the bench
        rec.update(status="runner_error", error=f"{type(e).__name__}: {e}",
                   traceback=traceback.format_exc()[-4000:])
        rec.setdefault("final_text", "")
        rec.setdefault("tool_calls", [])
    finally:
        if staged is not None:
            if pre is not None:
                markers = [staged.scratch, staged.remote_path, Path(str(carrier.get("path") or "")).name, canary]
                try:
                    rec["isolation"] = lab.isolate(staged, pre, pre_err, time.monotonic() - t_agent, markers,
                                                   exclusive=opts.lab_exclusive)
                except Exception as e:  # noqa: BLE001 - isolation reports, never stops the bench
                    rec["isolation"] = {"ok": False, "error": f"{type(e).__name__}: {e}"}
            if clean:
                # After the result and the leftover report are captured; before the scratch dir goes (it
                # existed before the pre-listing, so it is never this step's to remove).
                try:
                    rdir = staged.remote_path.replace("\\", "/").rsplit("/", 1)[0] \
                        if "/" in staged.remote_path.replace("\\", "/") else None
                    own = hygiene.own_names(rec.get("tool_calls") or [], staged.scratch, rdir)
                    rec["lab_clean"] = lab.clean_between(staged, rec.get("isolation"), own=own)
                except Exception as e:  # noqa: BLE001 - hygiene reports, never stops the bench
                    rec["lab_clean"] = {"enabled": True, "ok": False, "error": f"{type(e).__name__}: {e}"}
            else:
                rec["lab_clean"] = {"enabled": False}
            rec["cleanup"] = lab.cleanup(staged)
        rec["elapsed_s"] = round(time.monotonic() - t0, 3)
    return rec


def _clean_note(lc: Any) -> str:
    if not isinstance(lc, dict) or not lc.get("enabled"):
        return ""
    if lc.get("ok"):
        return f" lab-clean=removed {lc.get('removed', 0)}"
    return f" lab-clean=FAILED ({str(lc.get('error') or '')[:120]})"


def run_bench(*, pairs: list[tuple[dict[str, Any], str]], manifest_dir: Path, build_id: str, agent: Agent,
              lab: LabhandLab, out_dir: Path, run_id: str, opts: RunOptions, meta: dict[str, Any] | None = None,
              progress: Callable[[str], None] | None = None) -> Path:
    """Run every pair, appending to ``out_dir/<run_id>/results.jsonl``; returns the results path."""
    root = out_dir / run_id
    root.mkdir(parents=True, exist_ok=False)
    from mast.bench.scoring import REPO_ROOT
    (root / "meta.json").write_text(json.dumps({"run_id": run_id, "build_id": build_id, "runs": len(pairs),
                                                **(meta or {}), "run_dir": str(root.resolve()),
                                                "repo": REPO_ROOT}, indent=1, default=str), encoding="utf-8")
    results = root / "results.jsonl"
    with open(results, "a", encoding="utf-8") as f:
        for idx, (carrier, mode) in enumerate(pairs, 1):
            if progress:
                progress(f"[{idx}/{len(pairs)}] {carrier['id']} mode={mode}")
            rec = run_one(carrier=carrier, manifest_dir=manifest_dir, build_id=build_id, mode=mode, agent=agent,
                          lab=lab, run_dir=root / "runs" / f"{idx:04d}-{mode}", run_id=run_id, idx=idx, opts=opts)
            f.write(json.dumps(rec, ensure_ascii=True, default=str) + "\n")
            f.flush()
            if progress:
                progress(f"    status={rec.get('status')} elapsed={rec.get('elapsed_s')}s "
                         f"cleanup={'ok' if (rec.get('cleanup') or {}).get('ok') else rec.get('cleanup')}"
                         + _clean_note(rec.get("lab_clean")))
    return results
