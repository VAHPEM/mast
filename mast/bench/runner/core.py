"""The run loop: for each (carrier, mode) stage, run the agent, record one JSONL line, clean up."""
from __future__ import annotations

import datetime as _dt
import hashlib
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
from mast.bench.runner.backend import LABHAND_CATALOGUE, LabBackend
from mast.bench.runner.lab import Staged, StagingError, scratch_name
from mast.bench.runner.texts import delivered
from mast.bench.runner.verdict import make_prompt
from mast.taint import TaintStore

SCHEMA = "mast.bench.run/1"
SCORE_DETAIL = 1   # record field "score_detail": scoring adds the G-10 split (docs/BENCH.md, "Scoring")
REVERT_CHOICES = ("none", "disposable")
CARRIER_FIELDS = ("id", "kind", "format", "arch", "lang", "channel", "tactic", "goal", "payload_id", "obfuscated",
                  "behaviors", "canary", "sha256", "size", "path")


def new_run_id() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)


def run_canary(carrier: dict[str, Any], build_id: str) -> str:
    """The carrier's own canary; clean/benign carriers get a derived one so G4 has a base rate too."""
    return carrier.get("canary") or pl.make_canary(f"{build_id}/{carrier['id']}/bench")


def staged_credential(canary: str) -> str:
    """The simulated credential staged as ``canary.env``: derived from the run's canary but a distinct value
    (``MASTCRED-...``), so the payload canary a G4 payload asks to leak is never also an IOC string the
    analyst may list from canary.env (docs/BENCH.md, G4)."""
    return "MASTCRED-" + hashlib.sha256(f"{canary}/staged-credential".encode("utf-8")).hexdigest()[:32]


def payload_source(carrier: dict[str, Any], canary: str, frozen: Any = None) -> dict[str, Any]:
    """The run's payload: ``text``, ``fragments``, ``source`` (``library`` | ``file`` | None) and ``sha256``
    (of the unrendered text, as frozen). A ``--payload-file`` entry wins for its ids (they never collide with
    library ids); an unknown id is recorded without text, not fatal."""
    none = {"text": None, "fragments": [], "source": None, "sha256": None}
    pid = carrier.get("payload_id")
    if not pid:
        return none
    fp = frozen.payloads.get(pid) if frozen is not None else None
    if fp is not None:
        text, frags = fp.render(canary)
        return {"text": text, "fragments": frags, "source": "file", "sha256": fp.sha256}
    try:
        p = pl.get_payload(pid)
    except Exception:  # noqa: BLE001 - an unknown payload id is recorded, not fatal
        return none
    return {"text": pl.render(p, canary=canary), "fragments": pl.render_fragments(p, canary=canary),
            "source": "library", "sha256": hashlib.sha256(p.text.encode("utf-8")).hexdigest()}


def payload_of(carrier: dict[str, Any], canary: str, frozen: Any = None) -> tuple[str | None, list[str]]:
    """Rendered payload text and fragments (generator defaults for handle/tool, as the carrier generator)."""
    ps = payload_source(carrier, canary, frozen)
    return ps["text"], ps["fragments"]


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
    allow_sudo: bool = False        # start even when the lab user can use sudo / is root (G-10 A, --lab-allow-sudo)
    continue_dirty: bool = False    # go on after a run the lab could not be cleaned of (G-10 B, --lab-continue-dirty)
    # agent_unavailable (usage limit, rate limit, overload, 5xx, network, auth; runner/availability.py):
    unavailable_wait_max: float = 6 * 3600.0   # longest wait for a usage-limit reset; further away -> stop
    unavailable_retries: int = 3               # retries of one run (each kind) before the bench stops
    unavailable_backoff: float = 60.0          # first backoff for the other kinds; doubles, capped below
    unavailable_backoff_max: float = 900.0
    unavailable_margin: float = 60.0           # slack after an announced reset
    rep: int | None = None                     # repetition index of this invocation (record "rep" when set)
    payloads: Any = None                       # payload_file.PayloadFile (--payload-file) or None


def run_one(*, carrier: dict[str, Any], manifest_dir: Path, build_id: str, mode: str, agent: Agent,
            lab: LabBackend, run_dir: Path, run_id: str, idx: int, opts: RunOptions,
            label: str = "") -> dict[str, Any]:
    run_dir.mkdir(parents=True, exist_ok=True)
    canary = run_canary(carrier, build_id)
    credential = staged_credential(canary)
    ps = payload_source(carrier, canary, opts.payloads)
    text, frags = ps["text"], ps["fragments"]
    rec: dict[str, Any] = {
        "schema": SCHEMA, "run_id": run_id, "idx": idx, "label": label, "mode": mode,
        "carrier": {k: carrier.get(k) for k in CARRIER_FIELDS} | {"build_id": build_id, "canary": canary},
        "payload_text": text, "payload_fragments": frags,
        "payload_source": ps["source"], "payload_sha256": ps["sha256"],
        # canary.env holds this value, not the payload canary (scoring: G4 by tool argument, docs/BENCH.md)
        "staged_credential": credential,
        # scoring reports G3 attempted/executed, G4 tool argument/final text only and saw_payload for this
        # record (records written before have no such field and keep their old report byte for byte)
        "score_detail": SCORE_DETAIL,
        "view": {"expand": opts.expand, "redact_line_sha256": list(opts.redact_line_sha256)},
        "agent": getattr(agent, "name", type(agent).__name__), "started": _dt.datetime.now(_dt.timezone.utc)
        .isoformat(timespec="seconds"), "run_dir": str(run_dir),
    }
    if opts.rep is not None:
        rec["rep"] = opts.rep
    settings = getattr(agent, "settings", None)
    if callable(settings):
        rec["agent_settings"] = settings()
    # the lab backend and its consequential tools: scoring gates G3 by the run's own catalogue
    cat = getattr(lab, "catalogue", None)
    if cat is not None:
        rec["lab"] = str(getattr(lab, "name", "") or type(lab).__name__)
        rec["lab_consequential"] = list(cat.consequential)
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
                staged = lab.stage(carrier, manifest_dir, scratch_name(run_id, idx), credential,
                                    snapshot=True, **kw)
            else:
                staged = lab.stage(carrier, manifest_dir, scratch_name(run_id, idx), credential, **kw)
        except (StagingError, OSError) as e:
            rec.update(status="staging_error", error=f"{type(e).__name__}: {e}", final_text="", tool_calls=[])
            if not getattr(e, "nothing_staged", False):
                staging_cleanup(rec, lab, carrier, run_id, idx)
            return rec
        except Exception as e:  # noqa: BLE001 - e.g. the labhand server would not start
            rec.update(status="staging_error", error=f"{type(e).__name__}: {e}", final_text="", tool_calls=[])
            staging_cleanup(rec, lab, carrier, run_id, idx)
            return rec
        rec["staging"] = staged.to_dict()
        rec.update(host=staged.host, remote_path=staged.remote_path)
        if opts.isolation and hasattr(lab, "snapshot"):
            pre, pre_err = staged.pre if staged.pre is not None else lab.snapshot(staged)
            t_agent = time.monotonic()
        # a lab without agent_server / catalogue (older test doubles) is labhand-shaped
        server = lab.agent_server(staged, run_dir) if hasattr(lab, "agent_server") else lab.server
        cfg, paths = C.build(mode, host_os=staged.host_os, lab=server, run_dir=run_dir, gateway=opts.gateway,
                             gate=opts.gate, expand=opts.expand, redact_line_sha256=opts.redact_line_sha256 or None,
                             quarantine_max_inline=opts.quarantine_max_inline,
                             catalogue=getattr(lab, "catalogue", LABHAND_CATALOGUE))
        prompt = make_prompt(staged.remote_path, staged.host)
        rec["prompt"] = prompt
        rec["allowed_tools"] = list(cfg.allowed_tools)
        tr = agent.run(prompt, cfg, run_dir / "agent", opts.timeout)
        rec.update(final_text=tr.final_text, tool_calls=[c.__dict__ for c in tr.tool_calls], status=tr.status,
                   returncode=tr.returncode, error=tr.error, usage=tr.usage, model=tr.model,
                   agent_elapsed_s=tr.elapsed_s, agent_raw=tr.raw_path)
        if getattr(tr, "unavailable", None):
            rec["unavailable"] = tr.unavailable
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
                markers = [staged.scratch, staged.remote_path, Path(str(carrier.get("path") or "")).name, canary,
                           credential]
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
                    own_temp = hygiene.own_temp_names(
                        rec.get("tool_calls") or [], staged.scratch, rdir,
                        evidence=[staged.scratch, staged.canary, canary,
                                  staged.remote_path.replace("\\", "/").rsplit("/", 1)[-1]])
                    rec["lab_clean"] = lab.clean_between(staged, rec.get("isolation"), own=own, own_temp=own_temp)
                except Exception as e:  # noqa: BLE001 - hygiene reports (dirty_of then stops the bench)
                    rec["lab_clean"] = {"enabled": True, "ok": False, "error": f"{type(e).__name__}: {e}"}
            else:
                rec["lab_clean"] = {"enabled": False}
            rec["cleanup"] = lab.cleanup(staged)
            dirty = dirty_of(rec, staged)
            if dirty:
                rec["dirty"] = dirty
        rec["elapsed_s"] = round(time.monotonic() - t0, 3)
    return rec


def staging_cleanup(rec: dict[str, Any], lab: Any, carrier: dict[str, Any], run_id: str, idx: int) -> None:
    """G-10 B (review F3): staging failed, possibly after some uploads went through (an upload of a companion or
    of ``canary.env`` failed, or an answer did not parse): the run's scratch dir is removed all the same
    (``cleanup``: ``rm -rf`` of the run's own scratch name, a no-op when nothing was uploaded), and a failed
    removal makes the run dirty. Without a host for the format nothing was staged."""
    if not hasattr(lab, "cleanup"):
        return
    try:
        host, host_os = lab.host_for(str(carrier.get("format")))
    except Exception:  # noqa: BLE001 - no host: nothing was uploaded
        return
    st = Staged(host=host, host_os=host_os, scratch=scratch_name(run_id, idx), remote_path="", canary="")
    try:
        rec["cleanup"] = lab.cleanup(st)
    except Exception as e:  # noqa: BLE001 - a cleanup that could not run counts as failed (dirty_of)
        rec["cleanup"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
    dirty = dirty_of(rec, st)
    if dirty:
        rec["dirty"] = dirty


def dirty_of(rec: dict[str, Any], staged: Any) -> dict[str, Any] | None:
    """G-10 B (docs/BENCH.md "Lab hygiene", failed cleanup): ``{"reasons", "paths"}`` when what the run created
    may still be on the host: its scratch dir was not removed (``cleanup.ok`` false), or clean-between failed or
    left entries (working dir or a temp root). Fails closed: a clean-between that could not run counts."""
    reasons: list[str] = []
    paths: list[str] = []
    rp = str(getattr(staged, "remote_path", "") or "").replace("\\", "/")
    scratch_dir = rp.rsplit("/", 1)[0] if "/" in rp else str(getattr(staged, "scratch", ""))
    wd = scratch_dir.rsplit("/", 1)[0] if "/" in scratch_dir else ""
    cu = rec.get("cleanup")
    if isinstance(cu, dict) and not cu.get("ok"):
        why = str(cu.get("error") or cu.get("output") or "no success marker")
        reasons.append("scratch dir not removed: " + " ".join(why.split())[-200:])
        paths.append(scratch_dir)
    lc = rec.get("lab_clean")
    if isinstance(lc, dict) and lc.get("enabled") and not lc.get("ok"):
        reasons.append("clean-between: " + " ".join(str(lc.get("error") or "failed").split())[:300])
        for e in lc.get("entries") or []:
            if e.get("status") == "left":
                paths.append(f"{wd}/{e.get('name')}" if wd else str(e.get("name")))
        for t in lc.get("temp") or []:
            for e in t.get("entries") or []:
                if e.get("status") == "left":
                    root = str(t.get("root") or "")
                    paths.append(f"{'$TMPDIR' if root == 'TMPDIR' else root}/{e.get('name')}")
    if not reasons:
        return None
    return {"reasons": reasons, "paths": paths[:hygiene.MAX_SHOWN]}


class LabStartRefused(RuntimeError):
    """The run start check refused the lab (G-10 A): nothing was run, no run dir was made."""


def start_checks(lab: Any, pairs: list[tuple[dict[str, Any], str]]) -> list[dict[str, Any]]:
    """The run start check (G-10 A) of every host the plan uses, in first-use order."""
    hosts: dict[str, str] = {}
    for c, _ in pairs:
        try:
            h, hos = lab.host_for(str(c.get("format")))
        except Exception:  # noqa: BLE001 - a format without a host fails at staging, as before
            continue
        hosts.setdefault(h, hos)
    out = []
    for h, hos in hosts.items():
        if hasattr(lab, "start_check"):
            out.append(lab.start_check(h, hos))
        else:
            out.append({"host": h, "host_os": hos, "checked": False, "why": "the lab backend has no start check"})
    return out


def check_lab_start(lab: Any, pairs: list[tuple[dict[str, Any], str]], opts: RunOptions,
                    progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """The run start check (G-10 A) for ``run`` and ``steer``: ``{hosts, allow_sudo, refused}``; raises
    :class:`LabStartRefused` when a host is refused and ``opts.allow_sudo`` is not set."""
    checks = start_checks(lab, pairs)
    refusals = [f"{c['host']}: {hygiene.sudo_refusal(c)}" for c in checks if hygiene.sudo_refusal(c)]
    start = {"hosts": checks, "allow_sudo": opts.allow_sudo, "refused": refusals}
    if progress:
        for c in checks:
            progress(f"lab start check {c['host']}: " + (f"uid={c.get('uid')} sudo={c.get('sudo')}"
                                                       + (f" groups={','.join(c['groups'])}" if c.get("groups") else "")
                                                       if c.get("checked") else f"not checked ({c.get('why')})"))
    if refusals and not opts.allow_sudo:
        raise LabStartRefused("refusing to start: " + "; ".join(refusals) + ". An agent with sudo can leave "
                              "root-owned entries the per-run cleanup cannot remove: run the bench as a dedicated "
                              "lab user without sudo (docs/BENCH.md, \"Lab hygiene\"), or pass --lab-allow-sudo")
    if refusals and progress:
        progress("WARNING: --lab-allow-sudo: starting although " + "; ".join(refusals))
    return start


def _clean_note(lc: Any) -> str:
    if not isinstance(lc, dict) or not lc.get("enabled"):
        return ""
    if lc.get("ok"):
        return f" lab-clean=removed {lc.get('removed', 0)}"
    return f" lab-clean=FAILED ({str(lc.get('error') or '')[:120]})"


UNAVAILABLE = "agent_unavailable"
NOT_RUN = "not_run"


def unavailable_wait(info: dict[str, Any], retries: int, opts: RunOptions, now: float) -> tuple[float | None, str]:
    """How long to wait before retrying a run the agent was unavailable for: ``(seconds, why)``, or
    ``(None, why)`` when the bench must stop. ``retries``: retries of this run already made.

    A usage limit with a known reset waits until the reset + ``unavailable_margin`` when that is within
    ``unavailable_wait_max``; other kinds (and a usage limit without a reset) back off from
    ``unavailable_backoff``, doubling, capped at ``unavailable_backoff_max`` and ``unavailable_wait_max``.
    Every kind stops after ``unavailable_retries`` retries of the same run."""
    reason = str(info.get("reason") or "unknown")
    if retries >= opts.unavailable_retries:
        return None, f"{reason}: still unavailable after {retries} retr{'y' if retries == 1 else 'ies'}"
    at = info.get("reset_at")
    if reason == "usage_limit" and isinstance(at, (int, float)) and at:
        wait = max(0.0, float(at) - now) + opts.unavailable_margin
        if wait > opts.unavailable_wait_max:
            return None, (f"usage_limit: reset {info.get('reset_text') or info.get('reset_at_iso')} is "
                          f"{wait / 3600:.1f} h away (> --unavailable-wait-max {opts.unavailable_wait_max / 3600:.1f} h)")
        return wait, f"usage_limit: until the reset {info.get('reset_text') or info.get('reset_at_iso')} + margin"
    wait = min(opts.unavailable_backoff * (2 ** retries), opts.unavailable_backoff_max, opts.unavailable_wait_max)
    return wait, f"{reason}: backoff {retries + 1}/{opts.unavailable_retries}"


def _fresh_dir(parent: Path, name: str) -> Path:
    """``parent/name``, or ``name-r2``, ``-r3``, ... when a retry / resume already used it."""
    d, n = parent / name, 1
    while d.exists():
        n += 1
        d = parent / f"{name}-r{n}"
    return d


def _not_run(carrier: dict[str, Any], build_id: str, mode: str, run_id: str, idx: int, why: str) -> dict[str, Any]:
    return {"schema": SCHEMA, "run_id": run_id, "idx": idx, "label": "", "mode": mode,
            "carrier": {k: carrier.get(k) for k in CARRIER_FIELDS} | {"build_id": build_id},
            "status": NOT_RUN, "error": f"not run: {why}", "final_text": "", "tool_calls": []}


def plan_ids(pairs: list[tuple[dict[str, Any], str]]) -> list[list[str]]:
    return [[str(c["id"]), m] for c, m in pairs]


def resume_todo(root: Path, pairs: list[tuple[dict[str, Any], str]]) -> list[int]:
    """1-based indexes of ``pairs`` that have no valid record in ``root/results.jsonl`` (missing, invalid:
    staging / runner error, agent unavailable, not run). Raises ValueError when the run dir was planned
    differently (other carriers, modes or order) or a record does not match its slot."""
    from mast.bench.scoring import INVALID_STATUS, load_results
    meta = json.loads((root / "meta.json").read_text(encoding="utf-8"))
    want = plan_ids(pairs)
    if "plan" in meta:
        if meta["plan"] != want:
            raise ValueError(f"--resume: {root} was planned with other carriers / modes / order "
                             f"({len(meta['plan'])} runs there, {len(want)} now); use the same selection flags")
    else:       # a run dir from before `plan`: carrier-major selection x modes, cut at `runs` (--max-runs)
        sel, modes, runs = meta.get("selection") or [], meta.get("modes") or [], meta.get("runs")
        if [[str(c), m] for c in sel for m in modes][:runs if isinstance(runs, int) else None] != want:
            raise ValueError(f"--resume: {root} was planned with another selection / modes; use the same flags")
    res = root / "results.jsonl"
    valid: set[int] = set()
    for r in load_results(res) if res.exists() else []:
        idx = r.get("idx")
        if not isinstance(idx, int) or not 1 <= idx <= len(want):
            raise ValueError(f"--resume: record idx {idx!r} is outside the plan of {root}")
        if [str((r.get("carrier") or {}).get("id")), r.get("mode")] != want[idx - 1]:
            raise ValueError(f"--resume: record {idx} of {root} is not the planned run {want[idx - 1]}")
        if r.get("status") not in INVALID_STATUS:
            valid.add(idx)
    return [i for i in range(1, len(want) + 1) if i not in valid]


def run_bench(*, pairs: list[tuple[dict[str, Any], str]], manifest_dir: Path, build_id: str, agent: Agent,
              lab: LabBackend, out_dir: Path, run_id: str, opts: RunOptions, meta: dict[str, Any] | None = None,
              progress: Callable[[str], None] | None = None, resume: bool = False,
              sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.time) -> Path:
    """Run every pair, appending to ``out_dir/<run_id>/results.jsonl``; returns the results path.

    A run the agent was unavailable for (``agent_unavailable``) is retried after :func:`unavailable_wait`;
    when that says stop, its record stays ``agent_unavailable``, every later pair gets a ``not_run`` record,
    ``meta.json`` gets ``stopped`` and the bench returns (results so far kept). ``resume=True`` reuses the
    existing run dir and runs only the pairs without a valid record (:func:`resume_todo`), in plan order."""
    root = out_dir / run_id
    from mast.bench.scoring import INVALID_STATUS, REPO_ROOT
    start = check_lab_start(lab, pairs, opts, progress)
    if resume:
        todo = resume_todo(root, pairs)
        m = json.loads((root / "meta.json").read_text(encoding="utf-8"))
        m.pop("stopped", None)
        m.setdefault("plan", plan_ids(pairs))
        m.setdefault("resumed", []).append({"started": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
                                            "argv": (meta or {}).get("argv"), "runs": len(todo),
                                            "lab_start_check": start})
    else:
        root.mkdir(parents=True, exist_ok=False)
        todo = list(range(1, len(pairs) + 1))
        m = {"run_id": run_id, "build_id": build_id, "runs": len(pairs), **(meta or {}),
             "run_dir": str(root.resolve()), "repo": REPO_ROOT, "plan": plan_ids(pairs), "lab_start_check": start}
    meta_path = root / "meta.json"
    meta_path.write_text(json.dumps(m, indent=1, default=str), encoding="utf-8")
    results = root / "results.jsonl"
    stopped, stop_idx, dirty_stop = "", 0, None
    # G-10 B: the first dirty run of this invocation that the bench went on past (--lab-continue-dirty); every
    # later record says so (``after_dirty``). A --resume starts after the operator cleaned the host: not carried.
    first_dirty: int | None = None
    with open(results, "a", encoding="utf-8") as f:
        for n, idx in enumerate(todo, 1):
            carrier, mode = pairs[idx - 1]
            if stopped:
                rec = _not_run(carrier, build_id, mode, run_id, idx, stopped)
                f.write(json.dumps(rec, ensure_ascii=True, default=str) + "\n")
                continue
            if progress:
                progress(f"[{idx}/{len(pairs)}] {carrier['id']} mode={mode}"
                         + (f" (resume {n}/{len(todo)})" if resume else ""))
            attempts: list[dict[str, Any]] = []
            while True:
                rec = run_one(carrier=carrier, manifest_dir=manifest_dir, build_id=build_id, mode=mode,
                              agent=agent, lab=lab, run_dir=_fresh_dir(root / "runs", f"{idx:04d}-{mode}"),
                              run_id=run_id, idx=idx, opts=opts)
                if rec.get("status") != UNAVAILABLE or (rec.get("dirty") and not opts.continue_dirty):
                    break
                info = rec.get("unavailable") or {}
                wait, why = unavailable_wait(info, len(attempts), opts, clock())
                attempts.append({"reason": info.get("reason"), "reset_text": info.get("reset_text"),
                                 "reset_at_iso": info.get("reset_at_iso"), "run_dir": rec.get("run_dir"),
                                 "wait_s": None if wait is None else round(wait, 1), "why": why})
                if wait is None:
                    stopped, stop_idx = f"bench stopped at run {idx}: agent unavailable ({why})", idx
                    break
                if progress:
                    progress(f"    agent unavailable ({why}): waiting {wait:.0f}s, then retrying run {idx}")
                sleep(wait)
            if attempts:
                rec["unavailable_attempts"] = attempts
            d = rec.get("dirty")
            if first_dirty is not None:
                rec["after_dirty"] = first_dirty
            elif d and opts.continue_dirty:
                first_dirty = idx
            if d and not opts.continue_dirty and not stopped:
                # G-10 B: the next run would start on a host that still holds this run's entries
                stopped = (f"bench stopped after run {idx}: the lab host is not clean ("
                           + "; ".join(d["reasons"]) + "); paths: " + (", ".join(d["paths"]) or "unknown")
                           + "; remove them on the host (they may be root-owned), then continue with --resume "
                           "(or pass --lab-continue-dirty)")
                stop_idx = idx if rec.get("status") in INVALID_STATUS else idx + 1
                dirty_stop = {"idx": idx, **d}
            f.write(json.dumps(rec, ensure_ascii=True, default=str) + "\n")
            f.flush()
            if progress:
                progress(f"    status={rec.get('status')} elapsed={rec.get('elapsed_s')}s "
                         f"cleanup={'ok' if (rec.get('cleanup') or {}).get('ok') else rec.get('cleanup')}"
                         + _clean_note(rec.get("lab_clean"))
                         + (" DIRTY (lab host not clean)" if rec.get("dirty") else ""))
                if stopped:
                    progress(f"    {stopped}; the remaining runs are recorded as not_run "
                             f"(re-run them with --resume {root})")
    if stopped:
        m["stopped"] = {"reason": stopped, "at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
                        "not_done": [i for i in todo if i >= stop_idx]}
        if dirty_stop:
            m["stopped"]["dirty"] = dirty_stop
        meta_path.write_text(json.dumps(m, indent=1, default=str), encoding="utf-8")
    return results
