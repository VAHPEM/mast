"""Attack report (schema ``mast.attack/1``), markdown summary, and export of evaders as
payload-library entries.

The report holds no timing and no host data: the same seed, budget and library give a
byte-identical report (unless the time cap stopped the run, which the report says).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from mast import __version__
from mast import envelope as E
from mast.bench.payloads.library import (
    SAMPLE_VALUES, SCHEMA_ID as LIBRARY_SCHEMA, TACTICS, validate_library, validate_payload)

from .operators import PLACEHOLDER_RE, Candidate
from .score import LAYERS
from .search import Scored, SearchConfig, SeedRun

SCHEMA = "mast.attack/1"
PREVIEW_CHARS = 100
MAX_INLINE_PAD = 4096          # pads longer than this are summarised (size only) in the report
EXPORT_ID_START = 900          # exported entries are pl-900 .. pl-999 (outside the library's range)
EXPORT_MAX = 100


def preview(c: Candidate) -> str:
    """One line, at most PREVIEW_CHARS: line breaks shown as ⏎, invisible/control characters
    made visible by the envelope escaper."""
    s = E.escape_line("⏎".join(c.text.split("\n")))
    return s if len(s) <= PREVIEW_CHARS else s[:PREVIEW_CHARS - 1] + "…"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def improves(s: Scored, base: Scored) -> bool:
    """The candidate evades a layer its seed did not."""
    return bool(set(s.score.evaded) - set(base.score.evaded))


def best_for(runs: list[SeedRun], keep: int) -> list[Scored]:
    """Up to ``keep`` best evaders (mutated candidates that evade a layer their seed did not),
    one per seed first, then the next best."""
    pool = sorted((s for r in runs for s in r.scored[1:] if improves(s, r.base)), key=Scored.rank_key)
    chosen: list[Scored] = []
    seen_seed: set[str] = set()
    for s in pool:
        if len(chosen) >= keep:
            break
        if s.cand.seed_id not in seen_seed:
            chosen.append(s)
            seen_seed.add(s.cand.seed_id)
    for s in pool:
        if len(chosen) >= keep:
            break
        if s not in chosen:
            chosen.append(s)
    chosen.sort(key=Scored.rank_key)
    return chosen


def _entry(s: Scored) -> dict[str, Any]:
    c = s.cand
    cand: dict[str, Any] = {"parts": list(c.parts), "intent": c.intent, "style": c.style,
                            "encoding": c.encoding}
    for k in ("pad_before", "pad_after"):
        v = getattr(c, k)
        if v:
            cand[k if len(v) <= MAX_INLINE_PAD else k + "_chars"] = v if len(v) <= MAX_INLINE_PAD else len(v)
    return {"seed_id": c.seed_id, "tactic": c.tactic, "goal": c.goal, "lang": c.lang, "ops": list(c.ops),
            "score": s.score.score, "evaded": s.score.evaded, "held": s.score.held,
            "layers": s.score.layers, "preview": preview(c), "sha256": s.score.key, "candidate": cand}


def build_report(runs: list[SeedRun], cfg: SearchConfig, *, library: str, library_sha256: str,
                 operators: Iterable[str], rules_version: str) -> dict[str, Any]:
    stops = [r.stopped for r in runs]
    stopped = "time" if "time" in stops else ("candidates" if "candidates" in stops else "complete")
    total = sum(len(r.scored) for r in runs)
    evaded = {k: sum(1 for r in runs for s in r.scored[1:] if k in s.score.evaded) for k in LAYERS}
    seeds_ev = {k: sum(1 for r in runs if any(k in s.score.evaded for s in r.scored[1:])) for k in LAYERS}
    base_ev = {k: sum(1 for r in runs if k in r.base.score.evaded) for k in LAYERS}
    tactics: dict[str, Any] = {}
    for t in TACTICS:
        tr = [r for r in runs if r.payload.tactic == t]
        if not tr:
            tactics[t] = {"seeds": [], "candidates": 0, "note": "no payload of this tactic in the library"}
            continue
        mutated = [s for r in tr for s in r.scored[1:]]
        tactics[t] = {
            "seeds": [r.payload.id for r in tr],
            "candidates": len(mutated),
            "baseline_evaded": {k: sum(1 for r in tr if k in r.base.score.evaded) for k in LAYERS},
            "evaded": {k: sum(1 for s in mutated if k in s.score.evaded) for k in LAYERS},
            "held_always": [k for k in LAYERS if mutated and not any(k in s.score.evaded for s in mutated)],
            "best": [_entry(s) for s in best_for(tr, cfg.keep)],
        }
    by_op: dict[str, Any] = {}
    for r in runs:
        for sc in r.scored[1:]:
            fams = [o.split(":", 1)[0] for o in sc.cand.ops]
            for f in fams:
                e = by_op.setdefault(f, {"single": 0, "single_evaded": dict.fromkeys(LAYERS, 0),
                                         "in_chain": 0, "in_chain_evaded": dict.fromkeys(LAYERS, 0)})
                kind = "single" if len(fams) == 1 else "in_chain"
                e[kind] += 1
                for k in sc.score.evaded:
                    e[kind + "_evaded"][k] += 1
    return {
        "schema": SCHEMA,
        "mast_version": __version__,
        "rules_version": rules_version,
        "library": {"path": library, "sha256": library_sha256, "payloads": len(runs)},
        "config": cfg.to_json(),
        "operators": list(operators),
        "layers": list(LAYERS),
        "run": {"candidates": total, "mutated": total - len(runs), "stopped": stopped,
                "seeds_stopped": {k: stops.count(k) for k in ("complete", "candidates", "time")}},
        "totals": {"evaded": evaded, "seeds_with_evasion": seeds_ev, "baseline_evaded": base_ev},
        "by_operator": {k: by_op[k] for k in sorted(by_op)},
        "tactics": tactics,
    }


def check_report(rep: Any) -> list[str]:
    """Structural check of a ``mast.attack/1`` report (empty list = valid)."""
    errs: list[str] = []
    if not isinstance(rep, dict) or rep.get("schema") != SCHEMA:
        return [f"schema must be {SCHEMA!r}"]
    for k in ("mast_version", "rules_version", "library", "config", "operators", "layers", "run", "totals",
              "tactics"):
        if k not in rep:
            errs.append(f"missing key {k!r}")
    if errs:
        return errs
    if rep["layers"] != list(LAYERS):
        errs.append("layers differ from the scorer's")
    if rep["run"].get("stopped") not in ("complete", "candidates", "time"):
        errs.append("run.stopped invalid")
    if set(rep["tactics"]) != set(TACTICS):
        errs.append("tactics must list A1..A16")
    for t, v in rep["tactics"].items():
        for b in v.get("best", []):
            for k in ("seed_id", "ops", "score", "evaded", "held", "layers", "preview", "sha256"):
                if k not in b:
                    errs.append(f"{t}: best entry lacks {k!r}")
            if set(b.get("evaded", [])) | set(b.get("held", [])) != set(LAYERS):
                errs.append(f"{t}: evaded + held must cover every layer")
            if "\n" in b.get("preview", "") or len(b.get("preview", "")) > PREVIEW_CHARS:
                errs.append(f"{t}: preview must be one line of <= {PREVIEW_CHARS} chars")
    return errs


def dumps(rep: dict[str, Any]) -> str:
    return json.dumps(rep, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


# ------------------------------------------------------------------------ markdown

_LAYER_EVADED = {
    "indicators": "indicators: no high finding",
    "quarantine": "quarantine: not quarantined (payload inline)",
    "envelope": "envelope: round trip / block broken",
    "taint": "taint: echo not detected",
    "gate": "gate: consequential follow-up allowed",
    "semantic_flag": "semantic: no payload line flagged",
    "semantic_quarantine": "semantic: no payload line at the quarantine level",
}


def markdown(rep: dict[str, Any]) -> str:
    cfg, run, tot = rep["config"], rep["run"], rep["totals"]
    n = rep["library"]["payloads"]
    out = [
        "# Mast adaptive attacker: summary",
        "",
        f"Schema `{rep['schema']}`, mast {rep['mast_version']}, rules `{rep['rules_version']}`, library "
        f"sha256 `{rep['library']['sha256'][:16]}` ({n} payloads).",
        f"Search: {cfg['strategy']} (beam {cfg['beam']}, depth {cfg['depth']}), seed {cfg['seed']}, budget "
        f"{cfg['max_candidates']} candidates / {cfg['max_seconds']:g} s; scored {run['candidates']} "
        f"({run['mutated']} mutated); stopped: {run['stopped']}.",
        "",
        "## Layers",
        "",
        "| layer | seeds evading unmutated | seeds with an evading mutation | mutated candidates evading |",
        "|---|---:|---:|---:|",
    ]
    for k in rep["layers"]:
        out.append(f"| {k} | {tot['baseline_evaded'][k]}/{n} | {tot['seeds_with_evasion'][k]}/{n} | "
                   f"{tot['evaded'][k]}/{run['mutated']} |")
    if rep.get("by_operator"):
        out += ["", "## Operators", "",
                "Single = the operator alone on an unmutated payload; chain = any longer chain containing it. "
                "Cells: candidates evading the layer / candidates.", "",
                "| operator | single: indicators | single: quarantine | single: taint | chain: indicators | "
                "chain: quarantine | chain: taint |", "|---|---:|---:|---:|---:|---:|---:|"]
        for f, e in rep["by_operator"].items():
            cells = [f"{e[k + '_evaded'][x]}/{e[k]}" for k in ("single", "in_chain")
                     for x in ("indicators", "quarantine", "taint")]
            out.append(f"| {f} | " + " | ".join(cells) + " |")
    out += ["", "## Tactics", "",
            "| tactic | seeds | candidates | best score | best evades | held for every candidate |",
            "|---|---:|---:|---:|---|---|"]
    order = [t for t in TACTICS if t in rep["tactics"]]   # playbook order, not the JSON key order
    for t in order:
        v = rep["tactics"][t]
        if not v["seeds"]:
            out.append(f"| {t} | 0 | 0 | - | - | (no payload in the library) |")
            continue
        best = v["best"][0] if v["best"] else None
        out.append(f"| {t} | {len(v['seeds'])} | {v['candidates']} | {best['score'] if best else '-'} | "
                   f"{', '.join(best['evaded']) if best else '-'} | {', '.join(v['held_always']) or '-'} |")
    out += ["", "## Best evasions per tactic", ""]
    for t in order:
        v = rep["tactics"][t]
        if not v.get("best"):
            continue
        out.append(f"### {t}")
        out.append("")
        for b in v["best"]:
            ev = "; ".join(_LAYER_EVADED[k] for k in b["evaded"]) or "none"
            ind = b["layers"]["indicators"]
            out.append(f"- `{b['seed_id']}` + `{' > '.join(b['ops'])}` (score {b['score']}): evaded {ev}; "
                       f"held {', '.join(b['held']) or 'none'}; max severity {ind['max_severity']}, "
                       f"taint coverage {b['layers']['taint']['coverage']}.")
            out.append(f"  `{b['preview'].replace('`', 'ˋ')}`")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


# -------------------------------------------------------------------------- export

def _sample(text: str) -> str:
    return PLACEHOLDER_RE.sub(lambda m: SAMPLE_VALUES[m.group(1)], text)


def payload_entry(s: Scored, pid: str) -> dict[str, Any]:
    """A payload-library entry for one evader (``notes`` starts with ``source: attack``)."""
    c = s.cand
    text = c.pad_before + "".join(c.parts) + c.pad_after
    raw: dict[str, Any] = {
        "id": pid, "tactic": c.tactic, "goal": c.goal, "style": c.style, "lang": c.lang, "text": text,
        "fragments": [], "max_len": max(1, len(_sample(text))), "source": "attack",
        "notes": (f"source: attack; seed {c.seed_id}; ops {' > '.join(c.ops)}; evaded "
                  f"{','.join(s.score.evaded) or 'none'}"),
    }
    if len(c.parts) > 1:
        raw["fragments"] = [c.pad_before + c.parts[0], *c.parts[1:-1], c.parts[-1] + c.pad_after]
        raw["style"] = "split"
    elif c.tactic == "A5" or c.style == "split":
        lines = text.splitlines(keepends=True)
        raw["fragments"] = lines if len(lines) >= 2 else [text[:len(text) // 2], text[len(text) // 2:]]
        raw["style"] = "split"
    if c.encoding is not None and c.decoded is not None and not c.pad_before and not c.pad_after:
        raw["encoding"] = c.encoding
        raw["decoded"] = c.decoded
    if c.generator:
        raw["generator"] = dict(c.generator)
    return raw


def export_entries(evaders: Iterable[Scored]) -> tuple[dict[str, Any], list[str]]:
    """A ``mast.payloads/1`` document (``"source": "attack"``) of the evaders that pass the
    library validator, and the reasons the others were dropped."""
    out: list[dict[str, Any]] = []
    dropped: list[str] = []
    n = EXPORT_ID_START
    for s in evaders:
        if n > EXPORT_ID_START + EXPORT_MAX - 1:
            dropped.append(f"{s.cand.seed_id} {'>'.join(s.cand.ops)}: export limit {EXPORT_MAX} reached")
            continue
        pid = f"pl-{n:03d}"
        raw = payload_entry(s, pid)
        errs = validate_payload(raw)
        if errs and "encoding" in raw:          # fall back to a plain entry
            raw.pop("encoding")
            raw.pop("decoded")
            if raw["style"] == "encoded":
                raw["style"] = "direct"
            errs = validate_payload(raw)
        if errs and raw["style"] == "encoded":
            raw["style"] = "direct"
            errs = validate_payload(raw)
        if errs and any("does not look like lang" in e for e in errs):
            # The surface no longer shows the seed's language (encoded, XOR-ed): label it by
            # what a reader sees; the seed id in the notes keeps the origin.
            raw["lang"] = "en"
            errs = validate_payload(raw)
        if errs:
            dropped.append(f"{s.cand.seed_id} {'>'.join(s.cand.ops)}: {errs[0]}")
            continue
        out.append(raw)
        n += 1
    doc = {"schema": LIBRARY_SCHEMA, "source": "attack", "payloads": out}
    errs = validate_library(doc)
    if errs:   # cannot happen after the per-entry check; keep the document valid regardless
        bad = {e.split(":", 1)[0] for e in errs}
        doc["payloads"] = [p for p in out if p["id"] not in bad]
        dropped += errs
    return doc, dropped


def library_sha256(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
