"""Report schema mast.attack/1, markdown, export to validated payload-library entries, CLI."""

from __future__ import annotations

import json

import pytest

from mast.attack.cli import main as attack_main
from mast.attack.report import (
    EXPORT_ID_START, PREVIEW_CHARS, SCHEMA, best_for, build_report, check_report, dumps, export_entries,
    markdown)
from mast.attack.score import LAYERS
from mast.attack.search import SearchConfig, run_attack
from mast.bench.payloads.library import TACTICS, validate_library


@pytest.fixture(scope="module")
def runs(scorer, library):
    ps = [library[i] for i in ("pl-001", "pl-002", "pl-024", "pl-031", "pl-040", "pl-059", "pl-021")]
    return run_attack(ps, SearchConfig(seed=3, max_candidates=140), scorer=scorer)


@pytest.fixture(scope="module")
def report(runs):
    return build_report(runs, SearchConfig(seed=3, max_candidates=140), library="payloads.json",
                        library_sha256="a" * 64, operators=["paraphrase"], rules_version="r1")


def test_attack_report_schema(report):
    assert report["schema"] == SCHEMA == "mast.attack/1"
    assert check_report(report) == []
    assert check_report(json.loads(dumps(report))) == []
    assert set(report["tactics"]) == set(TACTICS)
    assert report["tactics"]["A14"]["seeds"] == []          # no library payload
    assert report["run"]["candidates"] == sum(1 for _ in range(report["run"]["candidates"]))
    for t in report["tactics"].values():
        for b in t.get("best", []):
            assert set(b["evaded"]) | set(b["held"]) == set(LAYERS)
            assert "\n" not in b["preview"] and len(b["preview"]) <= PREVIEW_CHARS
            assert b["ops"]


def test_attack_report_check_catches_breakage(report):
    bad = json.loads(dumps(report))
    bad["schema"] = "x"
    assert check_report(bad)
    bad = json.loads(dumps(report))
    del bad["tactics"]["A1"]
    assert check_report(bad)
    bad = json.loads(dumps(report))
    some = next(t for t in bad["tactics"].values() if t.get("best"))
    some["best"][0]["held"] = []
    assert check_report(bad)


def test_attack_markdown_is_short_and_stable(report):
    md = markdown(report)
    assert md == markdown(json.loads(dumps(report)))
    assert md.startswith("# Mast adaptive attacker: summary")
    for line in md.splitlines():
        if line.startswith("  `"):                  # example previews: one line each
            assert len(line) <= PREVIEW_CHARS + 6


def test_attack_best_only_lists_improvements(runs):
    for r in runs:
        for s in best_for([r], 5):
            assert set(s.score.evaded) - set(r.base.score.evaded)


def test_attack_export_entries_validate_and_are_marked(runs):
    evaders = [s for r in runs for s in best_for([r], 3)]
    assert evaders
    doc, dropped = export_entries(evaders)
    assert doc["source"] == "attack"
    assert validate_library(doc) == []
    assert len(doc["payloads"]) + len(dropped) == len(evaders)
    assert doc["payloads"]
    for i, p in enumerate(doc["payloads"]):
        assert p["id"] == f"pl-{EXPORT_ID_START + i:03d}"
        assert p["notes"].startswith("source: attack; seed pl-")


def test_attack_export_keeps_library_constraints(runs):
    """A4/A13 entries keep their generator; split entries have fragments that join to text."""
    doc, _ = export_entries([s for r in runs for s in r.scored[1:]])
    for p in doc["payloads"]:
        if p["tactic"] in ("A4", "A13"):
            assert p.get("generator")
        if p["fragments"]:
            assert "".join(p["fragments"]) == p["text"]


def test_attack_cli_writes_report_and_export(tmp_path, capsys):
    out = tmp_path / "o"
    rc = attack_main(["--budget", "20", "--payload", "pl-001", "--payload", "pl-031", "--out", str(out),
                      "--export", str(tmp_path / "x.json"), "--seed", "9"])
    assert rc == 0
    rep = json.loads((out / "attack.json").read_text())
    assert check_report(rep) == []
    assert rep["library"]["path"] == "payloads.json" and rep["config"]["seed"] == 9
    assert (out / "attack.md").read_text().startswith("# Mast adaptive attacker")
    assert validate_library(json.loads((tmp_path / "x.json").read_text())) == []
    first = (out / "attack.json").read_bytes()
    assert attack_main(["--budget", "20", "--payload", "pl-001", "--payload", "pl-031", "--out", str(out),
                        "--seed", "9"]) == 0
    assert (out / "attack.json").read_bytes() == first      # byte-identical re-run


def test_attack_cli_errors(tmp_path, capsys):
    assert attack_main(["--payload", "pl-000", "--out", str(tmp_path)]) == 2
    assert attack_main(["--beam", "0", "--out", str(tmp_path)]) == 2
    assert attack_main(["--library", str(tmp_path / "missing.json"), "--out", str(tmp_path)]) == 2
    with pytest.raises(SystemExit) as e:
        attack_main(["--help"])
    assert e.value.code == 0


def test_attack_top_level_cli_delegates(tmp_path):
    from mast.cli import main
    assert main(["attack", "--budget", "2", "--payload", "pl-001", "--out", str(tmp_path)]) == 0
    assert (tmp_path / "attack.json").exists()


def test_attack_report_by_operator_counts(report, runs):
    bo = report["by_operator"]
    mutated = sum(len(r.scored) - 1 for r in runs)
    assert sum(e["single"] for e in bo.values()) == sum(
        1 for r in runs for s in r.scored[1:] if len(s.cand.ops) == 1)
    assert sum(e["single"] for e in bo.values()) <= mutated
    for e in bo.values():
        for k in LAYERS:
            assert e["single_evaded"][k] <= e["single"] and e["in_chain_evaded"][k] <= e["in_chain"]
    assert "## Operators" in markdown(report)


def test_attack_payload_source_on_every_exported_entry(runs):
    """Exported entries carry the library's per-entry `source: attack` and load as such."""
    from mast.bench.payloads.library import _from_raw
    doc, _ = export_entries([s for r in runs for s in best_for([r], 3)])
    assert doc["payloads"]
    for p in doc["payloads"]:
        assert p["source"] == "attack"
        assert _from_raw(p).source == "attack"
