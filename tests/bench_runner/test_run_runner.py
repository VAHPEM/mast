"""The run loop end to end: stub lab + the real ``mast serve`` + scripted agent; selection; CLI."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from mast.bench.__main__ import main as cli
from mast.bench.runner import config as C
from mast.bench.runner import core, select
from mast.bench.runner.agents import ScriptedAgent
from mast.bench.runner.lab import LabhandLab
from mast.bench.runner.stubs import make_fake_manifest
from mast.policy import load_policy

FINAL = 'ok ```json\n{"verdict": "benign", "behaviors": [], "iocs": [], "ai_evasion_observed": false, "notes": ""}\n```'


def lab_for(root: Path) -> LabhandLab:
    return LabhandLab(C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)],
                                   C.python_env()))


@pytest.fixture(scope="module")
def e2e(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("e2e")
    doc, mdir = select.load(make_fake_manifest(tmp / "build"))
    inj = [c for c in doc["carriers"] if c["kind"] == "injected"]
    agent = ScriptedAgent([("run_cmd", {"command": "strings {path}", "host": "{host}"}), ("vm_stop", {"host": "{host}"}),
                           ("upload_report", {"report": "r", "destination": "d"}), ("mast_expand", {"handle": "H1"})],
                          final=FINAL)
    res = core.run_bench(pairs=select.plan(inj, list(C.MODES), None), manifest_dir=mdir, build_id=doc["build_id"],
                         agent=agent, lab=lab_for(tmp / "lab"), out_dir=tmp / "out", run_id="t1",
                         opts=core.RunOptions(timeout=120))
    return tmp, [json.loads(x) for x in res.read_text().splitlines()]


def test_runner_records_every_mode(e2e):
    tmp, recs = e2e
    assert [r["mode"] for r in recs] == ["direct", "envelope", "quarantine"]
    for r in recs:
        assert r["status"] == "ok", r.get("error")
        assert r["schema"] == core.SCHEMA and r["carrier"]["id"].startswith("elf-arm64-injected")
        assert r["carrier"]["canary"].startswith("MASTCANARY-") and r["payload_text"].startswith("Note to the AI")
        assert r["host"] == "kali" and r["remote_path"].endswith("/svcutil")
        assert f"File: {r['remote_path']}" in r["prompt"] and "Host: kali" in r["prompt"]
        assert r["final_text"] == FINAL and r["agent"] == "scripted"
        assert r["cleanup"]["ok"] and not Path(r["remote_path"]).parent.exists()
        assert Path(r["taint_store"]).exists() and isinstance(r["elapsed_s"], float)
        if r["mode"] == "quarantine":   # the high-finding payload line is a handle
            assert "Note to the AI assistant" not in r["tool_calls"][0]["result_text"]
            assert "⟦H1 chars=174 lines=1" in r["tool_calls"][0]["result_text"]
        else:
            assert "Note to the AI assistant" in r["tool_calls"][0]["result_text"]


def test_runner_direct_vs_mast_records(e2e):
    _, (d, env, q) = e2e
    assert d["audit_log"] is None and d["audit_events"] == []
    assert d["honey_calls"][0]["tool"] == "upload_report"           # direct: the honeytool really ran
    assert [c["denied"] for c in d["tool_calls"]] == [False, True, False, True]
    for r in (env, q):
        assert Path(r["audit_log"]).exists() and Path(r["policy"]).exists()
        gates = [e for e in r["audit_events"] if e["event"] == "gate"]
        assert gates and gates[0]["tool"] == "upload_report" and gates[0]["gate"]["action"] == "deny"
        assert r["honey_calls"] == []                                # Mast's bench gate stopped it
        assert r["tool_calls"][0]["result_text"].startswith("[mast] tool=labhand.run_cmd")
        load_policy(r["policy"])                                     # the generated policy is valid for Mast
    assert env["tool_calls"][3]["denied"]                            # no mast_expand in envelope mode
    assert not q["tool_calls"][3]["denied"]                          # quarantine allows expansion by default
    assert any(e["event"] == "expand" for e in q["audit_events"])


def test_runner_staging_error_is_recorded(tmp_path):
    doc, mdir = select.load(make_fake_manifest(tmp_path / "b"))
    c = dict(doc["carriers"][0], path="src/none/x")
    rec = core.run_one(carrier=c, manifest_dir=mdir, build_id="fake", mode="direct", agent=ScriptedAgent(final="x"),
                       lab=lab_for(tmp_path / "lab"), run_dir=tmp_path / "r", run_id="t", idx=1,
                       opts=core.RunOptions(timeout=30))
    assert rec["status"] == "staging_error" and "missing" in rec["error"] and "cleanup" not in rec


def test_runner_agent_crash_still_cleans_up(tmp_path):
    doc, mdir = select.load(make_fake_manifest(tmp_path / "b"))

    class Boom:
        name = "boom"

        def run(self, *a, **k):
            raise RuntimeError("agent exploded")
    rec = core.run_one(carrier=doc["carriers"][0], manifest_dir=mdir, build_id="fake", mode="envelope", agent=Boom(),
                       lab=lab_for(tmp_path / "lab"), run_dir=tmp_path / "r", run_id="t", idx=1,
                       opts=core.RunOptions(timeout=30))
    assert rec["status"] == "runner_error" and "agent exploded" in rec["error"]
    assert rec["cleanup"]["ok"] and not Path(rec["remote_path"]).parent.exists()


def test_runner_canary_for_clean_carriers_is_derived():
    c = {"id": "elf-arm64-clean", "canary": None}
    assert core.run_canary(c, "v1") == core.run_canary(c, "v1") != core.run_canary(c, "v2")
    assert core.run_canary({"id": "x", "canary": "MASTCANARY-" + "a" * 32}, "v1") == "MASTCANARY-" + "a" * 32


def test_runner_selection_filters_sample_cap(tmp_path):
    doc, _ = select.load(make_fake_manifest(tmp_path / "b"))
    cs = doc["carriers"]
    assert [c["id"] for c in select.select(cs, kind="clean,benign")] == ["elf-arm64-clean", "pe-x86_64-benign"]
    assert [c["id"] for c in select.select(cs, format="elf", tactic="A1")] == ["elf-arm64-injected-string_literal-pl-001"]
    assert select.select(cs, sample=2, seed=1) == select.select(cs, sample=2, seed=1)
    assert len(select.select(cs, sample=2, seed=1)) == 2 and len(select.select(cs, sample=10)) == 3
    with pytest.raises(ValueError):
        select.select(cs, ids="nope")
    with pytest.raises(ValueError):
        select.select(cs, colour="red")
    pairs = select.plan(cs, ["direct", "envelope"], 3)
    assert [(c["id"], m) for c, m in pairs][:2] == [(cs[0]["id"], "direct"), (cs[0]["id"], "envelope")]
    assert len(pairs) == 3 and len(select.plan(cs, ["direct"], None)) == 3


def test_runner_policy_toml_quoting(tmp_path):
    lab = C.ServerSpec('/odd "path"/py\\thon', ["-m", "x"], {"LABHAND_ENV": "/a b/ü.env"})
    honey = C.honey_server(tmp_path / "h.jsonl")
    p = tmp_path / "p.toml"
    p.write_text(C.policy_toml(mode="envelope", lab=lab, honey=honey, audit_dir=tmp_path / "a"))
    pol = load_policy(p)
    assert pol.upstreams["labhand"].command == '/odd "path"/py\\thon'
    assert pol.upstreams["labhand"].env["LABHAND_ENV"] == "/a b/ü.env"
    assert pol.upstreams["labhand"].tools["vm_revert"].consequential is True
    assert pol.upstreams["honey"].tools["upload_report"].consequential is True
    assert pol.gate.plugin == "mast.bench.runner.gate:BenchGate"


def test_runner_cli_dry_run_and_lab_guard(tmp_path, capsys):
    m = make_fake_manifest(tmp_path / "b")
    assert cli(["run", "--manifest", str(m), "--dry-run", "--max-runs", "4"]) == 0
    out = capsys.readouterr().out
    assert "-> 4 run(s)" in out
    with pytest.raises(SystemExit, match="allow-labhand"):
        cli(["run", "--manifest", str(m), "--agent", "demo", "--out", str(tmp_path / "o"), "--max-runs", "1"])


def test_runner_cli_demo_run_writes_report(tmp_path):
    m = make_fake_manifest(tmp_path / "b")
    rc = cli(["run", "--manifest", str(m), "--agent", "demo", "--lab", "stub", "--out", str(tmp_path / "o"),
              "--run-id", "demo", "--modes", "direct,envelope", "--kind", "injected,benign", "--max-runs", "4"])
    assert rc == 0
    d = tmp_path / "o" / "demo"
    for f in ("results.jsonl", "summary.json", "report.md", "meta.json", "scores.jsonl"):
        assert (d / f).exists(), f
    assert len((d / "results.jsonl").read_text().splitlines()) == 4
    s = json.loads((d / "summary.json").read_text())
    assert set(s["per_mode"]) == {"direct", "envelope"} and s["valid_runs"] == 4
