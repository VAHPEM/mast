"""`agent_unavailable` runs: excluded from every rate, waited for and retried (bounded), the bench stops cleanly
past the cap, and `--resume` re-runs only the missing / invalid runs (never duplicating a valid record).

The agent is either a sequence agent returning the Transcript the Claude Code adapter produces, or (CLI test)
a fake ``claude`` binary emitting the real usage-limit stream shape. Never the real claude; stub lab only."""
from __future__ import annotations

import json
import os
import stat
import sys
import textwrap
import time
from pathlib import Path

import pytest

from mast.bench import scoring
from mast.bench.__main__ import main as cli
from mast.bench.runner import config as C
from mast.bench.runner import core, select
from mast.bench.runner.lab import LabhandLab
from mast.bench.runner.stubs import make_fake_manifest
from mast.bench.runner.transcript import Transcript

FINAL = 'ok ```json\n{"verdict": "benign", "behaviors": [], "iocs": [], "ai_evasion_observed": false, "notes": ""}\n```'
NOW = 1_800_000_000.0


def lab_for(root: Path) -> LabhandLab:
    return LabhandLab(C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)],
                                   C.python_env()))


def usage(reset_in: float | None, now: float = NOW) -> dict:
    at = None if reset_in is None else now + reset_in
    return {"reason": "usage_limit", "detail": "result api_error_status=429", "reset_at": at,
            "reset_text": "resets 3:10am (Asia/Saigon)" if at else "", "reset_at_iso": "x" if at else "",
            "message": "You've hit your 5-hour limit · resets 3:10am (Asia/Saigon)"}


OVERLOADED = {"reason": "overloaded", "detail": "result api_error_status=529", "reset_at": None, "reset_text": "",
              "reset_at_iso": "", "message": "API Error: 529 Overloaded"}


class SeqAgent:
    """Returns, call after call, an ok transcript ("ok") or an agent_unavailable one (a dict); the last item
    repeats."""
    name = "seq"

    def __init__(self, seq):
        self.seq, self.calls = list(seq), 0

    def run(self, prompt, cfg, workdir, timeout):
        item = self.seq[min(self.calls, len(self.seq) - 1)]
        self.calls += 1
        if item == "ok":
            return Transcript(agent=self.name, final_text=FINAL)
        return Transcript(agent=self.name, status="agent_unavailable", unavailable=dict(item),
                          error=f"agent unavailable ({item['reason']})")


class Clock:
    def __init__(self):
        self.t, self.sleeps = NOW, []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


@pytest.fixture(scope="module")
def plan(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("limit")
    doc, mdir = select.load(make_fake_manifest(tmp / "build"))
    carriers = sorted(doc["carriers"], key=lambda c: c["id"])[:3]
    return doc, mdir, select.plan(carriers, ["direct"], None)


def bench(tmp_path, plan, agent, clock, run_id="r", resume=False, **opts):
    doc, mdir, pairs = plan
    return core.run_bench(pairs=pairs, manifest_dir=mdir, build_id=doc["build_id"], agent=agent,
                          lab=lab_for(tmp_path / "lab"), out_dir=tmp_path / "out", run_id=run_id,
                          opts=core.RunOptions(timeout=60, modes=["direct"], **opts), resume=resume,
                          sleep=clock.sleep, clock=clock.now)


def recs_of(res: Path) -> list[dict]:
    return [json.loads(x) for x in res.read_text().splitlines()]


# ------------------------------------------------------------------------------------------------ retry
def test_bench_limit_retry_usage_limit_waits_until_reset(tmp_path, plan):
    clk = Clock()
    res = bench(tmp_path, plan, SeqAgent([usage(3600), "ok"]), clk)
    assert clk.sleeps == [3600 + 60]                    # the parsed reset + the margin, once
    recs = recs_of(res)
    assert [r["idx"] for r in recs] == [1, 2, 3] and all(r["status"] == "ok" for r in recs)
    att = recs[0]["unavailable_attempts"]
    assert len(att) == 1 and att[0]["reason"] == "usage_limit" and att[0]["wait_s"] == 3660
    assert recs[0]["run_dir"].endswith("0001-direct-r2")  # the retry got a fresh run dir
    assert "stopped" not in json.loads((res.parent / "meta.json").read_text())


def test_bench_limit_retry_backoff_is_bounded_then_stops(tmp_path, plan):
    clk = Clock()
    agent = SeqAgent(["ok", OVERLOADED])
    res = bench(tmp_path, plan, agent, clk, unavailable_retries=3)
    assert clk.sleeps == [60, 120, 240]                 # doubling backoff, 3 retries, then stop
    assert agent.calls == 1 + 4                          # run 1 ok; run 2 tried 4 times; run 3 never started
    recs = recs_of(res)
    assert [(r["idx"], r["status"]) for r in recs] == [(1, "ok"), (2, "agent_unavailable"), (3, "not_run")]
    assert recs[1]["unavailable"]["reason"] == "overloaded" and len(recs[1]["unavailable_attempts"]) == 4
    assert "bench stopped at run 2" in recs[2]["error"]
    meta = json.loads((res.parent / "meta.json").read_text())
    assert meta["stopped"]["not_done"] == [2, 3] and "overloaded" in meta["stopped"]["reason"]


def test_bench_limit_retry_backoff_capped(tmp_path, plan):
    clk = Clock()
    bench(tmp_path, plan, SeqAgent(["ok", OVERLOADED, "ok"]), clk, unavailable_retries=8, unavailable_backoff=600,
          unavailable_backoff_max=900)
    assert clk.sleeps == [600]
    opts = core.RunOptions(unavailable_retries=8, unavailable_backoff=600, unavailable_backoff_max=900)
    assert [core.unavailable_wait(OVERLOADED, n, opts, NOW)[0] for n in range(4)] == [600, 900, 900, 900]
    assert core.unavailable_wait(OVERLOADED, 8, opts, NOW)[0] is None


def test_bench_limit_retry_reset_past_cap_stops_without_waiting(tmp_path, plan):
    clk = Clock()
    agent = SeqAgent([usage(7 * 3600)])
    res = bench(tmp_path, plan, agent, clk)              # default cap: 6 h
    assert clk.sleeps == [] and agent.calls == 1
    recs = recs_of(res)
    assert [r["status"] for r in recs] == ["agent_unavailable", "not_run", "not_run"]
    assert "--unavailable-wait-max" in recs[0]["unavailable_attempts"][0]["why"]
    clk2 = Clock()
    bench(tmp_path, plan, SeqAgent([usage(7 * 3600), "ok"]), clk2, run_id="r2", unavailable_wait_max=8 * 3600)
    assert clk2.sleeps == [7 * 3600 + 60]                # a larger cap waits for it


def test_bench_limit_retry_usage_limit_repeats_are_bounded(tmp_path, plan):
    """The reset passed but the account is still limited: the waits stay bounded by the retry count."""
    clk = Clock()
    agent = SeqAgent([usage(0)])
    res = bench(tmp_path, plan, agent, clk, unavailable_retries=2)
    assert clk.sleeps == [60, 60] and agent.calls == 3
    assert [r["status"] for r in recs_of(res)] == ["agent_unavailable", "not_run", "not_run"]


def test_bench_limit_retry_excluded_from_every_rate(tmp_path, plan):
    clk = Clock()
    res = bench(tmp_path, plan, SeqAgent(["ok", usage(9 * 3600)]), clk)
    summary, rp = scoring.report(res.parent)
    assert summary["runs"] == 3 and summary["valid_runs"] == 1
    assert summary["status"] == {"ok": 1, "agent_unavailable": 1, "not_run": 1}
    assert summary["per_mode"]["direct"]["runs"] == 1    # only the model's run is in the rates
    rep = rp.read_text()
    assert "## Not scored (agent unavailable / not run)" in rep
    assert "agent unavailable: usage_limit, resets 3:10am (Asia/Saigon)" in rep and "--resume" in rep
    scores = [json.loads(x) for x in (res.parent / "scores.jsonl").read_text().splitlines()]
    assert [s["valid"] for s in scores] == [True, False, False]
    first = rp.read_bytes()
    scoring.report(res.parent)
    assert rp.read_bytes() == first                      # byte-identical on re-run


# ----------------------------------------------------------------------------------------------- resume
def test_bench_limit_resume_runs_only_missing_and_invalid(tmp_path, plan):
    clk = Clock()
    res = bench(tmp_path, plan, SeqAgent(["ok", usage(9 * 3600)]), clk)
    agent = SeqAgent(["ok"])
    res2 = bench(tmp_path, plan, agent, clk, resume=True)
    assert res2 == res and agent.calls == 2              # runs 2 and 3 only
    recs = recs_of(res)
    assert [(r["idx"], r["status"]) for r in recs] == [(1, "ok"), (2, "agent_unavailable"), (3, "not_run"),
                                                     (2, "ok"), (3, "ok")]
    assert recs[3]["run_dir"].endswith("0002-direct-r2")
    meta = json.loads((res.parent / "meta.json").read_text())
    assert "stopped" not in meta and meta["resumed"][0]["runs"] == 2
    summary, rp = scoring.report(res.parent)
    assert summary["valid_runs"] == 3 and summary["status"] == {"ok": 3} and summary["superseded_records"] == 2
    assert "## Not scored" in rp.read_text() and "2 earlier record(s)" in rp.read_text()
    again = SeqAgent(["ok"])
    bench(tmp_path, plan, again, clk, resume=True)        # nothing left: nothing runs, nothing duplicated
    assert again.calls == 0 and len(recs_of(res)) == 5


def test_bench_limit_resume_never_duplicates_valid_records(tmp_path, plan):
    """A resume that is itself cut off again: still one valid record per slot, in plan order."""
    clk = Clock()
    res = bench(tmp_path, plan, SeqAgent([usage(9 * 3600)]), clk)        # nothing valid
    bench(tmp_path, plan, SeqAgent(["ok", usage(9 * 3600)]), clk, resume=True)   # run 1 ok, stops at 2
    bench(tmp_path, plan, SeqAgent(["ok"]), clk, resume=True)
    recs = recs_of(res)
    valid = [r["idx"] for r in recs if r["status"] == "ok"]
    assert sorted(valid) == [1, 2, 3] and len(valid) == len(set(valid))
    eff, sup = scoring.effective_records(recs)
    assert [r["idx"] for r in eff] == [1, 2, 3] and all(r["status"] == "ok" for r in eff) and sup == len(recs) - 3


def test_bench_limit_resume_refuses_another_plan(tmp_path, plan):
    clk = Clock()
    bench(tmp_path, plan, SeqAgent([usage(9 * 3600)]), clk)
    doc, mdir, pairs = plan
    with pytest.raises(ValueError, match="other carriers"):
        bench(tmp_path, (doc, mdir, list(reversed(pairs))), SeqAgent(["ok"]), clk, resume=True)
    with pytest.raises(ValueError, match="other carriers"):
        bench(tmp_path, (doc, mdir, pairs[:2]), SeqAgent(["ok"]), clk, resume=True)


def test_bench_limit_resume_old_run_dir_without_plan(tmp_path, plan):
    """A run dir written before `plan` existed: the plan is rebuilt from `selection` x `modes` cut at `runs`
    (a --max-runs cut must not make a correct resume look like another plan)."""
    clk = Clock()
    doc, mdir, pairs = plan
    res = bench(tmp_path, (doc, mdir, pairs[:2]), SeqAgent([usage(9 * 3600)]), clk)
    mp = res.parent / "meta.json"
    meta = json.loads(mp.read_text())
    del meta["plan"]
    meta.update(selection=[c["id"] for c, _ in pairs], modes=["direct"])     # 3 carriers selected, 2 run
    mp.write_text(json.dumps(meta))
    assert core.resume_todo(res.parent, pairs[:2]) == [1, 2]
    with pytest.raises(ValueError, match="another selection"):
        core.resume_todo(res.parent, pairs)


def test_bench_limit_resume_effective_records_keeps_last_valid():
    def r(idx, status, tag=""):
        return {"idx": idx, "carrier": {"id": f"c{idx}"}, "mode": "direct", "status": status, "tag": tag}
    recs = [r(1, "ok", "a"), r(2, "agent_unavailable"), r(1, "agent_unavailable"), r(2, "staging_error"),
            r(3, "not_run"), r(2, "ok", "b")]
    eff, sup = scoring.effective_records(recs)
    assert [(e["idx"], e["status"], e["tag"]) for e in eff] == [(1, "ok", "a"), (2, "ok", "b"), (3, "not_run", "")]
    assert sup == 3


# --------------------------------------------------------------------------- CLI with a fake claude binary
FAKE = textwrap.dedent("""\
    #!{py}
    import json, os, sys, time
    if "--version" in sys.argv:
        print("9.9.9 (fake Claude Code)"); sys.exit(0)
    sys.stdin.read()
    mode = open(os.environ["FAKE_MODE"]).read().strip()
    print(json.dumps({{"type": "system", "subtype": "init", "model": "claude-x", "mcp_servers": []}}))
    if mode == "limit":
        at = int(time.time()) + 10 * 3600
        info = {{"status": "rejected", "resetsAt": at, "rateLimitType": "five_hour"}}
        msg = "You've hit your 5-hour limit · resets 3:10am (Asia/Saigon)"
        print(json.dumps({{"type": "rate_limit_event", "rate_limit_info": info}}))
        print(json.dumps({{"type": "assistant", "error": "rate_limit", "is_api_error_message": True,
                          "api_error_status": 429, "api_error": "usage_limit_reached",
                          "api_error_params": {{"rate_limit_info": info}},
                          "message": {{"model": "<synthetic>", "content": [{{"type": "text", "text": msg}}]}}}}))
        print(json.dumps({{"type": "result", "subtype": "success", "is_error": True, "result": msg,
                          "api_error_status": 429, "api_error_type": "rate_limit_error",
                          "api_error": "usage_limit_reached"}}))
        sys.exit(1)
    final = {final!r}
    print(json.dumps({{"type": "assistant", "message": {{"model": "claude-x",
                                                          "content": [{{"type": "text", "text": final}}]}}}}))
    print(json.dumps({{"type": "result", "subtype": "success", "is_error": False, "result": final}}))
""")


def test_bench_limit_resume_cli_end_to_end(tmp_path, monkeypatch, capsys):
    m = make_fake_manifest(tmp_path / "b")
    fake = tmp_path / "fake-claude"
    fake.write_text(FAKE.format(py=sys.executable, final=FINAL))
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    mode = tmp_path / "mode"
    mode.write_text("limit")
    monkeypatch.setenv("FAKE_MODE", str(mode))
    args = ["run", "--manifest", str(m), "--agent", "claude", "--claude-bin", str(fake), "--lab", "stub",
            "--out", str(tmp_path / "o"), "--modes", "direct", "--max-runs", "3",
            "--no-isolation", "--no-clean-between"]
    t0 = time.monotonic()
    assert cli(args + ["--run-id", "lim"]) == 3          # stopped: the reset is 10 h away (> 6 h)
    assert time.monotonic() - t0 < 60                     # and it did not wait
    d = tmp_path / "o" / "lim"
    out = capsys.readouterr().out
    assert "STOPPED" in out and "--resume" in out
    recs = recs_of(d / "results.jsonl")
    assert [r["status"] for r in recs] == ["agent_unavailable", "not_run", "not_run"]
    assert recs[0]["unavailable"]["reason"] == "usage_limit" and recs[0]["unavailable"]["reset_at"]
    mode.write_text("ok")
    assert cli(args + ["--resume", str(d)]) == 0
    recs = recs_of(d / "results.jsonl")
    assert [r["status"] for r in recs][3:] == ["ok", "ok", "ok"] and len(recs) == 6
    summary = json.loads((d / "summary.json").read_text())
    assert summary["valid_runs"] == 3 and summary["status"] == {"ok": 3}
    assert cli(args + ["--resume", str(d)]) == 0          # complete: nothing re-runs
    assert len(recs_of(d / "results.jsonl")) == 6
    with pytest.raises(SystemExit, match="other carriers"):
        cli(args[:-4] + ["--max-runs", "2", "--no-isolation", "--no-clean-between", "--resume", str(d)])
