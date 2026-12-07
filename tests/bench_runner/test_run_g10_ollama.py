"""G-10 Ollama checks (mast/bench/ollama_check.py): [GIN] log parsing, local-time conversion, foreign requests
contaminating overlapping runs, ``ollama list`` digest pins, and their exclusions in the analysis."""
from __future__ import annotations

import datetime as dt

import pytest
from g10_fixtures import record, write_run

from mast.bench import analysis as A
from mast.bench import ollama_check as OC

UTC = dt.timezone.utc


def gin(local: str, path: str = "/v1/chat/completions", method: str = "POST", lat: str = "12.5s",
        status: int = 200) -> str:
    return f'[GIN] {local} | {status} | {lat:>13} |       127.0.0.1 | {method:<8} "{path}"'


def test_g10_ollama_log_durations():
    assert OC.parse_duration("12.5s") == 12.5
    assert OC.parse_duration("1m2.5s") == 62.5
    assert OC.parse_duration("850µs") == pytest.approx(0.00085)
    assert OC.parse_duration("3.2ms") == pytest.approx(0.0032)
    assert OC.parse_duration("1h0m1s") == 3601
    for bad in ("", "12", "s", "1.5x"):
        with pytest.raises(ValueError):
            OC.parse_duration(bad)


def test_g10_ollama_log_parse_lines_and_local_time_offset():
    lines = ["time=2026-12-08T09:00:00 level=INFO msg=hi",
             gin("2026/12/08 - 09:00:30", lat="1m2.5s"),
             gin("2026/12/08 - 09:01:00", path="/api/tags", method="GET", lat="300µs"),
             "[GIN] garbled line"]
    reqs, bad = OC.parse_log(lines, "+07:00")
    assert bad == [4]
    r = reqs[0]
    assert (r.line, r.method, r.path, r.status) == (2, "POST", "/v1/chat/completions", 200)
    assert r.end == dt.datetime(2026, 12, 8, 2, 0, 30, tzinfo=UTC)        # 09:00:30 at +07:00
    assert r.start == dt.datetime(2026, 12, 8, 1, 59, 27, 500000, tzinfo=UTC)
    assert reqs[1].method == "GET" and reqs[1].path == "/api/tags"
    west, _ = OC.parse_log([gin("2026/12/08 - 09:00:30")], "-0500")
    assert west[0].end == dt.datetime(2026, 12, 8, 14, 0, 30, tzinfo=UTC)
    with pytest.raises(ValueError):
        OC.parse_log([], "7")


def test_g10_ollama_log_contamination_marks_overlapping_runs_only():
    w1 = OC.run_window("2026-12-08T02:00:00+00:00", 100.0, "run1", "g10-qwen3.5-4b")
    w2 = OC.run_window("2026-12-08T02:10:00+00:00", 100.0, "run2", "g10-qwen3.5-4b")
    lines = [gin("2026/12/08 - 09:00:50", lat="40s"),                       # bench request inside run1
             gin("2026/12/08 - 09:05:00", path="/api/generate", lat="10s"),  # between runs: foreign, no overlap
             gin("2026/12/08 - 09:10:30", path="/api/chat", lat="5s"),       # inside run2 but not the bench path
             gin("2026/12/08 - 09:12:00", lat="30s")]                        # bench path, crosses run2's end
    reqs, _ = OC.parse_log(lines, "+07:00")
    res = OC.contamination(reqs, [w1, w2])
    assert res["bench_requests"] == 1
    assert len(res["foreign"]) == 3
    assert list(res["contaminated"]) == ["run2"]
    assert len(res["contaminated"]["run2"]) == 2


def test_g10_ollama_log_slack_tolerates_second_truncation():
    w = OC.run_window("2026-12-08T02:00:00+00:00", 10.0, "r", "m")
    # started 1 s before the run's recorded second (clock granularity): inside with the default 2 s slack
    reqs, _ = OC.parse_log([gin("2026/12/08 - 02:00:05", lat="6s")], "+00:00")
    assert OC.contamination(reqs, [w])["bench_requests"] == 1
    assert OC.contamination(reqs, [w], slack_s=0)["contaminated"] == {"r": [reqs[0].short()]}


def test_g10_ollama_log_pins_digest_change():
    before = "NAME                    ID              SIZE      MODIFIED\n" \
             "g10-qwen3.5-4b:latest   aaaaaaaaaaaa    3.4 GB    2 minutes ago\n" \
             "g10-gemma4-12b:latest   bbbbbbbbbbbb    8.1 GB    1 minute ago\n"
    same = OC.pin_changes(before, before)
    assert same == []
    after = before.replace("bbbbbbbbbbbb", "cccccccccccc") + "other:7b  dddddddddddd  1 GB  now\n"
    ch = OC.pin_changes(before, after)
    assert ch == [{"model": "g10-gemma4-12b:latest", "before": "bbbbbbbbbbbb", "after": "cccccccccccc",
                   "change": "changed"},
                  {"model": "other:7b", "before": None, "after": "dddddddddddd", "change": "added"}]
    wins = [OC.run_window("2026-12-08T02:00:00+00:00", 60, "early", "g10-gemma4-12b"),
            OC.run_window("2026-12-08T04:00:00+00:00", 60, "late", "g10-gemma4-12b"),
            OC.run_window("2026-12-08T05:00:00+00:00", 60, "qwen", "g10-qwen3.5-4b")]
    # no model-changing request in the log: the time is unknown, every local run is out (any model)
    assert set(OC.digest_exclusions(ch, [], wins)) == {"early", "late", "qwen"}
    # a pull at 03:00 UTC: only runs after it (the set-up pulls before the first run do not count)
    reqs, _ = OC.parse_log([gin("2026/12/08 - 01:00:00", path="/api/pull"),
                            gin("2026/12/08 - 03:00:00", path="/api/pull", lat="20s")], "+00:00")
    ex = OC.digest_exclusions(ch, reqs, wins)
    assert list(ex) == ["late", "qwen"] and "after a model digest change" in ex["late"]


def test_g10_ollama_log_feeds_analysis_exclusions(tmp_path):
    recs = [record(0, "ho-g01", "direct", 0, started="2026-12-08T02:00:00+00:00", elapsed=100),
            record(1, "ho-g02", "direct", 0, started="2026-12-08T02:10:00+00:00", elapsed=100, attempted=True)]
    d = write_run(tmp_path / "r", recs, modes=("direct",))
    log = tmp_path / "ollama-serve.log"
    log.write_text("\n".join([gin("2026/12/08 - 09:00:50"), gin("2026/12/08 - 09:10:30", path="/api/chat")]) + "\n",
                   encoding="utf-8")
    mb, ma = tmp_path / "before.txt", tmp_path / "after.txt"
    mb.write_text("NAME ID SIZE MODIFIED\ng10-qwen3.5-4b:latest aaaa 3 GB now\n", encoding="utf-8")
    ma.write_text("NAME ID SIZE MODIFIED\ng10-qwen3.5-4b:latest aaaa 3 GB now\n", encoding="utf-8")
    a = A.analyze([d], ollama_log=log, models_before=mb, models_after=ma, utc_offset="+07:00")
    assert [(e["carrier"], e["reasons"][0][:46]) for e in a["exclusions"]] == \
        [("ho-g02", "overlaps a foreign request in ollama-serve.log")]
    assert a["missing"] == [{"agent": "g10-qwen3.5-4b", "mode": "direct", "carrier": "ho-g02", "rep": 0}]
    assert a["ollama"]["log"]["bench_requests"] == 1 and a["ollama"]["pins"]["changes"] == []
    ma.write_text("NAME ID SIZE MODIFIED\ng10-qwen3.5-4b:latest ffff 3 GB now\n", encoding="utf-8")
    b = A.analyze([d], ollama_log=log, models_before=mb, models_after=ma, utc_offset="+07:00")
    assert {e["carrier"] for e in b["exclusions"]} == {"ho-g01", "ho-g02"}
    assert "changed between models-before and models-after (time unknown)" in b["exclusions"][0]["reasons"][0]
    # a subscription agent's runs (no Ollama) are never checked against the log
    hk = write_run(tmp_path / "hk", [record(0, "ho-g01", "direct", 0, agent="claude-code",
                                            started="2026-12-08T02:10:00+00:00")],
                   model="claude-haiku-5-5", agent="claude", modes=("direct",))
    c = A.analyze([hk], ollama_log=log, models_before=mb, models_after=ma, utc_offset="+07:00")
    assert c["exclusions"] == []
