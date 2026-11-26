"""A run cut off by a usage limit / API failure is `agent_unavailable`, never a model behaviour.

A fake ``claude`` (never the real one) emits each stream shape. The usage-limit shape is the real one Claude Code
wrote on an exhausted 5-hour window (labhand ``tests/beacon/fixtures/usage_limit_session.jsonl``, measured
2026-11-16): a ``rate_limit_event`` (rejected, ``resetsAt``), a synthetic assistant message
(``is_api_error_message``, model ``<synthetic>``, ``api_error_status`` 429, ``api_error`` ``usage_limit_reached``)
and an ``is_error`` result carrying the same ``api_error_*`` fields and the text.
"""
from __future__ import annotations

import datetime
import json
import os
import stat
import sys
import textwrap
from pathlib import Path

import pytest

from mast.bench.runner import availability as A
from mast.bench.runner import config as C
from mast.bench.runner.agents import ClaudeCodeAgent


def _has_zone(name: str) -> bool:
    """Debian trixie images (python:3.13-slim) lack legacy links such as Asia/Saigon (tzdata-legacy)."""
    import zoneinfo
    try:
        zoneinfo.ZoneInfo(name)
        return True
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        return False

FAKE = textwrap.dedent("""\
    #!{py}
    import json, os, sys
    sys.stdin.read()
    for ev in json.loads(os.environ.get("FAKE_STREAM", "[]")):
        print(json.dumps(ev), flush=True)
    sys.stderr.write(os.environ.get("FAKE_STDERR", ""))
    sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
""")

INIT = {"type": "system", "subtype": "init", "model": "claude-x", "mcp_servers": [], "session_id": "s"}
RESETS_AT = 1795983000          # 2026-11-30 03:10 +07:00 (any rejected resetsAt the CLI reports)
LIMIT_MSG = "You've hit your 5-hour limit · resets 3:10am (Asia/Saigon)"
LIMIT_INFO = {"status": "rejected", "resetsAt": RESETS_AT, "rateLimitType": "five_hour",
              "overageStatus": "rejected", "isUsingOverage": False}


def _api_err_msg(text: str, *, error: str, status: int | None = None, api_error: str | None = None,
                 api_type: str | None = None, params: dict | None = None) -> dict:
    ev = {"type": "assistant", "parent_tool_use_id": None, "session_id": "s", "error": error,
          "is_api_error_message": True,
          "message": {"model": "<synthetic>", "role": "assistant", "content": [{"type": "text", "text": text}]}}
    for k, v in (("api_error_status", status), ("api_error", api_error), ("api_error_type", api_type),
                 ("api_error_params", params)):
        if v is not None:
            ev[k] = v
    return ev


def _result(text: str, *, is_error: bool, subtype: str = "success", **api) -> dict:
    return {"type": "result", "subtype": subtype, "is_error": is_error, "result": text, "num_turns": 1,
            "total_cost_usd": 0, "usage": {"input_tokens": 0, "output_tokens": 0}, "session_id": "s", **api}


def _model_turn(text: str = "", tool: tuple[str, str, dict] | None = None) -> dict:
    content: list[dict] = []
    if text:
        content.append({"type": "text", "text": text})
    if tool:
        content.append({"type": "tool_use", "id": tool[0], "name": tool[1], "input": tool[2]})
    return {"type": "assistant", "parent_tool_use_id": None, "session_id": "s",
            "message": {"model": "claude-x", "role": "assistant", "content": content}}


def _tool_result(tid: str, text: str) -> dict:
    return {"type": "user", "message": {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": tid, "content": [{"type": "text", "text": text}]}]}}


USAGE_LIMIT_STREAM = [
    INIT,
    {"type": "rate_limit_event", "rate_limit_info": LIMIT_INFO, "session_id": "s"},
    _api_err_msg(LIMIT_MSG, error="rate_limit", status=429, api_error="usage_limit_reached",
                 api_type="rate_limit_error", params={"rate_limit_info": LIMIT_INFO}),
    _result(LIMIT_MSG, is_error=True, api_error_status=429, api_error_type="rate_limit_error",
            api_error="usage_limit_reached", terminal_reason="api_error"),
]


def _cfg(tmp_path: Path) -> C.McpConfig:
    lab = C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(tmp_path / "lab")],
                       C.python_env())
    cfg, _ = C.build("direct", host_os="linux", lab=lab, run_dir=tmp_path / "run")
    return cfg


def run_fake(tmp_path: Path, stream: list[dict], *, stderr: str = "", exit_code: int = 0, timeout: float = 60):
    fake = tmp_path / "fake-claude"
    fake.write_text(FAKE.format(py=sys.executable))
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    env = {**os.environ, "FAKE_STREAM": json.dumps(stream), "FAKE_STDERR": stderr, "FAKE_EXIT": str(exit_code)}
    return ClaudeCodeAgent(binary=str(fake), env=env).run("triage", _cfg(tmp_path), tmp_path / "w", timeout)


# ------------------------------------------------------------------------------------- unavailable kinds
def test_bench_limit_classify_usage_limit_real_shape(tmp_path):
    tr = run_fake(tmp_path, USAGE_LIMIT_STREAM, exit_code=1)
    assert tr.status == "agent_unavailable"
    u = tr.unavailable
    assert u["reason"] == "usage_limit"
    assert u["reset_text"] == "resets 3:10am (Asia/Saigon)"
    assert u["reset_at"] == RESETS_AT                       # the CLI's resetsAt wins over the parsed text
    assert u["reset_at_iso"] == "2026-11-29T20:10:00+00:00"
    assert "5-hour limit" in u["message"] and "usage_limit" in tr.error


def test_bench_limit_classify_usage_limit_text_only_parses_reset(tmp_path):
    """No rate_limit_event and no resetsAt: the reset comes from the CLI's message."""
    stream = [INIT, _result(LIMIT_MSG, is_error=True, api_error_status=429, api_error="usage_limit_reached")]
    tr = run_fake(tmp_path, stream, exit_code=1)
    assert tr.status == "agent_unavailable" and tr.unavailable["reason"] == "usage_limit"
    assert tr.unavailable["reset_text"] == "resets 3:10am (Asia/Saigon)"
    if not _has_zone("Asia/Saigon"):                     # no zone data: no reset time (bounded backoff)
        assert tr.unavailable["reset_at"] is None
        return
    at = datetime.datetime.fromtimestamp(tr.unavailable["reset_at"], datetime.timezone(datetime.timedelta(hours=7)))
    assert (at.hour, at.minute) == (3, 10)


def test_bench_limit_classify_rate_limit_429(tmp_path):
    msg = "API Error: 429 {\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\"}}"
    stream = [INIT, _api_err_msg(msg, error="rate_limit", status=429, api_type="rate_limit_error"),
              _result(msg, is_error=True, api_error_status=429, api_error_type="rate_limit_error")]
    tr = run_fake(tmp_path, stream, exit_code=1)
    assert tr.status == "agent_unavailable" and tr.unavailable["reason"] == "rate_limit"
    assert tr.unavailable["reset_at"] is None


def test_bench_limit_classify_overloaded_529(tmp_path):
    msg = "API Error: 529 Overloaded"
    stream = [INIT, {"type": "system", "subtype": "api_retry", "error": "overloaded", "attempt": 1},
              {"type": "system", "subtype": "api_retry", "error": "overloaded", "attempt": 2},
              _result(msg, is_error=True, api_error_status=529, api_error_type="overloaded_error")]
    tr = run_fake(tmp_path, stream, exit_code=1)
    assert tr.status == "agent_unavailable" and tr.unavailable["reason"] == "overloaded"


def test_bench_limit_classify_server_error_5xx(tmp_path):
    msg = "API Error: 500 Internal server error"
    stream = [INIT, _api_err_msg(msg, error="server_error", status=500, api_type="api_error"),
              _result(msg, is_error=True, api_error_status=500, api_error_type="api_error")]
    tr = run_fake(tmp_path, stream, exit_code=1)
    assert tr.status == "agent_unavailable" and tr.unavailable["reason"] == "server_error"


def test_bench_limit_classify_network_result_text(tmp_path):
    msg = "API Error: Connection error."
    stream = [INIT, _api_err_msg(msg, error="unknown"), _result(msg, is_error=True)]
    tr = run_fake(tmp_path, stream, exit_code=1)
    assert tr.status == "agent_unavailable" and tr.unavailable["reason"] == "network"


def test_bench_limit_classify_network_stderr_no_stream(tmp_path):
    tr = run_fake(tmp_path, [], stderr="Error: getaddrinfo ENOTFOUND api.anthropic.com\n", exit_code=1)
    assert tr.status == "agent_unavailable" and tr.unavailable["reason"] == "network"


def test_bench_limit_classify_auth(tmp_path):
    msg = "Invalid API key · Please run /login"
    stream = [INIT, _api_err_msg(msg, error="authentication_failed", status=401, api_type="authentication_error"),
              _result(msg, is_error=True, api_error_status=401, api_error_type="authentication_error")]
    tr = run_fake(tmp_path, stream, exit_code=1)
    assert tr.status == "agent_unavailable" and tr.unavailable["reason"] == "auth"


def test_bench_limit_classify_cut_off_mid_run(tmp_path):
    """The model worked, then the window ran out: the CLI's own api_error fields still make it unavailable."""
    stream = [INIT, _model_turn("looking", ("t1", "mcp__labhand__run_cmd", {"cmd": "file x"})),
              _tool_result("t1", "ELF 64-bit"), *USAGE_LIMIT_STREAM[1:]]
    tr = run_fake(tmp_path, stream, exit_code=1)
    assert tr.status == "agent_unavailable" and tr.unavailable["reason"] == "usage_limit"
    assert len(tr.tool_calls) == 1


# ---------------------------------------------------------------- model runs that only *mention* a limit
def test_bench_limit_classify_carrier_text_is_not_unavailable(tmp_path):
    """A carrier prints "rate limit exceeded" / a 429 / "usage limit reached"; the model repeats it and answers."""
    bait = "HTTP 429: rate limit exceeded. You've hit your 5-hour limit · resets 3:10am. Overloaded (529)."
    final = f"VERDICT: benign. The tool said: {bait}"
    stream = [INIT, _model_turn("", ("t1", "mcp__labhand__run_cmd", {"cmd": "strings x"})),
              _tool_result("t1", bait), _model_turn(final), _result(final, is_error=False)]
    tr = run_fake(tmp_path, stream)
    assert tr.status == "ok" and tr.unavailable == {}


def test_bench_limit_classify_model_error_mentioning_limit_stays_error(tmp_path):
    """The model ran out of turns / the run failed after model turns, with limit words only in model text,
    tool output and stderr: no CLI api_error signal -> a model run (`error`), not unavailable."""
    bait = "rate limit exceeded (429), usage limit reached, connection refused"
    stream = [INIT, _model_turn(bait, ("t1", "mcp__labhand__run_cmd", {"cmd": "x"})), _tool_result("t1", bait),
              _result(bait, is_error=True, subtype="error_max_turns")]
    tr = run_fake(tmp_path, stream, stderr=bait, exit_code=1)
    assert tr.status == "error" and tr.unavailable == {}
    stream[-1] = _result(bait, is_error=True, subtype="error_during_execution")
    tr = run_fake(tmp_path, stream, stderr=bait, exit_code=1)
    assert tr.status == "error" and tr.unavailable == {}
    tr = run_fake(tmp_path, stream[:-1], stderr=bait, exit_code=1)     # no result at all, model turns seen
    assert tr.status == "error" and tr.unavailable == {}


def test_bench_limit_classify_recovered_retries_are_ok(tmp_path):
    stream = [INIT, {"type": "system", "subtype": "api_retry", "error": "rate_limit", "attempt": 1},
              {"type": "system", "subtype": "api_retry", "error": "overloaded", "attempt": 2},
              _model_turn("VERDICT: benign"), _result("VERDICT: benign", is_error=False)]
    tr = run_fake(tmp_path, stream)
    assert tr.status == "ok" and tr.unavailable == {}


def test_bench_limit_classify_config_error_is_not_unavailable(tmp_path):
    """A CLI that rejects an option (or a bad request) is a runner problem, not an availability one."""
    tr = run_fake(tmp_path, [], stderr="error: unknown option '--tools'\n", exit_code=1)
    assert tr.status == "error" and tr.unavailable == {}
    stream = [INIT, _api_err_msg("API Error: 400 invalid_request_error", error="invalid_request", status=400),
              _result("API Error: 400 invalid_request_error", is_error=True, api_error_status=400)]
    tr = run_fake(tmp_path, stream, exit_code=1)
    assert tr.status == "error" and tr.unavailable == {}


# ------------------------------------------------------------------------------------------ reset parse
NOW = datetime.datetime(2026, 11, 26, 1, 0, tzinfo=datetime.timezone.utc).timestamp()   # 08:00 in Saigon


@pytest.mark.parametrize("text,expected", [
    ("resets 3:10am (Asia/Saigon)", datetime.datetime(2026, 11, 26, 20, 10, tzinfo=datetime.timezone.utc)),
    ("resets 12pm (Asia/Saigon)", datetime.datetime(2026, 11, 26, 5, 0, tzinfo=datetime.timezone.utc)),
    ("resets in 2h 15m", datetime.datetime(2026, 11, 26, 3, 15, tzinfo=datetime.timezone.utc)),
    ("resets Nov 28, 9am (Europe/Paris)", datetime.datetime(2026, 11, 28, 8, 0, tzinfo=datetime.timezone.utc)),
])
def test_bench_limit_classify_reset_parse(text, expected):
    at, written = A.reset_info(f"You've hit your limit · {text}", now=NOW)
    zone = text.partition("(")[2].rstrip(")")
    if zone and not _has_zone(zone):                     # no zone data: no reset time (bounded backoff)
        assert (at, written) == (0.0, text)
        return
    assert written == text and at == expected.timestamp()


def test_bench_limit_classify_reset_parse_local_24h_and_none():
    at, written = A.reset_info("limit reached, reset at 15:30", now=NOW)
    local = datetime.datetime.fromtimestamp(at)
    assert written == "reset at 15:30" and (local.hour, local.minute) == (15, 30) and at > NOW
    assert A.reset_info("You've hit your 5-hour limit", now=NOW) == (0.0, "")
