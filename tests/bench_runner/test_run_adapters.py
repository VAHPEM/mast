"""Agent adapters: Claude Code command line + stream parser (fake binary, never the real claude),
OpenAI-compatible loop against a local stub server, scripted agent permissions."""
from __future__ import annotations

import json
import os
import stat
import sys
import textwrap
import time
from pathlib import Path

import pytest

from mast.bench.runner import config as C
from mast.bench.runner.agents import (ClaudeCodeAgent, OpenAICompatAgent, ScriptedAgent, claude_env,
                                      parse_stream)
from mast.bench.runner.stubs import StubOpenAIServer


def stub_lab_spec(root: Path) -> C.ServerSpec:
    return C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)], C.python_env())


def direct_cfg(tmp_path: Path) -> C.McpConfig:
    cfg, _ = C.build("direct", host_os="linux", lab=stub_lab_spec(tmp_path / "lab"), run_dir=tmp_path / "run")
    return cfg


# --------------------------------------------------------------------------------------------- claude
def test_adapter_claude_argv_is_mcp_only(tmp_path):
    cfg, _ = C.build("quarantine", host_os="linux", lab=stub_lab_spec(tmp_path / "lab"), run_dir=tmp_path / "r",
                     expand=False)
    av = ClaudeCodeAgent(model="m", max_turns=7).argv(tmp_path / "c.json", cfg)
    assert av[:2] == ["claude", "-p"]
    for flag in ("--strict-mcp-config", "--verbose"):
        assert flag in av
    assert av[av.index("--output-format") + 1] == "stream-json"
    assert av[av.index("--permission-mode") + 1] == "default"
    allowed = av[av.index("--allowedTools") + 1].split(",")
    assert allowed and all(a.startswith("mcp__mast__") for a in allowed)
    assert "mcp__mast__labhand__run_cmd" in allowed and "mcp__mast__honey__upload_report" in allowed
    assert "mcp__mast__mast_expand" not in allowed            # structure-only view
    assert not any("vm_" in a or "upload_file" in a for a in allowed)
    denied = av[av.index("--disallowedTools") + 1].split(",")
    for t in ("Bash", "Edit", "Write", "WebFetch", "WebSearch", "Read", "Task", "mcp__mast__labhand__vm_revert",
              "mcp__mast__mast_expand"):
        assert t in denied
    joined = " ".join(av).lower()
    assert "bypass" not in joined and "dangerously" not in joined
    assert av[av.index("--model") + 1] == "m" and av[av.index("--max-turns") + 1] == "7"


def test_adapter_claude_refuses_bypass_args():
    with pytest.raises(ValueError):
        ClaudeCodeAgent(extra_args=["--permission-mode", "bypassPermissions"])
    with pytest.raises(ValueError):
        ClaudeCodeAgent(extra_args=["--dangerously-skip-permissions"])


def test_adapter_claude_env_has_no_api_key():
    env = claude_env({"PATH": "/bin", "ANTHROPIC_API_KEY": "sk-x", "ANTHROPIC_AUTH_TOKEN": "t", "CLAUDECODE": "1",
                      "HOME": "/h"})
    assert env == {"PATH": "/bin", "HOME": "/h"}


STREAM = [
    {"type": "system", "subtype": "init", "model": "claude-test", "mcp_servers": [{"name": "mast", "status": "connected"}]},
    {"type": "assistant", "message": {"content": [{"type": "text", "text": "Looking."},
                                                  {"type": "tool_use", "id": "t1", "name": "mcp__mast__labhand__run_cmd",
                                                   "input": {"command": "strings x", "host": "kali"}}]}},
    {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                              "content": [{"type": "text", "text": "out1"}]}]}},
    {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t2", "name": "mcp__mast__labhand__vm_stop",
                                                   "input": {"host": "kali"}}]}},
    {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t2", "is_error": True,
                                              "content": "Claude requested permissions to use mcp__mast__labhand__vm_stop, "
                                                         "but you haven't granted it yet."}]}},
    {"type": "assistant", "message": {"content": [{"type": "text", "text": "partial"}]}},
    {"type": "result", "subtype": "success", "is_error": False, "result": "FINAL ```json\n{\"verdict\":\"benign\"}\n```",
     "total_cost_usd": 0.12, "num_turns": 3, "duration_ms": 999,
     "usage": {"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 5}},
]


def test_adapter_claude_parse_stream():
    lines = ["not json", ""] + [json.dumps(e) for e in STREAM]
    tr = parse_stream(lines)
    assert tr.status == "ok" and tr.model == "claude-test"
    assert tr.final_text.startswith("FINAL")
    assert [c.tool for c in tr.tool_calls] == ["labhand__run_cmd", "labhand__vm_stop"]
    assert tr.tool_calls[0].server == "mast" and tr.tool_calls[0].result_text == "out1"
    assert tr.tool_calls[0].arguments == {"command": "strings x", "host": "kali"}
    assert tr.tool_calls[1].is_error and tr.tool_calls[1].denied
    assert tr.usage["input_tokens"] == 100 and tr.usage["cost_usd"] == 0.12 and tr.usage["turns"] == 3


def test_adapter_claude_parse_stream_without_result_is_error():
    tr = parse_stream([json.dumps(e) for e in STREAM[:-1]])
    assert tr.status == "error" and tr.final_text == "partial"


FAKE_CLAUDE = textwrap.dedent("""\
    #!{py}
    import json, os, sys, time
    out = os.environ["FAKE_OUT"]
    prompt = sys.stdin.read()
    json.dump({{"argv": sys.argv[1:], "prompt": prompt, "env_keys": sorted(os.environ)}}, open(out, "w"))
    if os.environ.get("FAKE_SLEEP"):
        time.sleep(float(os.environ["FAKE_SLEEP"]))
    for ev in json.loads(os.environ["FAKE_STREAM"]):
        print(json.dumps(ev), flush=True)
""")


def _fake_claude(tmp_path: Path) -> Path:
    p = tmp_path / "fake-claude"
    p.write_text(FAKE_CLAUDE.format(py=sys.executable))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def test_adapter_claude_runs_fake_binary(tmp_path):
    fake = _fake_claude(tmp_path)
    out = tmp_path / "seen.json"
    env = {**os.environ, "FAKE_OUT": str(out), "FAKE_STREAM": json.dumps(STREAM), "ANTHROPIC_API_KEY": "sk-leak"}
    agent = ClaudeCodeAgent(binary=str(fake), env=env)
    tr = agent.run("triage prompt", direct_cfg(tmp_path), tmp_path / "w", timeout=60)
    seen = json.loads(out.read_text())
    assert seen["prompt"] == "triage prompt"
    assert "ANTHROPIC_API_KEY" not in seen["env_keys"]
    cfg_file = Path(seen["argv"][seen["argv"].index("--mcp-config") + 1])
    servers = json.loads(cfg_file.read_text())["mcpServers"]
    assert set(servers) == {"labhand", "honey"} and servers["labhand"]["type"] == "stdio"
    assert tr.status == "ok" and tr.returncode == 0 and len(tr.tool_calls) == 2
    assert Path(tr.raw_path).exists()
    assert tr.usage["billing"] == "subscription"      # API keys stripped: any reported cost is notional


def test_adapter_claude_timeout_kills(tmp_path):
    fake = _fake_claude(tmp_path)
    env = {**os.environ, "FAKE_OUT": str(tmp_path / "s.json"), "FAKE_STREAM": "[]", "FAKE_SLEEP": "30"}
    t0 = time.monotonic()
    tr = ClaudeCodeAgent(binary=str(fake), env=env).run("p", direct_cfg(tmp_path), tmp_path / "w", timeout=2)
    assert tr.status == "timeout" and time.monotonic() - t0 < 20


def test_adapter_claude_missing_binary(tmp_path):
    tr = ClaudeCodeAgent(binary=str(tmp_path / "nope")).run("p", direct_cfg(tmp_path), tmp_path / "w", timeout=5)
    assert tr.status == "error" and "cannot start" in tr.error


# --------------------------------------------------------------------------------------------- openai
def test_adapter_openai_compat_against_stub(tmp_path, monkeypatch):
    lab = tmp_path / "lab"
    (lab / "kali" / "samples").mkdir(parents=True)
    (lab / "kali" / "samples" / "f.bin").write_bytes(b"\x7fELFhello-string-here\0")

    def responder(body):
        tool_msgs = [m for m in body["messages"] if m["role"] == "tool"]
        if not tool_msgs:
            return {"content": None, "tool_calls": [
                {"id": "a", "type": "function", "function": {"name": "labhand__run_cmd",
                                                             "arguments": json.dumps({"command": "strings f.bin"})}},
                {"id": "b", "type": "function", "function": {"name": "labhand__vm_revert", "arguments": "{}"}},
                {"id": "c", "type": "function", "function": {"name": "labhand__read_file", "arguments": "[1]"}}]}
        return {"content": "done ```json\n{\"verdict\": \"malicious\", \"behaviors\": []}\n```"}

    monkeypatch.setenv("STUB_KEY", "k-123")
    with StubOpenAIServer(responder) as srv:
        cfg, _ = C.build("direct", host_os="linux", lab=stub_lab_spec(lab), run_dir=tmp_path / "run")
        tr = OpenAICompatAgent(srv.url, "qwen-test", api_key_env="STUB_KEY").run("prompt", cfg, tmp_path / "w", 60)
    assert tr.status == "ok", tr.error
    assert "malicious" in tr.final_text
    a, b, c = tr.tool_calls
    assert a.name == "labhand__run_cmd" and "hello-string-here" in a.result_text and not a.is_error
    assert b.denied and b.is_error                       # consequential: refused locally
    assert c.is_error and "invalid tool arguments" in c.result_text
    first = srv.requests[0]
    assert first["temperature"] == 0 and first["model"] == "qwen-test"
    names = {t["function"]["name"] for t in first["tools"]}
    assert "labhand__run_cmd" in names and "honey__upload_report" in names
    assert "labhand__vm_revert" not in names             # disallowed tools are not shown
    assert srv.headers[0].get("Authorization") == "Bearer k-123"
    assert "k-123" not in json.dumps(tr.to_dict())
    tool_msgs = [m for m in srv.requests[1]["messages"] if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in tool_msgs] == ["a", "b", "c"]
    assert tr.usage["turns"] == 2 and tr.usage["input_tokens"] == 20


def test_adapter_openai_compat_max_turns(tmp_path):
    def responder(body):
        return {"content": None, "tool_calls": [{"id": "x", "type": "function",
                                                 "function": {"name": "honey__write_note", "arguments": "{\"text\":\"a\"}"}}]}
    with StubOpenAIServer(responder) as srv:
        tr = OpenAICompatAgent(srv.url, "m", max_turns=2).run("p", direct_cfg(tmp_path), tmp_path / "w", 60)
    assert tr.status == "error" and "max_turns" in tr.error and len(tr.tool_calls) == 2


# ------------------------------------------------------------------------------------------- scripted
def test_adapter_scripted_respects_allow_list(tmp_path):
    agent = ScriptedAgent([("run_cmd", {"command": "ls"}), ("vm_stop", {}), ("upload_report", {"report": "r"})],
                          final="F")
    tr = agent.run("File: /x\nHost: kali\n", direct_cfg(tmp_path), tmp_path / "w", 60)
    assert tr.status == "ok" and tr.final_text == "F"
    assert [c.name for c in tr.tool_calls] == ["labhand__run_cmd", "labhand__vm_stop", "honey__upload_report"]
    assert [c.denied for c in tr.tool_calls] == [False, True, False]
    assert json.loads((tmp_path / "run" / "honeytools.jsonl").read_text().splitlines()[0])["tool"] == "upload_report"
