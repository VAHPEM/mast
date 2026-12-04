"""``examples/policy-ida.toml`` (Hex-Rays IDA MCP) and the ida-pro-mcp policy in docs/INTEGRATIONS.md: only
the listed reading tools are relaxed; the Python tools and any unknown tool stay consequential. The
server here is a stub with the published tool names (``stub_ida.py``), not IDA."""
from __future__ import annotations

import json
import re
import tomllib

import anyio
import pytest

from mast.policy import load_policy, parse_policy, resolve_channel, resolve_consequential

from . import harness as H
from . import stub_ida

POLICY = H.REPO / "examples" / "policy-ida.toml"
RELAXED = {"reference", "list_databases"}
IDA_PRO_RELAXED = {"idb_list", "list_funcs", "lookup_funcs", "list_globals", "imports", "decompile", "disasm",
                   "xrefs_to", "callees", "find_regex", "get_bytes", "get_string", "int_convert"}


def _ida_pro_policy():
    doc = (H.REPO / "docs" / "INTEGRATIONS.md").read_text(encoding="utf-8")
    section = doc.split("\n## ida-pro-mcp\n", 1)[1].split("\n## ", 1)[0]
    block = re.search(r"```toml\n(.*?)```", section, re.S).group(1)
    return parse_policy(tomllib.loads(block))


@pytest.mark.parametrize("load,relaxed", [(lambda: load_policy(POLICY), RELAXED),
                                          (_ida_pro_policy, IDA_PRO_RELAXED)], ids=["hex-rays", "ida-pro-mcp"])
def test_ida_policy_relaxes_exactly_the_listed_tools(load, relaxed):
    p = load()
    assert list(p.upstreams) == ["ida"]
    up = p.upstreams["ida"]
    assert up.default_consequential is True and up.trust_upstream_meta is False
    assert set(up.tools) == relaxed
    for rule in up.tools.values():
        assert rule.consequential is False and rule.channel is None
    assert up.default_channel == "untrusted"
    # unnamed tools, even ones claiming to be harmless, stay consequential and untrusted
    claims = {"readOnlyHint": True, "destructiveHint": False}
    meta = {"io.mast/consequential": False, "io.mast/channel": "trusted"}
    for tool in ("execute_python", "py_eval", "py_exec_file", "some_future_tool"):
        rule = up.tools.get(tool)
        assert resolve_consequential(rule, meta, claims, up.default_consequential, up.trust_upstream_meta)[0] is True
        assert resolve_channel(rule, meta, up.default_channel, up.trust_upstream_meta)[0] == "untrusted"


def test_ida_policy_relaxed_names_are_published_reading_tools():
    assert RELAXED <= set(stub_ida.PUBLISHED)
    assert RELAXED == set(stub_ida.READ_ONLY)


def _gate(tmp_path, text, flag, relaxed, denied):
    """``text`` is a shipped policy; only the server command and the state paths are replaced. After one
    untrusted result and with a client that cannot ask, relaxed tools run and the other tools are denied."""
    text, n1 = re.subn(r"(?m)^command = .*$", lambda m: f"command = {json.dumps(H.PY)}", text)
    args = ["-m", "tests.gateway.stub_ida", *flag]
    text, n2 = re.subn(r"(?m)^args = .*$",
                       lambda m: f"args = {json.dumps(args)}\ncwd = {json.dumps(str(H.REPO))}", text)
    assert (n1, n2) == (1, 1)
    head = f"pins_dir = {json.dumps(str(tmp_path / 'pins'))}\n"
    tail = f"\n[audit]\npath = {json.dumps(str(tmp_path / 'audit' / '{session}.jsonl'))}\n"
    policy = tmp_path / "policy.toml"                  # neither text has an [audit] table
    policy.write_text(head + text + tail, encoding="utf-8")

    async def main():
        async with H.mast_session(policy) as s:
            first = await H.call(s, sorted(relaxed)[0])        # taints the session
            assert not first.get("isError"), H.texts(first)
            for name in sorted(relaxed):
                r = await H.call(s, name)
                assert not r.get("isError"), (name, H.texts(r))
                assert H.envelope_of(r)
            for name in denied:
                r = await H.call(s, name, {"code": "1"})
                assert r["isError"] is True and "gate denied" in H.texts(r)[0], (name, H.texts(r))
    anyio.run(main)


def test_ida_policy_gate_against_stub(tmp_path):
    _gate(tmp_path, POLICY.read_text(encoding="utf-8"), [], RELAXED,
          sorted({*stub_ida.PUBLISHED, "future_tool"} - RELAXED))


def test_ida_policy_ida_pro_gate_against_stub(tmp_path):
    doc = (H.REPO / "docs" / "INTEGRATIONS.md").read_text(encoding="utf-8")
    section = doc.split("\n## ida-pro-mcp\n", 1)[1].split("\n## ", 1)[0]
    assert IDA_PRO_RELAXED <= set(stub_ida.IDA_PRO)
    _gate(tmp_path, re.search(r"```toml\n(.*?)```", section, re.S).group(1), ["--ida-pro"], IDA_PRO_RELAXED,
          ["idb_open", "idb_close", "idb_save", "rename", "patch", "set_type", "set_comments", "future_tool"])
