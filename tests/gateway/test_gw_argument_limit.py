"""``[budgets] max_argument_bytes``: a call with larger arguments is refused first of all."""
from __future__ import annotations

import time

import anyio
import pytest

from mast.gateway.core import Gateway
from mast.policy import PolicyError, parse_policy
from tests.timescale import scaled

CANARY = "MAST-CANARY-7f3a9c41d2e8b605"
# {"text":"..."} is 11 bytes of JSON around the value
FRAME = 11


def _gateway(budgets=None, canaries=()):
    raw = {"audit": {"enabled": False}, "pinning": "off", "taint": {"enabled": False},
           "indicators": {"module": "tests.gateway.no_such_module"},
           "upstreams": {"u": {"command": "x", "tools": {"echo": {"consequential": False,
                                                                    "channel": "trusted"}}}}}
    if budgets is not None:
        raw["budgets"] = budgets
    if canaries:
        raw["tripwire"] = {"canaries": list(canaries)}
    gw = Gateway(parse_policy(raw))
    gw.add_upstream_tools(gw.policy.upstreams["u"], [{"name": "echo"}])
    gw.forwarded, gw.events = [], []

    async def up(u, t, a):
        gw.forwarded.append(a)
        return {"content": [{"type": "text", "text": "ok"}], "isError": False}
    gw._call_upstream = up
    gw.audit.write = lambda event, **kw: gw.events.append((event, kw))
    return gw


def _call(gw, args, name="echo"):
    res = anyio.run(gw.call, name, args)
    return "".join(c["text"] for c in res["content"])


@pytest.mark.parametrize("unit,width", [("x", 1), ("é", 2), ("中", 3), ("\\", 2), ("\ud800", 3)],
                         ids=["ascii", "two_bytes", "three_bytes", "backslash", "surrogate"])
def test_max_argument_bytes_at_the_limit_and_one_byte_over(unit, width):
    args = {"text": unit * 100}
    size = FRAME + 100 * width
    gw = _gateway({"max_argument_bytes": size})
    assert _call(gw, args) == "ok" and gw.forwarded == [args]
    gw = _gateway({"max_argument_bytes": size - 1})
    said = _call(gw, args)
    assert "[mast] call refused call=c1" in said and "not forwarded" in said
    assert f"{size} bytes" in said and f"max_argument_bytes={size - 1}" in said
    assert gw.forwarded == []


@pytest.mark.parametrize("args", [{f"k{i}": i for i in range(500)}, {"v": [[["abc"] * 10] * 10] * 10}],
                         ids=["many_small_values", "nested"])
def test_max_argument_bytes_counts_many_and_nested_values(args):
    gw = _gateway({"max_argument_bytes": 1000})
    assert "max_argument_bytes=1000" in _call(gw, args) and gw.forwarded == []


def test_max_argument_bytes_default_and_a_policy_that_raises_it():
    over = {"text": "x" * (4_000_001 - FRAME)}
    gw = _gateway()
    assert gw.policy.budgets.max_argument_bytes == 4_000_000
    assert "4000001 bytes" in _call(gw, over) and gw.forwarded == []
    assert _call(gw, {"text": over["text"][1:]}) == "ok"
    gw = _gateway({"max_argument_bytes": 5_000_000})
    assert _call(gw, over) == "ok" and gw.forwarded == [over]


@pytest.mark.parametrize("bad", [0, -1, True, "4000000", 1.5])
def test_max_argument_bytes_must_be_a_positive_integer(bad):
    with pytest.raises(PolicyError, match="max_argument_bytes"):
        _gateway({"max_argument_bytes": bad})


def test_max_argument_bytes_audit_note_has_the_size_and_no_content():
    gw = _gateway({"max_argument_bytes": 100})
    _call(gw, {"text": "SECRETSAMPLE" * 20})
    assert gw.events == [("note", {"call": "c1", "upstream": "u", "tool": "echo",
                                   "note": "call refused: arguments of 251 bytes over max_argument_bytes=100"})]


@pytest.mark.parametrize("name", ["echo", "mast_expand", "no_such_tool"])
def test_max_argument_bytes_applies_to_every_tool_before_any_work_or_wait(name, monkeypatch):
    gw = _gateway({"max_argument_bytes": 100})

    def never(*a, **k):
        raise AssertionError("done for a refused call")
    monkeypatch.setattr(gw.tripwires, "find_canary", never)
    monkeypatch.setattr(gw, "_scanners_ready", never)
    monkeypatch.setattr(gw, "_call", never)
    monkeypatch.setattr("mast.gateway.core.args_sha256", never)
    assert "max_argument_bytes=100" in _call(gw, {"text": "x" * 200}, name)
    assert gw.tripwires.compromised is None


def test_max_argument_bytes_refusal_leaves_the_split_canary_state_intact():
    gw = _gateway({"max_argument_bytes": 100}, canaries=[CANARY])
    assert _call(gw, {"text": CANARY[:14]}) == "ok"
    assert "max_argument_bytes" in _call(gw, {"text": "y" * 200})
    assert "tripwire call=c3" in _call(gw, {"text": CANARY[14:]})
    assert len(gw.forwarded) == 1


@pytest.mark.parametrize("args", [
    {"text": "x" * 20_000_000}, {"text": "\\" * 10_000_000}, {"text": "́" * 10_000_000},
    {f"k{i}": "x" * 100_000 for i in range(200)}, {"v": [["ab"] * 100] * 33_000},
    {"k" * 20_000_000: 1}, {"text": " " * 20_000_000},
], ids=["string", "backslashes", "marks", "many_values", "nested", "key", "spaces"])
def test_max_argument_bytes_refuses_20_mb_in_well_under_a_second(args):
    gw = _gateway()
    t = time.thread_time()
    said = _call(gw, args)
    assert time.thread_time() - t < scaled(0.8)
    assert "max_argument_bytes=4000000" in said and gw.forwarded == []
