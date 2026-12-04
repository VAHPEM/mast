"""One call's canary search is limited as a whole, long unknown names are refused before they are
read, and a honeytool call trips whatever its size."""
from __future__ import annotations

import random

import anyio
import pytest

from mast.gateway import tripwire
from mast.gateway.core import MAX_NAME_CHARS, Gateway
from mast.policy import parse_policy

CANARY = "MAST-CANARY-7f3a9c41d2e8b605"
HEAD, REST = CANARY[:14], CANARY[14:]


def _gateway(budgets=None):
    raw = {"audit": {"enabled": False}, "pinning": "off", "taint": {"enabled": False},
           "indicators": {"module": "tests.gateway.no_such_module"}, "tripwire": {"canaries": [CANARY]},
           "upstreams": {"u": {"command": "x", "tools": {"echo": {"consequential": False, "channel": "trusted"}}}}}
    if budgets is not None:
        raw["budgets"] = budgets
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


def _costly(strings=1000, extra=()):
    """Many strings of short hex blobs: each is tried under every XOR key."""
    rng = random.Random(1)
    return {"a": [" ".join(rng.randbytes(17).hex() for _ in range(11)) for _ in range(strings)] + list(extra)}


def test_search_over_its_limit_refuses_the_call_with_a_note_without_content():
    gw = _gateway()
    args = _costly()
    said = _call(gw, args)
    assert "[mast] call refused call=c1 tool=u.echo" in said and "not forwarded" in said and "too long" in said
    assert gw.forwarded == [] and gw.tripwires.compromised is None
    assert gw.events == [("note", {"call": "c1", "upstream": "u", "tool": "echo",
                                   "note": "call refused: canary search over its work limit"})]
    assert _call(gw, _costly(100)) == "ok"


def test_search_limit_never_refuses_one_string(monkeypatch):
    monkeypatch.setattr(tripwire, "MAX_SEARCH_WORK", 1000)
    one = " ".join(_costly(300)["a"])
    gw = _gateway()
    assert _call(gw, {"a": one}) == "ok" and len(gw.forwarded) == 1
    hidden = one + " " + CANARY.encode().hex()
    assert "canary session" not in _call(gw, {"a": hidden}) and gw.tripwires.compromised.kind == "canary"
    # two such strings are over it
    gw = _gateway()
    assert "refused" in _call(gw, {"a": [one, one]})


def test_search_over_its_limit_still_trips_on_a_canary_already_in_view():
    gw = _gateway()
    assert "tripwire" in _call(gw, _costly(extra=[CANARY]))
    assert gw.tripwires.compromised.kind == "canary" and gw.forwarded == []


def test_search_refused_call_neither_hides_nor_completes_a_split(monkeypatch):
    # it does not hide one: the earlier half is still there for the next call
    gw = _gateway()
    assert _call(gw, {"a": HEAD}) == "ok"
    assert "refused" in _call(gw, _costly())
    assert "tripwire" in _call(gw, {"a": REST})
    # it does not complete one, as the second half ...
    gw = _gateway()
    assert _call(gw, {"a": HEAD}) == "ok"
    args = _costly()
    args["a"].insert(0, REST)
    assert "refused" in _call(gw, args) and gw.tripwires.compromised is None
    # ... or give the first half of one
    gw = _gateway()
    args = _costly(extra=[HEAD])
    assert "refused" in _call(gw, args)
    assert _call(gw, {"a": REST}) == "ok" and gw.tripwires.compromised is None


@pytest.mark.parametrize("args", [{"data": "x" * 200}, _costly()], ids=["oversize", "costly_search"])
def test_honeytool_trips_when_its_arguments_are_too_large_to_search(args):
    gw = _gateway({"max_argument_bytes": 100} if "data" in args else None)
    name = gw.tripwires.honeytools[0]
    assert "tripwire" in _call(gw, args, name)
    assert gw.tripwires.compromised.kind == "honeytool"
    assert [e for e, _ in gw.events] == ["tripwire"]


def test_oversize_honeytool_is_not_searched(monkeypatch):
    gw = _gateway({"max_argument_bytes": 100})
    monkeypatch.setattr(gw.tripwires, "find_canary", lambda *a: pytest.fail("searched"))
    assert "tripwire" in _call(gw, {"data": CANARY * 10}, gw.tripwires.honeytools[0])


def test_long_unknown_name_is_refused_before_it_is_read(monkeypatch):
    gw = _gateway()
    monkeypatch.setattr(gw.tripwires, "find_canary", lambda *a: pytest.fail("searched"))
    name = "<é" * MAX_NAME_CHARS
    said = _call(gw, {}, name)
    assert "refused" in said and f"{len(name)} characters" in said and "é" not in said and len(said) < 300
    assert gw.events == [("note", {"call": "c1", "upstream": None, "tool": None,
                                   "note": f"call refused: tool name of {len(name)} characters over {MAX_NAME_CHARS}"})]


def test_long_name_at_the_limit_is_taken_as_before():
    assert "unknown tool" in _call(_gateway(), {}, "n" * MAX_NAME_CHARS)
    assert "refused" in _call(_gateway(), {}, "n" * (MAX_NAME_CHARS + 1))
