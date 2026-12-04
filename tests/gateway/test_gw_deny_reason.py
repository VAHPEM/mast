"""A confirmation that did not end in a yes says what happened, the same on both elicitation paths.

Some clients are reported to answer "decline" without showing the question (docs/INTEGRATIONS.md,
"Which clients show the question"); Mast must not say that the user refused then.
"""
from __future__ import annotations

from types import SimpleNamespace

import anyio
import pytest

from mast.gateway import core as C
from mast.gateway.core import Gateway
from mast.gateway.gate import Decision
from mast.policy import parse_policy

from . import harness as H

PATHS = ["request", "input_required"]
YES = ("accept", {"approve": True})


class _Client:
    """A client that answers after ``wait`` seconds on Mast's clock (nothing really sleeps)."""

    def __init__(self, path, clock, answer, wait):
        self.path, self.clock, self.answer, self.wait = path, clock, answer, wait
        self.request_state, self.input_responses, self.during = None, {}, None

    def elicitation_mode(self):
        return self.path

    async def elicit(self, message, schema):
        self.clock.now += self.wait
        if self.during:
            await self.during()
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _ask(tmp_path, monkeypatch, path, answer, wait, *, consequential=True, during=None,
         decision=Decision("confirm", "because")):
    """One gated call -> (text of the result, forwarded, the final gate event of the audit log)."""
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(C, "time", SimpleNamespace(monotonic=lambda: clock.now))
    pol = parse_policy({"audit": {"path": str(tmp_path / "audit" / "{session}.jsonl")}, "pinning": "off", "taint": {"enabled": False},
                        "indicators": {"module": "tests.gateway.no_such_indicators_module"},
                        "upstreams": {"u": {"command": "x", "tools": {"t": {"consequential": consequential}}}}})
    gw = Gateway(pol)
    gw.add_upstream_tools(pol.upstreams["u"], [{"name": "t"}])
    gw.gate = SimpleNamespace(check=lambda ctx: decision)
    sent = []

    async def up(u, t, a):
        sent.append(t)
        return {"content": [{"type": "text", "text": "done"}], "isError": False}
    gw._call_upstream = up
    client = _Client(path, clock, answer, wait)
    client.during = (lambda: during(gw)) if during else None

    async def main():
        r = await gw.call("t", {"a": 1}, client)
        if path == "input_required":
            assert r["resultType"] == "input_required"
            clock.now += wait
            if client.during:
                await client.during()
            client.request_state = r["requestState"]
            if answer is not None:
                client.input_responses = {C.CONFIRM_KEY: {"action": answer[0], "content": answer[1]}}
            r = await gw.call("t", {"a": 1}, client)
        return r
    text = anyio.run(main)["content"][0]["text"]
    gates = [r for r in H.audit_records(tmp_path) if r["event"] == "gate"]
    assert all(g["v"] == 1 for g in gates)
    return text, sent, gates[-1]["gate"] if gates else None


NO_FORM = "the user did not approve (form sent without approve = true; because)"
SLOW = [
    (("decline", None), "declined", "the user did not approve (decline; because)"),
    (("cancel", None), "cancelled", "the question was closed without an answer (cancel; because)"),
    (("accept", {"approve": False}), "not_approved", NO_FORM),
    (("accept", None), "not_approved", NO_FORM),
    (("accept", {"approve": "true"}), "not_approved", NO_FORM),
]


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("answer, kind, words", SLOW)
def test_deny_reason_a_person_answered(tmp_path, monkeypatch, path, answer, kind, words):
    text, sent, gate = _ask(tmp_path, monkeypatch, path, answer, 2.0)
    assert sent == [] and text.startswith("[mast] gate denied") and words in text and "too fast" not in text
    assert gate["action"] == "deny"
    assert gate["facts"]["confirmation_outcome"] == kind and gate["facts"]["confirmation_waited_ms"] == 2000


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("answer", [a for a, _, _ in SLOW])
def test_deny_reason_too_fast_does_not_blame_the_user(tmp_path, monkeypatch, path, answer):
    text, sent, gate = _ask(tmp_path, monkeypatch, path, answer, 0.5)
    assert sent == [] and "gate denied" in text and "the user did not approve" not in text
    assert "after 500 ms, too fast for a person: the client may not have shown the question" in text
    assert 'docs/INTEGRATIONS.md "Which clients show the question"' in text
    assert gate["action"] == "deny" and gate["facts"]["confirmation_outcome"] == "too_fast"
    assert gate["facts"]["confirmation_action"] == answer[0] and gate["facts"]["confirmation_waited_ms"] == 500


def test_deny_reason_docs_section_exists():
    assert "## Which clients show the question\n" in (H.REPO / "docs/INTEGRATIONS.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("wait, kind", [(0.6, "too_fast"), (0.875, "declined")])
def test_deny_reason_threshold(tmp_path, monkeypatch, path, wait, kind):
    assert C.TOO_FAST_MS == 750
    assert _ask(tmp_path, monkeypatch, path, ("decline", None), wait)[2]["facts"]["confirmation_outcome"] == kind


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("wait", [0.0, 0.5, 2.0, 500.0])
@pytest.mark.parametrize("answer", [("decline", None), ("cancel", None), ("accept", {"approve": False}), YES])
def test_deny_reason_time_never_decides(tmp_path, monkeypatch, path, wait, answer):
    _, sent, gate = _ask(tmp_path, monkeypatch, path, answer, wait)
    assert sent == (["t"] if answer is YES else [])
    assert gate["action"] == ("allow" if answer is YES else "deny")


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("wait", [0.1, 2.0])
def test_deny_reason_unknown_answer(tmp_path, monkeypatch, path, wait):
    text, sent, gate = _ask(tmp_path, monkeypatch, path, ("yes\nplease", {"approve": True}), wait)
    assert sent == [] and "the client sent an unknown answer to Mast's question (yes" in text and "\n" not in text
    assert gate["facts"]["confirmation_outcome"] == "invalid"


def test_deny_reason_error_is_not_a_refusal(tmp_path, monkeypatch):
    text, sent, gate = _ask(tmp_path, monkeypatch, "request", RuntimeError("client text"), 0.3)
    assert sent == [] and "elicitation failed: RuntimeError after " in text
    assert "the client returned an error, not an answer" in text
    assert "client text" not in text and "the user did not approve" not in text
    assert gate["facts"]["confirmation_outcome"] == "error" and 299 <= gate["facts"]["confirmation_waited_ms"] <= 300


def test_deny_reason_no_answer_in_the_retry(tmp_path, monkeypatch):
    text, sent, gate = _ask(tmp_path, monkeypatch, "input_required", None, 2.0)
    assert sent == [] and "the client sent no answer to Mast's question" in text
    assert gate["facts"]["confirmation_outcome"] == "no_answer" and gate["facts"]["confirmation_waited_ms"] == 2000


@pytest.mark.parametrize("path, answer, wait, words", [
    ("request", TimeoutError(), 600.0, "nobody answered in time"),
    ("input_required", YES, 601.0, "confirmation expired"),
])
def test_deny_reason_timeout(tmp_path, monkeypatch, path, answer, wait, words):
    text, sent, gate = _ask(tmp_path, monkeypatch, path, answer, wait)
    assert sent == [] and words in text and gate["facts"]["confirmation_outcome"] == "timeout"


def test_deny_reason_client_without_elicitation(tmp_path, monkeypatch):
    text, sent, gate = _ask(tmp_path, monkeypatch, None, YES, 0)
    assert sent == [] and "does not support MCP elicitation" in text
    assert gate["facts"]["confirmation_outcome"] == "unsupported"
    assert gate["facts"]["confirmation_waited_ms"] is None


@pytest.mark.parametrize("path", PATHS)
def test_deny_reason_audit_has_the_outcome_of_an_approved_harmless_call_too(tmp_path, monkeypatch, path):
    _, sent, gate = _ask(tmp_path, monkeypatch, path, YES, 3.0, consequential=False)
    assert sent == ["t"] and gate["action"] == "allow"
    assert gate["facts"]["confirmation_outcome"] == "approved" and gate["facts"]["confirmation_waited_ms"] == 3000


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("answer, kind, words", [
    (YES, "approved", "session compromised"), (("decline", None), "declined", "the user did not approve")])
def test_deny_reason_a_trip_while_asking_keeps_the_outcome_in_the_audit(tmp_path, monkeypatch, path, answer, kind,
                                                                        words):
    seen = []

    async def trip(gw):
        seen.append(gw)
        await gw.call("mast__export_session_secrets", {})
    _, sent, gate = _ask(tmp_path, monkeypatch, path, answer, 3.0, during=trip)
    assert sent == [] and gate["action"] == "deny" and words in gate["reason"]
    assert gate["facts"]["confirmation_outcome"] == kind and gate["facts"]["confirmation_waited_ms"] == 3000
    assert ("tripwire" in gate["facts"]) == (answer is YES)
    assert seen[0]._pending_confirms == {}


@pytest.mark.parametrize("consequential", [True, False])
@pytest.mark.parametrize("action, forwarded", [("allow", True), ("deny", False), ("confirm", True)])
def test_plugin_facts_none_is_no_facts(tmp_path, monkeypatch, action, forwarded, consequential):
    _, sent, gate = _ask(tmp_path, monkeypatch, "request", YES, 3.0, consequential=consequential,
                         decision=Decision(action, "because", None))
    assert sent == (["t"] if forwarded else [])
    if gate is not None:
        assert gate["action"] == ("allow" if forwarded else "deny") and isinstance(gate["facts"], dict)
