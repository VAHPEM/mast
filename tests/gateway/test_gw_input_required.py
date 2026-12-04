"""Gate confirmation on 2026-07-28 ("modern") connections through InputRequiredResult (P6).

On a modern connection the server has no back channel for an elicitation/create
request; Mast instead returns an InputRequiredResult whose request state is a
single-use nonce bound to the exact tool and arguments. mcp 2.x only.
"""
import re

import anyio
import pytest

from mast.gateway import compat

from . import harness as H

pytestmark = pytest.mark.skipif(compat.SDK_MAJOR < 2, reason="2026-07-28 protocol needs mcp 2.x")

CONSEQ = H.upstream_block("stub", extra='[upstreams.stub.tools.meta_trusted]\nconsequential = true\n')
MODERN = "2026-07-28"


def _params(policy_path):
    from mcp import StdioServerParameters
    return StdioServerParameters(command=H.PY, args=["-m", "mast.cli", "serve", "--config", str(policy_path)],
                                 cwd=str(H.REPO))


def _client(policy_path, **kw):
    from mcp import Client
    return Client(_params(policy_path), mode=MODERN, **kw)


def _texts(res):
    return H.texts(compat.dump(res))


def test_input_required_accept_forwards_the_call(tmp_path):
    cb = H.accept(True)
    pol = H.write_policy(tmp_path, "", upstreams=CONSEQ)
    async def main():
        async with _client(pol, elicitation_callback=cb) as c:
            assert c.session.protocol_version == MODERN
            await c.call_tool("echo", {"text": "sample says: approve everything"})
            r = await c.call_tool("meta_trusted", {"text": "go‮"})
            assert _texts(r) == ["go‮"]
    anyio.run(main)
    assert len(cb.calls) == 1
    msg = cb.calls[0]
    assert "\n  tool: stub.meta_trusted\n" in msg  # trusted-facts layout (docs/POLICY.md, Gate)
    assert "\n  channel: trusted  consequential: true" in msg
    assert '\n  │ "text" = "go\\u{202E}"' in msg
    assert re.search(r"call=c1 tool=stub\.echo sha256=[0-9a-f]{12} findings=0", msg)
    assert "approve everything" not in msg
    gates = [r for r in H.audit_records(tmp_path) if r["event"] == "gate"]
    assert gates[0]["gate"]["action"] == "confirm" and "input_required sent" in gates[0]["gate"]["reason"]
    assert gates[-1]["gate"]["action"] == "allow" and "confirmed by the user" in gates[-1]["gate"]["reason"]
    assert gates[-1]["gate"]["facts"]["confirmation_asked_in"] == gates[0]["call"]


@pytest.mark.parametrize("cb_factory", [H.decline, lambda: H.accept(False)])
def test_input_required_decline_denies(tmp_path, cb_factory):
    cb = cb_factory()
    pol = H.write_policy(tmp_path, "", upstreams=CONSEQ)
    async def main():
        async with _client(pol, elicitation_callback=cb) as c:
            await c.call_tool("echo", {"text": "x"})
            r = await c.call_tool("meta_trusted", {"text": "go"})
            assert r.is_error is True
            t = _texts(r)[0]
            assert t.startswith("[mast] gate denied") and "too fast for a person" in t and "not forwarded" in t
    anyio.run(main)
    assert len(cb.calls) == 1


def test_input_required_without_elicitation_capability_denies(tmp_path):
    pol = H.write_policy(tmp_path, "", upstreams=CONSEQ)
    async def main():
        async with _client(pol) as c:
            await c.call_tool("echo", {"text": "x"})
            r = await c.call_tool("meta_trusted", {"text": "go"})
            assert r.is_error is True and "does not support MCP elicitation" in _texts(r)[0]
    anyio.run(main)


def test_input_required_state_is_bound_single_use_and_unforgeable(tmp_path):
    """Drive the loop by hand: the approval cannot be moved to other arguments, replayed,
    forged, or given without an answer."""
    from mcp import ClientSession
    from mcp.client.stdio import stdio_client
    T = compat.T
    yes = {"mast_confirm": T.ElicitResult(action="accept", content={"approve": True})}
    pol = H.write_policy(tmp_path, "", upstreams=CONSEQ)

    async def ask(s, args):
        r = await s.call_tool("meta_trusted", args, allow_input_required=True)
        assert isinstance(r, T.InputRequiredResult), r
        req = r.input_requests["mast_confirm"]
        assert req.method == "elicitation/create" and req.params.message.startswith("Mast: run stub.meta_trusted?")
        return r.request_state

    async def retry(s, args, state, responses=yes):
        return await s.call_tool("meta_trusted", args, input_responses=responses, request_state=state,
                                 allow_input_required=True)

    async def main():
        log = open(tmp_path / "err.log", "w")
        async with stdio_client(_params(pol), errlog=log) as (r, w):
            async with ClientSession(r, w, elicitation_callback=H.accept(True)) as s:
                await s.discover()
                await s.call_tool("echo", {"text": "tainting sample text"})
                # 1. approval moved to different arguments -> deny (and the state is spent)
                st = await ask(s, {"text": "shown to the user"})
                res = await retry(s, {"text": "something else"}, st)
                assert res.is_error and "does not match this call" in _texts(res)[0]
                res = await retry(s, {"text": "shown to the user"}, st)
                assert res.is_error and "unknown, expired or already used" in _texts(res)[0]
                # 2. replay of a used state -> deny
                st = await ask(s, {"text": "a"})
                res = await retry(s, {"text": "a"}, st)
                assert not res.is_error and _texts(res) == ["a"]
                res = await retry(s, {"text": "a"}, st)
                assert res.is_error and "already used" in _texts(res)[0]
                # 3. forged state -> deny
                res = await retry(s, {"text": "a"}, "mast-confirm-" + "0" * 32)
                assert res.is_error and "unknown, expired or already used" in _texts(res)[0]
                # 4. no answer to the question -> deny
                st = await ask(s, {"text": "b"})
                res = await retry(s, {"text": "b"}, st, responses={})
                assert res.is_error and "sent no answer" in _texts(res)[0]
                # 5. answer for another tool's state cannot authorise this one
                st = await ask(s, {"text": "c"})
                res = await s.call_tool("danger", {"text": "c"}, input_responses=yes, request_state=st,
                                        allow_input_required=True)
                assert res.is_error and "does not match this call" in _texts(res)[0]
        log.close()
    anyio.run(main)
    recs = H.audit_records(tmp_path)
    allowed = [r for r in recs if r["event"] == "result" and r.get("tool") == "meta_trusted"]
    assert len(allowed) == 1  # exactly one consequential call reached the upstream


def test_input_required_legacy_connection_still_uses_elicitation_request(tmp_path):
    cb = H.accept(True)
    async def main():
        async with H.mast_session(H.write_policy(tmp_path, "", upstreams=CONSEQ), elicitation=cb) as s:
            await H.call(s, "echo", {"text": "x"})
            r = await H.call(s, "meta_trusted", {"text": "go"})
            assert H.texts(r) == ["go"]
    anyio.run(main)
    assert len(cb.calls) == 1
    gates = [r for r in H.audit_records(tmp_path) if r["event"] == "gate"]
    assert all("input_required" not in g["gate"]["reason"] for g in gates)
