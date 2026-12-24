"""`mast serve` on a slow host: the protocol handshake does not wait for the gateway's own start.

The scan workers' warm-up (the rule compile, seconds) and the upstreams' start (up to the 60 s connect
timeout) used to run before Mast read stdin, so a slow or emulated host or a slow upstream made the
client's handshake time out (mcp 2.x gives `server/discover` a fixed 10 s). Now the handshake is answered
at once and tools/list and tools/call wait until the gateway is ready.
"""
from __future__ import annotations

import contextlib

import anyio
import pytest

from mast.gateway import compat
from tests.timescale import scaled

from . import harness as H


def _policy(tmp_path, wait_file):
    up = H.upstream_block("stub").replace(
        '"--flavor", "a"]', f'"--flavor", "a", "--wait-file", "{wait_file.as_posix()}"]')
    assert "--wait-file" in up
    return H.write_policy(tmp_path, "", upstreams=up)


def test_port_slow_handshake_answered_while_the_upstream_is_still_starting(tmp_path):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    release = tmp_path / "upstream-may-start"
    pol = _policy(tmp_path, release)
    params = StdioServerParameters(command=H.PY, args=["-m", "mast.cli", "serve", "--config", str(pol)],
                                   cwd=str(H.REPO))
    early: dict = {}

    async def main():
        with open(tmp_path / "err.log", "w") as log:
            async with stdio_client(params, errlog=log) as (r, w):
                async with ClientSession(r, w) as s:
                    # The upstream blocks until `release` exists, so this can only succeed if Mast answers
                    # the handshake before its upstreams are up (the SDK's own 10 s limit on mcp 2.x).
                    with anyio.fail_after(scaled(30)):
                        if compat.SDK_MAJOR >= 2:
                            await s.discover()
                        else:
                            await s.initialize()
                    assert not release.exists()

                    async def call_early():
                        early["res"] = await H.call(s, "echo", {"text": "sent before the gateway was ready"})
                    async with anyio.create_task_group() as tg:
                        tg.start_soon(call_early)
                        await anyio.sleep(0.3)
                        assert "res" not in early          # the call waits for the gateway, not an error
                        release.write_text("go", encoding="utf-8")
                    names = await H.tool_names(s)
                    later = await H.call(s, "echo", {"text": "after"})
        return names, later

    try:
        names, later = anyio.run(main)
    finally:
        release.write_text("go", encoding="utf-8")   # a failed run must not leave the stub upstream waiting
    assert "echo" in names and "meta_trusted" in names
    assert H.envelope_of(early["res"]).inner == ["sent before the gateway was ready"]
    assert H.envelope_of(later).inner == ["after"]
    calls = [x for x in H.audit_records(tmp_path) if x["event"] == "call"]
    assert [c["tool"] for c in calls] == ["echo", "echo"]


# A failure during the gateway's start (after the handshake was answered) must not hang the client:
# the waiting tools/list and tools/call get an error, the process ends with exit 1 and says why.
_FAULTS = {
    # the scan workers' warm-up (raises once the client's requests are queued)
    "warmup": ("from mast.gateway import indicators_hook as M\n"
               "async def boom(self):\n"
               "    import anyio\n"
               "    while not os.path.exists(RELEASE): await anyio.sleep(0.05)\n"
               "    raise RuntimeError('injected warm-up failure')\n"
               "M.IndicatorsHook.start = boom\n"),
    # registering the upstream's tools (e.g. the audit write hitting a full disk)
    "register": ("from mast.gateway import core as M\n"
                 "def boom(self, up, tools):\n"
                 "    raise OSError(errno.ENOSPC, 'No space left on device (injected)')\n"
                 "M.Gateway.add_upstream_tools = boom\n"),
}
_LAUNCH = ("import errno, os, sys\nRELEASE = sys.argv[2]\n{fault}"
           "from mast.cli import main\nsys.argv = ['mast', 'serve', '--config', sys.argv[1]]\nsys.exit(main())\n")


@pytest.mark.parametrize("where", sorted(_FAULTS))
def test_port_start_fail_pending_calls_get_an_error_and_mast_exits_1(tmp_path, where):
    import json
    import queue
    import subprocess
    import threading
    import time
    release = tmp_path / "upstream-may-start"
    pol = _policy(tmp_path, release)
    err = open(tmp_path / "err.log", "w+")
    p = subprocess.Popen([H.PY, "-c", _LAUNCH.format(fault=_FAULTS[where]), str(pol), str(release)],
                         cwd=H.REPO, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
    answers: queue.Queue = queue.Queue()
    threading.Thread(target=lambda: [answers.put(json.loads(x)) for x in p.stdout], daemon=True).start()

    def send(obj):
        p.stdin.write((json.dumps({"jsonrpc": "2.0", **obj}) + "\n").encode())
        p.stdin.flush()

    def answer(want_id):
        end = time.monotonic() + scaled(30)
        while time.monotonic() < end:
            with contextlib.suppress(queue.Empty):
                msg = answers.get(timeout=0.1)
                if msg.get("id") == want_id:
                    return msg
        raise AssertionError(f"no answer to request {want_id}")

    try:
        send({"id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "t", "version": "0"}}})
        assert "result" in answer(1)
        send({"method": "notifications/initialized"})
        send({"id": 2, "method": "tools/list", "params": {}})
        send({"id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "x"}}})
        time.sleep(0.3)
        assert answers.empty()                  # both wait for the gateway
        release.write_text("go", encoding="utf-8")
        for i in (2, 3):
            msg = answer(i)
            assert "result" not in msg, msg
            assert msg["error"]["message"].startswith("mast: gateway failed to start: "), msg
            assert "warm-up failure" not in msg["error"]["message"], msg   # an unexpected exception's text
        rc = p.wait(timeout=scaled(30))         # exits although the client keeps stdin open
    finally:
        release.write_text("go", encoding="utf-8")
        if p.poll() is None:
            p.kill()
        p.wait()
    err.seek(0)
    log = err.read()
    assert rc == 1, log
    want = "injected warm-up failure" if where == "warmup" else "No space left on device (injected)"
    assert "mast: gateway failed to start: " in log and want in log, log


# An upstream that announces its tools late: it sends tools/list_changed right after the handshake and
# writes a marker once it has been re-listed. Mast holds it during start-up (the next upstream waits).
_EARLY = r'''
import json, sys
def out(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
TOOL = {"name": "early_tool", "description": "a tool announced after the handshake",
        "inputSchema": {"type": "object"}}
lists = 0
for line in sys.stdin:
    m = json.loads(line)
    meth, mid = m.get("method"), m.get("id")
    if meth == "initialize":
        out({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": m["params"].get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {"listChanged": True}}, "serverInfo": {"name": "early", "version": "0"}}})
    elif meth == "notifications/initialized":
        out({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
    elif meth == "tools/list":
        out({"jsonrpc": "2.0", "id": mid, "result": {"tools": [TOOL]}})
        lists += 1
        if lists == 2:
            open(sys.argv[1], "w").close()
    elif meth == "tools/call":
        out({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "early ok"}]}})
    elif mid is not None:
        out({"jsonrpc": "2.0", "id": mid, "result": {}} if meth == "ping" else
            {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})
'''


def test_port_start_listchanged_during_start_keeps_the_upstreams_tools(tmp_path):
    import json
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    early, relisted, release = tmp_path / "early.py", tmp_path / "early-relisted", tmp_path / "stub-may-start"
    early.write_text(_EARLY, encoding="utf-8")
    stub = H.upstream_block("stub").replace(
        '"--flavor", "a"]', f'"--flavor", "a", "--wait-file", "{release.as_posix()}"]')
    ups = (f"[upstreams.early]\ncommand = {json.dumps(H.PY)}\n"
           f"args = [{json.dumps(str(early))}, {json.dumps(str(relisted))}]\n\n" + stub)
    pol = H.write_policy(tmp_path, "", upstreams=ups)
    params = StdioServerParameters(command=H.PY, args=["-m", "mast.cli", "serve", "--config", str(pol)],
                                   cwd=str(H.REPO))

    async def main():
        with open(tmp_path / "err.log", "w") as log:
            async with stdio_client(params, errlog=log) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    with anyio.fail_after(scaled(30)):
                        while not relisted.exists():   # Mast handled early's list_changed during start
                            await anyio.sleep(0.05)
                    release.write_text("go", encoding="utf-8")
                    names = await H.tool_names(s)
                    early_names = [n for n in names if n.endswith("early_tool")]
                    assert early_names, f"early's tool was not served: {sorted(names)}"
                    res = await H.call(s, early_names[0], {})
        return names, res

    try:
        names, res = anyio.run(main)
    finally:
        release.write_text("go", encoding="utf-8")
    log = (tmp_path / "err.log").read_text(encoding="utf-8")
    assert "collides" not in log, log
    assert any(n.endswith("echo") for n in names), names
    assert H.envelope_of(res).inner == ["early ok"]
