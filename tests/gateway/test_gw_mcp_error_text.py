"""What a failing request tells the client, the same on every supported mcp: Mast's own message as written, a
fixed text for an unexpected exception (mcp < 2.4 sent the text of any exception, mcp >= 2.4 of none)."""
import json
import subprocess

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mast.gateway import compat
from mast.gateway.server import _client_error_text

from . import harness as H

SECRET = "/srv/private/token-file"
OWN = "mast: own words for the client"
_SERVER = f'''
import sys, anyio
from mast.gateway import compat
def boom(kind):
    if kind == "own":
        raise compat.ClientError({OWN!r})
    if kind == "invalid":
        return {{"content": {SECRET!r}}}          # not a valid result: the SDK's validation error quotes it
    if kind == "upstream":
        raise compat._mcp_error({SECRET!r})      # an MCP error nobody meant for the client
    raise RuntimeError({SECRET!r})
async def list_tools():
    if sys.argv[1] == "invalid":
        return [{{"name": {{"x": {SECRET!r}}}}}]
    return boom(sys.argv[1])
async def call(name, args, rctx):
    return boom(sys.argv[1])
anyio.run(compat.run_stdio, compat.build_server("t", "0", None, list_tools, call))
'''


def _raw_errors(kind):
    """tools/list and tools/call as raw JSON-RPC: their error objects, and the server's stderr."""
    msgs = [{"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                         "clientInfo": {"name": "t", "version": "0"}}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/list", "params": {}},
            {"id": 3, "method": "tools/call", "params": {"name": "x", "arguments": {}}}]
    p = subprocess.Popen([H.PY, "-c", _SERVER, kind], cwd=H.REPO, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    got = {}
    try:
        for m in msgs:
            p.stdin.write(json.dumps({"jsonrpc": "2.0", **m}) + "\n")
            p.stdin.flush()
            while "id" in m and m["id"] not in got:
                line = p.stdout.readline()
                assert line, p.stderr.read()
                r = json.loads(line)
                got[r.get("id")] = r
    finally:
        p.kill()                    # not a wait for its exit: the server is not needed any longer
        _, err = p.communicate()    # the traceback was written before the answer
    return [got[2]["error"], got[3]["error"]], err


def test_mcp_error_text_own_message_reaches_the_client():
    errors, _ = _raw_errors("own")
    assert errors == [{"code": -32603, "message": OWN}] * 2


@pytest.mark.parametrize("kind", ["unexpected", "invalid", "upstream"])
def test_mcp_error_text_unexpected_exception_leaks_nothing(kind):
    errors, err = _raw_errors(kind)
    assert errors == [{"code": -32603, "message": "Internal server error"}] * 2
    assert "Traceback" in err and SECRET in err          # the operator still sees it


@pytest.mark.skipif(compat.SDK_MAJOR < 2, reason="2026-07-28 protocol needs mcp 2.x")
@pytest.mark.parametrize("kind,want", [("own", OWN), ("unexpected", "Internal server error")])
def test_mcp_error_text_on_a_2026_07_28_connection(kind, want):
    from mcp import Client, MCPError

    async def main():
        params = StdioServerParameters(command=H.PY, args=["-c", _SERVER, kind], cwd=str(H.REPO))
        async with Client(stdio_client(params), mode="2026-07-28") as c:
            with pytest.raises(MCPError) as e:
                await c.list_tools()
            return str(e.value)
    assert anyio.run(main) == want


_MAST = f'''
import sys
from mast.gateway import core
async def boom(self, *a, **k):
    raise RuntimeError({SECRET!r})
core.Gateway.call = boom
from mast.cli import main
sys.exit(main(["serve", "--config", sys.argv[1]]))
'''


def test_mcp_error_text_unexpected_exception_in_mast_serve(tmp_path):
    pol = H.write_policy(tmp_path, "")

    async def main():
        with open(tmp_path / "err.log", "w") as log:
            params = StdioServerParameters(command=H.PY, args=["-c", _MAST, str(pol)], cwd=str(H.REPO))
            async with stdio_client(params, errlog=log) as (r, w), ClientSession(r, w) as s:
                await s.initialize()
                with pytest.raises(Exception) as e:
                    await s.call_tool("echo", {"text": "x"})
                assert (await s.list_tools()).tools          # the session goes on
                return str(e.value)
    assert anyio.run(main) == "Internal server error"
    assert SECRET in (tmp_path / "err.log").read_text()


def test_mcp_error_text_failed_start_names_the_error_without_its_details():
    assert _client_error_text(ExceptionGroup("g", [RuntimeError(SECRET)])) == \
        "RuntimeError (details on Mast's stderr)"
    assert _client_error_text(OSError(28, "No space left on device", SECRET)) == \
        "OSError: No space left on device (details on Mast's stderr)"
