"""Drive `mast serve` with the official MCP client over stdio."""
from __future__ import annotations

import contextlib
import json
import sys
from pathlib import Path
from typing import Any

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mast import envelope as E
from mast.gateway import compat
from tests.timescale import scaled

REPO = Path(__file__).resolve().parents[2]
PY = sys.executable


# The stub upstream is the test author's own code: by default the tests trust what it says
# about its tools and treat tools nothing decides as not consequential (the pre-review
# behaviour most tests are about). Tests of the secure defaults pass `secure=True`.
PERMISSIVE = "default_consequential = false\ntrust_upstream_meta = true\n"


def upstream_block(name: str, flavor: str = "a", extra: str = "", *, secure: bool = False) -> str:
    perm = "" if secure else "".join(line + "\n" for line in PERMISSIVE.splitlines()
                                     if line.split("=")[0].strip() + " " not in extra
                                     and line.split("=")[0].strip() + "=" not in extra)
    return (f"[upstreams.{name}]\ncommand = {json.dumps(PY)}\n"
            f"args = [\"-m\", \"tests.gateway.stub_upstream\", \"--flavor\", \"{flavor}\"]\n"
            f"cwd = {json.dumps(str(REPO))}\n{perm}{extra}\n")


def write_policy(tmp_path: Path, body: str, *, upstreams: str | None = None) -> Path:
    audit = tmp_path / "audit" / "{session}.jsonl"
    text = body + f"\n[audit]\npath = {json.dumps(str(audit))}\n\n" + (upstreams or upstream_block("stub"))
    p = tmp_path / "policy.toml"
    p.write_text(text, encoding="utf-8")
    return p


def audit_records(tmp_path: Path) -> list[dict[str, Any]]:
    files = sorted((tmp_path / "audit").glob("*.jsonl"))
    assert len(files) == 1, files
    return [json.loads(x) for x in files[0].read_text().splitlines()]


def accept(approve: bool = True):
    async def cb(context: Any, params: Any) -> Any:
        cb.calls.append(params.message)
        return compat.T.ElicitResult(action="accept", content={"approve": approve})
    cb.calls = []
    return cb


def decline():
    async def cb(context: Any, params: Any) -> Any:
        cb.calls.append(params.message)
        return compat.T.ElicitResult(action="decline")
    cb.calls = []
    return cb


@contextlib.asynccontextmanager
async def mast_session(policy_path: Path, elicitation: Any = None, errlog: Any = None):
    params = StdioServerParameters(command=PY, args=["-m", "mast.cli", "serve", "--config", str(policy_path)],
                                   cwd=str(REPO))
    log = errlog or open(policy_path.parent / "mast-stderr.log", "w")
    try:
        async with stdio_client(params, errlog=log) as (r, w):
            kw = {"elicitation_callback": elicitation} if elicitation else {}
            async with ClientSession(r, w, **kw) as s:
                await s.initialize()
                yield s
    finally:
        if errlog is None:
            log.close()


async def call(s: ClientSession, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    return compat.dump(await s.call_tool(name, args or {}))


def texts(res: dict[str, Any]) -> list[str]:
    return [c["text"] for c in res["content"] if c["type"] == "text"]


def envelope_of(res: dict[str, Any], i: int = 0) -> E.Parsed:
    return E.parse([t for t in texts(res) if t.startswith("[mast] tool=")][i])


async def tool_names(s: ClientSession) -> dict[str, dict[str, Any]]:
    # On a loaded host the real rules may still be compiling: the tools are then listed with their
    # text withheld (test_gw_slow_start). These tests are about the scanned form: wait for it.
    with anyio.fail_after(scaled(240)):
        while True:
            tools = {t["name"]: t for t in await compat.list_all_tools(s)}
            if not any("withheld until Mast" in (t.get("description") or "") for t in tools.values()):
                return tools
            await anyio.sleep(0.2)
