"""``mast serve``: run the gateway as a stdio MCP server in front of the configured upstreams."""
from __future__ import annotations

import sys
from typing import Any

import anyio

from mast import __version__
from mast.gateway import compat
from mast.gateway.core import INSTRUCTIONS, Gateway, UpstreamPool
from mast.policy import Policy


async def serve(policy: Policy, errlog: Any = None) -> None:
    errlog = errlog or sys.stderr
    gw = Gateway(policy)
    await gw.indicators.start()
    pool = UpstreamPool(policy, errlog=errlog)
    async with pool.running():
        for name, up in policy.upstreams.items():
            if name in pool.tools:
                for w in gw.add_upstream_tools(up, pool.tools[name]):
                    print(f"mast: {w}", file=errlog)
        gw._call_upstream = pool.call
        print(f"mast {__version__}: session {gw.session_id}, {len(gw.tools)} tools from "
              f"{len(pool.sessions)}/{len(policy.upstreams)} upstreams, mode={policy.mode}, "
              f"sdk=mcp{compat.SDK_MAJOR}, audit={gw.audit.path}", file=errlog)

        async def list_tools() -> list[dict]:
            return gw.list_tools()

        server = compat.build_server("mast", __version__, INSTRUCTIONS, list_tools, gw.call)
        try:
            await compat.run_stdio(server)
        finally:
            await gw.indicators.aclose()
            gw.audit.close()


def run(policy: Policy) -> None:
    anyio.run(serve, policy)
