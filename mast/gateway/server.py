"""``mast serve``: run the gateway as a stdio MCP server in front of the configured upstreams."""
from __future__ import annotations

import contextlib
import os
import sys
from typing import Any

import anyio

from mast import __version__
from mast.gateway import compat
from mast.gateway.core import INSTRUCTIONS, Gateway, UpstreamPool
from mast.policy import Policy, Upstream

TERMINATE_GRACE = 0.5   # seconds left for the tripping call's answer to reach the client


async def serve(policy: Policy, errlog: Any = None, redact_extra: tuple[str, ...] = ()) -> None:
    errlog = errlog or sys.stderr
    gw = Gateway(policy, redact_extra=redact_extra)
    extra_env: dict[str, str] = {}
    tw = gw.tripwires
    if tw.session_canary is not None:
        path = tw.write_session_canary()
        if policy.tripwire.session_canary_env:
            extra_env[policy.tripwire.session_canary_env] = tw.session_canary
        print(f"mast: session canary written to {path}" if path else "mast: session canary generated",
              file=errlog)
    await gw.indicators.start()
    if gw.semantic is not None:
        await gw.semantic.start()   # warm the semantic worker too (its model loads at start)
    pool = UpstreamPool(policy, errlog=errlog, extra_env=extra_env)

    async def tools_changed(name: str, up: Upstream, tools: list[dict]) -> None:
        for w in gw.refresh_upstream(up, tools):
            print(f"mast: {w}", file=errlog)
        if gw._client_session is not None:
            await compat.notify_tools_changed(gw._client_session)
        before = {k: e.metadata_families for k, e in gw.tools.items()}
        await _scan_metadata(gw, errlog, name)
        if gw._client_session is not None and before != {k: e.metadata_families for k, e in gw.tools.items()}:
            await compat.notify_tools_changed(gw._client_session)   # descriptions gained a Mast note

    pool.on_tools_changed = tools_changed
    try:
        async with pool.running():
            for name, up in policy.upstreams.items():
                if name in pool.tools:
                    for w in gw.add_upstream_tools(up, pool.tools[name]):
                        print(f"mast: {w}", file=errlog)
            await _scan_metadata(gw, errlog)
            gw._call_upstream = pool.call
            print(f"mast {__version__}: session {gw.session_id}, {len(gw.tools)} tools from "
                  f"{len(pool.sessions)}/{len(policy.upstreams)} upstreams, mode={policy.mode}, "
                  f"sdk=mcp{compat.SDK_MAJOR}, audit={gw.audit.path}, pinning={policy.pinning}"
                  f"{f' ({len(gw.hidden)} hidden)' if gw.hidden else ''}, "
                  f"honeytools={len(tw.honeytools)}, canaries={len(tw.canaries)}", file=errlog)

            async def list_tools() -> list[dict]:
                return gw.list_tools()

            server = compat.build_server("mast", __version__, INSTRUCTIONS, list_tools, gw.call)
            async with anyio.create_task_group() as tg:
                async def run_server() -> None:
                    await compat.run_stdio(server)
                    tg.cancel_scope.cancel()

                async def watch_terminate() -> None:
                    await gw.terminate.wait()
                    await anyio.sleep(TERMINATE_GRACE)   # let the tripping call's answer go out
                    trip = tw.compromised
                    print(f"mast: tripwire {trip.tag if trip else '?'} tripped: ending the session "
                          "(on_trip=terminate)", file=errlog)
                    # The SDK reads stdin in a worker thread that cannot be cancelled while the
                    # client keeps the pipe open, so the task group would never finish. Shut
                    # everything down in order here, then leave the process.
                    gw.audit.write("note", note=f"session terminated by tripwire {trip.tag if trip else '?'}")
                    await pool.stop()
                    await _close(gw, errlog)
                    with contextlib.suppress(Exception):
                        sys.stdout.flush()
                        errlog.flush()
                    os._exit(0)

                tg.start_soon(run_server)
                tg.start_soon(watch_terminate)
    finally:
        await _close(gw, errlog)


async def _scan_metadata(gw: Gateway, errlog: Any, upstream: str | None = None) -> None:
    """Indicators over the tools' own metadata; findings are printed once per definition."""
    try:
        flagged = await gw.scan_tool_metadata(upstream)
    except Exception as e:  # noqa: BLE001 - a scan problem must not stop serving
        print(f"mast: scanning tool metadata failed: {type(e).__name__}: {e}", file=errlog)
        return
    for exposed, findings in flagged.items():
        fams = ",".join(sorted({f.family for f in findings}))
        print(f"mast: indicators flagged the metadata of tool {exposed}: families={fams}", file=errlog)


async def _close(gw: Gateway, errlog: Any) -> None:
    await gw.indicators.aclose()
    if gw.taint is not None and gw.taint_path and len(gw.taint):
        try:
            gw.taint.save(gw.taint_path)
        except Exception as e:  # noqa: BLE001
            print(f"mast: saving the taint store failed: {type(e).__name__}: {e}", file=errlog)
    gw.audit.close()


def run(policy: Policy, redact_extra: tuple[str, ...] = ()) -> None:
    anyio.run(serve, policy, None, redact_extra)
