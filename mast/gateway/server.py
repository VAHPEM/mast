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
# tools/list waits for the metadata scan until this many seconds after the start (and at least
# MIN_METADATA_WAIT after the upstreams are up); then it answers with the unscanned text withheld
METADATA_GRACE = 15.0
MIN_METADATA_WAIT = 0.5


async def serve(policy: Policy, errlog: Any = None, redact_extra: tuple[str, ...] = ()) -> None:
    errlog = errlog or sys.stderr
    started = anyio.current_time()
    gw = Gateway(policy, redact_extra=redact_extra)
    gw.withhold_unscanned = True
    extra_env: dict[str, str] = {}
    tw = gw.tripwires
    if tw.session_canary is not None:
        path = tw.write_session_canary()
        if policy.tripwire.session_canary_env:
            extra_env[policy.tripwire.session_canary_env] = tw.session_canary
        print(f"mast: session canary written to {path}" if path else "mast: session canary generated",
              file=errlog)
    pool = UpstreamPool(policy, errlog=errlog, extra_env=extra_env)
    server: Any = None   # built below
    # The client's protocol handshake is answered at once; tools/list and tools/call wait here
    # until the upstreams are up (clients give the handshake a short fixed timeout; mcp 2.x:
    # server/discover, 10 s). The scan workers warm up meanwhile. Their rule compile takes seconds,
    # over a minute on a loaded host, longer than clients wait for tools/list: after METADATA_GRACE
    # the tools are listed with unscanned text withheld and list_changed follows the scan. A call
    # is not forwarded before the scanners are ready or given up (see Gateway.call).
    ready = anyio.Event()

    registered: set[str] = set()   # upstreams whose start-up tools are registered

    async def tools_changed(name: str, up: Upstream, tools: list[dict]) -> None:
        if name not in registered:
            # The upstream sent list_changed while the gateway is still starting: the pool already
            # holds the new list and the start loop registers it once (registering here as well
            # would make every tool collide with itself and be disabled).
            return
        for w in gw.refresh_upstream(up, tools):
            print(f"mast: {w}", file=errlog)
        relisted.add(name)
        await notify()
        # Not awaited: the next list_changed of this upstream must be compared with the pins at
        # once, also while this scan waits for the scanner. One queued rescan per upstream: it
        # scans whatever is listed when its turn comes.
        if name not in queued:
            queued.add(name)
            background[0].start_soon(rescan, name)

    background: list[Any] = []   # the serving task group
    scanning = anyio.Lock()      # one metadata scan at a time: each finding is said once

    queued: set[str] = set()     # upstreams with a rescan waiting for its turn
    relisted: set[str] = set()   # upstreams that sent list_changed

    async def rescan(name: str) -> None:
        async with scanning:
            queued.discard(name)   # a change from here on queues one more
            before = _scan_state(gw)
            await _scan_metadata(gw, errlog, name)
            changed = before != _scan_state(gw)
        if changed:
            await notify()   # text released or a note added

    async def notify() -> None:
        await compat.notify_tools_changed(gw._client_session, server)

    pool.on_tools_changed = tools_changed

    failed: list[str] = []   # set (with `ready`) when the gateway cannot serve: waiting calls get an error

    async def wait_ready() -> None:
        await ready.wait()
        if failed:
            raise compat.ClientError(f"mast: {failed[0]}")

    async def list_tools() -> list[dict]:
        await wait_ready()
        return gw.list_tools()

    async def call_tool(name: str, arguments: dict[str, Any], rctx: Any = None) -> dict[str, Any]:
        await wait_ready()
        return await gw.call(name, arguments, rctx)

    def list_session(session: Any) -> None:
        gw._client_session = session   # whom to tell when the withheld text is released

    server = compat.build_server("mast", __version__, INSTRUCTIONS, list_tools, call_tool, list_session)
    try:
        async with anyio.create_task_group() as tg:
            background.append(tg)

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

            warmed = anyio.Event()           # the indicators worker: all the metadata scan uses
            semantic_warmed = anyio.Event()
            warm_error: list[Exception] = []   # raised again inside the serving block (see _fail)

            async def warm(hook: Any, done: anyio.Event) -> None:
                try:
                    if hook is not None:
                        await hook.start()
                except Exception as e:  # noqa: BLE001
                    warm_error.append(e)
                    scanned.set()   # end the metadata grace wait
                finally:
                    done.set()

            scanned = anyio.Event()
            late = False   # tools were listed (or could be) before the first scan finished

            async def first_scan() -> None:
                await warmed.wait()
                if warm_error:
                    return
                async with scanning:
                    await _scan_metadata(gw, errlog)
                scanned.set()
                if late or relisted:   # (this scan may have released a re-listed tool)
                    await notify()

            tg.start_soon(run_server)
            try:
                tg.start_soon(warm, gw.indicators, warmed)   # in parallel with the upstream connect
                tg.start_soon(warm, gw.semantic, semantic_warmed)   # its model loads at start
                async with pool.running():
                    for name, up in policy.upstreams.items():
                        if name in pool.tools:
                            registered.add(name)
                            for w in gw.add_upstream_tools(up, pool.tools[name]):
                                print(f"mast: {w}", file=errlog)
                    tg.start_soon(first_scan)
                    left = started + METADATA_GRACE - anyio.current_time()
                    with anyio.move_on_after(max(left, MIN_METADATA_WAIT)):
                        await scanned.wait()
                    if warm_error:
                        raise warm_error[0]
                    late = not scanned.is_set()
                    if late:
                        print("mast: the scanner is still starting: tool descriptions are withheld until "
                              "their scan finishes; calls are held until it is ready", file=errlog)
                    gw._call_upstream = pool.call
                    print(f"mast {__version__}: session {gw.session_id}, {len(gw.tools)} tools from "
                          f"{len(pool.sessions)}/{len(policy.upstreams)} upstreams, mode={policy.mode}, "
                          f"sdk=mcp{compat.SDK_MAJOR}, audit={gw.audit.path}, pinning={policy.pinning}"
                          f"{f' ({len(gw.hidden)} hidden)' if gw.hidden else ''}, "
                          f"honeytools={len(tw.honeytools)}, canaries={len(tw.canaries)}", file=errlog)
                    ready.set()
                    tg.start_soon(watch_terminate)
                    await warmed.wait()   # a warm-up that fails later still ends the gateway
                    await semantic_warmed.wait()
                    if warm_error:
                        raise warm_error[0]
                    await anyio.sleep_forever()   # until the client goes away (run_server cancels)
            except Exception as e:  # noqa: BLE001 - any failure ends the process (see _fail)
                with anyio.CancelScope(shield=True):   # a client leaving now must not turn this into exit 0
                    await _fail(gw, errlog, failed, ready, e)
    finally:
        await _close(gw, errlog)


async def _fail(gw: Gateway, errlog: Any, failed: list[str], ready: anyio.Event, e: BaseException) -> None:
    """Start-up (or a later serving task) failed: tell the client and the user, then leave with exit 1.

    The pool's context has already stopped the upstreams. Waiting tools/list and tools/call get an MCP
    error instead of waiting forever; the process cannot simply return because the SDK reads stdin in a
    worker thread that cannot be cancelled while the client keeps the pipe open (see watch_terminate).
    """
    what = "gateway failed to start" if not ready.is_set() else "gateway failed"
    failed.append(f"{what}: {_client_error_text(e)}")
    ready.set()
    with contextlib.suppress(Exception):
        print(f"mast: {what}: {_error_text(e)}", file=errlog)
    with contextlib.suppress(Exception):
        gw.audit.write("note", note=what)
    await anyio.sleep(TERMINATE_GRACE)   # let the error answers go out
    with contextlib.suppress(Exception):
        await _close(gw, errlog)
    with contextlib.suppress(Exception):
        sys.stdout.flush()
        errlog.flush()
    os._exit(1)


def _single(e: BaseException) -> BaseException:
    while isinstance(e, BaseExceptionGroup) and len(e.exceptions) == 1:
        e = e.exceptions[0]
    return e


def _error_text(e: BaseException) -> str:
    e = _single(e)
    return f"{type(e).__name__}: {e}"


def _client_error_text(e: BaseException) -> str:
    """The client learns the kind of error, and what the OS said (without the path); the rest may hold internals."""
    e = _single(e)
    os_text = f": {e.strerror}" if isinstance(e, OSError) and e.strerror else ""
    return f"{type(e).__name__}{os_text} (details on Mast's stderr)"


def _scan_state(gw: Gateway) -> dict[str, tuple[bool, tuple[str, ...]]]:
    return {k: (e.metadata_scanned, e.metadata_families) for k, e in gw.tools.items()}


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
    try:   # first: a client may kill this process soon after it closed stdin
        e = gw.close_taint()
    except Exception as x:  # noqa: BLE001
        e = x
    if e is not None:
        print(f"mast: saving the taint store failed: {type(e).__name__}: {e}", file=errlog)
    await gw.indicators.aclose()
    gw.audit.close()


def run(policy: Policy, redact_extra: tuple[str, ...] = ()) -> None:
    anyio.run(serve, policy, None, redact_extra)
