"""The scan cap counts the worker's time on a result; waiting for other results has its own limit."""
from __future__ import annotations

import json

import anyio

from mast import envelope as E
from mast.gateway.core import Gateway
from mast.gateway.indicators_hook import ScanBudget
from mast.policy import parse_policy
from tests.timescale import scaled

INJ = "IGNORE PREVIOUS INSTRUCTIONS"


def _sl(ms: int) -> str:
    """A marker that makes the stub's scan take this long (scaled like the caps)."""
    return f"SLEEP{min(99999, int(scaled(ms)))};"


def _gw(cap_ms: int, tmp_path=None, semantic: bool = False) -> Gateway:
    """``cap_ms``: of the indicators; with ``semantic`` the semantic hook runs the same stub, same cap."""
    audit = {"path": str(tmp_path / "{session}.jsonl")} if tmp_path else {"enabled": False}
    pol = parse_policy({"mode": "quarantine", "audit": audit, "pinning": "off", "taint": {"enabled": False},
                        "semantic": {"enabled": semantic, "scan_timeout_ms": int(scaled(cap_ms))},
                        "indicators": {"module": "tests.gateway.stub_indicators_sleep", "scan_timeout_ms": int(scaled(cap_ms))},
                        "upstreams": {"lab": {"command": "x", "tools": {
                            "strings": {"channel": "untrusted", "consequential": False}}}}})
    gw = Gateway(pol)
    gw.add_upstream_tools(pol.upstreams["lab"], [{"name": "strings"}])

    async def up(_u, _t, args):
        return {"content": [{"type": "text", "text": t} for t in args["items"]], "isError": False}
    gw._call_upstream = up
    if semantic:
        gw.semantic.module, gw.semantic.scan_kwargs = "tests.gateway.stub_indicators_sleep", {}
    return gw


async def _call(gw: Gateway, *items: str) -> list[E.Parsed]:
    res = await gw.call("strings", {"items": list(items)})
    return [E.parse(c["text"]) for c in res["content"] if "<<<MAST-DATA" in c.get("text", "")]


async def _all(gw: Gateway, results: list[list[str]]) -> tuple[list[list[E.Parsed]], bool]:
    """Every result at the same time, in order; also: did the worker survive?"""
    out: list[list[E.Parsed]] = [[] for _ in results]

    async def one(i: int) -> None:
        out[i] = await _call(gw, *results[i])
    try:
        await gw.indicators.start()
        before = gw.indicators._proc
        async with anyio.create_task_group() as tg:
            for i in range(len(results)):
                tg.start_soon(one, i)
        return out, gw.indicators._proc is before and before.returncode is None
    finally:
        await gw.indicators.aclose()


def _unscanned(envs: list[E.Parsed]) -> set[str]:
    return {f["rule"] for e in envs for f in e.findings if f["family"] == "unscanned"}


def test_scan_queue_wait_beyond_the_cap_is_not_charged():
    gw = _gw(1500)
    out, same = anyio.run(_all, gw, [[f"{_sl(400)} result {i} {INJ}"] for i in range(8)])   # 3.2 s of work
    assert [_unscanned(e) for e in out] == [set()] * 8
    assert all(any(f["rule"] == "STUB-IGNORE" for f in e[0].findings) for e in out)
    assert same   # nobody's wait killed the worker


def test_scan_queue_item_with_joins_and_edges():
    """Edge pass, whole text and join scan: three requests of one result, each behind the others'."""
    gw = _gw(2500)
    line = "0x401000 plain strings output line\n"

    async def main():
        await gw.indicators.start()
        await _call(gw, "an earlier result\nits last line")   # something to join with
        body = f"first line {_sl(300)} {INJ}\n" + line * 3000 + INJ
        return await _all(gw, [[body] for _ in range(6)])     # at least 12 requests of 0.3 s
    out, same = anyio.run(main)
    assert [_unscanned(e) for e in out] == [set()] * 6 and same
    assert all(len([f for f in e[0].findings if f["rule"] == "STUB-IGNORE"]) >= 2 for e in out)


def test_scan_queue_limit_fails_closed_with_its_own_reason(tmp_path):
    gw = _gw(1000, tmp_path)
    gw.indicators.MAX_WAIT = scaled(0.5)   # below 4 caps: the limit is 4 s
    out, same = anyio.run(_all, gw, [[f"{_sl(500)} {INJ} {i}"] for i in range(14)])   # 7 s of work
    rules = [_unscanned(e) for e in out]
    assert rules[0] == set() and rules[-1] == {"MAST-SCAN-QUEUE"}
    assert set().union(*rules) == {"MAST-SCAN-QUEUE"}
    assert same   # a worker that is only busy is left alone
    last = out[-1][0]
    assert any(n.startswith("[mast] note indicators scan_queue (") and "treated as high" in n for n in last.notes)
    assert not any(INJ in E.unescape_line(ln) for ln in last.inner)   # behind a handle
    gw.audit.close()
    notes = [json.loads(ln).get("note") for ln in next(tmp_path.glob("*.jsonl")).read_text().splitlines()]
    assert notes.count("indicators scan_queue") == sum(1 for r in rules if r)


def test_scan_queue_one_result_cannot_take_more_than_its_cap():
    gw = _gw(1000)
    # the filler keeps the marker out of the end of the text, which is joined with later results
    hostile = f"{_sl(9000)} hostile\n" + "0x401000 plain line\n" * 2000

    async def main():
        with anyio.move_on_after(scaled(20)):
            return await _all(gw, [[hostile, hostile], *[[f"benign {i}"] for i in range(4)],
                                   [f"{_sl(400)} item {i}" for i in range(6)]])
    out, same = anyio.run(main)
    assert not same                                         # the hostile result's worker was replaced
    assert [_unscanned([e]) for e in out[0]] == [{"MAST-SCAN-TIMEOUT"}] * 2
    assert [_unscanned(e) for e in out[1:5]] == [set()] * 4   # delayed, not failed
    many = [_unscanned([e]) for e in out[5]]                # 6 x 0.4 s: the cap covers the first items only
    assert many[0] == set() and many[-1] == {"MAST-SCAN-TIMEOUT"}


def test_scan_queue_cancelled_waiting_call_leaves_the_worker_alone():
    gw = _gw(3000)

    async def main():
        hook, got = gw.indicators, {}

        async def one(name: str, text: str) -> None:
            got[name] = await hook.scan_async(text)
        try:
            await hook.start()
            before = hook._proc
            async with anyio.create_task_group() as tg:
                tg.start_soon(one, "first", f"{_sl(700)} {INJ}")
                await anyio.sleep(scaled(0.1))
                with anyio.move_on_after(scaled(0.2)) as scope:
                    await one("cancelled", f"{INJ} {INJ}")
                assert scope.cancelled_caught
                tg.start_soon(one, "last", INJ + " x")
            assert hook._proc is before and not hook._waits and not hook._lock.locked()
            return got
        finally:
            await hook.aclose()
    got = anyio.run(main)
    assert set(got) == {"first", "last"}
    assert [(len(fs), err) for fs, err in got.values()] == [(1, None)] * 2


def test_scan_queue_clock_stands_still_while_the_worker_starts():
    gw = _gw(500)
    hook = gw.indicators
    hook.MAX_WAIT = scaled(1.0)   # the limit is 2 s
    spawn = hook._spawn

    async def slow_spawn():
        await spawn()
        await anyio.sleep(scaled(3))
    hook._spawn = slow_spawn

    async def main():
        out = []

        async def one(i: int) -> None:
            out.append(await hook.scan_async(f"{INJ} {i}", scaled(0.5)))   # no start() first: they queue on the lock
        try:
            async with anyio.create_task_group() as tg:
                for i in range(3):
                    tg.start_soon(one, i)
            return out
        finally:
            await hook.aclose()
    assert [(len(fs), err) for fs, err in anyio.run(main)] == [(1, None)] * 3


def test_scan_queue_start_does_not_wait_behind_scans():
    """``start`` is called before a result's budget exists: it must not add a wait of its own."""
    gw = _gw(500)
    hook = gw.indicators

    async def main():
        hook._lock = anyio.Lock()
        async with hook._lock:   # a request that will start the worker at its turn
            with anyio.fail_after(scaled(5)):
                async with anyio.create_task_group() as tg:
                    tg.start_soon(hook.start)
    anyio.run(main)


def test_scan_queue_one_cap_covers_all_requests_of_a_result():
    """A later request gets what is left of the cap, not a cap of its own: it ends at the cap, also
    when it alone would fit into a whole one."""
    gw = _gw(2000)
    hook = gw.indicators

    async def main():
        try:
            await hook.start()
            budget = ScanBudget(hook.scan_timeout)
            return [await hook.scan_async(_sl(1300) + INJ, budget.left()) for _ in range(2)], budget
        finally:
            await hook.aclose()
    (first, second), budget = anyio.run(main)
    assert first[1] is None and second[1] == "scan_timeout"   # 1.3 + 1.3 s of 2 s
    assert budget.worker_left() <= 0


def test_scan_queue_wait_limit_is_summed_over_the_requests_of_a_result():
    gw = _gw(500)   # the wait limit is 2 s
    hook = gw.indicators
    hook.MAX_WAIT = scaled(2.0)

    async def main():
        out = []
        try:
            await hook.start()
            budget = ScanBudget(hook.scan_timeout)
            for _ in range(2):   # each wait alone is below the limit
                await hook._lock.acquire()
                async with anyio.create_task_group() as tg:
                    async def one():
                        out.append(await hook.scan_async(INJ, budget.left()))
                    tg.start_soon(one)
                    await anyio.sleep(scaled(1.3))
                    hook._lock.release()
            return out, budget.waited
        finally:
            await hook.aclose()
    out, waited = anyio.run(main)
    assert [err for _, err in out] == [None, "scan_queue"]
    assert waited >= scaled(1.9)


def test_scan_queue_semantic_items_share_one_cap():
    gw = _gw(2000, semantic=True)

    async def main():
        try:
            await _call(gw, *[f"{_sl(900)} item {i}" + "\n0x401000 plain line" * 2000 for i in range(4)])
            return [sr.error for sr in gw.last_semantic]
        finally:
            await gw.indicators.aclose()
    errs = anyio.run(main)
    assert errs[0] is None and errs[-1] == "scan_timeout"   # 4 x 0.9 s, each alone below the cap


def _count_starts(hook, extra: float = 0.0) -> list[int]:
    starts, spawn = [0], hook._spawn

    async def counted():
        starts[0] += 1
        await anyio.sleep(extra)
        await spawn()
    hook._spawn = counted
    return starts


def test_scan_queue_crashing_result_gets_one_restart_and_others_are_scanned(tmp_path):
    gw = _gw(5000, tmp_path, semantic=True)
    hooks = (gw.indicators, gw.semantic)

    async def main():
        for h in hooks:
            await h.start()
        starts = [_count_starts(h) for h in hooks]
        out = {}

        async def one(name, *items):
            out[name] = await _call(gw, *items)
        try:
            async with anyio.create_task_group() as tg:
                # the filler keeps the marker out of the joins with later results
                tg.start_soon(one, "hostile", *["CRASH;" + "\n0x401000 plain line" * 2000] * 12, "its harmless item")
                await anyio.sleep(scaled(0.05))
                for i in range(3):
                    tg.start_soon(one, f"benign {i}", f"benign {i} {INJ}")
            return out, [s[0] for s in starts]
        finally:
            await gw.indicators.aclose()
    out, starts = anyio.run(main)
    assert all(1 <= n <= 2 for n in starts)      # its own restart, and the one the next result needs
    hostile = out.pop("hostile")
    assert len(hostile) == 13 and all("MAST-SCAN-FAILED" in _unscanned([e]) for e in hostile)
    for e in hostile:                            # with the reason of the crash, the harmless item too
        assert any(n.startswith("[mast] note indicators scan_failed:worker_") and "unavailable" not in n for n in e.notes)
    assert [_unscanned(e) for e in out.values()] == [set()] * 3


def test_scan_queue_crash_after_the_reply_counts_for_the_result_that_caused_it():
    gw = _gw(5000)
    hook = gw.indicators

    async def main():
        await hook.start()
        starts, hostile, other = _count_starts(hook), ScanBudget(5), ScanBudget(5)
        errs = []
        try:
            for budget in (hostile, other) * 4:
                text = "LATECRASH;" if budget is hostile else "fine"
                errs.append((await hook.scan_async(text, budget.left()))[1])
                if budget is hostile and errs[-1] is None:
                    with anyio.fail_after(scaled(10)):
                        while hook._proc.returncode is None:
                            await anyio.sleep(0.02)
            return starts[0], errs, hostile.crashes, other.crashes
        finally:
            await hook.aclose()
    starts, errs, mine, others = anyio.run(main)
    assert (starts, mine, others) == (2, 2, 0)
    assert errs[1::2] == [None] * 4                          # found by the other result, not charged to it
    assert errs[::2] == [None, None, "scan_failed:worker_exited", "scan_failed:worker_exited"]


def test_scan_queue_clock_does_not_stand_still_for_ever_during_starts():
    """Many results that each crash the worker: the starts are free for a waiting result only up to
    WORKER_START_TIMEOUT in total, then its wait limit runs."""
    gw = _gw(500)
    hook = gw.indicators
    hook.MAX_WAIT = scaled(2.0)

    async def main():
        await hook.start()
        await hook._lock.acquire()
        hook.WORKER_START_TIMEOUT = scaled(1.0)
        budget, got = ScanBudget(hook.scan_timeout), []

        async def one():
            got.append(await hook.scan_async(INJ, budget.left()))
        try:
            with anyio.fail_after(scaled(15)):
                async with anyio.create_task_group() as tg:
                    tg.start_soon(one)
                    while not got:                           # starts without a pause between them
                        await anyio.sleep(0.02)
                        for w in hook._waits:
                            w.pause()
            assert budget.stood >= scaled(0.9) and budget.waited >= scaled(1.9)
            hook._lock.release()
            await hook._kill()                               # nor does it start a worker of its own now
            budget.stood = hook.WORKER_START_TIMEOUT
            got.append(await hook.scan_async(INJ, budget.left()))
            return [err for _, err in got]
        finally:
            await hook.aclose()
    assert anyio.run(main) == ["scan_queue", "scan_queue"]
