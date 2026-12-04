"""Calls the indicators package (contract: ``scan(text, *, max_findings) -> list[Finding]``).

Detection is only a signal: when the package is missing or fails, Mast keeps every
deterministic guarantee and reports the gap once as a trusted note.
"""
from __future__ import annotations

import asyncio
import contextlib
import importlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import anyio
from anyio.streams.buffered import BufferedByteReceiveStream

from mast.envelope import FindingView

SEVERITIES = ("low", "medium", "high")
EDGE_CHARS = 32_768   # chars at each end of a long text scanned first (attack-hardening-2, F4)
UNSCANNED_FAMILY = "unscanned"
# Guard tasks of running scan workers (see IndicatorsHook._guard_worker): asyncio keeps only weak
# references to tasks, so a pending guard is held here until it finishes.
_GUARDS: set[asyncio.Task[None]] = set()


async def _kill_orphan(proc: Any) -> None:
    """SIGKILL a worker whose event loop is closed and reap it (bounded, never raises)."""
    with anyio.CancelScope(shield=True):
        try:
            proc.kill()
        except Exception:  # noqa: BLE001 - already gone
            pass
        with anyio.move_on_after(2):
            while True:
                try:
                    if os.waitpid(proc.pid, os.WNOHANG)[0]:
                        return
                except (ChildProcessError, OSError):   # reaped elsewhere (a child watcher)
                    return
                await anyio.sleep(0.01)


def _drop_guard(guard: asyncio.Task[None]) -> None:
    """Retire a worker guard without ever raising (a scan must fail closed, not crash).

    The guard's loop may be closed (``run_until_complete`` + ``close()`` without cancelling the
    pending tasks): ``cancel()`` would raise "Event loop is closed", so only forget the task.
    It may belong to an idle loop (not closed, not running): cancel it and forget it. It may
    belong to another loop still running (another thread): ``Task.cancel`` is not thread safe, so
    ask that loop to do it."""
    gloop = guard.get_loop()
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    try:
        if gloop.is_closed():
            pass
        elif gloop is running:
            guard.cancel()
            return
        elif not gloop.is_running():
            # An idle loop (``run_until_complete`` without ``close()``) may never run again: a
            # queued cancel would keep the guard, its hook and its loop alive. Cancel it here
            # (nobody else runs that loop) and forget it.
            guard.cancel()
        else:
            gloop.call_soon_threadsafe(guard.cancel)
            return
    except RuntimeError:   # closed between the check and the call
        pass
    _GUARDS.discard(guard)


def unscanned(a: int, z: int, err: str) -> tuple[list[FindingView], str]:
    """Fail closed (pol-rev1 F4): the part ``[a, z)`` that a timed-out or failed scan left
    unscanned is reported as one ``high`` finding, so quarantine mode puts its lines behind
    handles (``mast_expand`` rescans them) and the header says so."""
    rid = {"scan_timeout": "MAST-SCAN-TIMEOUT", "scan_queue": "MAST-SCAN-QUEUE"}.get(err, "MAST-SCAN-FAILED")
    return [FindingView(rule_id=rid, family=UNSCANNED_FAMILY, offset=a, length=max(1, z - a),
                        severity="high")], err


def edge_text(text: str) -> str | None:
    """The first and last EDGE_CHARS of a long text joined by a line break (scanned first), or
    None for a text of at most 2 * EDGE_CHARS (scanned whole at once)."""
    if len(text) <= 2 * EDGE_CHARS:
        return None
    return text[:EDGE_CHARS] + "\n" + text[-EDGE_CHARS:]


def edge_findings(got: list[FindingView], n: int) -> list[FindingView]:
    """Findings of a scan of :func:`edge_text` mapped to offsets in the text of length ``n``
    (a match across the artificial join is dropped)."""
    d = n - 2 * EDGE_CHARS - 1
    return [f for f in got if f.offset + f.length <= EDGE_CHARS] + \
        [_shift(f, d) for f in got if f.offset > EDGE_CHARS]


def partial(edge: list[FindingView] | None, n: int, err: str, cap: int) -> tuple[list[FindingView], str]:
    """Fail-closed result of a scan that timed out or failed after the edge pass (``edge``
    findings, or None when there was no edge pass): the edges' findings plus one unscanned
    high finding over the rest."""
    if edge is None:
        return unscanned(0, n, err)
    fs, _ = unscanned(EDGE_CHARS, n - EDGE_CHARS, err)
    out = edge[: max(0, cap - 1)] + fs
    out.sort(key=lambda f: (f.offset, f.length, f.rule_id))
    return out, err


MAXCHARS_RULE = "MAST-SCAN-MAXCHARS"


def max_chars_gap(found: list[FindingView], n: int, max_chars: int) -> tuple[list[FindingView], str | None]:
    """Fail closed on the part a scan does not reach (pol-rev8 F3, for both layers): a text
    longer than ``max_chars`` is scanned on its first ``max_chars`` chars plus its last
    EDGE_CHARS (when longer than 2 * EDGE_CHARS, the edge pass); the part between is reported as
    one unscanned high finding (error ``max_chars``) instead of being shown unflagged."""
    a, z = max_chars, (n - EDGE_CHARS if n > 2 * EDGE_CHARS else n)
    if z <= a or any(f.family == UNSCANNED_FAMILY and f.offset <= a and f.offset + f.length >= z for f in found):
        return found, None
    out = sorted([*found, FindingView(MAXCHARS_RULE, UNSCANNED_FAMILY, a, z - a, "high")],
                 key=lambda f: (f.offset, f.length, f.rule_id))
    return out, "max_chars"


def _shift(f: FindingView, d: int) -> FindingView:
    return FindingView(f.rule_id, f.family, f.offset + d, f.length, f.severity)


def _merge(full: list[FindingView], extra: list[FindingView], from_offset: int, cap: int) -> list[FindingView]:
    """``full`` plus the findings of ``extra`` at or after ``from_offset`` (a tail beyond
    ``max_scan_chars``), at most ``cap``."""
    seen = {(f.rule_id, f.offset) for f in full}
    more = [f for f in extra if f.offset >= from_offset and (f.rule_id, f.offset) not in seen]
    return (full + more)[:cap]


class ScanBudget:
    """What one result may still use of one scanner. Two clocks: ``cap``, charged with the time the
    worker has a request of this result, and ``waited``, the time its requests stood behind those of
    other results. A worker (re)start is charged to neither, but a result cannot use that: after a
    crash of its own it gets ``MAX_RESTARTS`` more workers, then everything left of it fails with the
    reason of the crash; and the starts it waits for are free only up to a total (``stood``).

    :meth:`left` is the timeout for the next ``scan_async`` of the result: a float (seconds), so a
    hook that scans in process, without a queue, can treat it as a plain cap; for such a hook, which
    charges nothing, the time simply runs from the first scan."""

    def __init__(self, cap: float):
        self.cap = cap
        self.waited = 0.0
        self.stood = 0.0      # seconds spent on worker starts, its own and those of others
        self.crashes = 0      # workers lost to a request of this result (a timeout uses up the cap instead)
        self.crash = ""       # the reason of the last one
        self._used: float | None = None   # None: no worker has charged anything
        self._began = time.monotonic()

    def left(self) -> "_Left":
        used = time.monotonic() - self._began if self._used is None else self._used
        out = _Left(self.cap - used)
        out.budget = self
        return out

    def charge(self, seconds: float) -> None:
        self._used = (self._used or 0.0) + seconds

    def worker_left(self) -> float:
        return self.cap - (self._used or 0.0)

    def crashed(self, err: str) -> str:
        self.crashes += 1
        self.crash = err
        return err


class _Left(float):
    budget: ScanBudget


class _Wait:
    """One request's wait for the worker: a cancel scope whose clock stands still during starts,
    for ``free`` seconds in total (others may crash one worker after the other)."""

    def __init__(self, limit: float, free: float):
        self.scope = anyio.CancelScope()
        self.spent = 0.0
        self.stood = 0.0
        self._limit = limit
        self._free = max(0.0, free)
        self._since = anyio.current_time()
        self._still = False

    def _settle(self) -> float:
        now = anyio.current_time()
        took, self._since = now - self._since, now
        if self._still:
            free = min(took, self._free - self.stood)
            self.stood += free
            took -= free
        self.spent += took
        return now

    def run(self) -> None:
        now = self._settle()
        self._still = False
        self.scope.deadline = now + self._limit - self.spent

    def pause(self) -> None:
        now = self._settle()
        self._still = True
        self.scope.deadline = now + self._limit - self.spent + self._free - self.stood


class IndicatorsHook:
    # Includes the rule compile (warm-up: a few seconds idle, over a minute measured on a loaded
    # 10-core host). `mast serve` does not hold tools/list for it; only calls wait. One total for
    # getting a scanner ready: failed attempts add up until one succeeds, then the hook gives up.
    WORKER_START_TIMEOUT = 180.0
    MAX_START_FAILURES = 3
    MAX_REPLY_BYTES = 1 << 20
    # How long one result's requests may wait, in total, behind those of other results (seconds of
    # worker time, or 4 caps if that is more): numbers in docs/research/long-sessions.md.
    MAX_WAIT = 30.0
    # Worker starts a result still gets after a crash caused by one of its own requests. One crash
    # may be chance (the host killed the worker); the second one ends the result's scans.
    MAX_RESTARTS = 1

    def __init__(self, module: str = "mast.indicators", max_findings: int = 64,
                 max_scan_chars: int = 1_000_000, scan_timeout: float = 2.0,
                 scan_kwargs: dict[str, Any] | None = None):
        self.module = module
        self.max_findings = max_findings
        self.max_scan_chars = max_scan_chars
        self.scan_timeout = scan_timeout
        # extra keyword arguments of the module's scan (JSON values; the semantic layer's
        # min_level), passed to the worker too
        self.scan_kwargs: dict[str, Any] = dict(scan_kwargs or {})
        # hooks closed together with this one (the gateway's semantic hook: callers that only
        # know the indicators hook still stop every scan worker of the session)
        self.companions: list[Any] = []
        self._proc: Any = None
        self._guard: asyncio.Task[None] | None = None
        self._starting: asyncio.Task[None] | None = None   # the one start every caller waits for
        self._reader: BufferedByteReceiveStream | None = None
        self._lock: anyio.Lock | None = None
        self._waits: set[_Wait] = set()   # requests waiting for the lock
        self._starts = 0                  # worker starts running now (0 or 1)
        self._last: ScanBudget | None = None   # whose request the worker had last
        self.worker_cmd = [sys.executable, "-m", "mast.gateway.scan_worker"]
        self._start_failures = 0
        self._start_spent = 0.0   # seconds failed starts took since the last good one
        self._seq = 0   # request id the worker echoes: a reply for another request is refused
        self._scan: Any = None
        self.error: str | None = None
        try:
            mod = importlib.import_module(module)
            scan = getattr(mod, "scan")
            if not callable(scan):
                raise TypeError("scan is not callable")
            self._scan = scan
        except Exception as e:  # noqa: BLE001 - any failure means "unavailable"
            self.error = f"{type(e).__name__}: {e}"

    @property
    def available(self) -> bool:
        return self._scan is not None

    def scan(self, text: str) -> tuple[list[FindingView], str | None]:
        """Findings (sorted by offset) and an error string when the scan failed. In process, no
        time cap (the attack scorer, `mast config check`); like :meth:`scan_async` it also scans
        the last EDGE_CHARS of a text longer than ``max_scan_chars``."""
        if self._scan is None:
            return [], self.error
        try:
            out = self._views(self._scan(text[: self.max_scan_chars], max_findings=self.max_findings,
                                         **self.scan_kwargs))
            if len(text) > self.max_scan_chars:
                t0 = len(text) - EDGE_CHARS
                tail = self._views(self._scan(text[t0:], max_findings=self.max_findings, **self.scan_kwargs))
                out = _merge(out, [_shift(f, t0) for f in tail], self.max_scan_chars, self.max_findings)
        except Exception as e:  # noqa: BLE001
            return unscanned(0, len(text), f"scan_failed:{type(e).__name__}")
        out.sort(key=lambda f: (f.offset, f.length, f.rule_id))
        return out, None

    def _views(self, raw: Any) -> list[FindingView]:
        out = []
        for f in list(raw)[: self.max_findings]:
            sev = str(getattr(f, "severity", "low"))
            out.append(FindingView(
                rule_id=str(getattr(f, "rule_id", "?")), family=str(getattr(f, "family", "?")),
                offset=int(getattr(f, "offset", 0)), length=int(getattr(f, "length", 0)),
                severity=sev if sev in SEVERITIES else "low"))
        return out

    # --- out-of-process scanning --------------------------------------------------
    async def scan_async(self, text: str, timeout: float | None = None) -> tuple[list[FindingView], str | None]:
        """Like :meth:`scan`, but in the worker process under a time cap, so a slow scanner
        (a regex holding the GIL) cannot stall the gateway.

        A text longer than 2 * EDGE_CHARS is scanned in two passes under the one cap: its first
        and last EDGE_CHARS first (a payload at either end is always seen), then the whole
        text (its first ``max_scan_chars``). Fail closed: when a pass times out or fails, the
        part left unscanned gets one ``high`` finding of family ``unscanned`` (see
        :func:`unscanned`) and the error is returned (``scan_timeout`` / ``scan_queue`` /
        ``scan_failed:...``).

        The cap (``timeout``: seconds, or :meth:`ScanBudget.left` to share one cap among the scans
        of a result) counts only the time the worker has the request. Waiting for other requests
        has its own limit (:data:`MAX_WAIT`), reported as ``scan_queue``."""
        if self._scan is None:
            return [], self.error
        if not text:
            return [], None
        if timeout is None:
            await self.start()   # a worker (re)start is not charged to the cap (own WORKER_START_TIMEOUT)
            timeout = self.scan_timeout
        budget = timeout.budget if isinstance(timeout, _Left) else ScanBudget(timeout)
        n = len(text)
        edge: list[FindingView] | None = None
        joined = edge_text(text)
        if joined is not None:
            got, err = await self._request(joined, budget)
            if err:
                return unscanned(0, n, err)
            edge = edge_findings(got, n)
        got, err = await self._request(text[: self.max_scan_chars], budget)
        if err:
            return partial(edge, n, err, self.max_findings)
        if edge is not None and n > self.max_scan_chars:
            got = _merge(got, edge, self.max_scan_chars, self.max_findings)
        got.sort(key=lambda f: (f.offset, f.length, f.rule_id))
        return got, None

    async def _turn(self, budget: ScanBudget) -> bool:
        """Take the lock (first come, first served); False: the result has waited long enough."""
        if self._lock is None:
            self._lock = anyio.Lock()
        try:
            self._lock.acquire_nowait()
            return True
        except anyio.WouldBlock:
            pass
        left = max(self.MAX_WAIT, 4 * self.scan_timeout) - budget.waited
        if left <= 0:
            return False
        wait = _Wait(left, self.WORKER_START_TIMEOUT - budget.stood)
        got = False
        if self._starts:
            wait.pause()
        else:
            wait.run()
        self._waits.add(wait)
        try:
            with wait.scope:
                await self._lock.acquire()
                got = True
        finally:
            self._waits.discard(wait)
            wait.pause()
            budget.waited += wait.spent
            budget.stood += wait.stood
        return got

    async def _request(self, part: str, budget: ScanBudget) -> tuple[list[FindingView], str | None]:
        """One scan in the worker under what is left of ``budget``: (findings, None) or ([], error)."""
        if budget.worker_left() <= 0:
            return [], "scan_timeout"
        if not await self._turn(budget):
            return [], "scan_queue"   # the worker is busy with others, not stuck: leave it alone
        try:
            return await self._exchange(part, budget)
        finally:
            self._lock.release()

    async def _exchange(self, part: str, budget: ScanBudget) -> tuple[list[FindingView], str | None]:
        """Send one request and read its reply (the caller holds the lock)."""
        self._blame_exit()
        if budget.crashes > self.MAX_RESTARTS:
            return [], budget.crash
        if self._given_up():
            return [], "scan_failed:worker_unavailable"
        if not self._ready():
            if budget.stood >= self.WORKER_START_TIMEOUT:
                return [], "scan_queue"   # others crash one worker after the other
            began = time.monotonic()
            try:
                await self._ensure_worker()   # not charged to the cap
            except Exception as e:  # noqa: BLE001
                return [], f"scan_failed:worker_{type(e).__name__}"
            finally:
                budget.stood += time.monotonic() - began
        self._last = budget
        self._seq += 1
        rid = self._seq
        began = time.monotonic()
        try:
            with anyio.fail_after(budget.worker_left()):
                await self._proc.stdin.send(
                    json.dumps({"id": rid, "text": part}, ensure_ascii=True).encode() + b"\n")
                line = await self._reader.receive_until(b"\n", self.MAX_REPLY_BYTES)
        except TimeoutError:
            await self._kill()
            return [], "scan_timeout"
        except Exception as e:  # noqa: BLE001 - worker crashed or replied garbage
            await self._kill()
            return [], budget.crashed(f"scan_failed:worker_{type(e).__name__}")
        except BaseException:
            # Cancelled mid-scan: the worker still owes a reply that the next scan would
            # read as its own. Replace the worker.
            await self._kill()
            raise
        finally:
            budget.charge(time.monotonic() - began)
        try:
            reply = json.loads(line)
            if not isinstance(reply, dict):
                raise TypeError("reply is not an object")
        except Exception as e:  # noqa: BLE001
            await self._kill()
            return [], budget.crashed(f"scan_failed:reply_{type(e).__name__}")
        # Only this request's reply counts: anything else (a late ready line, the reply to
        # an earlier request) means the stream is out of step. Fail closed, replace the worker.
        rid_got = reply.get("id")
        if (type(rid_got) is not int or rid_got != rid
                or not isinstance(reply.get("findings"), list)):
            await self._kill()
            return [], budget.crashed("scan_failed:reply_desync")
        try:
            out = [self._finding(x) for x in reply["findings"][: self.max_findings]]
            err = reply.get("error")
        except Exception as e:  # noqa: BLE001
            return [], f"scan_failed:reply_{type(e).__name__}"
        if isinstance(err, str) and err:
            return [], err
        return out, None

    @staticmethod
    def _finding(x: Any) -> FindingView:
        rule_id, family, offset, length, sev = x
        if not (isinstance(offset, int) and isinstance(length, int)) or isinstance(offset, bool):
            raise TypeError("offset/length must be integers")
        return FindingView(rule_id=str(rule_id), family=str(family), offset=offset, length=length,
                           severity=sev if sev in SEVERITIES else "low")

    async def start(self) -> None:
        """Wait until the worker is ready, starting it if need be (best effort; scans retry).
        Returns at once when it is running or has been given up, and when a request that stands
        before the caller will start it (this call must not wait behind scans without a limit)."""
        if self._scan is None:
            return
        if self._ready():
            return   # do not queue behind a running scan
        if self._lock is None:
            self._lock = anyio.Lock()
        if self._lock.locked():
            task = self._pending_start()
            if task is not None:
                with contextlib.suppress(Exception):   # its starter counts the failure
                    await asyncio.shield(task)
            return
        async with self._lock:
            if self._given_up():
                return   # given up: scans report scan_failed:worker_unavailable
            try:
                await self._ensure_worker()
            except Exception:  # noqa: BLE001 - the failed start has killed its worker
                pass

    def _ready(self) -> bool:
        # a worker whose start is pending has a process, but is not ready
        return self._pending_start() is None and self._proc is not None and self._proc.returncode is None

    def _blame_exit(self) -> None:
        """A worker that died after its reply counts as a crash of the result it served last,
        whoever finds it."""
        if self._last is not None and self._proc is not None and self._proc.returncode is not None:
            self._last.crashed("scan_failed:worker_exited")
            self._last = None

    def _given_up(self) -> bool:
        if self._proc is not None and self._proc.returncode is None:
            return False
        return (self._start_failures >= self.MAX_START_FAILURES
                or self.WORKER_START_TIMEOUT - self._start_spent < 0.05)

    def _pending_start(self) -> asyncio.Task[None] | None:
        task = self._starting
        if task is None or task.done():
            return None
        try:
            return task if task.get_loop() is asyncio.get_running_loop() else None
        except RuntimeError:
            return None

    async def _ensure_worker(self) -> None:
        """A start runs in a task owned by the hook; callers only wait for it. A caller that is
        cancelled neither stops the start nor counts against a limit, the next one joins it."""
        task = self._pending_start()
        if task is None:
            # (a worker whose start is pending has a process, but is not ready: checked first)
            if self._proc is not None and self._proc.returncode is None:
                return
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:   # not asyncio: no shared start
                await self._start_worker()
                return
            task = self._starting = loop.create_task(self._start_worker(), name="mast-scan-worker-start")
            # retrieved here too: every waiter may have been cancelled
            task.add_done_callback(lambda t: None if t.cancelled() else t.exception())
        await asyncio.shield(task)

    async def _start_worker(self) -> None:
        self._starts += 1   # nobody's wait for the worker runs meanwhile
        for w in self._waits:
            w.pause()
        try:
            await self._start_worker_now()
        finally:
            self._starts -= 1
            if not self._starts:
                for w in self._waits:
                    w.run()

    async def _start_worker_now(self) -> None:
        self._blame_exit()
        if self._proc is not None:
            await self._kill()
        began = anyio.current_time()
        try:
            await self._spawn()
        except Exception:
            self._start_failures += 1
            self._start_spent += anyio.current_time() - began
            await self._kill()
            raise
        except BaseException:
            # A start cut short (aclose, the loop shutting down) leaves a worker that may still
            # send its ready line, which the next scan would read as its reply (fail open).
            # Never keep it. _kill shields its own wait. It is not a start failure.
            await self._kill()
            raise
        self._start_failures = 0
        self._start_spent = 0.0

    async def _spawn(self) -> None:
        root = str(Path(__file__).resolve().parents[2])  # the directory that holds the mast package
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([root] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
        proc = await anyio.open_process(list(self.worker_cmd),
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, env=env)
        self._proc, self._reader = proc, BufferedByteReceiveStream(proc.stdout)
        self._guard = self._guard_worker(proc)
        init = {"module": self.module, "max_findings": self.max_findings,
                "max_scan_chars": self.max_scan_chars, "scan_kwargs": self.scan_kwargs,
                "sys_path": [p for p in sys.path if isinstance(p, str)]}
        with anyio.fail_after(self.WORKER_START_TIMEOUT - self._start_spent):
            await proc.stdin.send(json.dumps(init, ensure_ascii=True).encode() + b"\n")
            ready = json.loads(await self._reader.receive_until(b"\n", self.MAX_REPLY_BYTES))
        if not ready.get("ready"):
            raise RuntimeError("indicators unavailable in the worker")

    def _guard_worker(self, proc: Any) -> asyncio.Task[None] | None:
        """A worker must not outlive the event loop it was started in. A caller that never calls
        :meth:`aclose` (a library user, a test) would leave the process running and its pipe
        transports bound to a closed loop; their ``__del__`` then fails at garbage collection
        ("Event loop is closed"). ``asyncio.run`` / ``anyio.run`` cancel the tasks still pending
        before they close the loop: this guard waits for that cancellation and then stops the
        worker the way :meth:`_kill` does. :meth:`_kill` detaches the worker first, so a guard
        cancelled by it has nothing to do. Not on asyncio (trio): no guard."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return None

        async def guard() -> None:
            try:
                await loop.create_future()   # never set: only cancellation ends the wait
            except asyncio.CancelledError:
                if self._proc is proc:       # still ours: the loop is shutting down without aclose
                    self._proc, self._reader, self._guard = None, None, None
                    try:
                        if proc.returncode is None:
                            proc.kill()
                        await asyncio.wait_for(proc.wait(), 5)
                        await proc.aclose()
                    except BaseException:  # noqa: BLE001 - best effort while the loop closes
                        pass
                raise

        task = loop.create_task(guard(), name="mast-scan-worker-guard")
        _GUARDS.add(task)
        task.add_done_callback(_GUARDS.discard)
        return task

    async def _kill(self) -> None:
        proc, self._proc, self._reader = self._proc, None, None
        guard, self._guard = self._guard, None
        # A guard loop that is closed or idle (not running) will never finish this worker's
        # transport futures: awaiting them from here would hang (shielded, so uncancellable).
        dead_loop = guard is not None and (
            guard.get_loop().is_closed() or not guard.get_loop().is_running())
        if guard is not None:
            _drop_guard(guard)   # the worker is detached above: the guard leaves it to us
        if proc is None:
            return
        if dead_loop:
            # Started in a loop that was closed or left idle without stopping it: its transports
            # cannot be awaited from here (proc.wait() would never finish). Kill it, reap it by pid.
            await _kill_orphan(proc)
            return
        with anyio.CancelScope(shield=True):
            try:
                if proc.returncode is None:
                    proc.kill()
                with anyio.move_on_after(5):
                    await proc.wait()
                with anyio.move_on_after(2):   # bounded: a foreign loop must not hang the scan
                    await proc.aclose()
            except Exception:  # noqa: BLE001
                pass

    async def aclose(self) -> None:
        try:
            task = self._pending_start()
            if task is not None:
                task.cancel()
                with anyio.CancelScope(shield=True):
                    await asyncio.wait([task], timeout=10)
            await self._kill()
        finally:
            for c in self.companions:
                await c.aclose()
