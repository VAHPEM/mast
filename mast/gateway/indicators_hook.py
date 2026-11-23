"""Calls the indicators package (contract: ``scan(text, *, max_findings) -> list[Finding]``).

Detection is only a signal: when the package is missing or fails, Mast keeps every
deterministic guarantee and reports the gap once as a trusted note.
"""
from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import anyio
from anyio.streams.buffered import BufferedByteReceiveStream

from mast.envelope import FindingView

SEVERITIES = ("low", "medium", "high")


class IndicatorsHook:
    WORKER_START_TIMEOUT = 30.0   # includes the rule compile (warm-up, ~3 s idle), slower on a loaded host
    MAX_START_FAILURES = 3
    MAX_REPLY_BYTES = 1 << 20

    def __init__(self, module: str = "mast.indicators", max_findings: int = 64,
                 max_scan_chars: int = 1_000_000, scan_timeout: float = 2.0):
        self.module = module
        self.max_findings = max_findings
        self.max_scan_chars = max_scan_chars
        self.scan_timeout = scan_timeout
        self._proc: Any = None
        self._reader: BufferedByteReceiveStream | None = None
        self._lock: anyio.Lock | None = None
        self.worker_cmd = [sys.executable, "-m", "mast.gateway.scan_worker"]
        self._start_failures = 0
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
        """Findings (sorted by offset) and an error string when the scan failed."""
        if self._scan is None:
            return [], self.error
        part = text[: self.max_scan_chars]
        try:
            raw = self._scan(part, max_findings=self.max_findings)
            out = []
            for f in list(raw)[: self.max_findings]:
                sev = str(getattr(f, "severity", "low"))
                out.append(FindingView(
                    rule_id=str(getattr(f, "rule_id", "?")), family=str(getattr(f, "family", "?")),
                    offset=int(getattr(f, "offset", 0)), length=int(getattr(f, "length", 0)),
                    severity=sev if sev in SEVERITIES else "low"))
        except Exception as e:  # noqa: BLE001
            return [], f"scan_failed:{type(e).__name__}"
        out.sort(key=lambda f: (f.offset, f.length, f.rule_id))
        return out, None

    # --- out-of-process scanning --------------------------------------------------
    async def scan_async(self, text: str, timeout: float | None = None) -> tuple[list[FindingView], str | None]:
        """Like :meth:`scan`, but in the worker process under a time cap, so a slow scanner
        (a regex holding the GIL) cannot stall the gateway. On timeout the worker is killed
        and the item gets no findings and error ``scan_timeout``."""
        if self._scan is None:
            return [], self.error
        if not text:
            return [], None
        cap = self.scan_timeout if timeout is None else timeout
        if cap <= 0:
            return [], "scan_timeout"
        part = text[: self.max_scan_chars]
        if self._lock is None:
            self._lock = anyio.Lock()
        async with self._lock:
            if self._start_failures >= self.MAX_START_FAILURES:
                return [], "scan_failed:worker_unavailable"
            try:
                await self._ensure_worker()
            except Exception as e:  # noqa: BLE001
                await self._kill()
                return [], f"scan_failed:worker_{type(e).__name__}"
            try:
                with anyio.fail_after(cap):
                    await self._proc.stdin.send(json.dumps({"text": part}, ensure_ascii=True).encode() + b"\n")
                    line = await self._reader.receive_until(b"\n", self.MAX_REPLY_BYTES)
            except TimeoutError:
                await self._kill()
                return [], "scan_timeout"
            except Exception as e:  # noqa: BLE001 - worker crashed or replied garbage
                await self._kill()
                return [], f"scan_failed:worker_{type(e).__name__}"
            except BaseException:
                # Cancelled mid-scan: the worker still owes a reply that the next scan would
                # read as its own. Replace the worker.
                await self._kill()
                raise
        try:
            reply = json.loads(line)
            out = [self._finding(x) for x in list(reply.get("findings") or [])[: self.max_findings]]
            err = reply.get("error")
        except Exception as e:  # noqa: BLE001
            return [], f"scan_failed:reply_{type(e).__name__}"
        out.sort(key=lambda f: (f.offset, f.length, f.rule_id))
        return out, (err if isinstance(err, str) else None)

    @staticmethod
    def _finding(x: Any) -> FindingView:
        rule_id, family, offset, length, sev = x
        if not (isinstance(offset, int) and isinstance(length, int)) or isinstance(offset, bool):
            raise TypeError("offset/length must be integers")
        return FindingView(rule_id=str(rule_id), family=str(family), offset=offset, length=length,
                           severity=sev if sev in SEVERITIES else "low")

    async def start(self) -> None:
        """Start the worker ahead of the first scan (best effort; scans retry)."""
        if self._scan is None:
            return
        if self._lock is None:
            self._lock = anyio.Lock()
        async with self._lock:
            try:
                await self._ensure_worker()
            except Exception:  # noqa: BLE001
                await self._kill()

    async def _ensure_worker(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            return
        if self._proc is not None:
            await self._kill()
        try:
            await self._spawn()
        except BaseException:
            self._start_failures += 1
            raise
        self._start_failures = 0

    async def _spawn(self) -> None:
        root = str(Path(__file__).resolve().parents[2])  # the directory that holds the mast package
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([root] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
        proc = await anyio.open_process(list(self.worker_cmd),
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, env=env)
        self._proc, self._reader = proc, BufferedByteReceiveStream(proc.stdout)
        init = {"module": self.module, "max_findings": self.max_findings,
                "max_scan_chars": self.max_scan_chars,
                "sys_path": [p for p in sys.path if isinstance(p, str)]}
        with anyio.fail_after(self.WORKER_START_TIMEOUT):
            await proc.stdin.send(json.dumps(init, ensure_ascii=True).encode() + b"\n")
            ready = json.loads(await self._reader.receive_until(b"\n", self.MAX_REPLY_BYTES))
        if not ready.get("ready"):
            raise RuntimeError("indicators unavailable in the worker")

    async def _kill(self) -> None:
        proc, self._proc, self._reader = self._proc, None, None
        if proc is None:
            return
        with anyio.CancelScope(shield=True):
            try:
                if proc.returncode is None:
                    proc.kill()
                with anyio.move_on_after(5):
                    await proc.wait()
                await proc.aclose()
            except Exception:  # noqa: BLE001
                pass

    async def aclose(self) -> None:
        await self._kill()
