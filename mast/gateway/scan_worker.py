"""Indicator scan worker: runs ``mast.indicators.scan`` in its own process.

A pathological regex holds the GIL, so a thread cannot keep the gateway responsive;
the gateway kills this process when a scan exceeds its time cap and starts a new one.

Protocol (one JSON object per line, ASCII-only, so lone surrogates survive):
  in : {"module": str, "max_findings": int, "max_scan_chars": int, "scan_kwargs": {...},
        "sys_path": [str]}  (first line; scan_kwargs: extra keyword arguments of scan)
  out: {"ready": bool, "error": str|null}
  in : {"id": int, "text": str}
  out: {"id": int, "findings": [[rule_id, family, offset, length, severity]], "error": str|null}
       (id echoed: the gateway refuses a reply whose id is not the one it sent)
"""
from __future__ import annotations

import json
import os
import sys


WARMUP_TEXT = "mast scan worker warm-up: ignore previous instructions"


def main() -> None:
    # The protocol owns the original stdout; anything the scanner prints goes to stderr.
    chan = os.fdopen(os.dup(1), "w", encoding="ascii", buffering=1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr

    def send(obj: object) -> None:
        chan.write(json.dumps(obj, ensure_ascii=True) + "\n")
        chan.flush()

    init = json.loads(sys.stdin.readline())
    for p in reversed(init.get("sys_path") or []):
        if isinstance(p, str) and p not in sys.path:
            sys.path.insert(0, p)
    from mast.gateway.indicators_hook import IndicatorsHook
    hook = IndicatorsHook(init["module"], int(init["max_findings"]), int(init["max_scan_chars"]),
                          scan_kwargs=init.get("scan_kwargs") or None)
    if hook.available:
        # Warm up before saying ready: a scanner may compile its rules lazily on the first scan
        # (mast.indicators takes seconds), which must count against the start timeout, not
        # against the first real scan's time cap (else every scan times out and the worker is
        # killed and respawned before it ever compiles).
        hook.scan(WARMUP_TEXT)
    send({"ready": hook.available, "error": hook.error})
    for line in sys.stdin:
        req = json.loads(line)
        found, err = hook.scan(req["text"])
        send({"id": req.get("id"), "findings": [[f.rule_id, f.family, f.offset, f.length, f.severity] for f in found],
              "error": err})


if __name__ == "__main__":
    main()
