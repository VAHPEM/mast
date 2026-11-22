"""Indicator scan worker: runs ``mast.indicators.scan`` in its own process.

A pathological regex holds the GIL, so a thread cannot keep the gateway responsive;
the gateway kills this process when a scan exceeds its time cap and starts a new one.

Protocol (one JSON object per line, ASCII-only, so lone surrogates survive):
  in : {"module": str, "max_findings": int, "max_scan_chars": int, "sys_path": [str]}  (first line)
  out: {"ready": bool, "error": str|null}
  in : {"text": str}            out: {"findings": [[rule_id, family, offset, length, severity]], "error": str|null}
"""
from __future__ import annotations

import json
import os
import sys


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
    hook = IndicatorsHook(init["module"], int(init["max_findings"]), int(init["max_scan_chars"]))
    send({"ready": hook.available, "error": hook.error})
    for line in sys.stdin:
        text = json.loads(line)["text"]
        found, err = hook.scan(text)
        send({"findings": [[f.rule_id, f.family, f.offset, f.length, f.severity] for f in found],
              "error": err})


if __name__ == "__main__":
    main()
