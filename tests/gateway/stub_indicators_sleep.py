"""Indicators stub whose scans take a chosen time (the largest ``SLEEP<ms>;`` in the text) or end the
worker: ``CRASH;`` at once, ``LATECRASH;`` soon after the reply."""
from __future__ import annotations

import os
import re
import threading
import time

from tests.gateway.stub_indicators import Finding, scan as _fast_scan

SLEEP = re.compile(r"SLEEP(\d{1,5});")


def scan(text: str, *, max_findings: int = 64) -> list[Finding]:
    if "LATECRASH;" in text:
        threading.Timer(0.1, os._exit, (3,)).start()
    elif "CRASH;" in text:
        os._exit(3)
    time.sleep(max((int(m) for m in SLEEP.findall(text)), default=0) / 1000)
    return _fast_scan(text, max_findings=max_findings)
