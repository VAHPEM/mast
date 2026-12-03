"""Indicators stub whose worker start is artificially slow: the warm-up scan blocks until the file
named by ``MAST_TEST_SCAN_GATE`` exists, so a test decides when the scanner is ready."""
from __future__ import annotations

import os
import time

from mast.gateway.scan_worker import WARMUP_TEXT
from tests.gateway.stub_indicators import Finding, scan as _fast_scan


def scan(text: str, *, max_findings: int = 64) -> list[Finding]:
    gate = os.environ.get("MAST_TEST_SCAN_GATE")
    if text == WARMUP_TEXT and gate:
        while not os.path.exists(gate):
            time.sleep(0.02)
    return _fast_scan(text, max_findings=max_findings)
