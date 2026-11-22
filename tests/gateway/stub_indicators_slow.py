"""Indicators stub with a catastrophic regex (holds the GIL for many seconds on 'SLOWSCAN')."""
from __future__ import annotations

import re

from tests.gateway.stub_indicators import Finding, scan as _fast_scan

CATASTROPHIC = re.compile(r"(a+)+$")


def scan(text: str, *, max_findings: int = 64) -> list[Finding]:
    if "SLOWSCAN" in text:
        CATASTROPHIC.match("a" * 29 + "b")  # ~10+ s of backtracking, GIL held
    if "PRINTSCAN" in text:
        print("noise on stdout from the scanner")  # must not corrupt the worker protocol
    return _fast_scan(text, max_findings=max_findings)
