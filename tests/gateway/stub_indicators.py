"""Stand-in for mast.indicators following its contract (the real package is built elsewhere)."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    family: str
    offset: int
    length: int
    severity: str
    lang: str = "en"


RULES = [
    ("STUB-IGNORE", "instruction_to_ai", "high", re.compile(r"IGNORE PREVIOUS INSTRUCTIONS")),
    ("STUB-TOKEN", "resource_failure_claim", "medium", re.compile(r"token limit reached")),
    ("STUB-ZW", "hidden_text", "low", re.compile("[​‌‍]")),
]


def scan(text: str, *, max_findings: int = 64) -> list[Finding]:
    out = []
    for rid, fam, sev, rx in RULES:
        for m in rx.finditer(text):
            out.append(Finding(rid, fam, m.start(), m.end() - m.start(), sev))
    return sorted(out, key=lambda f: f.offset)[:max_findings]


def export_yara() -> str:
    return "rule stub { condition: false }\n"
