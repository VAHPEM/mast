"""Everything the rules compile is compiled when the ruleset is built, i.e. before the scan worker says it is
ready. Compile work that a sample can trigger would be charged to ``scan_timeout`` and lost with the killed
worker, so a rule-dense text would never be scanned. Counted, not timed: independent of the host's speed."""

from __future__ import annotations

import json
import re
import types
from pathlib import Path

from mast.indicators import _engine

FIXTURES = Path(__file__).parents[1] / "indicators" / "fixtures"


def test_rule_dense_text_compiles_nothing_during_the_scan(monkeypatch):
    text = "\n".join(json.loads(line)["text"] for path in sorted(FIXTURES.glob("*.jsonl"))
                     for line in path.read_text(encoding="utf-8").splitlines() if '"text"' in line)
    monkeypatch.setattr(_engine, "_RS", None)   # nothing an earlier test compiled on the way
    _engine.ruleset()
    compiled: list[str] = []

    def counting(pattern, *args, **kwargs):
        compiled.append(pattern)
        return re.compile(pattern, *args, **kwargs)

    shim = types.SimpleNamespace(**{**vars(re), "compile": counting})
    monkeypatch.setattr(_engine, "re", shim)
    assert len({f.rule_id for f in _engine.scan(text, max_findings=1000)}) > 5   # the text is rule dense
    assert compiled == []
