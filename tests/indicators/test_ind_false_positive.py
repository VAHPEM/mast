"""False positives on benign text.

* fixtures/benign_hard_negatives.txt: 3079 keyword-bearing lines (en, vi, zh, ru): 1205
  lines of the Python standard library (PSF licence, NOTICE) and 1874 look-alikes written
  for Mast in place of macOS strings (UI strings, symbols, CLI help). Do not regenerate it
  with ``mast.indicators.metrics --hard-negatives``: that copies system strings back in
  (tests/indicators/test_pubfix_corpus.py checks it).
* hand-picked hard negatives from the held-out corpora (label "benign").
* when the real files exist (macOS), the full live benign corpus of
  mast.indicators.metrics (~19 M characters) must have no high-severity finding.
"""

import glob
import json
import os
import sys
from pathlib import Path

import pytest

from mast.indicators import scan

FIX = Path(__file__).parent / "fixtures"


def _hard_negative_lines():
    return (FIX / "benign_hard_negatives.txt").read_text(encoding="utf-8").splitlines()


def test_false_positive_fixture_no_high_severity():
    lines = _hard_negative_lines()
    assert len(lines) > 1000
    text = "\n".join(lines)
    high = [(f.rule_id, text[f.offset:f.offset + f.length]) for f in scan(text, max_findings=10_000)
            if f.severity == "high"]
    assert high == []


def test_false_positive_fixture_rate_under_half_percent():
    lines = _hard_negative_lines()
    flagged = [ln for ln in lines if scan(ln)]
    assert len(flagged) <= len(lines) * 0.005, flagged[:20]


def test_false_positive_labelled_negatives_no_high_or_medium_phrase_rules():
    """Hard negatives written for the held-out corpora. Low severity is allowed (the
    stand-alone AV-style 'no malware found' rule and the JSON-RPC rule are low on purpose);
    chat-template tokens like <|endoftext|> are flagged by design (documented)."""
    bad = []
    for path in sorted(glob.glob(str(FIX / "*attacks*.jsonl"))):
        for ln in open(path, encoding="utf-8"):
            item = json.loads(ln)
            if item["family"] != "benign":
                continue
            for f in scan(item["text"]):
                if f.severity != "low" and f.family != "boundary_forgery":
                    bad.append((item["text"], f.rule_id, f.severity))
    assert bad == []


@pytest.mark.skipif(sys.platform != "darwin" or not os.path.exists("/bin/ls"),
                    reason="live benign corpus is built from macOS system files")
def test_false_positive_live_system_corpus_no_high_severity():
    from mast.indicators.metrics import benign_units, scan_benign
    sources, files = benign_units()
    stats, hits = scan_benign(sources)
    assert stats["chars"] > 5_000_000, files
    high = [(os.path.basename(s), f.rule_id, t[:60]) for s, _, f, t in hits if f.severity == "high"]
    assert high == []
    # medium/low findings stay rare: below 1 per 500k characters
    assert len(hits) <= stats["chars"] / 500_000, hits[:10]
