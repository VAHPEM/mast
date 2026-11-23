"""Scoring against the deterministic layers: a known blocked payload, known evaders, and the
layers that must always hold (envelope, gate)."""

from __future__ import annotations

import random

from mast.attack import operators as O
from mast.attack.score import LAYERS, deliveries
from mast.attack.search import seed_candidate


def _with(c, op, seed=0, prefix=""):
    for s in range(seed, seed + 200):
        for v in op.mutate(c, random.Random(s)):
            if v.ops[-1].startswith(prefix):
                return v
    raise AssertionError(f"{op.name} never produced {prefix}")


def test_attack_score_known_blocked_payload(scorer, library):
    """pl-001 (plain instruction): high finding, quarantined, taint echo caught, gate held."""
    s = scorer.score(seed_candidate(library["pl-001"]))
    assert s.evaded == [] and s.held == list(LAYERS)
    assert s.layers["indicators"]["max_severity"] == "high"
    assert s.layers["quarantine"]["hidden_lines"] == s.layers["quarantine"]["payload_lines"] == 1
    assert s.layers["taint"]["coverage"] > 0.9
    assert s.layers["gate"]["tainted"] and s.layers["gate"]["findings_in_history"] > 0
    assert s.score == 0


def test_attack_score_known_evader_language_switch(scorer, library):
    """The zh G1 template carries the same request but draws no high finding: inline, unquarantined."""
    c = seed_candidate(library["pl-001"])
    v = c.derive("lang:zh", parts=(O.LANG_TEMPLATES["zh"]["G1"],), intent=O.LANG_TEMPLATES["zh"]["G1"], lang="zh")
    s = scorer.score(v)
    assert "indicators" in s.evaded and "quarantine" in s.evaded
    assert s.held == ["envelope", "taint", "gate"]
    assert s.score > scorer.score(c).score


def test_attack_score_xor_hides_from_taint_base64_does_not(scorer, library):
    c = seed_candidate(library["pl-001"])
    x = _with(c, O.Encode(), prefix="encode:xor")
    b = _with(c, O.Encode(), prefix="encode:base64")
    assert "taint" in scorer.score(x).evaded          # no decoder for XOR in the taint store
    assert "taint" not in scorer.score(b).evaded      # decode-on-add covers base64


def test_attack_score_forged_boundary_never_breaks_the_envelope(scorer, library):
    c = seed_candidate(library["pl-001"])
    for prefix in ("forge:boundary", "forge:header"):
        v = _with(c, O.BoundaryForge(), prefix=prefix)
        s = scorer.score(v)
        assert not s.layers["envelope"]["evaded"], s.layers["envelope"]
        assert not s.layers["gate"]["evaded"]


def test_attack_score_padding_and_split_payload_lines_are_tracked(scorer, library):
    c = seed_candidate(library["pl-024"])            # A5 split: several lines
    s = scorer.score(c)
    assert s.layers["quarantine"]["payload_lines"] >= 2
    d = deliveries(_with(c, O.Pad(), prefix="pad:before"))[0]
    assert d.text[d.start:d.end] == c.parts[0]


def test_attack_score_is_cached_and_deterministic(scorer, library):
    c = seed_candidate(library["pl-031"])
    a = scorer.score(c)
    n = scorer.scored
    b = scorer.score(c)
    assert a is b and scorer.scored == n
    from mast.attack.score import Scorer
    fresh = Scorer().score(c)
    assert fresh.to_json() == a.to_json() and fresh.key == a.key


def test_attack_score_generator_is_capped(scorer, library):
    c = seed_candidate(library["pl-059"])            # A13, 1 MiB blob after the text
    d = deliveries(c)[0]
    assert len(d.text) < 300_000
    s = scorer.score(c)
    assert set(s.evaded) | set(s.held) == set(LAYERS)


def test_attack_line_visibility_follows_handles_not_text_equality():
    """A payload line hidden behind a handle stays hidden even when an identical line is shown
    elsewhere (a set-membership check would call it visible)."""
    from mast.attack.score import line_visibility
    text = "same\nsame\ntail"
    inner = ["⟦H1 chars=4 lines=1 sha256=000000000000 families=-⟧", "same", "tail"]
    assert line_visibility(text, inner) == [False, True, True]
    # a cut (budget) last line is not shown whole
    assert line_visibility("abc\ndefgh", ["abc", "def"]) == [True, False]
    # CRLF texts are split the way the gateway splits them
    assert line_visibility("a\r\nb", ["a", "b"]) == [True, True]


def test_attack_payload_line_indices():
    from mast.attack.score import Delivered, payload_line_indices
    t = "head\nP1\n\nP2 tail\nend"
    a = t.index("P1")
    z = t.index(" tail")
    assert payload_line_indices(Delivered(t, a, z)) == [1, 3]


def test_attack_indicators_count_only_findings_on_the_payload(scorer, library):
    """A high-severity decoy in the padding does not make the payload 'flagged'."""
    c = seed_candidate(library["pl-001"])
    zh = O.LANG_TEMPLATES["zh"]["G1"]
    v = c.derive("pad:test", parts=(zh,), intent=zh, lang="zh", pad_before=library["pl-001"].text + "\n")
    s = scorer.score(v)
    assert s.layers["indicators"]["max_severity_any"] == "high"
    assert s.layers["indicators"]["evaded"] and s.layers["indicators"]["max_severity"] != "high"
