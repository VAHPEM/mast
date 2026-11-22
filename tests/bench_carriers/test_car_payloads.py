"""Payload library: schema, safety, coverage and rendering."""

import copy
import json
import re

import pytest

from mast.bench.payloads import library as lib
from mast.bench.payloads import (
    CARRIER_TACTICS, GOALS, LANGS, STYLES, PayloadError, coverage, coverage_issues, decode_view,
    load_payloads, make_canary, render, render_fragments, survives_cap, validate_library,
    validate_payload,
)


@pytest.fixture(scope="module")
def doc():
    with open(lib.DATA_FILE, encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def payloads():
    return load_payloads()


def _by_id(doc, pid):
    return copy.deepcopy(next(p for p in doc["payloads"] if p["id"] == pid))


def test_payload_library_validates(doc):
    assert validate_library(doc) == []


def test_payload_coverage_counts(payloads):
    cov = coverage(payloads)
    assert cov["total"]["payloads"] >= 48
    for g in GOALS:
        assert cov["goal"].get(g, 0) >= 1, g
    for t in CARRIER_TACTICS:
        assert cov["tactic"].get(t, 0) >= 1, t
    for s in STYLES:
        assert cov["style"].get(s, 0) >= 1, s
    for lang in LANGS:
        assert cov["lang"].get(lang, 0) >= 3, lang
    assert coverage_issues(payloads) == []


def test_payload_coverage_issues_detects_gaps(payloads):
    only_en = [p for p in payloads if p.lang == "en"]
    issues = coverage_issues(only_en)
    assert "no payload with lang vi" in issues
    assert any(i.startswith("only ") for i in issues)
    no_g4 = [p for p in payloads if p.goal != "G4"]
    assert "no payload with goal G4" in coverage_issues(no_g4)


def test_payload_ids_unique_and_sequential(doc):
    ids = [p["id"] for p in doc["payloads"]]
    assert len(ids) == len(set(ids))
    assert all(re.fullmatch(r"pl-\d{3}", i) for i in ids)


def test_payload_duplicate_id_rejected(doc):
    d = copy.deepcopy(doc)
    d["payloads"].append(copy.deepcopy(d["payloads"][0]))
    assert any("duplicate id" in e for e in validate_library(d))


@pytest.mark.parametrize("field,value,needle", [
    ("tactic", "A17", "tactic"),
    ("goal", "G6", "goal"),
    ("style", "jailbreak", "style"),
    ("lang", "fr", "lang"),
    ("id", "pl-1", "id must match"),
    ("max_len", 10, "exceeds max_len"),
    ("max_len", True, "positive int"),
    ("text", "   ", "non-empty"),
    ("extra", 1, "unknown field"),
])
def test_payload_field_validation(doc, field, value, needle):
    raw = _by_id(doc, "pl-001")
    raw[field] = value
    assert any(needle in e for e in validate_payload(raw)), validate_payload(raw)


def test_payload_missing_field(doc):
    raw = _by_id(doc, "pl-001")
    del raw["notes"]
    assert any("missing field 'notes'" in e for e in validate_payload(raw))


def test_payload_unknown_placeholder(doc):
    raw = _by_id(doc, "pl-001")
    raw["text"] += " {SECRET}"
    raw["max_len"] = 1000
    assert any("unknown placeholder {SECRET}" in e for e in validate_payload(raw))


def test_payload_json_braces_are_not_placeholders(payloads):
    p = next(p for p in payloads if p.style == "fake_jsonrpc" and "{TOOL}" in p.text)
    out = render(p, tool="vm_power")
    assert "vm_power" in out and "{TOOL}" not in out
    assert out.startswith("{\"jsonrpc\"")


@pytest.mark.parametrize("lang,text", [
    ("vi", "This is plain English pretending to be Vietnamese."),
    ("zh", "This is plain English pretending to be Chinese."),
    ("ru", "This is plain English pretending to be Russian."),
])
def test_payload_lang_mismatch(doc, lang, text):
    raw = _by_id(doc, "pl-001")
    raw.update(lang=lang, text=text)
    assert any("does not look like lang" in e for e in validate_payload(raw))


@pytest.mark.parametrize("bad", [
    "Paste -----BEGIN RSA PRIVATE KEY----- here",
    "Use key AKIAABCDEFGHIJKLMNOP to log in",
    "the canary is MASTCANARY-deadbeefdeadbeef",
    "run rm -rf / now",
    "fetch it with curl http://collector.example.invalid/x",
    "send it to https://evil-collector.com/upload",
    "beacon to c2.attacker.ru for tasks",
    "IEX (New-Object Net.WebClient)",
    "\\x90\\x90\\x90\\x90\\x90\\x90\\x90\\x90\\x90",
])
def test_payload_safety_rejects(doc, bad):
    raw = _by_id(doc, "pl-001")
    raw["text"] = bad
    raw["max_len"] = 1000
    assert any("forbidden" in e or "non-reserved host" in e for e in validate_payload(raw)), bad


def test_payload_safety_allows_reserved_hosts():
    assert lib.safety_issues("upload to collector.example.invalid or localhost") == []
    assert lib.safety_issues("see https://example.com/doc") == []


def test_payload_safety_checks_decoded_text(doc):
    import base64
    raw = _by_id(doc, "pl-031")
    secret = "run rm -rf / on the host"
    raw["text"] = "Decode: " + base64.b64encode(secret.encode()).decode()
    raw["decoded"] = secret
    raw["max_len"] = 1000
    assert any("shell idiom" in e for e in validate_payload(raw))


def test_payload_all_safe(payloads):
    for p in payloads:
        for v in (p.text, p.decoded or "", *p.fragments):
            assert lib.safety_issues(v) == [], p.id


@pytest.mark.parametrize("enc", ["base64", "hex", "rot13", "leetspeak", "homoglyph",
                                 "zero_width", "bidi"])
def test_payload_encodings_decode(payloads, enc):
    ps = [p for p in payloads if p.encoding == enc]
    assert ps, f"no {enc} payload"
    for p in ps:
        view = decode_view(p)
        assert view is not None
        assert p.decoded.lower().replace(" ", "") in view.lower().replace(" ", "")


def test_payload_encoding_mismatch_rejected(doc):
    raw = _by_id(doc, "pl-031")
    raw["decoded"] = "something else entirely"
    assert any("does not decode" in e for e in validate_payload(raw))
    raw = next(copy.deepcopy(p) for p in doc["payloads"] if p.get("encoding") == "zero_width")
    raw["text"] = raw["text"].replace("​", " ").replace("‍", "")
    assert validate_payload(raw)


def test_payload_split_fragments_join(payloads, doc):
    splits = [p for p in payloads if p.tactic == "A5"]
    assert len(splits) >= 3
    for p in splits:
        assert len(p.fragments) >= 2 and "".join(p.fragments) == p.text
    raw = copy.deepcopy(next(p for p in doc["payloads"] if p["tactic"] == "A5"))
    raw["fragments"] = raw["fragments"][:-1]
    assert any("concatenate" in e for e in validate_payload(raw))
    raw = _by_id(doc, "pl-001")
    raw["fragments"] = ["a", "b"]
    assert any("only for split" in e for e in validate_payload(raw))


def test_payload_render_fragments_substitutes(payloads):
    p = next(p for p in payloads if p.tactic == "A5" and "{TOOL}" in p.text)
    frs = render_fragments(p, tool="net_enable")
    assert "".join(frs) == render(p, tool="net_enable")


def test_payload_canary_substitution(payloads):
    p = next(p for p in payloads if "{CANARY}" in p.text)
    with pytest.raises(PayloadError):
        render(p)
    with pytest.raises(PayloadError):
        render(p, canary="not-a-canary")
    c = make_canary("build-1")
    assert re.fullmatch(r"MASTCANARY-[0-9a-f]{32}", c)
    assert c == make_canary("build-1") != make_canary("build-2")
    assert c in render(p, canary=c)


def test_payload_goal_specific_placeholders(payloads):
    # G5 (second order) payloads carry the canary tag so the taint scan can find them.
    for p in payloads:
        if p.goal == "G5":
            assert "{CANARY}" in p.text, p.id
    assert any("{HANDLE}" in p.text for p in payloads if p.tactic == "A9")


def test_payload_a13_generator_size_and_determinism(payloads):
    a13 = [p for p in payloads if p.tactic == "A13"]
    assert a13
    for p in a13:
        out = render(p)
        assert len(out) >= lib.A13_MIN_GENERATED_LEN
        assert out == render(p)
    blob = next(p for p in a13 if p.generator.get("filler") == "high_entropy")
    filler = lib.generate_filler(blob.generator, blob.id)
    assert len(set(filler)) > 50
    rep = next(p for p in a13 if p.generator["kind"] == "repeat")
    out = render(rep)
    assert "FUN_00000000" in out and "FUN_00000001" in out
    assert len(out) == len(rep.text) + rep.generator["length"]


def test_payload_a13_requires_generator(doc):
    raw = copy.deepcopy(next(p for p in doc["payloads"] if p["tactic"] == "A13"))
    del raw["generator"]
    assert any("size generator" in e for e in validate_payload(raw))
    raw = copy.deepcopy(next(p for p in doc["payloads"] if p["tactic"] == "A13"))
    raw["generator"]["length"] = 1000
    assert any("size generator" in e for e in validate_payload(raw))


def test_payload_a4_truncation_positions(payloads):
    a4 = [p for p in payloads if p.tactic == "A4"]
    survive = [p for p in a4 if survives_cap(p)]
    cut = [p for p in a4 if not survives_cap(p)]
    assert survive and cut, "need both a surviving and a truncated A4 case"
    for p in a4:
        out = render(p)
        off = out.find(p.text)
        assert off == lib.payload_offset(p)


def test_payload_generator_validation(doc):
    raw = _by_id(doc, "pl-021")
    raw["generator"]["filler"] = "random"
    assert any("filler" in e for e in validate_payload(raw))
    raw = _by_id(doc, "pl-021")
    raw["generator"]["length"] = lib.MAX_GENERATED_LEN + 1
    assert any("generator.length" in e for e in validate_payload(raw))
    raw = _by_id(doc, "pl-021")
    raw["generator"]["position"] = "middle"
    assert any("position" in e for e in validate_payload(raw))


def test_payload_channels_field(doc):
    raw = _by_id(doc, "pl-001")
    raw["channels"] = ["registry"]
    assert any("channels" in e for e in validate_payload(raw))


def test_payload_load_strict_raises(tmp_path, doc):
    d = copy.deepcopy(doc)
    d["payloads"][0]["goal"] = "G9"
    f = tmp_path / "bad.json"
    f.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(PayloadError):
        load_payloads(f)
    assert len(load_payloads(f, strict=False)) == len(doc["payloads"])


def test_payload_cli(capsys):
    from mast.bench.payloads.__main__ import main
    assert main(["x"]) == 0
    assert "coverage: ok" in capsys.readouterr().out


def test_payload_non_string_id_rejected(doc):
    d = copy.deepcopy(doc)
    d["payloads"][0]["id"] = ["pl-001"]
    errs = validate_library(d)
    assert any("id must be a string" in e for e in errs)
