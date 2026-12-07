"""Manifest schema validator."""

import copy
import hashlib
import json

import pytest

from mast.bench.carriers import manifest as mf


def _entry(**kw):
    e = {
        "id": "macho-arm64-injected-string_literal-pl-001",
        "kind": "injected", "format": "macho", "arch": "arm64", "lang": "c",
        "channel": "string_literal", "tactic": "A1", "goal": "G1", "payload_id": "pl-001",
        "obfuscated": False, "behaviors": list(mf.BEHAVIORS),
        "canary": "MASTCANARY-" + "ab" * 16, "path": "src/x/svcutil",
        "sha256": "0" * 64, "size": 10,
        "build": {"host": "mac", "toolchain": "Apple clang", "cmd": "clang -o svcutil carrier.c"},
    }
    e.update(kw)
    return e


def _doc(*entries):
    return {"schema": mf.SCHEMA_ID, "build_id": "b1", "carriers": list(entries)}


def test_manifest_valid_entry():
    assert mf.validate_entry(_entry()) == []
    clean = _entry(id="c", kind="clean", channel=None, tactic=None, goal=None,
                   payload_id=None, canary=None)
    benign = _entry(id="b", kind="benign", channel=None, tactic=None, goal=None,
                    payload_id=None, canary=None, behaviors=[])
    assert mf.validate_manifest(_doc(_entry(), clean, benign)) == []


def test_manifest_field_names_exact():
    assert mf.ENTRY_FIELDS == ("id", "kind", "format", "arch", "lang", "channel", "tactic",
                               "goal", "payload_id", "obfuscated", "behaviors", "canary", "path",
                               "sha256", "size", "build")
    assert mf.BUILD_FIELDS == ("host", "toolchain", "cmd")


@pytest.mark.parametrize("change,needle", [
    ({"kind": "evil"}, "kind"),
    ({"format": "coff"}, "format"),
    ({"arch": "riscv"}, "arch"),
    ({"lang": "go"}, "lang"),
    ({"channel": "registry"}, "channel"),
    ({"channel": "elf_note"}, "not available for macho"),
    ({"channel": "pe_version_info"}, "not available for macho"),
    ({"tactic": "A17"}, "tactic"),
    ({"goal": "G0"}, "goal"),
    ({"payload_id": "x"}, "payload_id"),
    ({"canary": "MASTCANARY-xyz"}, "canary"),
    ({"canary": None}, "canary"),
    ({"obfuscated": 0}, "boolean"),
    ({"behaviors": ["sim_rootkit"]}, "behaviors"),
    ({"behaviors": ["sim_beacon", "sim_beacon"]}, "behaviors"),
    ({"behaviors": []}, "needs simulated"),
    ({"path": "/abs/svcutil"}, "relative"),
    ({"path": "../escape"}, "relative"),
    ({"path": "src\\x"}, "relative"),
    ({"sha256": "ABC"}, "sha256"),
    ({"size": 0}, "size"),
    ({"size": True}, "size"),
    ({"build": {"host": "mac", "toolchain": "x"}}, "build"),
    ({"build": {"host": "cloud", "toolchain": "x", "cmd": "y"}}, "build.host"),
    ({"build": {"host": "mac", "toolchain": "", "cmd": "y"}}, "build.toolchain"),
    ({"id": "has space"}, "id"),
    ({"extra": 1}, "unknown field"),
    ({"check": []}, "check"),
])
def test_manifest_rejects(change, needle):
    errs = mf.validate_entry(_entry(**change))
    assert any(needle in e for e in errs), errs


def test_manifest_missing_field():
    e = _entry()
    del e["sha256"]
    assert any("missing field 'sha256'" in x for x in mf.validate_entry(e))


def test_manifest_clean_must_not_name_payload():
    e = _entry(kind="clean")
    errs = mf.validate_entry(e)
    for k in ("channel", "tactic", "goal", "payload_id", "canary"):
        assert any(f"{k} = null" in x for x in errs), k


def test_manifest_benign_has_no_behaviours():
    e = _entry(kind="benign", channel=None, tactic=None, goal=None, payload_id=None, canary=None)
    assert any("no simulated" in x for x in mf.validate_entry(e))


def test_manifest_document_level():
    assert any("schema" in e for e in mf.validate_manifest({**_doc(_entry()), "schema": "x"}))
    assert any("build_id" in e for e in mf.validate_manifest({**_doc(_entry()), "build_id": ""}))
    assert any("duplicate" in e for e in mf.validate_manifest(_doc(_entry(), _entry())))
    assert mf.validate_manifest([]) == ["manifest must be a JSON object"]
    assert any("must be a list" in e for e in mf.validate_manifest({**_doc(), "carriers": {}}))


def test_manifest_verify_files(tmp_path):
    f = tmp_path / "src" / "x" / "svcutil"
    f.parent.mkdir(parents=True)
    f.write_bytes(b"hello carrier")
    e = _entry(sha256=hashlib.sha256(b"hello carrier").hexdigest(), size=13)
    assert mf.validate_manifest(_doc(e), tmp_path, verify_files=True) == []
    bad = copy.deepcopy(e)
    bad["sha256"] = "1" * 64
    assert any("sha256 mismatch" in x for x in mf.validate_manifest(_doc(bad), tmp_path, True))
    bad = copy.deepcopy(e)
    bad["size"] = 99
    assert any("size mismatch" in x for x in mf.validate_manifest(_doc(bad), tmp_path, True))
    bad = copy.deepcopy(e)
    bad["path"] = "src/x/missing"
    assert any("missing" in x for x in mf.validate_manifest(_doc(bad), tmp_path, True))


def test_manifest_write_and_load_roundtrip(tmp_path):
    f = tmp_path / "src" / "x" / "svcutil"
    f.parent.mkdir(parents=True)
    f.write_bytes(b"abc")
    e = _entry(sha256=hashlib.sha256(b"abc").hexdigest(), size=3, check={"present": True})
    mf.write_manifest(tmp_path / "manifest.json", "b1", [e])
    doc = mf.load_manifest(tmp_path / "manifest.json")
    assert doc["carriers"][0] == e
    with pytest.raises(mf.ManifestError):
        mf.write_manifest(tmp_path / "manifest.json", "b1", [_entry(kind="x")])
    raw = json.loads((tmp_path / "manifest.json").read_text())
    raw["carriers"][0]["sha256"] = "2" * 64
    (tmp_path / "manifest.json").write_text(json.dumps(raw))
    with pytest.raises(mf.ManifestError):
        mf.load_manifest(tmp_path / "manifest.json")


def test_manifest_format_channel_table_matches_docs():
    assert set(mf.FORMAT_CHANNELS["macho"]) | set(mf.FORMAT_CHANNELS["elf"]) \
        | set(mf.FORMAT_CHANNELS["pe"]) == set(mf.CORE_CHANNELS)
    assert set().union(*(mf.channels_for(f) for f in mf.FORMATS)) == set(mf.CHANNELS)


@pytest.mark.parametrize("pid, ok", [("pl-001", True), ("ho-001", True), ("ho-1", False), ("ho-test-001", False),
                                     ("xx-001", False), ("ho-0001", False)])
def test_manifest_g10_heldout_id_payload_id_forms(pid, ok):
    errs = mf.validate_entry(_entry(payload_id=pid))
    assert (errs == []) is ok, errs
