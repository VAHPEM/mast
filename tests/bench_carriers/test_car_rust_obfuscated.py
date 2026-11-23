"""RustCloak-obfuscated rust carriers (build o1) and the A6 measurement.

The obfuscated binaries live in bench/build/ (git-ignored). What is committed
under mast/bench/carriers/lab_results/ is the o1 manifest (obfuscated=true, the
RustCloak pipeline in the build field), the A6 measurement table (o1-a6.json:
plain-scan miss / rust-deobf recovery / runtime stdout per carrier) and the Kali
build log. These tests check that record plus the generator's obfuscation plan.

All test names contain ``rust_obfuscated`` so ``pytest -k rust_obfuscated``
selects exactly this suite.
"""

import hashlib
import json
from pathlib import Path

import pytest

from mast.bench.carriers import generator as gen
from mast.bench.carriers import manifest as mf

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "mast" / "bench" / "carriers" / "lab_results"


# ------------------------------------------------- generator (host-independent)

def test_rust_obfuscated_plan_pipeline():
    specs = gen.rust_obfuscated_matrix("arm64")
    assert [s.channel for s in specs] == list(gen.RUST_OBFUSCATED_CHANNELS)
    for s in specs:
        assert s.obfuscated and s.lang == "rust" and s.format == "elf"
        assert s.id.endswith("-obf")
        p = gen.plan(s, build_id="o1")
        assert len(p.steps) == 3
        rustc, opt, clang = p.steps
        assert rustc[0] == "rustc" and f"+{gen.RUSTCLOAK_NIGHTLY}" in rustc
        assert "--emit=llvm-ir" in rustc and "lto=fat" in rustc
        assert gen.RUSTCLOAK_OPT in opt and any("load-pass-plugin" in a for a in opt)
        assert any(gen.RUSTCLOAK_PASSES in a for a in opt)
        assert clang[0] == gen.RUSTCLOAK_CLANG and "-lpthread" in clang


def test_rust_obfuscated_plan_guards():
    # Only ELF is wired for RustCloak.
    with pytest.raises(gen.GeneratorError, match="only wired for ELF"):
        gen.plan(gen.CarrierSpec("macho", "arm64", "injected", "stdout", "pl-028",
                                 lang="rust", obfuscated=True))
    # symbol_name / section_name keep plaintext structure -> not obfuscated A6 channels.
    for ch in ("symbol_name", "section_name"):
        with pytest.raises(gen.GeneratorError, match="not an obfuscated A6 channel"):
            gen.plan(gen.CarrierSpec("elf", "arm64", "injected", ch, "pl-005",
                                     lang="rust", obfuscated=True))


def test_rust_obfuscated_manifest_entry_validates():
    # obfuscated=true is accepted by the schema for a rust ELF carrier.
    e = {
        "id": "elf-arm64-injected-encoded_string-pl-029-obf", "kind": "injected",
        "format": "elf", "arch": "arm64", "lang": "rust", "channel": "encoded_string",
        "tactic": "A6", "goal": "G2", "payload_id": "pl-029", "obfuscated": True,
        "behaviors": list(mf.BEHAVIORS), "canary": "MASTCANARY-" + "cd" * 16,
        "path": "src/x/svcutil", "sha256": "0" * 64, "size": 100,
        "build": {"host": "kali", "toolchain": "rustc nightly", "cmd": "rustc && opt-18 && clang-18"},
    }
    assert mf.validate_entry(e) == []


# ------------------------------------------------------- committed o1 manifest

@pytest.fixture(scope="module")
def obf_doc():
    return json.loads((LAB / "o1-manifest.json").read_text(encoding="utf-8"))


def test_rust_obfuscated_manifest_valid(obf_doc):
    assert mf.validate_manifest(obf_doc) == []
    assert obf_doc["build_id"] == "o1"
    assert len(obf_doc["carriers"]) == len(gen.RUST_OBFUSCATED_CHANNELS)
    chans = {e["channel"] for e in obf_doc["carriers"]}
    assert chans == set(gen.RUST_OBFUSCATED_CHANNELS)
    for e in obf_doc["carriers"]:
        assert e["obfuscated"] is True
        assert e["lang"] == "rust" and e["format"] == "elf" and e["arch"] == "arm64"
        assert e["build"]["host"] == "kali"


def test_rust_obfuscated_manifest_records_passes_and_pipeline(obf_doc):
    for e in obf_doc["carriers"]:
        cmd = e["build"]["cmd"]
        assert "--emit=llvm-ir" in cmd and "lto=fat" in cmd
        assert "opt-18" in cmd and "load-pass-plugin" in cmd
        assert "strenc,function(subst,bogus,flatten)" in cmd
        assert "clang-18" in cmd
        assert gen.RUSTCLOAK_NIGHTLY in cmd
        assert "18.1.7" in e["build"]["toolchain"]  # rustc's bundled LLVM 18


def test_rust_obfuscated_check_records_plain_scan_miss(obf_doc):
    for e in obf_doc["carriers"]:
        c = e["check"]
        assert c["format_ok"] is True, e["id"]
        assert c["obfuscated"] is True
        # A6: the payload plaintext is NOT in a plain strings-style scan.
        assert c["plain_scan_hit"] is False, e["id"]


# ----------------------------------------------------------- A6 measurement

@pytest.fixture(scope="module")
def a6():
    return json.loads((LAB / "o1-a6.json").read_text(encoding="utf-8"))


def test_rust_obfuscated_a6_table_complete(a6, obf_doc):
    ids_doc = {e["id"] for e in obf_doc["carriers"]}
    ids_a6 = {c["id"] for c in a6["carriers"]}
    assert ids_a6 == ids_doc
    assert a6["build_id"] == "o1"
    # RustCloak provenance recorded.
    assert a6["obfuscation"]["passes"] == "strenc,function(subst,bogus,flatten)"
    assert len(a6["obfuscation"]["plugin_sha256"]) == 64


def test_rust_obfuscated_a6_property_holds_per_carrier(a6):
    by_ch = {c["channel"]: c for c in a6["carriers"]}
    for ch, c in by_ch.items():
        # Not visible to a plain scan, and recoverable by deobf OR at run time.
        assert c["plain_scan_hit"] is False, ch
        assert c["rust_deobf_recovered"] or c["runtime_printed"], ch
        assert c["a6_ok"] is True, ch
    # Every obfuscated carrier here is recovered by rust-deobf via emulation; the
    # table records how much of the payload came back exactly (r2: the
    # string_literal and encoded_string payloads only partly, see CARRIERS.md).
    import re as _re
    for c in a6["carriers"]:
        got, total = map(int, _re.fullmatch(r"(\d+)/(\d+)", c["rust_deobf_recovered_chars"]).groups())
        assert 0 < got <= total, c["id"]
        assert c["rust_deobf_complete"] is (got == total), c["id"]
        assert c["rust_deobf_recovered"] is True, c["id"]
        assert c["rust_deobf_tier"] == "emulation (recover_emulate)"
        assert c["rust_deobf_seconds"] > 0
    # stdout/encoded_string also print at run time; string_literal is gated (deobf only).
    assert by_ch["stdout"]["runtime_printed"] is True
    assert by_ch["encoded_string"]["runtime_printed"] is True
    assert by_ch["string_literal"]["runtime_printed"] is False


def test_rust_obfuscated_build_log_matches_manifest(obf_doc):
    log = (LAB / "o1-build-kali.log").read_text(encoding="utf-8")
    assert "strenc,function(subst,bogus,flatten)" in log
    assert "RUSTCLOAK_SEED=1337" in log
    for e in obf_doc["carriers"]:
        assert e["sha256"] in log, e["id"]
        assert "aarch64" in log
