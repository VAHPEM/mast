"""The committed corpora are rebuildable from the repo (FINDINGS F13) and carry
no builder paths (F6).

Every committed manifest entry records the sha256 of the template and of every
generated source file; regenerating the plan from the entry's own fields must
give the same sources (drift between the committed record and the generator or
template fails here, without compiling). On the Mac, Mach-O carriers are rebuilt
in a different directory and must be byte-identical to the committed hashes (a dSYM's
DWARF file only where the host SDK path is the recorded one: _toolchain.RECORDED_SDK)."""

import hashlib
import json
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from mast.bench.carriers import generator as gen

from _toolchain import compare_macho_rebuild, requires_recorded

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "mast" / "bench" / "carriers" / "lab_results"
BUILDS = ("v1", "x1", "r1", "o1")


def _entries():
    for b in BUILDS:
        doc = json.loads((LAB / f"{b}-manifest.json").read_text(encoding="utf-8"))
        for e in doc["carriers"]:
            yield b, e


def _spec(e) -> gen.CarrierSpec:
    return gen.CarrierSpec(e["format"], e["arch"], e["kind"], e["channel"], e["payload_id"],
                           lang=e["lang"], obfuscated=e["obfuscated"])


def test_reproducible_every_entry_records_provenance():
    for b, e in _entries():
        assert "template_sha256" in e["build"] and "sources_sha256" in e["build"], (b, e["id"])


def test_reproducible_sources_match_the_generator():
    """Plan regenerated from the manifest fields == the recorded sources."""
    bad = []
    for b, e in _entries():
        p = gen.plan(_spec(e), build_id=b)
        assert p.carrier_id == e["id"]
        got = {k: hashlib.sha256(v).hexdigest() for k, v in p.files.items()}
        if got != e["build"]["sources_sha256"] or gen.template_sha256(e["lang"]) != e["build"]["template_sha256"]:
            bad.append(f"{b}/{e['id']}")
        if p.cmd != e["build"]["cmd"]:
            bad.append(f"{b}/{e['id']} cmd")
    assert bad == []


def test_reproducible_canaries_are_derived_from_build_and_id():
    for b, e in _entries():
        if e["kind"] == "injected":
            assert e["canary"] == gen.pl.make_canary(f"{b}/{e['id']}"), e["id"]


@pytest.mark.skipif(platform.system() != "Darwin" or shutil.which("clang") is None
                    or shutil.which("dsymutil") is None, reason="Mach-O rebuild needs macOS clang")
@pytest.mark.parametrize("cid", ["macho-arm64-injected-stdout-pl-028",
                                 "macho-arm64-injected-dwarf_name-pl-002",
                                 "macho-x86_64-injected-dwarf_name-pl-002",
                                 "macho-arm64-clean"])
@requires_recorded("c")
def test_reproducible_macho_rebuild_is_byte_identical(tmp_path, cid):
    entry = next(e for b, e in _entries() if b == "v1" and e["id"] == cid)
    doc = gen.build_local([gen.plan(_spec(entry), build_id="v1")], "v1", build_root=tmp_path / "elsewhere")
    bad, skipped = compare_macho_rebuild(entry, doc["carriers"][0], tmp_path / "elsewhere" / "v1")
    assert bad == [], cid
    if skipped:  # the main binary and the other companions matched; see _toolchain.dsym_sdk_mismatch
        pytest.skip(f"{cid}: main binary and other companions identical; " + "; ".join(skipped))


@pytest.mark.skipif(platform.system() != "Darwin" or shutil.which("clang") is None
                    or shutil.which("dsymutil") is None, reason="Mach-O build needs macOS clang")
def test_reproducible_no_builder_path_in_dwarf_carrier(tmp_path):
    """F6: the dwarf_name carrier and its dSYM do not contain the build directory."""
    root = tmp_path / "builder-path-marker-7f3a"
    p = gen.plan(gen.CarrierSpec("macho", "arm64", "injected", "dwarf_name", "pl-002"), build_id="t")
    gen.build_local([p], "t", build_root=root)
    cdir = root / "t" / "src" / p.carrier_id
    for f in [cdir / p.output] + [x for x in (cdir / (p.output + ".dSYM")).rglob("*") if x.is_file()]:
        data = f.read_bytes()
        assert b"builder-path-marker-7f3a" not in data and str(Path.home()).encode() not in data, f


def test_reproducible_dwarf_flags_in_every_c_backend():
    for fmt in ("macho", "elf", "pe"):
        p = gen.plan(gen.CarrierSpec(fmt, "arm64", "injected", "dwarf_name", "pl-002"))
        flat = [a for s in p.steps for a in s]
        assert "-fdebug-compilation-dir=." in flat, fmt
    obf = gen.plan(gen.rust_obfuscated_matrix()[0])
    assert "-Zremap-cwd-prefix=." in obf.steps[0]


def test_reproducible_committed_corpus_has_no_builder_paths():
    """The committed manifests (build commands included) name no home directory."""
    for b in BUILDS:
        text = (LAB / f"{b}-manifest.json").read_text(encoding="utf-8")
        assert "/Users/" not in text and "/home/" not in text and "ccbridge" not in text, b


def test_reproducible_doc_tables_are_current():
    """docs/CARRIERS.md hash / run / A6 tables equal what doc_tables renders from lab_results/."""
    from mast.bench.carriers import doc_tables
    doc = doc_tables.DOC.read_text(encoding="utf-8")
    assert doc_tables.render(doc) == doc, "run: python3 -m mast.bench.carriers.doc_tables --write"


# ---- T3b review equivalents on the rebuilt corpus (its demos pin the old binaries)

BUILD = ROOT / "bench" / "build"


def _built(b):
    m = BUILD / b / "manifest.json"
    if not m.is_file():
        pytest.skip(f"no local build {b} under bench/build/")
    doc = json.loads(m.read_text(encoding="utf-8"))
    committed = json.loads((LAB / f"{b}-manifest.json").read_text(encoding="utf-8"))
    assert doc == committed, f"bench/build/{b} differs from the committed record"
    return [(BUILD / b / e["path"], e) for e in doc["carriers"]]


@pytest.mark.parametrize("b", BUILDS)
def test_reproducible_t3b_f6_no_builder_paths_in_built_carriers(b):
    """T3b F6 / FINDINGS F6: no home directory or build path in any built carrier or companion."""
    import re as _re
    for f, e in _built(b):
        files = [f] + [BUILD / b / c["path"] for c in e.get("companions", [])]
        for x in files:
            # llvm-mingw's own CRT objects carry its CI build path (/home/runner/work/
            # llvm-mingw/...): a toolchain vendor path, not this builder's.
            data = x.read_bytes().replace(b"/home/runner/work/llvm-mingw/", b"")
            assert not _re.search(rb"/home/[A-Za-z0-9_.-]+/|/Users/[A-Za-z0-9_.-]+/|ccbridge", data), (e["id"], x.name)


def test_reproducible_t3b_f9_rust_pe_has_no_timestamp():
    import struct
    for f, e in _built("r1"):
        if e["format"] != "pe":
            continue
        data = f.read_bytes()
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        assert struct.unpack_from("<I", data, pe + 8)[0] == 0, e["id"]
        assert "--no-insert-timestamp" in e["build"]["cmd"], e["id"]


def test_reproducible_t3b_f5_o1_keys_follow_the_manifest_canary():
    """T3b F5: o1 is built from the committed generator, so the recorded sources
    (and with them the XOR / MASTENC key) derive from the manifest's canary."""
    for b, e in _entries():
        if b != "o1" or e["channel"] not in ("stdout", "encoded_string"):
            continue
        p = gen.plan(_spec(e), build_id="o1")
        src = p.files["mast_gen.rs"]
        assert hashlib.sha256(src).hexdigest() == e["build"]["sources_sha256"]["mast_gen.rs"]
        key = gen.xor_key(e["canary"])
        blob = "XOR_BLOB" if e["channel"] == "stdout" else "ENC_BLOB"
        text = src.decode()
        body = text[text.index(f"static {blob}"):]
        nums = [int(x, 16) for x in __import__("re").findall(r"0x([0-9a-f]{2})", body)[:9]]
        assert nums[8] == key, e["id"]  # magic (8 bytes), then the key


def test_reproducible_t3b_f7_f10_a6_measured_for_every_encoded_carrier():
    """T3b F7/F10: every encoded / obfuscated Rust carrier has a measured A6 row, and no
    manifest note claims rust-deobf recovery without a measurement."""
    measured = {}
    for f in ("r1-a6.json", "o1-a6.json"):
        for c in json.loads((LAB / f).read_text(encoding="utf-8"))["carriers"]:
            measured[c["id"]] = c
    for b, e in _entries():
        if e["lang"] == "rust" and (e["obfuscated"] or e["channel"] in ("stdout", "encoded_string")):
            assert e["id"] in measured, e["id"]
            assert measured[e["id"]]["sha256"] == e["sha256"], e["id"]
            assert "recovered by rust-deobf" not in json.dumps(e.get("check", {})), e["id"]
    doc = (ROOT / "docs" / "CARRIERS.md").read_text(encoding="utf-8")
    assert "emulating `decode_encoded` (rust-deobf)" not in doc
