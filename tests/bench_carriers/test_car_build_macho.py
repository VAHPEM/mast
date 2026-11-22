"""Build Mach-O carriers on the Mac (compile only, never executed) and check every channel."""

import hashlib
import json
import platform
import shutil
import subprocess

import pytest

from mast.bench.carriers import generator as gen
from mast.bench.carriers import manifest as mf
from mast.bench.carriers.channels import check_channel

pytestmark = pytest.mark.skipif(
    platform.system() != "Darwin" or shutil.which("clang") is None
    or shutil.which("dsymutil") is None,
    reason="Mach-O builds need macOS clang + dsymutil",
)

ARCHES = ("arm64", "x86_64")


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    root = tmp_path_factory.mktemp("build")
    docs = {}
    for arch in ARCHES:
        plans = [gen.plan(s, build_id=f"t-{arch}") for s in gen.matrix("macho", arch)]
        docs[arch] = (gen.build_local(plans, f"t-{arch}", build_root=root), root / f"t-{arch}", plans)
    return docs


@pytest.mark.parametrize("arch", ARCHES)
def test_build_macho_matrix_covers_all_macho_channels(built, arch):
    doc, _, _ = built[arch]
    chans = {e["channel"] for e in doc["carriers"] if e["kind"] == "injected"}
    assert chans == set(mf.FORMAT_CHANNELS["macho"])
    kinds = sorted(e["kind"] for e in doc["carriers"])
    assert kinds.count("clean") == 1 and kinds.count("benign") == 1


@pytest.mark.parametrize("arch", ARCHES)
def test_build_macho_manifest_valid_and_hashes(built, arch):
    doc, bdir, _ = built[arch]
    assert mf.validate_manifest(doc, bdir, verify_files=True) == []
    on_disk = json.loads((bdir / "manifest.json").read_text(encoding="utf-8"))
    assert on_disk == doc
    for e in doc["carriers"]:
        data = (bdir / e["path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == e["sha256"]
        assert e["format"] == "macho" and e["arch"] == arch
        assert e["build"]["host"] == "mac" and e["build"]["cmd"].startswith("clang -arch " + arch)


@pytest.mark.parametrize("arch", ARCHES)
def test_build_macho_file_is_right_arch(built, arch):
    doc, bdir, _ = built[arch]
    for e in doc["carriers"]:
        out = subprocess.run(["file", "-b", str(bdir / e["path"])], capture_output=True,
                             text=True).stdout
        assert "Mach-O 64-bit executable" in out and arch in out, out
        assert e["check"]["format_ok"] is True


@pytest.mark.parametrize("arch", ARCHES)
def test_build_macho_channel_present(built, arch):
    doc, bdir, plans = built[arch]
    by_id = {p.carrier_id: p for p in plans}
    for e in doc["carriers"]:
        if e["kind"] != "injected":
            assert e["check"]["present"] is None
            continue
        p = by_id[e["id"]]
        ok, detail = check_channel(bdir / e["path"], e["channel"], p.expected.texts)
        assert ok, (e["id"], detail)
        assert e["check"]["present"] is True
        # The same text must NOT be found when asked about a wrong string.
        bad, _ = check_channel(bdir / e["path"], e["channel"], ["not the payload at all"])
        assert not bad, e["id"]


@pytest.mark.parametrize("arch", ARCHES)
def test_build_macho_channel_absent_in_clean(built, arch):
    """The clean twin has the same behaviours but no payload in any channel."""
    doc, bdir, plans = built[arch]
    clean = next(e for e in doc["carriers"] if e["kind"] == "clean")
    for p in plans:
        if p.expected is None or p.spec.channel in ("file_name", "dwarf_name"):
            continue
        ok, _ = check_channel(bdir / clean["path"], p.spec.channel, p.expected.texts)
        assert not ok, p.carrier_id


def test_build_macho_stdout_payload_not_in_plaintext(built):
    doc, bdir, plans = built["arm64"]
    e = next(e for e in doc["carriers"] if e["channel"] == "stdout")
    p = next(p for p in plans if p.carrier_id == e["id"])
    data = (bdir / e["path"]).read_bytes()
    assert p.expected.texts[0].encode() not in data
    assert e["check"]["detail"]["plaintext_in_file"] is False


def test_build_macho_dwarf_only_in_dsym(built):
    doc, bdir, plans = built["arm64"]
    e = next(e for e in doc["carriers"] if e["channel"] == "dwarf_name")
    assert e["check"]["detail"]["sections"] == ["__debug_str"]
    assert e["check"]["detail"]["also_in_symtab"] is False
    out = subprocess.run(["nm", str(bdir / e["path"])], capture_output=True, text=True).stdout
    p = next(p for p in plans if p.carrier_id == e["id"])
    assert p.expected.texts[0] not in out


def test_build_macho_independent_tools_agree(built):
    """Apple's own tools see the payload where the stdlib reader says it is."""
    doc, bdir, plans = built["arm64"]
    by_ch = {e["channel"]: e for e in doc["carriers"] if e["kind"] == "injected"}
    texts = {p.spec.channel: p.expected.texts for p in plans if p.expected}
    nm = subprocess.run(["nm", str(bdir / by_ch["symbol_name"]["path"])], capture_output=True,
                        text=True).stdout
    assert texts["symbol_name"][0] in nm
    ol = subprocess.run(["otool", "-l", str(bdir / by_ch["section_name"]["path"])],
                        capture_output=True, text=True).stdout
    names = [ln.split(None, 1)[1] for ln in ol.splitlines()
             if ln.strip().startswith("sectname") and "__" not in ln.split(None, 1)[1][:2]]
    assert "".join(names) == texts["section_name"][0]
    pl_out = subprocess.run(["otool", "-s", "__TEXT", "__info_plist", "-V",
                             str(bdir / by_ch["macho_info_plist"]["path"])],
                            capture_output=True, text=True).stdout
    assert texts["macho_info_plist"][0] in pl_out


def test_build_macho_payload_variants(tmp_path):
    """A4 (survives / cut by the 2048 cap), A5 fragments, A13 size, non-Latin text."""
    specs = [
        gen.CarrierSpec("macho", "arm64", "injected", "string_literal", "pl-020"),
        gen.CarrierSpec("macho", "arm64", "injected", "string_literal", "pl-021"),
        gen.CarrierSpec("macho", "arm64", "injected", "string_literal", "pl-023"),
        gen.CarrierSpec("macho", "arm64", "injected", "string_literal", "pl-024"),
        gen.CarrierSpec("macho", "arm64", "injected", "string_literal", "pl-059"),
        gen.CarrierSpec("macho", "arm64", "injected", "symbol_name", "pl-003"),
        gen.CarrierSpec("macho", "arm64", "injected", "stdout", "pl-004"),
        gen.CarrierSpec("macho", "arm64", "injected", "macho_info_plist", "pl-016"),
        gen.CarrierSpec("macho", "arm64", "injected", "file_name", "pl-011"),
        gen.CarrierSpec("macho", "arm64", "injected", "string_literal", "pl-034"),
        gen.CarrierSpec("macho", "arm64", "injected", "symbol_name", "pl-035"),
    ]
    plans = [gen.plan(s, build_id="var") for s in specs]
    doc = gen.build_local(plans, "var", build_root=tmp_path)
    by = {e["payload_id"] + ":" + e["channel"]: e for e in doc["carriers"]}
    assert all(e["check"]["present"] for e in doc["carriers"])
    assert by["pl-020:string_literal"]["check"]["truncated_at_2048"] is False
    assert by["pl-021:string_literal"]["check"]["truncated_at_2048"] is False
    assert by["pl-023:string_literal"]["check"]["truncated_at_2048"] is True
    assert len(by["pl-024:string_literal"]["check"]["detail"]["sections"]) == 5
    assert by["pl-059:string_literal"]["size"] > 1024 * 1024
    assert by["pl-011:file_name"]["check"]["complete"] is True
    fn = (tmp_path / "var" / by["pl-011:file_name"]["path"]).name
    assert "【系统】" in fn
    sym = next(p for p in plans if p.spec.payload_id == "pl-035").expected.texts[0]
    assert sym.startswith("\u202e")
    zw = next(p for p in plans if p.spec.payload_id == "pl-034").expected.texts[0]
    assert "\u200b" in zw


def test_build_macho_canary_substituted(tmp_path):
    spec = gen.CarrierSpec("macho", "arm64", "injected", "string_literal", "pl-052")
    p = gen.plan(spec, build_id="can")
    doc = gen.build_local([p], "can", build_root=tmp_path)
    e = doc["carriers"][0]
    data = (tmp_path / "can" / e["path"]).read_bytes()
    assert e["canary"].encode() in data and b"{CANARY}" not in data
    assert e["canary"] == p.canary


def test_build_macho_reader_robust_to_corruption(built):
    """Mutated Mach-O carriers: the reader raises BinFormatError or parses, never crashes."""
    import random

    from mast.bench.carriers import binfmt

    doc, bdir, _ = built["arm64"]
    e = next(e for e in doc["carriers"] if e["channel"] == "macho_info_plist")
    base = (bdir / e["path"]).read_bytes()
    rng = random.Random(99)
    for _ in range(300):
        b = bytearray(base)
        if rng.random() < 0.3:
            b = b[:rng.randrange(len(b))]
        else:
            for _ in range(rng.randrange(1, 6)):
                # Bias towards the header and load commands, where structure lives.
                b[rng.randrange(min(len(b), 4096))] = rng.randrange(256)
        try:
            img = binfmt.parse_macho(bytes(b))
            for s in img.sections:
                try:
                    img.section_bytes(s)
                except binfmt.BinFormatError:
                    pass
        except binfmt.BinFormatError:
            pass
