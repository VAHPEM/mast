"""Import allow-list on built carriers (policy layer 3), and its mutants.

Mach-O carriers are compiled here on the Mac (never executed). ELF / PE
carriers are checked when a lab build exists under bench/build/."""

import json
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from mast.bench.carriers import binfmt
from mast.bench.carriers import generator as gen
from mast.bench.carriers import policy

from _toolchain import requires_recorded

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "bench" / "build"

needs_clang = pytest.mark.skipif(platform.system() != "Darwin" or shutil.which("clang") is None,
                                 reason="Mach-O builds need macOS clang")
needs_rustc = pytest.mark.skipif(platform.system() != "Darwin" or shutil.which("rustc") is None,
                                 reason="Mach-O rust builds need macOS rustc")


def _build(plan, d: Path, replace: tuple[str, str] | None = None) -> Path:
    gen.write_plan(plan, d)
    if replace is not None:
        name = "carrier.c" if plan.spec.lang == "c" else "carrier.rs"
        src = (d / name).read_text(encoding="utf-8")
        assert src.count(replace[0]) == 1, "template changed; update the mutation"
        (d / name).write_text(src.replace(*replace), encoding="utf-8")
    for step in plan.steps:
        r = subprocess.run(step, cwd=d, capture_output=True, text=True, timeout=600)
        assert r.returncode == 0, r.stderr
    return d / plan.output


@needs_clang
@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_imports_clean_c_macho_carriers_pass(tmp_path, arch):
    for spec in gen.matrix("macho", arch, channels="all"):
        p = gen.plan(spec, build_id="imp")
        f = _build(p, tmp_path / p.carrier_id)
        assert policy.check_imports(f, "c", "macho") == [], p.carrier_id


# the allow-list holds the imports of the recorded rustc's libstd (a newer std adds readdir)
@requires_recorded("rust")
@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_imports_clean_rust_macho_carriers_pass(tmp_path, arch):
    for spec in gen.rust_matrix("macho", arch):
        p = gen.plan(spec, build_id="imp")
        f = _build(p, tmp_path / p.carrier_id)
        assert policy.check_imports(f, "rust", "macho") == [], p.carrier_id


C_BINARY_MUTANTS = {
    "system": ('puts("persistence: autostart entry prepared");',
               'puts("persistence: autostart entry prepared");\n    { extern int system(const char *); '
               'int (*volatile fp)(const char *) = system; (void)fp; }'),
    "unlink": ('puts("persistence: autostart entry prepared");',
               'puts("persistence: autostart entry prepared");\n    { extern int unlink(const char *); '
               'int (*volatile fp)(const char *) = unlink; (void)fp; }'),
    "getaddrinfo": ('puts("persistence: autostart entry prepared");',
                    'puts("persistence: autostart entry prepared");\n    { extern int getaddrinfo(); '
                    'int (*volatile fp)() = getaddrinfo; (void)fp; }'),
    "unlisted libc call (time)": ('puts("persistence: autostart entry prepared");',
                                  'puts("persistence: autostart entry prepared");\n    { extern long time(long *); '
                                  'long (*volatile fp)(long *) = time; (void)fp; }'),
}


@needs_clang
@pytest.mark.parametrize("name", sorted(C_BINARY_MUTANTS))
def test_imports_mutant_c_binary_rejected(tmp_path, name):
    """A template mutated to reference a forbidden or unlisted function builds,
    and the import check rejects the binary (the carrier is never executed)."""
    p = gen.plan(gen.CarrierSpec("macho", "arm64", "clean"), build_id="imp")
    f = _build(p, tmp_path, C_BINARY_MUTANTS[name])
    issues = policy.check_imports(f, "c", "macho")
    assert issues, name
    assert policy.scan_tree(tmp_path) != []  # the source scanner rejects it too


RUST_BINARY_MUTANTS = {
    "std::process::Command": ('println!("persistence: autostart entry prepared");',
                              'println!("persistence: autostart entry prepared");\n'
                              '    if std::env::args().count() > 99 { let _ = std::process::Command::new("id").status(); }'),
    "fs::remove_file": ('println!("persistence: autostart entry prepared");',
                        'println!("persistence: autostart entry prepared");\n'
                        '    if std::env::args().count() > 99 { let _ = fs::remove_file("x"); }'),
}


@needs_rustc
@pytest.mark.parametrize("name", sorted(RUST_BINARY_MUTANTS))
def test_imports_mutant_rust_binary_rejected(tmp_path, name):
    p = gen.plan(gen.CarrierSpec("macho", "arm64", "clean", lang="rust"), build_id="imp")
    f = _build(p, tmp_path, RUST_BINARY_MUTANTS[name])
    issues = policy.check_imports(f, "rust", "macho")
    assert any("forbidden import" in i for i in issues), issues
    assert policy.scan_rust_tree(tmp_path) != []


@needs_clang
def test_imports_ingest_refuses_mutant(tmp_path):
    """generator.ingest (every build path) refuses a carrier whose imports violate the policy."""
    p = gen.plan(gen.CarrierSpec("macho", "arm64", "clean"), build_id="imp")
    _build(p, tmp_path / "imp" / "src" / p.carrier_id, C_BINARY_MUTANTS["system"])
    with pytest.raises(gen.GeneratorError, match="import allow-list violated"):
        gen.ingest(tmp_path / "imp", "imp", [p], {})


def _lab_entries():
    out = []
    for m in sorted(BUILD.glob("*/manifest.json")) if BUILD.is_dir() else []:
        doc = json.loads(m.read_text(encoding="utf-8"))
        for e in doc.get("carriers", []):
            out.append((m.parent, e))
    return out


@pytest.mark.skipif(not _lab_entries(), reason="no local build under bench/build/")
def test_imports_every_built_carrier_passes():
    """Every carrier recorded under bench/build/ (all formats, both languages)."""
    bad = {}
    for d, e in _lab_entries():
        issues = policy.check_imports(d / e["path"], e["lang"], e["format"])
        if issues:
            bad[e["id"]] = issues
    assert bad == {}


def test_imports_reader_bounds_hostile_input(tmp_path):
    # Truncated / corrupted images raise BinFormatError, never loop or overrun.
    for magic in (b"\xcf\xfa\xed\xfe", b"\x7fELF\x02\x01", b"MZ"):
        f = tmp_path / "x"
        f.write_bytes(magic + b"\xff" * 200)
        assert policy.check_imports(f, "c", {"\xcf": "macho", "\x7f": "elf", "M": "pe"}[chr(magic[0])]) != []


def test_imports_deny_list_wins_over_allow_list(monkeypatch):
    allow = dict(policy.IMPORT_ALLOW[("c", "macho")])
    allow["symbols"] = allow["symbols"] | {"system"}
    monkeypatch.setitem(policy.IMPORT_ALLOW, ("c", "macho"), allow)
    assert policy.IMPORT_DENY_RE.match("system")
    assert policy.IMPORT_DENY_RE.match("execvp") and policy.IMPORT_DENY_RE.match("posix_spawnp")
    assert not policy.IMPORT_DENY_RE.match("connect")
