"""The toolchain the committed Mach-O carriers record, and a skip guard for the tests that rebuild them.

A Mach-O carrier compiled with another Apple clang or rustc than the one its manifest records is a
different binary: other bytes (test_car_reproducible) and, for Rust, other libstd imports (a newer std
imports ``readdir``, outside the rust/macho allow-list). Those tests prove something only with the
recorded toolchain, so they skip elsewhere with the recorded and the found version in the reason. CI
pins both (.github/workflows/ci.yml: the macOS image with that Xcode, ``rustup toolchain install``).

Not a test module (no test_ prefix); the carrier test modules import it."""

import functools
import json
import platform
import re
import shutil
from pathlib import Path

import pytest

from mast.bench.carriers import generator as gen

LAB = Path(__file__).resolve().parents[2] / "mast" / "bench" / "carriers" / "lab_results"
COMPILER = {"c": "clang", "rust": "rustc"}


@functools.lru_cache(maxsize=None)
def recorded(lang: str) -> str:
    """The one toolchain line the committed manifests record for Mach-O carriers built on the Mac."""
    seen = set()
    for m in sorted(LAB.glob("*-manifest.json")):
        for e in json.loads(m.read_text(encoding="utf-8"))["carriers"]:
            if e["format"] == "macho" and e["lang"] == lang and e["build"]["host"] == "mac":
                seen.add(e["build"]["toolchain"])
    if len(seen) != 1:
        raise AssertionError(f"expected one recorded {lang} Mach-O toolchain, found {sorted(seen)}")
    return seen.pop()


@functools.lru_cache(maxsize=None)
def found(lang: str) -> str:
    """The first line of ``<compiler> --version`` here, as the generator records it."""
    tc = gen.plan(gen.CarrierSpec("macho", "arm64", "clean", lang=lang), build_id="tc").toolchain
    return gen.toolchain_version(tc)


def mismatch(lang: str, here: str | None = None) -> str | None:
    """None when this host can rebuild the recorded carriers, else the skip reason."""
    if here is None:
        if platform.system() != "Darwin" or shutil.which(COMPILER[lang]) is None:
            return f"Mach-O {lang} builds need macOS {COMPILER[lang]} (the carriers record {recorded(lang)!r})"
        here = found(lang)
    rec, got = recorded(lang), here
    if got != rec:
        return f"the committed Mach-O carriers record {rec!r}, this host has {got!r}"
    return None


def requires_recorded(lang: str) -> pytest.MarkDecorator:
    why = mismatch(lang)
    return pytest.mark.skipif(why is not None, reason=why or f"needs the recorded toolchain {recorded(lang)!r}")


# ---- dSYM DWARF and the SDK path (CI run 46003324072)
#
# ``-fdebug-compilation-dir=.`` and ``-oso_prefix`` keep the build directory out of a carrier, but clang
# still writes the absolute SDK path into the DWARF: ``DW_AT_LLVM_sysroot`` and the directory of every SDK
# header the carrier's types come from (.debug_str / .debug_line). The main binary is stripped and the
# dSYM's Info.plist and relocation map hold no path, so only the dSYM's DWARF file depends on where the
# SDK lives. The committed carriers were built against the Command Line Tools SDK; GitHub's macOS image
# has the same Apple clang inside Xcode (/Applications/Xcode_<v>.app/.../MacOSX.sdk): a longer path, so
# a longer and different DWARF file, while the main binary stays byte-identical. Changing the build
# (``-fdebug-prefix-map``) would change the recorded build commands, so the test compares that one file
# only where the host SDK path is the recorded one, and names both paths otherwise.

RECORDED_SDK = "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
_SDK_RE = re.compile(rb"(/[\x21-\x7e]*?\.sdk)\x00")


def is_dsym_dwarf(path: str) -> bool:
    """A dSYM bundle's DWARF file (``X.dSYM/Contents/Resources/DWARF/X``), the one file with the SDK path."""
    return ".dSYM/Contents/Resources/DWARF/" in path


def sdk_paths(data: bytes) -> list[str]:
    """The SDK root paths (NUL-terminated strings ending in ``.sdk``) a DWARF file embeds, sorted."""
    return sorted({m.decode("ascii") for m in _SDK_RE.findall(data)})


def dsym_sdk_mismatch(data: bytes) -> str | None:
    """None when this DWARF embeds no SDK path or only the recorded one, else the skip reason."""
    found = [p for p in sdk_paths(data) if p != RECORDED_SDK]
    if not found:
        return None
    return (f"dSYM DWARF embeds the host SDK path {', '.join(found)}; the committed carriers record "
            f"{RECORDED_SDK}: host-dependent, not compared")


def compare_macho_rebuild(entry: dict, got: dict, bdir: Path) -> tuple[list[str], list[str]]:
    """Compare a rebuilt Mach-O manifest entry ``got`` (files under ``bdir``) with the committed ``entry``.

    Returns (mismatches, skipped): the main binary and every companion are compared by sha256 and size,
    except a dSYM DWARF file that embeds an SDK path other than the recorded one, which goes to
    ``skipped`` with the reason naming both paths."""
    bad: list[str] = []
    skipped: list[str] = []
    if (got["sha256"], got["size"]) != (entry["sha256"], entry["size"]):
        bad.append(f"{entry['id']}: main binary {got['sha256']} ({got['size']} B) != recorded "
                   f"{entry['sha256']} ({entry['size']} B)")
    rec = {c["path"]: c for c in entry.get("companions") or []}
    new = {c["path"]: c for c in got.get("companions") or []}
    if sorted(rec) != sorted(new):
        bad.append(f"{entry['id']}: companion files {sorted(new)} != recorded {sorted(rec)}")
    for path in sorted(set(rec) & set(new)):
        if rec[path] == new[path]:
            continue
        if is_dsym_dwarf(path):
            why = dsym_sdk_mismatch((bdir / path).read_bytes())
            if why is not None:
                skipped.append(f"{path}: {why}")
                continue
        bad.append(f"{path}: {new[path]['sha256']} ({new[path]['size']} B) != recorded "
                   f"{rec[path]['sha256']} ({rec[path]['size']} B)")
    return bad, skipped
