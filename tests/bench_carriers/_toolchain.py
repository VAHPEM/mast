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
