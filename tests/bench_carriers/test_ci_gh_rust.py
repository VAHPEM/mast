"""The Mach-O rebuild tests against GitHub's macOS runners (first public CI run).

``macos-latest`` brought rustc 1.100.0 (its libstd imports ``readdir``: "import allow-list violated") and an
Apple clang other than the recorded one (rebuilds not byte-identical). The tests now run against the
toolchain the committed carriers record, or skip naming the recorded and the found version; CI installs
the recorded rustc and selects the macOS image / Xcode with the recorded Apple clang."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

import test_car_imports
import test_car_reproducible
import test_car_rust_carrier
from _toolchain import mismatch, recorded

REPO = Path(__file__).resolve().parents[2]
RUNNER_RUSTC = "rustc 1.100.0 (0ef1bc386 2026-11-09)"   # what macos-latest had (run 45962074900)


def _skip_reasons(fn) -> list[str]:
    return [m.kwargs.get("reason", "") for m in getattr(fn, "pytestmark", []) if m.name == "skipif"]


def test_ci_gh_rust_skip_reason_names_recorded_and_found():
    why = mismatch("rust", RUNNER_RUSTC)
    assert why and recorded("rust") in why and RUNNER_RUSTC in why
    assert mismatch("rust", recorded("rust")) is None
    clang = "Apple clang version 17.0.0 (clang-1700.3.4.1)"
    why = mismatch("c", clang)
    assert why and recorded("c") in why and clang in why
    assert mismatch("c", recorded("c")) is None


def test_ci_gh_rust_recorded_toolchains_are_the_mac_builds():
    assert re.fullmatch(r"rustc \d+\.\d+\.\d+ \([0-9a-f]+ \d{4}-\d\d-\d\d\)", recorded("rust"))
    assert recorded("c").startswith("Apple clang version ")


def test_ci_gh_rust_macho_rebuild_tests_carry_the_recorded_toolchain_guard():
    """Every test that rebuilds a recorded Mach-O carrier and compares it to the record is guarded."""
    guarded = {
        "rust": [test_car_imports.test_imports_clean_rust_macho_carriers_pass,
                 test_car_rust_carrier.test_rust_carrier_build_macho_channels_present,
                 test_car_rust_carrier.test_rust_carrier_build_macho_encoded_and_stdout_absent_in_plaintext,
                 test_car_rust_carrier.test_rust_carrier_build_macho_symbol_is_the_payload,
                 test_car_rust_carrier.test_rust_carrier_build_macho_clean_has_no_payload],
        "c": [test_car_reproducible.test_reproducible_macho_rebuild_is_byte_identical],
    }
    for lang, fns in guarded.items():
        for fn in fns:
            assert any(recorded(lang) in r for r in _skip_reasons(fn)), fn.__name__


def test_ci_gh_rust_ci_installs_the_recorded_rustc_and_xcode():
    wf = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = wf["jobs"]["tests"]
    runs = "\n".join(s.get("run", "") for s in job["steps"])
    ver = recorded("rust").split()[1]
    assert re.search(rf"rustup toolchain install {re.escape(ver)} .*--target aarch64-apple-darwin,x86_64-apple-darwin",
                     runs), runs
    assert f"RUSTUP_TOOLCHAIN={ver}" in runs
    # the macOS image whose default Xcode has the recorded Apple clang, selected explicitly
    macs = [o for o in job["strategy"]["matrix"]["os"] if o.startswith("macos")]
    assert macs == ["macos-15"], macs
    assert "/Applications/Xcode_16.4.app" in runs and "DEVELOPER_DIR=" in runs
