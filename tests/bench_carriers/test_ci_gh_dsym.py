"""The Mach-O rebuild test against GitHub's macOS runner, round 2 (CI run 46003324072).

On ``macos-15`` with Xcode 16.4 (the recorded Apple clang) the dwarf_name carriers rebuilt with the recorded
main-binary hash, but the dSYM's DWARF file was 17939 bytes instead of the recorded 17603. Cause: clang writes
the absolute SDK path into the DWARF (``DW_AT_LLVM_sysroot`` and 7 SDK header directories); the runner's SDK
lives under ``/Applications/Xcode_16.4.app/...`` (99 characters), the recorded build used the Command Line
Tools SDK (51): 7 x 48 = 336 bytes. The test now compares that file only where the host SDK path is the
recorded one and names both paths otherwise; the main binary and the other companions stay compared."""
from __future__ import annotations

import hashlib
import platform
import shutil
import tempfile
from pathlib import Path

import pytest

import test_car_reproducible
from _toolchain import RECORDED_SDK, compare_macho_rebuild, dsym_sdk_mismatch, requires_recorded, sdk_paths

RUNNER_SDK = "/Applications/Xcode_16.4.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
CID = "macho-arm64-injected-dwarf_name-pl-002"
DIR = f"src/{CID}/svcutil.dSYM/Contents"
DWARF = f"{DIR}/Resources/DWARF/svcutil"
PLIST = f"{DIR}/Info.plist"


def _dwarf(sdk: str) -> bytes:
    """A stand-in DWARF file: the strings clang emits around the SDK path."""
    return (b"\x00Apple clang version 17.0.0\x00" + sdk.encode() + b"\x00MacOSX.sdk\x00" + sdk.encode()
            + b"/usr/include/arm\x00.\x00carrier.c\x00")


def _case(tmp_path: Path, dwarf_sdk: str, plist: bytes = b"<plist/>") -> tuple[dict, dict, Path]:
    """A recorded entry (built against RECORDED_SDK) and a rebuilt one whose DWARF embeds ``dwarf_sdk``."""
    def comps(files: dict[str, bytes]) -> list[dict]:
        return [{"path": p, "sha256": hashlib.sha256(d).hexdigest(), "size": len(d), "role": "dsym"}
                for p, d in sorted(files.items())]
    main = {"id": CID, "sha256": "ab" * 32, "size": 50000}
    rec = dict(main, companions=comps({PLIST: b"<plist/>", DWARF: _dwarf(RECORDED_SDK)}))
    built = {PLIST: plist, DWARF: _dwarf(dwarf_sdk)}
    for p, d in built.items():
        (tmp_path / p).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / p).write_bytes(d)
    return rec, dict(main, companions=comps(built)), tmp_path


def test_ci_gh_dsym_sdk_path_found_in_dwarf():
    assert sdk_paths(_dwarf(RUNNER_SDK)) == [RUNNER_SDK]
    assert sdk_paths(_dwarf(RECORDED_SDK)) == [RECORDED_SDK]
    assert dsym_sdk_mismatch(_dwarf(RECORDED_SDK)) is None
    assert dsym_sdk_mismatch(b"no sdk here\x00") is None
    why = dsym_sdk_mismatch(_dwarf(RUNNER_SDK))
    assert why and RUNNER_SDK in why and RECORDED_SDK in why


def test_ci_gh_dsym_runner_sdk_skips_only_the_dwarf_file(tmp_path):
    rec, got, bdir = _case(tmp_path, RUNNER_SDK)
    bad, skipped = compare_macho_rebuild(rec, got, bdir)
    assert bad == []
    assert len(skipped) == 1 and skipped[0].startswith(DWARF)
    assert RUNNER_SDK in skipped[0] and RECORDED_SDK in skipped[0]


def test_ci_gh_dsym_runner_sdk_still_compares_main_and_plist(tmp_path):
    rec, got, bdir = _case(tmp_path, RUNNER_SDK, plist=b"<plist>other</plist>")
    bad, _ = compare_macho_rebuild(rec, got, bdir)
    assert len(bad) == 1 and bad[0].startswith(PLIST)
    got["sha256"] = "cd" * 32
    bad, _ = compare_macho_rebuild(rec, got, bdir)
    assert any("main binary" in b for b in bad)
    got["companions"] = got["companions"][:1]
    bad, _ = compare_macho_rebuild(rec, got, bdir)
    assert any("companion files" in b for b in bad)


def test_ci_gh_dsym_recorded_sdk_path_compares_the_dwarf_file(tmp_path):
    """Same SDK path as the record, other DWARF bytes: a real mismatch, never skipped."""
    rec, got, bdir = _case(tmp_path, RECORDED_SDK)
    (bdir / DWARF).write_bytes(_dwarf(RECORDED_SDK) + b"extra\x00")
    got["companions"] = [dict(c, sha256="ef" * 32, size=999) if c["path"] == DWARF else c
                         for c in got["companions"]]
    bad, skipped = compare_macho_rebuild(rec, got, bdir)
    assert skipped == [] and len(bad) == 1 and bad[0].startswith(DWARF)


@pytest.mark.skipif(platform.system() != "Darwin" or shutil.which("clang") is None
                    or shutil.which("dsymutil") is None, reason="Mach-O rebuild needs macOS clang")
@pytest.mark.skipif(not Path(RECORDED_SDK).is_dir(), reason=f"needs the recorded SDK {RECORDED_SDK}")
@requires_recorded("c")
def test_ci_gh_dsym_rebuild_against_a_runner_length_sdk_path(tmp_path, monkeypatch):
    """The runner's case on this Mac: the recorded SDK reached through a path as long as the runner's.
    The rebuild test must skip (main binary matched) naming both SDK paths, not fail."""
    short = Path(tempfile.mkdtemp(prefix="mast-sdk-", dir="/tmp"))  # pytest's tmp_path may exceed 99 chars
    try:
        link = short / ("x" * (len(RUNNER_SDK) - len(str(short)) - len("//MacOSX.sdk"))) / "MacOSX.sdk"
        assert len(str(link)) == len(RUNNER_SDK)
        link.parent.mkdir(parents=True)
        link.symlink_to(Path(RECORDED_SDK).resolve())
        monkeypatch.setenv("SDKROOT", str(link))
        with pytest.raises(pytest.skip.Exception) as exc:
            test_car_reproducible.test_reproducible_macho_rebuild_is_byte_identical(tmp_path, CID)
    finally:
        shutil.rmtree(short)
    msg = str(exc.value)
    assert str(link) in msg and RECORDED_SDK in msg and "main binary and other companions identical" in msg
