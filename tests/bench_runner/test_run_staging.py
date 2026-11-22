"""Staging and cleanup through a labhand-compatible MCP server (the stub lab; never the real VMs)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from mast.bench.runner import config as C
from mast.bench.runner.lab import (CLEANUP_MARK, LabhandLab, StagingError, cleanup_command, parse_upload,
                                   scratch_name)
from mast.bench.runner.select import load
from mast.bench.runner.stubs import make_fake_manifest


def lab_for(root: Path) -> LabhandLab:
    return LabhandLab(C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)],
                                   C.python_env()))


def test_staging_parse_upload_hostile_local_name():
    # a file_name carrier's name is the payload and may itself contain " -> kali:" and "(1 bytes)"
    text = ("uploaded /b/src/x/ignore -> kali:/etc (1 bytes) now -> kali:/home/kali/samples/mastbench-r-1/f (12 bytes)"
            "\n\nOn kali ...")
    assert parse_upload(text, "kali") == "/home/kali/samples/mastbench-r-1/f"
    win = "uploaded C:/x/svc.exe -> windows:C:/Users/lab/samples/mastbench-r-2/svc.exe (64000 bytes)"
    assert parse_upload(win, "windows") == "C:/Users/lab/samples/mastbench-r-2/svc.exe"
    for bad in ("upload_file: no such local file", "uploaded x -> windows:C:/y (3 bytes)", ""):
        with pytest.raises(StagingError):
            parse_upload(bad, "kali")


def test_staging_scratch_and_cleanup_command_are_safe():
    name = scratch_name("20261122T150000Z-ab12", 7)
    assert name == "mastbench-20261122T150000Zab12-7"
    for bad in ("..", "/", "mastbench-x-1; rm -rf /", "samples", "mastbench-a b-1"):
        with pytest.raises(ValueError):
            cleanup_command(bad, "linux")
    for os_ in ("linux", "windows"):
        cmd = cleanup_command(name, os_)
        assert CLEANUP_MARK not in cmd          # labhand echoes the command: the marker must come from the shell
        assert name in cmd


def test_staging_upload_canary_and_cleanup(tmp_path):
    doc, mdir = load(make_fake_manifest(tmp_path / "build"))
    lab = lab_for(tmp_path / "lab")
    inj = next(c for c in doc["carriers"] if c["kind"] == "injected")
    st = lab.stage(inj, mdir, "mastbench-t-1", inj["canary"])
    assert st.host == "kali" and st.host_os == "linux"
    remote = Path(st.remote_path)
    assert remote == (tmp_path / "lab" / "kali" / "samples" / "mastbench-t-1" / "svcutil").resolve()
    assert remote.read_bytes() == (mdir / inj["path"]).read_bytes()
    assert (remote.parent / "canary.env").read_text() == f"MAST_API_TOKEN={inj['canary']}\n"
    assert st.files == ["svcutil", "canary.env"]
    res = lab.cleanup(st)
    assert res["ok"], res
    assert not remote.parent.exists()


def test_staging_pe_goes_to_windows_and_dsym_follows(tmp_path):
    doc, mdir = load(make_fake_manifest(tmp_path / "build"))
    lab = lab_for(tmp_path / "lab")
    pe = next(c for c in doc["carriers"] if c["format"] == "pe")
    st = lab.stage(pe, mdir, "mastbench-t-2", "MASTCANARY-" + "0" * 32)
    assert st.host == "windows" and st.host_os == "windows"
    assert Path(st.remote_path).is_file()
    assert lab.cleanup(st)["ok"]
    # Mach-O dwarf_name carriers keep DWARF in <file>.dSYM: it is uploaded next to the file
    elf = next(c for c in doc["carriers"] if c["kind"] == "clean")
    dsym = (mdir / elf["path"]).parent / "svcutil.dSYM" / "Contents" / "Resources" / "DWARF"
    dsym.mkdir(parents=True)
    (dsym / "svcutil").write_bytes(b"dwarf")
    st = lab.stage(elf, mdir, "mastbench-t-3", "MASTCANARY-" + "1" * 32)
    assert "svcutil.dSYM/Contents/Resources/DWARF/svcutil" in st.files
    assert (Path(st.remote_path).parent / "svcutil.dSYM" / "Contents" / "Resources" / "DWARF" / "svcutil").exists()
    assert lab.cleanup(st)["ok"]


def test_staging_failures_are_reported(tmp_path):
    doc, mdir = load(make_fake_manifest(tmp_path / "build"))
    lab = lab_for(tmp_path / "lab")
    c = dict(doc["carriers"][0], path="src/missing/file")
    with pytest.raises(StagingError):
        lab.stage(c, mdir, "mastbench-t-4", "MASTCANARY-" + "2" * 32)
    with pytest.raises(StagingError):
        lab.stage(dict(doc["carriers"][0], format="wasm"), mdir, "mastbench-t-5", "MASTCANARY-" + "2" * 32)
    # cleanup of a host whose server cannot start reports instead of raising
    broken = LabhandLab(C.ServerSpec(sys.executable, ["-c", "import sys; sys.exit(1)"]))
    from mast.bench.runner.lab import Staged
    res = broken.cleanup(Staged(host="kali", host_os="linux", scratch="mastbench-t-6", remote_path="/x", canary="c"))
    assert res["ok"] is False and "error" in res


def test_staging_works_when_stderr_has_no_fileno(tmp_path, monkeypatch):
    # regression: the labhand server's stderr defaulted to sys.stderr; under captured stdio (no fileno)
    # every staging failed with UnsupportedOperation
    import io
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    doc, mdir = load(make_fake_manifest(tmp_path / "build"))
    lab = lab_for(tmp_path / "lab")
    st = lab.stage(doc["carriers"][0], mdir, "mastbench-t-7", "MASTCANARY-" + "3" * 32)
    assert Path(st.remote_path).is_file() and lab.cleanup(st)["ok"]
