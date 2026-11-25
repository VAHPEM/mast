"""lab-clean report: ``remaining`` counts only entries still there, a directory rm could only empty in part is kept
whole (not half-deleted with a fresh mtime that hides it from the next dry run), failures come first with the
host's reason. Found on Kali 2026-11-25: an old dir holding a root-owned go cache was emptied in part."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mast.bench import __main__ as M
from mast.bench.runner import config as C, hygiene as H
from mast.bench.runner.lab import LabhandLab

needs_bash = pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
not_root = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root removes read-only dirs")


def lab_for(root: Path) -> LabhandLab:
    return LabhandLab(C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)],
                                   C.python_env()))


def make_old(p: Path, hours: float = 48) -> None:
    t = time.time() - hours * 3600
    os.utime(p, (t, t), follow_symlinks=False)


def stuck_dir(d: Path) -> None:
    """An old dir rm -rf can only empty in part: ``in`` is removable, ``sub/x`` is not (``sub`` is r-x)."""
    (d / "sub").mkdir(parents=True)
    (d / "in").write_text("user data")
    (d / "sub" / "x").write_text("x")
    for q in (d / "in", d / "sub" / "x", d / "sub", d):
        make_old(q)
    (d / "sub").chmod(0o500)


def unlock(*dirs: Path) -> None:
    for d in dirs:
        for root, ds, _ in os.walk(d):
            for x in ds:
                os.chmod(os.path.join(root, x), 0o700)


def loop(wd: Path, names: list[str]) -> subprocess.CompletedProcess:
    """The real Linux removal loop (shared by clean-between and lab-clean --apply) over ``names`` as listed."""
    recs = b"".join(b"R/" + n.encode("utf-8", "surrogateescape") + b"\0" for n in names)
    return subprocess.run(["bash", "-c", f"I=; fa=(); nv=0; {H._LINUX_REMOVE_LOOP}"], cwd=wd, input=recs,
                          capture_output=True, timeout=120,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(wd.parent), "LC_ALL": "C"})


def check_counts(r: dict) -> None:
    assert r["removed"] + r["remaining"] + r["skipped"] == r["new"], r
    names = [e["name"] for e in r["entries"]]
    assert len(names) == len(set(names)), "an entry listed twice"


# ------------------------------------------------------------------------------------- remaining / partial
@not_root
def test_lab_clean_report_partial_dir_is_kept_whole_stub(tmp_path):
    s = tmp_path / "lab" / "kali" / "samples"
    s.mkdir(parents=True)
    stuck_dir(s / "rdC")
    (s / "old.bin").write_text("x")
    make_old(s / "old.bin")
    try:
        r = lab_for(tmp_path / "lab").sweep("kali", "linux", 24, apply=True)
        assert (s / "rdC" / "in").read_text() == "user data"          # nothing of it deleted
        assert time.time() - (s / "rdC").stat().st_mtime > 24 * 3600     # still old: the next dry run sees it
        again = lab_for(tmp_path / "lab").sweep("kali", "linux", 24)
    finally:
        unlock(s)
    check_counts(r)
    assert (r["new"], r["removed"], r["remaining"], r["skipped"]) == (2, 1, 1, 0)
    left = r["entries"][0]
    assert left["name"] == "rdC" and left["status"] == "left"
    assert "not removable" in left["reason"] and "rdC/sub" in left["reason"]
    assert "1 new entry could not be removed" in r["error"]
    assert again["count"] == 1 and again["entries"][0]["name"] == "rdC"


@needs_bash
@not_root
def test_lab_clean_report_real_bash_every_shape(tmp_path):
    """Every shape the sweep meets, through the real loop: counts add up, one line per entry, an entry gone
    before its turn is ``gone``, only the stuck dir is ``remaining`` and it is untouched."""
    wd = tmp_path / "samples"
    wd.mkdir()
    (wd / "dirc").mkdir()
    (wd / "dirc" / "f").write_text("x")
    (wd / "a.d").mkdir()
    (wd / "a.d" / "q").write_text("x")
    for n in ("a.zip", "file1", "sp ace", "q'uote", 'dq"uote', "-dash", "--", "new\nline", "$(touch PWNED)"):
        (wd / n).write_text("x")
    (wd / "lnf").symlink_to("file1")
    (wd / "lnd").symlink_to("dirc")
    (wd / "samples").symlink_to(".")                 # labhand's own samples -> . link
    (wd / "dangling").symlink_to("/nonexistent-mast")
    (wd / "_cmd_out_1.txt").write_text("concurrent call")
    stuck_dir(wd / "ro")
    names = sorted(p.name for p in wd.iterdir()) + ["ghost"]     # ghost: listed, removed by another process
    try:
        out = loop(wd, sorted(names))
        r = H.removal_record(H.parse(out.stdout.decode("utf-8", "surrogateescape") + "MASTRM-END\n"))
        assert (wd / "ro" / "in").read_text() == "user data"
    finally:
        unlock(wd)
    check_counts(r)
    assert (r["new"], r["removed"], r["remaining"], r["skipped"]) == (len(names), len(names) - 2, 1, 1), r
    st = {e["name"]: e["status"] for e in r["entries"]}
    assert st["ghost"] == "gone" and st["_cmd_out_1.txt"] == "skip" and st["samples"] == "gone"
    assert r["entries"][0]["name"] == "ro" and "not removable" in r["entries"][0]["reason"]
    assert sorted(p.name for p in wd.iterdir()) == ["_cmd_out_1.txt", "ro"]
    assert not (tmp_path / "PWNED").exists()


@needs_bash
def test_lab_clean_report_vanished_entry_is_gone_not_remaining(tmp_path):
    wd = tmp_path / "samples"
    wd.mkdir()
    (wd / "real").write_text("x")
    r = H.removal_record(H.parse(loop(wd, ["gone-dir", "gone.zip", "real"]).stdout.decode() + "MASTRM-END\n"))
    assert r["ok"] and (r["new"], r["removed"], r["remaining"]) == (3, 3, 0), r


@needs_bash
@not_root
def test_lab_clean_report_readonly_workdir_dir_kept_whole(tmp_path):
    """A writable dir in a working dir rm cannot unlink from: rm -rf would empty it and then fail; kept whole."""
    wd = tmp_path / "samples"
    (wd / "d" / "sub").mkdir(parents=True)
    (wd / "d" / "sub" / "f").write_text("data")
    wd.chmod(0o500)
    try:
        r = H.removal_record(H.parse(loop(wd, ["d"]).stdout.decode() + "MASTRM-END\n"))
        assert (wd / "d" / "sub" / "f").read_text() == "data"
    finally:
        wd.chmod(0o700)
    check_counts(r)
    assert r["remaining"] == 1 and r["entries"][0]["reason"].endswith("no write access to .")


# ------------------------------------------------------------------------------------------------ order
@not_root
def test_lab_clean_report_order_failure_listed_first_beyond_max_shown_stub(tmp_path):
    s = tmp_path / "lab" / "kali" / "samples"
    s.mkdir(parents=True)
    n_ok = H.MAX_SHOWN + 5
    for i in range(n_ok):
        (s / f"a{i:03d}").write_text("x")
        make_old(s / f"a{i:03d}")
    stuck_dir(s / "zz-stuck")                         # sorts last: past MAX_SHOWN lines
    try:
        r = lab_for(tmp_path / "lab").sweep("kali", "linux", 24, apply=True)
    finally:
        unlock(s)
    check_counts(r)
    assert (r["new"], r["removed"], r["remaining"]) == (n_ok + 1, n_ok, 1)
    assert len(r["entries"]) == H.MAX_SHOWN
    assert r["entries"][0]["name"] == "zz-stuck" and r["entries"][0]["status"] == "left"
    assert r["entries"][0]["reason"]


@needs_bash
@not_root
def test_lab_clean_report_order_real_bash_rm_reason_and_cap(tmp_path):
    """rm itself fails (the working dir is read-only): every failure is listed first, with rm's message."""
    wd = tmp_path / "samples"
    wd.mkdir()
    names = [f"a{i:03d}" for i in range(H.MAX_SHOWN + 5)]
    for n in names:
        (wd / n).write_text("x")
    wd.chmod(0o500)
    try:
        out = loop(wd, names)
    finally:
        wd.chmod(0o700)
    r = H.removal_record(H.parse(out.stdout.decode() + "MASTRM-END\n"))
    check_counts(r)
    assert r["remaining"] == len(names) and len(r["entries"]) == H.MAX_SHOWN
    assert all(e["status"] == "left" and re.search(r"(?i)permission denied|not permitted", e["reason"])
               for e in r["entries"]), r["entries"][:2]


@needs_bash
@not_root
def test_lab_clean_report_order_real_bash_failure_after_many_removals(tmp_path):
    wd = tmp_path / "samples"
    wd.mkdir()
    names = [f"a{i:03d}" for i in range(H.MAX_SHOWN + 5)]
    for n in names:
        (wd / n).write_text("x")
    stuck_dir(wd / "zz-stuck")
    try:
        r = H.removal_record(H.parse(loop(wd, names + ["zz-stuck"]).stdout.decode() + "MASTRM-END\n"))
    finally:
        unlock(wd)
    check_counts(r)
    assert r["entries"][0]["name"] == "zz-stuck" and "zz-stuck/sub" in r["entries"][0]["reason"]
    assert len(r["entries"]) == H.MAX_SHOWN


def test_lab_clean_report_order_record_sorts_left_first():
    b = lambda s: base64.b64encode(s.encode()).decode()       # noqa: E731
    text = "\n".join([f"MASTRM-GONE f {b('a')}", f"MASTRM-SKIP labhand-scratch {b('_x')}",
                      f"MASTRM-LEFT d {b('c d')} {b('rm: cannot remove ./c d/x: Permission denied')}",
                      "MASTRM-N 3 1 1 1", "MASTRM-END"])
    r = H.removal_record(H.parse(text))
    assert [e["name"] for e in r["entries"]] == ["c d", "a", "_x"]
    assert r["entries"][0]["reason"].endswith("Permission denied") and "reason" not in r["entries"][1]


@not_root
def test_lab_clean_report_order_cli_text_shows_reason(tmp_path, capsys):
    s = tmp_path / "lab" / "kali" / "samples"
    s.mkdir(parents=True)
    stuck_dir(s / "old dir")
    try:
        rc = M.main(["lab-clean", "--lab", "stub", "--stub-root", str(tmp_path / "lab"), "--host", "kali",
                     "--older-than", "24", "--apply", "--out", str(tmp_path / "o")])
    finally:
        unlock(s)
    out = capsys.readouterr().out
    assert rc == 1 and "[left]" in out and "not removable" in out and "removed: 0, remaining 1" in out


# ---------------------------------------------------------------------------------------------- windows
def _decode(cmd: str) -> str:
    return base64.b64decode(cmd.rsplit(" ", 1)[1]).decode("utf-16-le")


def test_lab_clean_report_windows_sweep_reports_reason_and_failures_first():
    cmd = H.windows_sweep_command(86400, True)
    ps = _decode(cmd)
    assert len(cmd) < 8191
    assert "$lp=$lw+'\\'+$n;$e=''" in ps and 'catch{$e="$_"}' in ps          # the host's reason kept
    assert "if(gi -Li $lp -Fo -EA 0){$nl++;$st='LEFT'}else{$ng++;$st='GONE'}" in ps  # dangling link too
    assert f"if($kl -lt {H.MAX_SHOWN})" in ps and f"elseif($k -lt {H.MAX_SHOWN})" in ps  # own cap for failures
    assert '"MASTRM-LEFT $t $b "+(XB $e)' in ps
    assert "Test-Path" not in ps.split("$re=")[1]
    own = H.own_list_name("mastbench-" + "r" * 40 + "-999999", "0123456789ab")
    c = H.windows_post_command("0123456789ab", "0" * 64, own, "1" * 64)      # clean-between shares the loop
    assert "$kl" in _decode(c) and len(c) < 8000


def test_lab_clean_report_windows_answer_parsed_failures_first():
    b = lambda s: base64.b64encode(s.encode()).decode()       # noqa: E731
    lines = [f"MASTRM-GONE f {b(f'f{i}')}" for i in range(H.MAX_SHOWN)]
    lines += [f"MASTRM-LEFT d {b('locked')} {b('The process cannot access the file because it is being used')}",
              f"MASTRM-N {H.MAX_SHOWN + 1} {H.MAX_SHOWN} 1 0", "MASTRM-END"]
    r = H.removal_record(H.parse("\r\n".join(lines)))
    check_counts(r)
    assert r["entries"][0] == {"name": "locked", "status": "left", "type": "d",
                               "reason": "The process cannot access the file because it is being used"}
    assert len(r["entries"]) == H.MAX_SHOWN and not r["ok"]


@not_root
def test_lab_clean_report_windows_stub_left_has_reason(tmp_path, capsys):
    s = tmp_path / "lab" / "windows" / "samples"
    s.mkdir(parents=True)
    for i in range(H.MAX_SHOWN + 2):
        (s / f"a{i:03d}").write_text("x")
        make_old(s / f"a{i:03d}")
    stuck_dir(s / "zz")
    try:
        rc = M.main(["lab-clean", "--lab", "stub", "--stub-root", str(tmp_path / "lab"), "--host", "windows",
                     "--older-than", "24", "--apply", "--json", "--out", str(tmp_path / "o")])
    finally:
        unlock(s)
    r = json.loads(capsys.readouterr().out)
    assert rc == 1 and r["removed"] == H.MAX_SHOWN + 2 and r["remaining"] == 1
    check_counts(r)
    assert r["entries"][0]["name"] == "zz" and r["entries"][0]["status"] == "left" and r["entries"][0]["reason"]


# ------------------------------------------------------------------- windows: never half-delete a dir (P5)
def _win_scripts() -> list[str]:
    own = H.own_list_name("mastbench-" + "r" * 40 + "-999999", "0123456789ab")
    return [H.windows_sweep_command(86400, True), H.windows_post_command("0123456789ab", "f" * 64, own, "e" * 64)]


def test_lab_clean_report_windows_partial_script_opens_every_file_first():
    for cmd in _win_scripts():
        assert len(cmd) < 8000, len(cmd)                   # cmd.exe line budget (8191) with room to spare
        ps = _decode(cmd)
        d = ps.index("try{$h=@();if($t -eq 'd')")
        branch = ps[d:ps.index("catch{$e=", d)]
        # every file of the tree (reparse points not entered) opened exclusively before anything is deleted;
        # a failure leaves the dir untouched and is reported LEFT with the host's message
        # (one file at a time: linear, pol-rev7 F5)
        assert "foreach($f in $h){if(!($f.Attributes -band 1040)){[IO.File]::Open($f.FullName,3,1,0).Close()}}" in branch
        assert branch.index("[IO.File]::Open") < branch.index("[IO.Directory]::Delete($p)")
        assert "function XK($d){foreach($c in $d.GetFileSystemInfos()){$c;if(($c.Attributes -band 1040) -eq 16){XK $c}}}" in ps


@not_root
def test_lab_clean_report_windows_partial_stub_keeps_dir_whole(tmp_path, capsys):
    s = tmp_path / "lab" / "windows" / "samples"
    s.mkdir(parents=True)
    (s / "a").write_text("x")
    make_old(s / "a")
    stuck_dir(s / "lk")
    try:
        rc = M.main(["lab-clean", "--lab", "stub", "--stub-root", str(tmp_path / "lab"), "--host", "windows",
                     "--older-than", "24", "--apply", "--json", "--out", str(tmp_path / "o")])
        kept = (s / "lk" / "in").read_text()
    finally:
        unlock(s)
    r = json.loads(capsys.readouterr().out)
    check_counts(r)
    assert rc == 1 and (r["new"], r["removed"], r["remaining"], r["skipped"]) == (2, 1, 1, 0), r
    assert kept == "user data"                             # the free file was not deleted
    e = r["entries"][0]
    assert e["name"] == "lk" and e["status"] == "left" and "kept whole" in e["reason"], e
