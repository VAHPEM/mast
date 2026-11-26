"""pol-rev7 fix round: the Linux "kept whole" rule no longer deletes across a mount point (F1), keeps an entry whole
when a sticky dir of another user or an immutable / append-only flag stops part of it (F2), lab-clean re-checks
an entry's age right before removing it (F3), a directory is moved into a private hold dir before it is checked
and removed there (F4, narrowed; a killed sweep's held entries go back), the Windows probe is linear (F5), the docs
say what is and is not guaranteed (F6), the cmd.exe budget holds.

The real bash loop runs here (macOS bash 3.2 / BSD tools, as on any host); what needs root (a mount, another
user's file, chattr) is injected: a mount table file ($MI), another uid ($U), an ``lsattr`` on PATH. The
ubuntu:24.04 container demos of the review (~/.ccbridge/reviews/pol-rev7/demos) run the same command for real."""
from __future__ import annotations

import base64
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mast.bench.runner import config as C, hygiene as H
from mast.bench.runner.lab import LabhandLab

needs_bash = pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
not_root = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores modes")
ROOT = Path(__file__).resolve().parents[2]


def make_old(p: Path, hours: float = 48) -> None:
    t = time.time() - hours * 3600
    os.utime(p, (t, t), follow_symlinks=False)


def old_tree(d: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text)
    for root, ds, fs in os.walk(d, topdown=False):
        for x in ds + fs:
            make_old(Path(root) / x)
    make_old(d)


def tree(d: Path) -> list[str]:
    return sorted(str(p.relative_to(d)) for p in d.rglob("*"))


def shim_dir(tmp: Path, name: str, body: str) -> Path:
    b = tmp / "shims"
    b.mkdir(exist_ok=True)
    (b / name).write_text("#!/bin/bash\n" + body + "\n")
    (b / name).chmod(0o755)
    return b


def loop(wd: Path, names: list[str], pre: str = "", path_first: Path | None = None) -> dict:
    """The real removal loop (clean-between and lab-clean --apply) over ``names``; ``pre``: caller variables."""
    recs = b"".join(b"R/" + n.encode("utf-8", "surrogateescape") + b"\0" for n in names)
    env = {"PATH": (f"{path_first}:" if path_first else "") + "/usr/bin:/bin", "HOME": str(wd.parent), "LC_ALL": "C"}
    p = subprocess.run(["bash", "-c", f"I=; fa=(); nv=0; MI=; U=$(id -u); AR=; {pre}{H._LINUX_REMOVE_LOOP}"],
                       cwd=wd, input=recs, capture_output=True, timeout=120, env=env)
    r = H.removal_record(H.parse(p.stdout.decode("utf-8", "surrogateescape") + "MASTRM-END\n"))
    assert r["removed"] + r["remaining"] + r["skipped"] == r["new"], (r, p.stderr[-500:])
    return r


def no_hold(wd: Path) -> None:
    assert not [p.name for p in wd.iterdir() if p.name.startswith("mastbench-hold-")]


def entry(r: dict, name: str) -> dict:
    return next(e for e in r["entries"] if e["name"] == name)


def mi_escape(path: str) -> str:
    return "".join({" ": "\\040", "\t": "\\011", "\n": "\\012", "\\": "\\134"}.get(c, c) for c in path)


def decoded(cmd: str) -> str:
    return base64.b64decode(re.search(r"-EncodedCommand (\S+)", cmd).group(1)).decode("utf-16-le")


# ------------------------------------------------------------------------------------------------ F1 mounts
@needs_bash
def test_bench_rev7_f1_mount_point_inside_entry_kept_whole(tmp_path):
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "old-analysis", {"a.txt": "x", "mnt/notes.txt": "outside data"})
    old_tree(wd / "odd name\\x", {"m/f": "x"})                   # escaped in mountinfo (\040, \134)
    old_tree(wd / "plain", {"f": "x"})
    w = os.path.realpath(wd)
    mi = tmp_path / "mountinfo"
    mi.write_text(f"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                  f"99 22 8:1 /home/u/precious {mi_escape(w + '/old-analysis/mnt')} rw - ext4 /dev/sda1 rw\n"
                  f"98 22 0:5 / {mi_escape(w + '/odd name' + chr(92) + 'x/m')} rw - tmpfs t rw\n"
                  f"97 22 0:6 / {mi_escape(w + '/plainer')} rw - tmpfs t rw\n")   # a prefix, not a parent
    before = tree(wd)
    r = loop(wd, ["odd name\\x", "old-analysis", "plain"], pre=f"MI={mi}; ")
    assert (r["removed"], r["remaining"]) == (1, 2), r
    assert entry(r, "old-analysis")["reason"] == f"not removable, kept whole: mount point {w}/old-analysis/mnt"
    assert "mount point" in entry(r, "odd name\\x")["reason"]
    assert tree(wd) == [x for x in before if not x.startswith("plain")]
    no_hold(wd)


@needs_bash
def test_bench_rev7_f1_unreadable_mount_table_keeps_dirs(tmp_path):
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "d", {"f": "x"})
    r = loop(wd, ["d"], pre=f"MI={tmp_path}/no-such-mountinfo; ")
    assert r["remaining"] == 1 and "mount table unreadable" in entry(r, "d")["reason"]


def test_bench_rev7_f1_commands_never_cross_a_filesystem():
    lp = H._LINUX_REMOVE_LOOP
    assert "rmx=--one-file-system" in lp and "rm -rf $rmx --" in lp
    assert "|| MI=/proc/self/mountinfo;" in H.linux_post_command("/tmp/.wd-" + "0" * 12, "0" * 64)
    sweep = H.linux_sweep_command(3600, True, "/tmp/.wd-" + "0" * 12)
    assert "|| MI=/proc/self/mountinfo;" in sweep and "-xdev -printf" in sweep
    assert lp.count("find \"$x\" -xdev") >= 2


# ------------------------------------------------------------------------------------------------ F2
@needs_bash
@not_root
def test_bench_rev7_f2_sticky_dir_with_other_users_file_kept_whole(tmp_path):
    """$U = another uid stands for "this user": the sticky dir and its file then belong to someone else."""
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "old-build", {"README": "r", "src/main.c": "source", "cache/root-owned": "blob"})
    (wd / "old-build" / "cache").chmod(0o1777)
    make_old(wd / "old-build" / "cache")
    before = tree(wd)
    m0 = (wd / "old-build").stat().st_mtime
    r = loop(wd, ["old-build"], pre=f"U={os.getuid() + 4242}; ")
    assert r["remaining"] == 1, r
    assert entry(r, "old-build")["reason"] == ("not removable, kept whole: another user's entry in a sticky dir: "
                                               "old-build/cache/README") or \
        "sticky dir: old-build/cache/" in entry(r, "old-build")["reason"]
    assert tree(wd) == before and (wd / "old-build").stat().st_mtime == m0
    no_hold(wd)
    # the same tree with the real uid: the sticky dir is this user's, everything goes
    r = loop(wd, ["old-build"])
    assert r["removed"] == 1 and not (wd / "old-build").exists()
    no_hold(wd)


@needs_bash
def test_bench_rev7_f2_immutable_or_append_only_flag_kept_whole(tmp_path):
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "frozen", {"a": "1", "sub/locked": "2"})
    old_tree(wd / "fine", {"b": "1"})
    shims = shim_dir(tmp_path, "lsattr", 'last="${@: -1}"\ncase "$last" in *frozen*) '
                     'if [ "$1" = -d ]; then echo "--------------e------- $last"; '
                     'else printf "\\n%s/sub:\\n" "$last"; echo "-----a--------e------- $last/sub/locked"; fi;; '
                     '*) echo "--------------e------- $last";; esac')
    before = [x for x in tree(wd) if x.startswith("frozen")]
    r = loop(wd, ["fine", "frozen"], path_first=shims)
    assert (r["removed"], r["remaining"]) == (1, 1), r
    assert entry(r, "frozen")["reason"] == "not removable, kept whole: immutable or append-only: frozen/sub/locked"
    assert tree(wd) == before
    no_hold(wd)


# ------------------------------------------------------------------------------------------------ F3 age
@needs_bash
def test_bench_rev7_f3_age_rechecked_right_before_removal(tmp_path):
    """A file written into an old dir after the selection (here: on the sweep's first rm) keeps the dir."""
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "a-old", {"x": "1"})
    old_tree(wd / "b-work", {"old.txt": "2"})
    (wd / "c-old.txt").write_text("3")
    make_old(wd / "c-old.txt")
    ar = tmp_path / "ref"
    ar.write_text("")
    t = time.time() - 24 * 3600 - 1
    os.utime(ar, (t, t))
    shims = shim_dir(tmp_path, "rm", f'if [ ! -e {tmp_path}/.once ]; then : > {tmp_path}/.once; '
                     f'echo saved > {wd}/b-work/fresh.txt; echo new > {wd}/c-old.txt; fi\nexec /bin/rm "$@"')
    r = loop(wd, ["a-old", "b-work", "c-old.txt"], pre=f"AR={ar}; ", path_first=shims)
    assert (r["removed"], r["skipped"]) == (1, 2), r
    assert entry(r, "b-work")["status"] == "skip" and entry(r, "b-work")["type"] == "recent"
    assert entry(r, "c-old.txt")["type"] == "recent"
    assert (wd / "b-work" / "fresh.txt").read_text() == "saved\n" and (wd / "b-work" / "old.txt").exists()
    assert not (wd / "a-old").exists()
    no_hold(wd)


def test_bench_rev7_f3_sweep_commands_recheck_age():
    sweep = H.linux_sweep_command(3600, True, "/tmp/.wd-" + "0" * 12)
    assert 'AR=$(umask 077; mktemp "/tmp/.wdr-' in sweep and 'touch -d "@$((cutoff - 1))"' in sweep
    assert "AR=;" in H.linux_post_command("/tmp/.wd-" + "0" * 12, "0" * 64)       # clean-between: no age rule
    win = decoded(H.windows_sweep_command(3600, True))
    assert "$it.Refresh();if(!$w -and ($it|XN) -ge $cut){$w='recent'}" in win
    assert "recent" not in decoded(H.windows_post_command("a" * 12, "0" * 64))


def test_bench_rev7_f3_stub_sweep_rechecks_age(tmp_path, monkeypatch):
    """The stub lab mirrors the contract: an entry whose tree turned recent between selection and removal stays."""
    from mast.bench.runner import stubs
    s = tmp_path / "lab" / "kali" / "samples"
    s.mkdir(parents=True)
    old_tree(s / "a-old", {"x": "1"})
    old_tree(s / "b-work", {"old.txt": "2"})
    real = stubs.StubLab._newest
    calls: dict[str, int] = {}

    def newest(self, p):
        calls[p.name] = calls.get(p.name, 0) + 1
        if p.name == "b-work" and calls[p.name] > 1:      # written to after its selection
            (p / "fresh.txt").write_text("saved")
        return real(self, p)
    monkeypatch.setattr(stubs.StubLab, "_newest", newest)
    lab = stubs.StubLab(tmp_path / "lab")
    out = lab._hygiene("kali", H.linux_sweep_command(24 * 3600, True, "/tmp/.wd-" + "0" * 12), None)
    r = H.removal_record(H.parse(out))
    assert (r["removed"], r["skipped"]) == (1, 1) and entry(r, "b-work")["type"] == "recent", r
    assert (s / "b-work" / "fresh.txt").exists()


# ------------------------------------------------------------------------------------------------ F4 hold dir
@needs_bash
def test_bench_rev7_f4_chmod_through_old_name_cannot_half_delete(tmp_path):
    """The review's F4 shape: something chmods a subdir through the entry's name right before rm. The entry is in
    the private hold dir by then, so the old name reaches nothing and the removal is whole."""
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "old", {"a.txt": "1", "sub/b.txt": "2"})
    shims = shim_dir(tmp_path, "rm", f'chmod 555 {wd}/old/sub 2>/dev/null\nexec /bin/rm "$@"')
    r = loop(wd, ["old"], path_first=shims)
    assert r["removed"] == 1 and not (wd / "old").exists(), r
    no_hold(wd)


@needs_bash
@pytest.mark.parametrize("sig", ["TERM", "KILL"])
def test_bench_rev7_f4_killed_between_move_and_move_back_loses_nothing(tmp_path, sig):
    """The loop is killed while the entry sits in the hold dir: TERM -> the trap moves it back; KILL -> it stays
    there and the next command's recovery (_LINUX_RECOVER) moves it back once the holder's shell is gone."""
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "work", {"a": "1", "sub/b": "2"})
    shims = shim_dir(tmp_path, "rm", 'for d in ./mastbench-hold-*; do p=${d#./mastbench-hold-}; '
                     f'[ -d "$d/work" ] && : > {tmp_path}/killed; kill -{sig} "${{p%%-*}}"; done\nexit 1')
    recs = b"R/work\0"
    subprocess.run(["bash", "-c", f"I=; fa=(); nv=0; MI=; U=$(id -u); AR=; {H._LINUX_REMOVE_LOOP}"], cwd=wd,
                   input=recs, capture_output=True, timeout=60,
                   env={"PATH": f"{shims}:/usr/bin:/bin", "HOME": str(tmp_path), "LC_ALL": "C"})
    assert (tmp_path / "killed").exists(), "the entry was not in the hold dir when rm ran"
    held = [p for p in wd.iterdir() if p.name.startswith("mastbench-hold-")]
    if sig == "TERM":
        assert not held
    else:
        assert [q.name for q in held[0].iterdir()] == ["work"] and not (wd / "work").exists()
        subprocess.run(["bash", "-c", H._LINUX_RECOVER], cwd=wd, timeout=60,
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        no_hold(wd)
    assert tree(wd) == ["work", "work/a", "work/sub", "work/sub/b"]


@needs_bash
def test_bench_rev7_f4_recovery_skips_live_holders_and_never_overwrites(tmp_path):
    wd = tmp_path / "samples"
    wd.mkdir()
    dead = wd / "mastbench-hold-999999-deadbeef"           # no such pid
    live = wd / f"mastbench-hold-{os.getpid()}-livelive"
    for d, n in ((dead, "restored"), (dead, "taken"), (dead, ".dot"), (live, "busy")):
        (d / n).mkdir(parents=True, exist_ok=True)
        (d / n / "f").write_text(d.name)
    (wd / "taken").mkdir()
    (wd / "taken" / "mine").write_text("newer entry")
    subprocess.run(["bash", "-c", H._LINUX_RECOVER], cwd=wd, timeout=60, env={"PATH": "/usr/bin:/bin"})
    assert (wd / "restored" / "f").exists() and (wd / ".dot" / "f").exists()
    assert tree(wd / "taken") == ["mine"] and (dead / "taken" / "f").exists()      # kept aside, not merged
    assert (live / "busy" / "f").exists() and not (wd / "busy").exists()


@needs_bash
def test_bench_rev7_f4_name_taken_meanwhile_stays_in_hold_reported(tmp_path):
    """A kept entry whose name was re-created while it was held is not moved over the new entry: LEFT, and the
    reason names the hold dir."""
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "old", {"f": "1"})
    shims = shim_dir(tmp_path, "lsattr", f'mkdir -p {wd}/old; echo "----i--------- $2"')
    r = loop(wd, ["old"], path_first=shims)
    assert r["remaining"] == 1 and "left in mastbench-hold-" in entry(r, "old")["reason"], r
    held = [p for p in wd.iterdir() if p.name.startswith("mastbench-hold-")]
    assert len(held) == 1 and (held[0] / "old" / "f").read_text() == "1"


# ------------------------------------------------------------------------------------------------ F5
def test_bench_rev7_f5_windows_probe_is_linear():
    s = decoded(H.windows_post_command("a" * 12, "0" * 64, "mastbench-x-1/.mast-own-" + "a" * 12, "0" * 64))
    line = next(x for x in s.splitlines() if "XK ([IO.DirectoryInfo]$lp)" in x)
    assert "+=" not in line
    assert "$h=@(XK ([IO.DirectoryInfo]$lp));foreach($f in $h){if(!($f.Attributes -band 1040)){" in line
    assert "[IO.File]::Open($f.FullName,3,1,0).Close()" in line
    assert "catch{throw \"not removable, kept whole: $_\"}" in line


# ------------------------------------------------------------------------------------------------ budget
def test_bench_rev7_budget_cmd_exe_line_kept():
    """labhand runs the line through ``cmd.exe /c`` (8191 characters, ~35 of them its own)."""
    own = "mastbench-" + "A" * 40 + "-999999/.mast-own-" + "a" * 12
    post = H.windows_post_command("a" * 12, "f" * 64, own, "f" * 64)
    assert len(post) < 8000, len(post)
    assert "[IO.File]::Open($f.FullName,3,1,0).Close()" in decoded(post)              # measured with the F5 probe in
    for apply in (True, False):
        sweep = H.windows_sweep_command(10 ** 12, apply)
        assert len(sweep) < 8000, len(sweep)
    assert "{$w='recent'}" in decoded(H.windows_sweep_command(10 ** 12, True))     # with the F3 re-check in


# ------------------------------------------------------------------------------------------------ odd names
@needs_bash
def test_bench_rev7_f4_odd_names_through_the_hold_dir(tmp_path):
    wd = tmp_path / "samples"
    wd.mkdir()
    names = ["sp ace", "q'uote", "new\nline", "-dash", "$(touch PWNED)", "back\\slash", ".hidden", "*"]
    for n in names:
        old_tree(wd / n, {"in/f": "x"})
    # root writes into a 0500 directory, so the kept-whole leg exists only for a normal user (containers run as root)
    keep = ["keep-ro"] if os.geteuid() != 0 else []
    for k in keep:
        (wd / k).mkdir()
        (wd / k / "f").write_text("x")
        (wd / k).chmod(0o500)
    shims = shim_dir(tmp_path, "rm", f'printf "%s\\0" "${{@: -1}}" >> {tmp_path}/rm.log\nexec /bin/rm "$@"')
    try:
        r = loop(wd, sorted(names + keep), path_first=shims)
    finally:
        for k in keep:
            (wd / k).chmod(0o700)
    assert (r["removed"], r["remaining"]) == (len(names), len(keep)), r
    removed = (tmp_path / "rm.log").read_bytes().decode().split("\0")[:-1]
    assert sorted(x.split("/", 2)[2] for x in removed) == sorted(names)    # each removed from the hold dir
    assert all(x.startswith("./mastbench-hold-") for x in removed), removed
    for k in keep:
        assert entry(r, k)["reason"] == f"not removable, kept whole: no write access to {k}"
    assert sorted(p.name for p in wd.iterdir()) == keep
    assert not (tmp_path / "PWNED").exists() and not (wd / "PWNED").exists()


# ------------------------------------------------------------------------------------------------ F6 docs
def test_bench_rev7_f6_docs_say_what_is_and_is_not_guaranteed():
    doc = (ROOT / "docs" / "BENCH.md").read_text(encoding="utf-8")
    i = doc.index("On Linux a directory is removed whole or not at all")
    para = doc[i:doc.index("Removal is per run and best", i)]
    for kept in ("mount point", "bind mount", "another file system", "no write access to", "sticky",
                 "immutable or append-only", "chattr +i", "mastbench-hold-", "--one-file-system", "moved back",
                 "recent"):
        assert kept in para, kept
    gaps = para[para.index("**Not caught on Linux**"):para.index("On Windows")]
    for gap in ("cwd or an open directory handle", "F4", "after the age re-check", "SELinux", "without `lsattr`"):
        assert gap in gaps, gap
    assert "a file opened after the probe" in para[para.index("On Windows"):]


# ------------------------------------------------------------------------------------------------ Windows live
def test_bench_rev7_win_readonly_dir_and_junction_deleted_post_order():
    """Found live on the Windows VM (PowerShell 5.1): ``Directory.Delete(path, $true)`` deleted the files and then
    failed on a read-only sub-directory (entry half-deleted), and threw on a junction inside the entry
    (``DeleteVolumeMountPoint``: "The parameter is incorrect") after deleting its content. Now every probed item
    (files, dirs, links) is deleted children first, read-only cleared on files and dirs, a link removed as a link."""
    for cmd in (H.windows_post_command("a" * 12, "0" * 64), H.windows_sweep_command(3600, True)):
        s = decoded(cmd)
        assert "Delete($lp,$true)" not in s
        assert "function XK($d){foreach($c in $d.GetFileSystemInfos()){$c;if(($c.Attributes -band 1040) -eq 16){XK $c}}}" in s
        assert "[array]::Reverse($h)" in s
        assert ("foreach($f in $h+[IO.FileInfo]$lp){$p=$f.FullName;$a=$f.Attributes;if(!($a -band 1024))"
                "{[IO.File]::SetAttributes($p,128)};if($a -band 16){[IO.Directory]::Delete($p)}else{[IO.File]::Delete($p)}}") in s


# ------------------------------------------------------------------- P6: no stale /tmp/.wdr-* after a kill
def dead_pid() -> int:
    for _ in range(50):
        p = subprocess.Popen(["true"])
        p.wait()
        try:
            os.kill(p.pid, 0)
        except ProcessLookupError:
            return p.pid
    pytest.skip("no dead pid found")


def test_bench_rev7_wdr_commands_name_temp_files_after_their_shell():
    """Both callers sweep dead shells' temp files first and name their own after their shell's pid."""
    post = H.linux_post_command("/tmp/.wd-" + "0" * 12, "0" * 64)
    sweep = H.linux_sweep_command(86400, True, "/tmp/.wd-" + "0" * 12)
    assert H._LINUX_TMP_SWEEP + 'T=$(umask 077; mktemp -d "/tmp/.wdp-$pp-XXXXXXXXXX"' in post
    assert H._LINUX_TMP_SWEEP + 'AR=$(umask 077; mktemp "/tmp/.wdr-$pp-XXXXXXXXXX"' in sweep
    assert "/tmp/.wdr-XXXX" not in sweep and "/tmp/.wdp-XXXX" not in post


@needs_bash
def test_bench_rev7_wdr_stale_temp_of_dead_shell_swept_live_and_links_kept(tmp_path):
    dead, live = dead_pid(), os.getpid()
    tag = os.urandom(5).hex()
    made = {
        "dead_file": Path(f"/tmp/.wdr-{dead}-t{tag}a"), "dead_dir": Path(f"/tmp/.wdp-{dead}-t{tag}b"),
        "live_file": Path(f"/tmp/.wdr-{live}-t{tag}c"), "live_dir": Path(f"/tmp/.wdp-{live}-t{tag}d"),
        "dead_link": Path(f"/tmp/.wdr-{dead}-t{tag}e"),
    }
    target = tmp_path / "target"
    target.write_text("keep")
    try:
        made["dead_file"].write_text("")
        made["dead_dir"].mkdir()
        (made["dead_dir"] / "p").write_text("x")
        made["live_file"].write_text("")
        made["live_dir"].mkdir()
        made["dead_link"].symlink_to(target)
        p = subprocess.run(["bash", "-c", H._LINUX_TMP_SWEEP + 'echo "pp=$pp"'], capture_output=True, text=True,
                           timeout=60, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        assert re.fullmatch(r"pp=[0-9]+\n", p.stdout), p
        assert not made["dead_file"].exists() and not made["dead_dir"].exists()
        assert made["live_file"].exists() and made["live_dir"].is_dir()
        assert made["dead_link"].is_symlink() and target.read_text() == "keep"
    finally:
        for q in made.values():
            if q.is_dir() and not q.is_symlink():
                shutil.rmtree(q)
            elif q.exists() or q.is_symlink():
                q.unlink()


@needs_bash
@pytest.mark.parametrize("gone", ["AR", "I", "V"])
def test_bench_rev7_wdr_loop_keeps_everything_when_its_temp_file_is_gone(tmp_path, gone):
    """A loop that outlived its killed caller, whose temp file another run swept, removes nothing."""
    wd = tmp_path / "samples"
    wd.mkdir()
    old_tree(wd / "d", {"x": "1"})
    (wd / "f.txt").write_text("2")
    make_old(wd / "f.txt")
    files = {k: tmp_path / k.lower() for k in ("AR", "I", "V")}
    for k, q in files.items():
        if k != gone:
            q.write_text("")
    t = time.time() - 24 * 3600
    if files["AR"].exists():
        os.utime(files["AR"], (t, t))
    r = loop(wd, ["d", "f.txt"], pre=" ".join(f"{k}={q};" for k, q in files.items()) + " ")
    assert (r["removed"], r["skipped"]) == (0, 2), r
    assert {e["type"] for e in r["entries"]} == {"temp-file-gone"}
    assert tree(wd) == ["d", "d/x", "f.txt"]
    no_hold(wd)
