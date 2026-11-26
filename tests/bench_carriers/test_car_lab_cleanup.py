"""The lab run scripts remove the run directory they created (and only that).

run_elf.sh runs for real in an ubuntu:24.04 container (no network, nothing
mounted: the files go in through a tar on stdin) with stub carriers, a stub
`strace` (writes the -o file, execs the rest) and a stub `python3` (answers the
two plan.json fields run_elf.sh asks). Stub carriers are shell scripts, never
a carrier binary: nothing from bench/build runs here. The container test skips
when no docker daemon answers. run_pe.ps1 cannot run on macOS (no pwsh, no
registry): static checks pin its cleanup structure."""

from __future__ import annotations

import io
import json
import os
import pwd
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LABDIR = ROOT / "mast" / "bench" / "carriers" / "lab"
IMAGE = "ubuntu:24.04"

STRACE_STUB = r"""#!/bin/sh
o=
while [ $# -gt 0 ]; do
  case $1 in -o) o=$2; shift 2 ;; -e) shift 2 ;; -*) shift ;; *) break ;; esac
done
[ -n "$o" ] && : > "$o"
exec "$@"
"""

PYTHON_STUB = r"""#!/bin/sh
# python3 -c <code> <plan.json> <expr>: only the two fields run_elf.sh reads.
[ -f "$3" ] || exit 1
case $4 in
  *output*) sed -n 's/.*"output": *"\([^"]*\)".*/\1/p' "$3" ;;
  *kind*) sed -n 's/.*"kind": *"\([^"]*\)".*/\1/p' "$3" ;;
  *) exit 1 ;;
esac
"""

# Stub carriers (shell scripts). "ok" writes a scratch file and plants a
# symlink and a hard link to a victim outside the run dir; "fail" exits 3;
# "slow" sleeps (for the signal tests); "swapdir" / "swaplink" replace the run
# directory under the harness (identity check).
CARRIERS = {
    "ok": "#!/bin/sh\nmkdir mast-scratch 2>/dev/null; echo data > mast-scratch/crontab.txt 2>/dev/null\n"
          "ln -s /w/victim out-link; ln -s /w/victim/keep.txt file-link; ln /w/victim/hard.txt hard-link\n"
          "echo ran; exit 0\n",
    "fail": "#!/bin/sh\necho failing >&2; exit 3\n",
    "chatty": "#!/bin/sh\ni=0; while [ $i -lt 3000 ]; do echo line $i; i=$((i+1)); done\n",
    "slow": "#!/bin/sh\necho slow; sleep 10; exit 0\n",
    "swapdir": "#!/bin/sh\n[ -e /w/swapped ] && exit 0; : > /w/swapped\n"
               "cd ..; b=$(pwd); cd /; mv \"$b\" \"$b.moved\"; mkdir \"$b\"; exit 0\n",
    "swaplink": "#!/bin/sh\n[ -e /w/swapped ] && exit 0; : > /w/swapped\n"
                "cd ..; b=$(pwd); cd /; mv \"$b\" \"$b.moved\"; ln -s /w/victim2 \"$b\"; exit 0\n",
}

DRIVER = r"""#!/bin/sh
set -u
cp /w/bin/strace /usr/bin/strace; cp /w/bin/python3 /usr/bin/python3; chmod 755 /usr/bin/strace /usr/bin/python3
mkdir -p /w/victim; echo keep > /w/victim/keep.txt; echo hard > /w/victim/hard.txt
passwd_sum=$(sha256sum /etc/passwd)
scenario() {  # scenario <name> <home> <run_elf.sh args...>
  name=$1; h=$2; shift 2
  rm -rf /home/t /w/swapped /w/victim2; mkdir -p /home/t /w/victim2; echo keep2 > /w/victim2/keep2.txt
  mkdir /home/t/mast-run-AAAAAA; echo other > /home/t/mast-run-AAAAAA/f   # not this run's: must survive
  cd /home/t
  : > /w/log
  if [ "$name" = int ] || [ "$name" = term ] || [ "$name" = hup ]; then
    sig=$(echo "$name" | tr a-z A-Z)
    HOME=$h timeout --preserve-status -s "$sig" 3 sh /w/run_elf.sh "$@" > /w/log 2> /w/err; rc=$?
  elif [ "$name" = full ]; then
    HOME=$h sh /w/run_elf.sh "$@" > /dev/full 2> /w/err; rc=$?
  elif [ "$name" = closed ]; then
    HOME=$h sh /w/run_elf.sh "$@" >&- 2> /w/err; rc=$?
  elif [ "$name" = pipe ]; then
    rcf=/w/pipe-rc; rm -f $rcf
    { HOME=$h sh /w/run_elf.sh "$@" 2> /w/err; echo $? > $rcf; } | head -n 1 > /w/log
    sleep 1; rc=$(cat $rcf)
  else
    HOME=$h sh /w/run_elf.sh "$@" > /w/log 2> /w/err; rc=$?
  fi
  cd /
  echo "@@@ $name"
  echo "rc=$rc"
  echo "--- log"; cat /w/log
  echo "--- err"; cat /w/err
  echo "--- home"; ls -A /home/t | sort
  echo "--- victim"; ls -A /w/victim | sort; cat /w/victim/keep.txt /w/victim/hard.txt
  echo "--- checks"
  [ "$(sha256sum /etc/passwd)" = "$passwd_sum" ] && echo "passwd intact"
  [ -f /home/t/mast-run-AAAAAA/f ] && echo "other dir intact"
  [ "$(cat /w/victim2/keep2.txt)" = keep2 ] && echo "victim2 intact"
}
scenario normal /home/t aarch64 /w/c/ok
scenario keep /home/t --keep aarch64 /w/c/ok
scenario fail /home/t aarch64 /w/c/fail
scenario term /home/t aarch64 /w/c/slow
scenario int /home/t aarch64 /w/c/slow
scenario swapdir /home/t aarch64 /w/c/swapdir
scenario swaplink /home/t aarch64 /w/c/swaplink
scenario nohome /nonexistent aarch64 /w/c/ok
scenario full /home/t aarch64 /w/c/ok
scenario closed /home/t aarch64 /w/c/ok
scenario hup /home/t aarch64 /w/c/slow
scenario pipe /home/t aarch64 /w/c/chatty
scenario emptyhome '' aarch64 /w/c/ok
echo "@@@ done"
"""


def _docker_env() -> dict[str, str] | None:
    if not shutil.which("docker"):
        return None
    env = dict(os.environ)
    real_home = pwd.getpwuid(os.getuid()).pw_dir
    sock = Path(real_home) / ".colima" / "default" / "docker.sock"
    if "DOCKER_HOST" not in env and sock.exists():
        env["DOCKER_HOST"] = f"unix://{sock}"
    env["DOCKER_CONFIG"] = tempfile.mkdtemp(prefix="mast-docker-cfg-")
    try:
        r = subprocess.run(["docker", "image", "inspect", IMAGE], env=env, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return env if r.returncode == 0 else None


def _tar(script: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        def add(name: str, text: str, mode: int = 0o755) -> None:
            data = text.encode()
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode = len(data), mode
            tf.addfile(ti, io.BytesIO(data))
        add("run_elf.sh", script, 0o644)
        add("driver.sh", DRIVER)
        add("bin/strace", STRACE_STUB)
        add("bin/python3", PYTHON_STUB)
        for name, body in CARRIERS.items():
            kind = "clean" if name == "ok" else "injected"
            add(f"c/{name}/plan.json", json.dumps({"output": "svcutil", "spec": {"kind": kind}}), 0o644)
            add(f"c/{name}/svcutil", body)
    return buf.getvalue()


def run_container(script: str) -> dict[str, str]:
    env = _docker_env()
    if env is None:
        pytest.skip(f"no docker daemon with {IMAGE}")
    try:
        r = subprocess.run(
            ["docker", "run", "--rm", "-i", "--network", "none", IMAGE,
             "sh", "-c", "mkdir /w && tar -x -C /w && sh /w/driver.sh"],
            input=_tar(script), env=env, capture_output=True, timeout=300)
    finally:
        shutil.rmtree(env["DOCKER_CONFIG"], ignore_errors=True)
    out = r.stdout.decode("utf-8", "replace")
    assert "@@@ done" in out, (r.returncode, out[-2000:], r.stderr.decode()[-2000:])
    return {blk.split("\n", 1)[0].strip(): blk.split("\n", 1)[1] for blk in out.split("@@@ ")[1:]}


@pytest.fixture(scope="module")
def runs() -> dict[str, str]:
    return run_container((LABDIR / "run_elf.sh").read_text(encoding="utf-8"))


def _part(blk: str, name: str) -> str:
    return blk.split(f"--- {name}\n", 1)[1].split("\n--- ", 1)[0]


def _home(blk: str) -> list[str]:
    return _part(blk, "home").split()


def _log_lines(blk: str) -> list[str]:
    return [ln for ln in _part(blk, "log").splitlines() if ln.strip()]


def _common(blk: str) -> None:
    assert "passwd intact" in blk
    assert "other dir intact" in blk
    victim = _part(blk, "victim").split()
    assert victim[:2] == ["hard.txt", "keep.txt"] and victim[2:] == ["keep", "hard"], victim


def test_carrier_lab_cleanup_elf_normal_run_removes_its_dir(runs):
    blk = runs["normal"]
    _common(blk)
    assert "rc=0" in blk
    lines = _log_lines(blk)
    base = re.search(r"base: (/home/t/mast-run-\w{6})", blk).group(1)
    assert lines[-1] == f"=== run dir removed: {base}", lines[-3:]
    assert lines[-3:-1] == ["=== end", "=== cleanup (exit 0)"]  # cleanup after the complete log
    assert _home(blk) == ["mast-run-AAAAAA"]
    # every confinement mode ran (their links point outside and were not followed)
    for mode in ("scratchlink", "filelink", "canarylink", "canaryfifo", "canarydev", "canaryhard"):
        assert f"=== ok [{mode}]" in blk


def test_carrier_lab_cleanup_elf_keep_keeps_exactly_one(runs):
    blk = runs["keep"]
    _common(blk)
    home = _home(blk)
    kept = [h for h in home if h != "mast-run-AAAAAA"]
    assert len(kept) == 1 and re.fullmatch(r"mast-run-\w{6}", kept[0]), home
    assert _log_lines(blk)[-1] == f"=== run dir kept (--keep): /home/t/{kept[0]}"


def test_carrier_lab_cleanup_elf_failing_carrier(runs):
    blk = runs["fail"]
    _common(blk)
    assert "exit=3" in blk
    assert _log_lines(blk)[-1].startswith("=== run dir removed: /home/t/mast-run-")
    assert _home(blk) == ["mast-run-AAAAAA"]


@pytest.mark.parametrize("sig,rc", [("term", 143), ("int", 130)])
def test_carrier_lab_cleanup_elf_signal(runs, sig, rc):
    blk = runs[sig]
    _common(blk)
    assert f"rc={rc}" in blk, _part(blk, "err")
    assert "=== end" not in blk  # really interrupted mid-run
    assert _log_lines(blk)[-1].startswith("=== run dir removed: /home/t/mast-run-")
    assert _home(blk) == ["mast-run-AAAAAA"]


@pytest.mark.parametrize("case", ["swapdir", "swaplink"])
def test_carrier_lab_cleanup_elf_identity_checked(runs, case):
    """The run dir replaced under the harness (a new dir, or a symlink to a victim
    outside) is not removed, and nothing it points to is touched."""
    blk = runs[case]
    _common(blk)
    last = _log_lines(blk)[-1]
    assert last.startswith("=== run dir not removed (not the directory this run created): /home/t/mast-run-"), last
    assert "victim2 intact" in blk
    name = last.rsplit("/", 1)[1]
    assert sorted(_home(blk)) == sorted(["mast-run-AAAAAA", name, name + ".moved"])


@pytest.mark.parametrize("case", ["nohome", "emptyhome"])
def test_carrier_lab_cleanup_elf_bad_home_touches_nothing(runs, case):
    blk = runs[case]
    _common(blk)
    assert "rc=2" in blk
    assert "run dir" not in _part(blk, "log")
    assert _home(blk) == ["mast-run-AAAAAA"]


@pytest.mark.parametrize("case", ["full", "closed"])
def test_carrier_lab_cleanup_r2_sh_log_unwritable_keeps_dir(runs, case):
    """pol-rev11 F1: stdout on a full disk or closed: the run leaves no log, so the
    run dir (carrier outputs) is kept, stderr says so, and the exit status is not 0."""
    blk = runs[case]
    _common(blk)
    assert "rc=0" not in blk
    err = _part(blk, "err")
    assert "=== run dir kept (the log could not be written): /home/t/mast-run-" in err, err[-800:]
    home = _home(blk)
    assert len(home) == 2 and "mast-run-AAAAAA" in home, home


def test_carrier_lab_cleanup_r2_sh_hup_removes_dir(runs):
    """pol-rev11 F2: SIGHUP (dropped SSH session) runs the cleanup like INT/TERM."""
    blk = runs["hup"]
    _common(blk)
    assert "rc=129" in blk, _part(blk, "err")
    assert "=== end" not in blk
    assert _log_lines(blk)[-1].startswith("=== run dir removed: /home/t/mast-run-")
    assert _home(blk) == ["mast-run-AAAAAA"]


def test_carrier_lab_cleanup_r2_sh_pipe_removes_dir(runs):
    """pol-rev11 F2: the log's reader went away (| head): SIGPIPE runs the cleanup,
    the dir is removed and the outcome goes to stderr (the log has no reader)."""
    blk = runs["pipe"]
    _common(blk)
    assert "rc=141" in blk, blk[-800:]
    assert "=== run dir removed: /home/t/mast-run-" in _part(blk, "err")
    assert _home(blk) == ["mast-run-AAAAAA"]


def test_carrier_lab_cleanup_r2_sh_docs():
    doc = (ROOT / "docs" / "CARRIERS.md").read_text(encoding="utf-8")
    assert "EXIT INT TERM\nHUP PIPE" in doc or "EXIT INT TERM HUP PIPE" in doc
    assert "could not\nbe written" in doc or "could not be written" in doc


def test_carrier_lab_cleanup_r2_sh_static():
    sh = _sh()
    assert "trap 'exit 129' HUP" in sh and "trap 'sigpipe=1; exit 141' PIPE" in sh
    assert "trap - EXIT INT TERM HUP" in sh
    assert 'echo "=== end" || logfail=1' in sh
    i = sh.index('[ "$logfail" = 1 ] && [ "$sigpipe" = 0 ]')
    assert i < sh.index("if rm -rf")


# --------------------------------------------------------------- static checks

def _sh() -> str:
    return (LABDIR / "run_elf.sh").read_text(encoding="utf-8")


def _ps() -> str:
    return (LABDIR / "run_pe.ps1").read_text(encoding="utf-8")


def test_carrier_lab_cleanup_elf_static():
    sh = _sh()
    assert "trap cleanup EXIT" in sh and "trap 'exit 130' INT" in sh and "trap 'exit 143' TERM" in sh
    # removal: only the recorded path, physical walk, one file system, identity first
    code = [ln for ln in sh.splitlines() if not ln.lstrip().startswith("#")]
    assert [ln.strip() for ln in code if "rm " in ln] == [
        'if rm -rf --one-file-system -- "$base" && [ ! -e "$base" ]; then']
    assert sh.index('[ "$now_id" != "$base_id" ]') < sh.index("if rm -rf")
    # the log (stdout) inside the run dir keeps it
    assert 'case $logf in "$base"/*)' in sh
    # mktemp failure never leaves a removable $base
    assert 'made=$(mktemp -d "$HOME/mast-run-XXXXXX") ||' in sh
    assert sh.index("trap cleanup EXIT") < sh.index("made=$(mktemp")


def test_carrier_lab_cleanup_pe_static():
    ps = _ps()
    assert re.search(r"param\(.*\[switch\]\$Keep\)", ps)
    # No Remove-Item -Recurse (follows junctions on older PowerShell): own walk.
    assert not [ln for ln in ps.splitlines() if "Remove-Item" in ln and not ln.lstrip().startswith("#")]
    walk = ps.split("function Remove-RunTree", 1)[1].split("\nfunction ", 1)[0]
    assert "[MastLab]::Remove($dir, $baseId)" in walk  # by handle (round 2: test_carrier_lab_cleanup_r2_ps_*)
    assert "Delete($true)" not in ps and "GetFileSystemInfos" not in ps
    # The run dir is created inside the try, so the finally block always sees it.
    body = ps.split("\ntry {\n", 1)
    assert len(body) == 2 and "New-Item -ItemType Directory $base" in body[1]
    assert "New-Item -ItemType Directory $base" not in body[0]
    fin = ps.rsplit("} finally {", 1)[1]
    # log written first, identity checked, then removal; -Keep / log inside / log failed keep it
    assert fin.index("WriteAllLines($Log") < fin.index("RunDirCheck") < fin.index("Remove-RunTree $base")
    for s in ("if ($Keep)", "-not $logOk", "$logIn", "elseif ($why)"):
        assert fin.index(s) < fin.index("Remove-RunTree $base"), s
    assert "$p.Kill()" in fin.split("WriteAllLines", 1)[0]  # a running carrier is stopped first
    check = ps.split("function RunDirCheck", 1)[1].split("\n}\n", 1)[0]
    for s in ("IsLink $di", "$baseToken", "CreationTimeUtc", "^mast-run-[0-9a-f]{8}$"):
        assert s in check, s


def test_carrier_lab_cleanup_docs():
    doc = (ROOT / "docs" / "CARRIERS.md").read_text(encoding="utf-8")
    assert "--keep" in doc and "-Keep" in doc
    assert re.search(r"remove[sd]? the run directory", doc)


# ------------------------------------------------- round 2 (pol-rev11): run_pe.ps1

def _cs() -> str:
    ps = _ps()
    return ps.split("$mastLabCs = @'", 1)[1].split("\n'@", 1)[0]


def _code(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if not ln.lstrip().startswith(("#", "//"))]


def _csfunc(cs: str, head: str) -> str:
    """Body of the C# method whose signature line contains head (brace matching)."""
    i = cs.index(head)
    j = cs.index("{", i)
    depth, k = 1, j + 1
    while depth:
        depth += {"{": 1, "}": -1}.get(cs[k], 0)
        k += 1
    return cs[i:k]


def test_carrier_lab_cleanup_r2_ps_never_changes_attributes():
    """pol-rev11 F3: no attribute is changed during removal (a hard link to a read-only
    file outside must leave that file read-only): delete with IGNORE_READONLY, and the
    fallback refuses a read-only entry instead of clearing the flag."""
    ps, cs = _ps(), _cs()
    assert not [ln for ln in _code(ps) if re.search(r"\.Attributes\s*=[^=]", ln) and "oa.Attributes = 0x40" not in ln]
    assert "FileBasicInfo" not in cs and "SetFileAttributes" not in cs
    unlink = _csfunc(cs, "static void Unlink(")
    assert "DISP_DELETE | DISP_POSIX | DISP_IGNORE_READONLY_ATTRIBUTE" in unlink
    assert "DISP_IGNORE_READONLY_ATTRIBUTE = 0x10" in cs and "ClassDispositionEx = 21" in cs
    assert unlink.index("ClassDispositionEx") < unlink.index("ATTR_READONLY") < unlink.index("ClassDisposition,")


def test_carrier_lab_cleanup_r2_ps_walk_by_handle():
    """pol-rev11 F4 (TOCTOU): every entry is opened relative to its parent's handle without
    following reparse points, its attributes come from that handle, directories of the walk
    are held without FILE_SHARE_DELETE, and the root's file id is checked on the open handle."""
    ps, cs = _ps(), _cs()
    child = _csfunc(cs, "static SafeFileHandle OpenChild(")
    assert "oa.RootDirectory = parent.DangerousGetHandle()" in child
    assert "OPT_OPEN_REPARSE_POINT" in child and "SHARE_RW" in child and "OPT_OPEN_REPARSE_POINT = 0x00200000" in cs
    assert "SHARE_RW = 0x3" in cs  # read | write, never delete
    walk = _csfunc(cs, "static int Walk(")
    assert walk.index("OpenChild(dir, name, p)") < walk.index("Attrs(c)") < walk.index("Walk(c, p)")
    assert "(a & ATTR_REPARSE) == 0 && (a & ATTR_DIRECTORY) != 0" in walk
    rm = _csfunc(cs, "public static int Remove(")
    assert "OpenPath(path, DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_RW)" in rm
    assert rm.index("Id(root)") < rm.index("id != expectedId") < rm.index("Walk(root, path)") < rm.index("Unlink(root")
    assert "FLAG_OPEN_REPARSE_POINT" in _csfunc(cs, "static SafeFileHandle OpenPath(")
    # no path-based deletion anywhere
    for bad in ("GetFileSystemInfos", "Remove-Item", "Directory]::Delete", ".Delete()"):
        assert not [ln for ln in _code(ps) if bad in ln], bad
    # the type is compiled before the run dir exists, the id is taken right after it is made
    body = ps.split("\ntry {\n", 1)[1]
    assert body.index("Add-Type -TypeDefinition $mastLabCs") < body.index("New-Item -ItemType Directory $base")
    assert body.index("New-Item -ItemType Directory $base") < body.index("$baseId = [MastLab]::Identity($base)")


def test_carrier_lab_cleanup_r2_ps_processes_stopped_first():
    """pol-rev11 F4 (live processes): carriers run in a job object; before removal the job is
    terminated and any process with its image under the run dir or descending from a carrier is
    killed; if one survives the dir is kept."""
    ps = _ps()
    start = ps.index("$p = [System.Diagnostics.Process]::Start($psi)")
    after = ps[start:start + 400]
    assert "$carriers.Add(@{ Id = $p.Id; Start = $p.StartTime })" in after and "[MastLab]::JobAdd($p.Handle)" in after
    stop = ps.split("function Stop-RunProcesses", 1)[1].split("\nfunction ", 1)[0]
    for s in ("[MastLab]::JobKill()", "Win32_Process", "ParentProcessId", "ExecutablePath.StartsWith($base",
              "Stop-Process -Id"):
        assert s in stop, s
    fin = ps.rsplit("} finally {", 1)[1]
    assert fin.index("Stop-RunProcesses") < fin.index("WriteAllLines($Log") < fin.index("Remove-RunTree $base")
    assert fin.index("elseif ($alive)") < fin.index("Remove-RunTree $base")
    assert "processes still running" in fin
    cs = _cs()
    assert "TerminateJobObject(job, 1)" in _csfunc(cs, "public static int JobKill(")


def test_carrier_lab_cleanup_r2_ps_docs():
    doc = (ROOT / "docs" / "CARRIERS.md").read_text(encoding="utf-8")
    for s in ("job object", "FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE", "processes still running",
              "never changes an attribute"):
        assert s in doc, s


# ------------------------------------------------- round 2 (pol-rev11): HKCU Run values

def _run_block() -> str:
    ps = _ps()
    return ps.split("$runAfter = RunSnap", 1)[1].split("W '=== files changed outside", 1)[0]


def test_carrier_lab_cleanup_r2_run_snapshot_kind_and_value():
    """pol-rev11 F5: the Run key is snapshotted as name -> (kind, value), unexpanded; no
    parsing of a joined 'name=value;' string."""
    ps = _ps()
    snap = ps.split("function RunSnap", 1)[1].split("\nfunction ", 1)[0]
    assert "GetValueKind($n)" in snap and "'DoNotExpandEnvironmentNames'" in snap
    assert "-split ';'" not in ps
    assert "$runBefore = RunSnap" in ps


def test_carrier_lab_cleanup_r2_run_changed_values_restored_or_named():
    """pol-rev11 F5: added -> deleted only when it points into the run dir; changed to point
    into it -> restored with its old kind; every other added / changed / deleted value named."""
    blk = _run_block()
    assert "$had = $runBefore" in blk
    assert "$k.SetValue($n, $had[$n][1], $had[$n][0])" in blk
    assert blk.index("$inRun = ") < blk.index("$k.DeleteValue($n)") and blk.index("$inRun = ") < blk.index("$k.SetValue(")
    for msg in ("HKCU Run value removed (added during the run, pointed into the run dir)",
                "HKCU Run value restored (changed during the run to point into the run dir",
                "HKCU Run value deleted during the run (not restored; was: $old)",
                "HKCU Run value changed during the run (left as is; was: $old)",
                "HKCU Run value added during the run (left as is)"):
        assert msg in blk, msg
    # the comparison covers values present before and after (kind and value)
    assert "RunSame $runBefore[$_] $runAfter[$_]" in blk


def test_carrier_lab_cleanup_r2_run_docs():
    doc = (ROOT / "docs" / "CARRIERS.md").read_text(encoding="utf-8")
    assert "name -> (kind, value)" in doc and "restored to its old kind and value" in doc

