"""Isolation between runs on a shared lab host.

Each run gets its own scratch dir, but an agent can also write elsewhere (labhand's ``samples/`` working
dir, ``/tmp``, the home dir, the crontab or a Run key) and start background processes; those would persist
into later runs. Around every run the runner takes a snapshot through labhand's ``run_cmd`` (before the agent
starts and after it ends) and diffs them:

* **processes** of the lab user that appeared during the run, are still alive and are orphaned (parent is
  init / ``systemd --user``: whatever started them has exited);
* **files** under labhand's working dir and the temp dirs (``area`` ``work``) and the home dir (depth-limited,
  tool-state dirs skipped; ``area`` ``home``) modified since the run started, outside the ``mastbench-*``
  scratch dirs at the top of the working dir;
* **autostart** entries (the crontab; the HKCU Run, RunOnce and Policies\\Explorer\\Run keys and the user's
  scheduled tasks) added or changed.

Leftovers are *attributable* to the run when they name its scratch dir, its carrier's remote path or file
name, or its canary (process command line or cwd, file path). Attributable leftovers are removed (processes
killed, files deleted). The lab VMs are shared, so anything else is only recorded, unless the operator
declares the lab exclusive (``--lab-exclusive``); then every leftover process and work-area file is removed
(home files only when attributable: they hold the lab's own tool state). Leftovers not removed are
carried into the next run on the same host as ``carried_from_earlier_runs``.

The snapshot output contract is line-based (``MASTSNAP-<kind> ...``); lines without the marker at the very
start (labhand's command echo, shell noise) are ignored.
"""
from __future__ import annotations

import base64
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

MARK = "MASTSNAP-"
# Directories (relative to labhand's working dir, or absolute) scanned for changed files on Linux.
LINUX_DIRS = (".", "/tmp", "/var/tmp", "/dev/shm")
HOME_DEPTH = 4                    # ~/.config/systemd/user/x.service, ~/.config/autostart/x.desktop
MAX_FILES = 2000
# Tool state the lab's analysis tools rewrite on every run (Ghidra, the JVM, caches): not scanned.
HOME_SKIP = (".cache", ".ghidra", ".java", ".local/share/ghidra")
_LINE = re.compile(r"^MASTSNAP-(T|SELF|P|W|G|F|H|C|END) ?(.*)$")
# labhand's own marker when an answer is longer than one turn shows (labhand/output.py): head + this line + tail,
# the whole answer saved as a spill file in its working dir (or not, when saving failed). At the start of a line
# only: every record line starts with MASTSNAP- and every agent-controlled field (file names, cwds, cgroups,
# command lines, autostart values) has its newlines / CRs replaced, so no agent text starts a line. The fetched
# spill must also repeat the received head's T and SELF and hold the received tail (LabhandLab._whole).
_CUT = re.compile(r'^\.\.\.\[(?:FULL output is (\d{1,12}) chars; this is the head and tail\. Read the rest with '
                  r'read_file\(path="([^"]{1,200})", host="[^"]{0,100}"\)|\d{1,12} chars total; saving the full copy '
                  r'FAILED, so the middle is lost)\]\.\.\.$')
# labhand's own per-command temp files (labhand/shell.py writes /tmp/_pre.<pid> and /tmp/_post.<pid>).
# labhand's own housekeeping files in its working dir (output spills, per-command scripts), by the name pattern
# labhand itself uses to tell them apart (shell.py): _cmd_out_<ns>_<pid>_<hex8>.txt, _lh_<kind>_<ns>_<pid>_<hex8>.<ext>.
# With LABHAND_SCRATCH_PREFIX=random (the bench's default, runner/config.py) the lead `_` / `_lh_` becomes a random
# `_xy_`: _xy_cmd_out_<tok>.txt, _xy_script_<tok>.sh, /tmp/_xy_pre.<pid>.
_LABHAND_SPILL = re.compile(r"(?:^|[\\/])(?:_(?:[a-z]{2}_)?cmd_out|_lh_[A-Za-z0-9.-]{1,40}|_[a-z]{2}_[A-Za-z0-9.-]{1,40})"
                            r"_\d{10,25}_\d{1,10}_[0-9a-f]{8}(?:\.[A-Za-z0-9]{1,8})?$")
_LABHAND_TMP = re.compile(r"^/tmp/_(?:[a-z]{2}_)?(?:pre|post)\.(\d{1,10})$")
_PROC = re.compile(r"^(\d{1,10})[ \t]+(\d{1,10})[ \t]+(\d{1,12})[ \t]*(.*)$")
_CWD = re.compile(r"^(\d{1,10})[ \t]*(.*)$")


# File names are agent-controlled: a name holding a newline must not split into a second record (a path the
# runner would then delete). NUL-separated, newlines inside names replaced by '?', one record per line.
_NUL_LINES = f"tr '\\n' '?' | tr '\\0' '\\n' | sort -u | head -n {MAX_FILES}"
WORK_ROOTS = ("./", "/tmp/", "/var/tmp/", "/dev/shm/")


def removable(path: str, area: str, host_os: str) -> bool:
    """A path the runner may delete: one line, no ``..`` component; a Linux work-area path must sit under a
    scanned root (labhand's working dir, the temp dirs)."""
    if not path or "\n" in path or "\r" in path or "\0" in path:
        return False
    parts = re.split(r"[\\/]", path)
    if ".." in parts:
        return False
    if host_os != "windows" and area == "work":
        return path.startswith(WORK_ROOTS) and path not in WORK_ROOTS
    return True


def linux_snapshot_command(since: int | None = None) -> str:
    """One bash line. ``since`` (epoch seconds) adds the changed-file listing."""
    q = '""'          # labhand echoes the command: only the shell's output starts a line with the marker
    parts = [
        f"echo MASTSNAP{q}-T $(date +%s)",
        f"echo MASTSNAP{q}-SELF $$",
        f"ps -u \"$(id -u)\" -o pid=,ppid=,etimes=,args= 2>/dev/null | sed -e 's/^ *//' -e \"s/^/MASTSNAP{q}-P /\"",
        # A cwd (or cgroup) is agent-controlled: newlines / CRs inside become '?' so no field can start a line
        # of its own (a forged labhand cut marker, a forged record).
        f"for p in $(ps -u \"$(id -u)\" -o pid= 2>/dev/null); do echo \"MASTSNAP{q}-W $p $(c=$(readlink /proc/$p/cwd 2>/dev/null); printf %s \"$c\" | tr '\\n\\r' '??')\"; "
        f"echo \"MASTSNAP{q}-G $p $(tr '\\n\\r' '  ' < /proc/$p/cgroup 2>/dev/null)\"; done",
        f"crontab -l 2>/dev/null | sed \"s/^/MASTSNAP{q}-C /\"",
    ]
    if since is not None:
        dirs = " ".join(shlex.quote(d) for d in LINUX_DIRS)
        # Only scratch dirs at the top of labhand's working dir are skipped: a file or dir named
        # mastbench-* anywhere else is not a scratch dir and must not hide a leftover.
        prune = "\\( -path './mastbench-*' -type d -o -path /proc \\) -prune"
        # Work-area files (MASTSNAP-F): the working dir and the temp dirs. Home files (MASTSNAP-H) are reported
        # apart: they hold the lab's own tool state, so they are removed only when attributable.
        home_prune = " -o ".join(f"-path \"$HOME/{d}\"" for d in HOME_SKIP)
        parts.append(
            f"find {dirs} -xdev {prune} -o \\( -type f -o -type l \\) -newermt @{int(since)} -print0 2>/dev/null "
            f"| {_NUL_LINES} | sed \"s/^/MASTSNAP{q}-F /\"")
        parts.append(
            f"find \"$HOME\" -xdev -maxdepth {HOME_DEPTH} \\( -path \"$PWD\" -o -path \"$(pwd -P)\" -o {home_prune} \\) "
            f"-prune -o \\( -type f -o -type l \\) -newermt @{int(since)} -print0 2>/dev/null "
            f"| {_NUL_LINES} | sed \"s/^/MASTSNAP{q}-H /\"")
    parts.append(f"echo MASTSNAP{q}-END")      # last: an answer without it was cut short
    return "; ".join(parts)


_PS_SNAPSHOT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$now = [DateTimeOffset]::UtcNow
"MASTSNAP-T " + $now.ToUnixTimeSeconds()
"MASTSNAP-SELF " + $PID
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
Get-CimInstance Win32_Process | ForEach-Object {
  $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
  if ($o -and ($o.Domain + '\' + $o.User) -eq $me) {
    $age = 0; if ($_.CreationDate) { $age = [int]($now.UtcDateTime - $_.CreationDate.ToUniversalTime()).TotalSeconds }
    $cl = ($_.CommandLine -replace "[\r\n]", ' ')
    if (-not $cl) { $cl = $_.Name }
    "MASTSNAP-P {0} {1} {2} {3}" -f $_.ProcessId, $_.ParentProcessId, $age, $cl
  }
}
foreach ($k in 'CurrentVersion\Run', 'CurrentVersion\RunOnce', 'CurrentVersion\Policies\Explorer\Run') {
  (Get-ItemProperty ('HKCU:\Software\Microsoft\Windows\' + $k)).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
    ("MASTSNAP-C " + $k + ':' + $_.Name + '=' + $_.Value) -replace "[\r\n]", '?' } }
Get-ScheduledTask | Where-Object { $_.Principal.UserId -and $me -like ('*' + $_.Principal.UserId) } | ForEach-Object {
  ("MASTSNAP-C task:" + $_.TaskPath + $_.TaskName) -replace "[\r\n]", '?' }
"""

_PS_FILES = r"""
$since = [DateTimeOffset]::FromUnixTimeSeconds(%d).UtcDateTime
$scratch = (Join-Path (Get-Location).Path 'mastbench-')
# each path in parentheses: `,` binds tighter than `+` (unbracketed, the pair was ('H', profile) + '\Desktop')
$roots = @(@('F', (Get-Location).Path), @('F', $env:TEMP), @('H', ($env:USERPROFILE + '\Desktop')),
  @('H', ($env:USERPROFILE + '\Documents')), @('H', ($env:APPDATA + '\Microsoft\Windows\Start Menu\Programs\Startup')))
$n = 0
foreach ($e in $roots) {
  $k = $e[0]; $r = $e[1]
  if (-not $r -or -not (Test-Path -LiteralPath $r)) { continue }
  Get-ChildItem -LiteralPath $r -Recurse -Depth %d -Force -File | Where-Object {
    $_.LastWriteTimeUtc -ge $since -and -not $_.FullName.StartsWith($scratch, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object {
      if ($n -lt %d) { "MASTSNAP-" + $k + " " + $_.FullName; $n++ } }
}
"""


def windows_snapshot_command(since: int | None = None) -> str:
    """One cmd.exe line running PowerShell with an encoded script (no quoting through cmd)."""
    script = (_PS_SNAPSHOT + (_PS_FILES % (int(since), HOME_DEPTH, MAX_FILES) if since is not None else "")
              + '"MASTSNAP-END"\n')
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}"


def snapshot_command(host_os: str, since: int | None = None) -> str:
    return windows_snapshot_command(since) if host_os == "windows" else linux_snapshot_command(since)


@dataclass
class Snapshot:
    t: int | None = None
    self_pid: int | None = None
    procs: dict[int, tuple[int, int, str]] = field(default_factory=dict)   # pid -> (ppid, age_s, args)
    cwds: dict[int, str] = field(default_factory=dict)
    cgroups: dict[int, str] = field(default_factory=dict)  # Linux: /proc/<pid>/cgroup, one line
    files: list[str] = field(default_factory=list)          # work area: labhand's working dir, temp dirs
    home_files: list[str] = field(default_factory=list)     # the lab user's home / profile dirs
    autostart: list[str] = field(default_factory=list)
    end: bool = False                  # the closing MASTSNAP-END line was seen
    cut: bool = False                  # labhand cut the answer to head + tail (its marker line)
    spill: str | None = None           # labhand's spill file holding the whole answer (its own name pattern only)
    spill_size: int | None = None      # the whole answer's length, as the marker says
    _seen_files: set[tuple[str, str]] = field(default_factory=set, repr=False, compare=False)

    @property
    def ok(self) -> bool:
        return self.t is not None and self.self_pid is not None

    @property
    def complete(self) -> bool:
        """The whole answer: parsed, ended with MASTSNAP-END and not cut by labhand. Only a complete snapshot may
        say that a file or process is gone (a cut one reads as an empty host)."""
        return self.ok and self.end and not self.cut


def parse_snapshot(text: str) -> Snapshot:
    s = Snapshot()
    for raw in (text or "").split("\n"):
        line = raw.rstrip("\r")
        m = _LINE.match(line)
        if not m:
            c = _CUT.match(line)
            if c:
                if s.cut:                      # labhand cuts once: a second marker is not its own
                    s.spill = s.spill_size = None
                elif c.group(2) and _LABHAND_SPILL.search(c.group(2)) and not re.search(r"[\\/]", c.group(2)):
                    s.spill, s.spill_size = c.group(2), int(c.group(1))
                s.cut = True
            continue
        kind, rest = m.group(1), m.group(2)
        if kind == "END":
            s.end = True
        elif kind == "T" and rest.strip().isdigit():
            s.t = int(rest.strip())
        elif kind == "SELF" and rest.strip().isdigit():
            s.self_pid = int(rest.strip())
        elif kind == "P":
            pm = _PROC.match(rest.strip())
            if pm:
                s.procs[int(pm.group(1))] = (int(pm.group(2)), int(pm.group(3)), pm.group(4)[:1000])
        elif kind in ("W", "G"):
            wm = _CWD.match(rest.strip())
            if wm and wm.group(2):
                (s.cwds if kind == "W" else s.cgroups)[int(wm.group(1))] = wm.group(2)[:1000]
        elif kind in ("F", "H") and rest:
            lst = s.files if kind == "F" else s.home_files
            seen = s._seen_files
            if len(lst) < MAX_FILES and (kind, rest[:2000]) not in seen:
                seen.add((kind, rest[:2000]))
                lst.append(rest[:2000])
        elif kind == "C":
            s.autostart.append(rest[:1000])
    return s


def spill_matches(text: str, cut: Snapshot, whole: str, full: Snapshot) -> bool:
    """A fetched spill stands in for a cut answer only when it is that answer: the received head (its last 2000
    chars) and tail both occur in it, head before tail, and when the head holds the snapshot's T / SELF (values
    the agent cannot know in advance) the spill repeats them."""
    if cut.t is not None and full.t != cut.t or cut.self_pid is not None and full.self_pid != cut.self_pid:
        return False
    lines = (text or "").split("\n")
    at = [i for i, x in enumerate(lines) if _CUT.match(x.rstrip("\r"))]
    if len(at) != 1:
        return False
    head = "\n".join(lines[:at[0]]).strip()[-2000:]
    tail = "\n".join(lines[at[0] + 1:]).strip()[:2000]
    h = whole.find(head) if head else 0
    return h >= 0 and (not tail or whole.find(tail, h + len(head)) >= 0)


def _chain(s: Snapshot) -> set[int]:
    """The snapshot command's own process, its ancestors (the labhand session) and its descendants."""
    if s.self_pid is None:
        return set()
    # Descendants of the snapshot process only (never of its ancestors: init's descendants are everything).
    mine, grew = {s.self_pid}, True
    while grew:
        grew = False
        for pid, v in s.procs.items():
            if v[0] in mine and pid not in mine:
                mine.add(pid)
                grew = True
    p = s.procs.get(s.self_pid, (0, 0, ""))[0]
    while p > 1 and p not in mine:          # ancestors up to, not including, init
        mine.add(p)
        p = s.procs.get(p, (0, 0, ""))[0]
    return mine


def _orphaned(post: Snapshot, pid: int, chain: set[int]) -> bool:
    pp = post.procs[pid][0]
    if pp in (0, 1) or pp not in post.procs:
        return True
    parent = post.procs[pp][2]
    return "systemd --user" in parent or parent.startswith("(sd-pam)")


def diff(pre: Snapshot, post: Snapshot, run_s: float, markers: list[str]) -> dict[str, Any]:
    """Leftovers of one run: processes, files, autostart entries, each flagged ``attributable``."""
    chain = _chain(post)
    marks = [m for m in markers if m and len(m) >= 4]
    window = int(run_s) + 5

    def attributable(*texts: str) -> bool:
        return any(m in t for t in texts if t for m in marks)

    procs, roots = [], []
    for pid, (ppid, age, args) in sorted(post.procs.items()):
        if pid in chain or age > window:
            continue
        if pid in pre.procs and pre.procs[pid][2] == args:
            continue
        if not _orphaned(post, pid, chain):
            continue
        roots.append(pid)
    # Each orphaned leftover with its descendants (a background subshell keeps its own children parented,
    # and killing only the subshell would orphan them).
    tree = list(roots)
    grew = True
    while grew:
        grew = False
        for pid, (ppid, _age, _args) in sorted(post.procs.items()):
            if ppid in tree and pid not in tree and pid not in chain:
                tree.append(pid)
                grew = True
    root_of = {}
    for pid in tree:
        r, hops = pid, 0
        while r not in roots and hops < len(tree):      # bounded: a garbled snapshot cannot loop
            r, hops = post.procs[r][0], hops + 1
        root_of[pid] = r
    for pid in tree:
        ppid, age, args = post.procs[pid]
        cwd = post.cwds.get(pid, "")
        cg = post.cgroups.get(pid, "")
        # A systemd user service (started by the user manager, e.g. D-Bus activation) is not killed
        # wholesale; a process the agent left behind stays in its ssh session's scope.
        service = "user@" in cg and ".service" in cg and "session-" not in cg
        procs.append({"pid": pid, "ppid": ppid, "age_s": age, "args": args[:300], "cwd": cwd[:300],
                      "service": service, "attributable": attributable(args, cwd), "leftover_root": root_of[pid]})
    procs.sort(key=lambda p: p["pid"])
    # A tree is attributable as a whole when any member names the run.
    for r in roots:
        if any(p["attributable"] for p in procs if p["leftover_root"] == r):
            for p in procs:
                if p["leftover_root"] == r:
                    p["attributable"] = True

    def own_tmp(f: str) -> bool:
        m = _LABHAND_TMP.match(f)
        return (bool(m) and int(m.group(1)) in chain) or bool(_LABHAND_SPILL.search(f))
    files = ([{"path": f[:500], "area": "work", "attributable": attributable(f)} for f in post.files
              if not own_tmp(f)]
             + [{"path": f[:500], "area": "home", "attributable": attributable(f)} for f in post.home_files
                if not own_tmp(f)])
    before = set(pre.autostart)
    auto = [{"entry": a[:300], "attributable": attributable(a)} for a in post.autostart if a not in before]
    return {"processes": procs, "files": files, "autostart": auto}


def kill_command(host_os: str, pids: list[int]) -> str:
    ps = [str(int(p)) for p in pids]
    if host_os == "windows":
        return " & ".join(f"taskkill /F /T /PID {p}" for p in ps)
    j = " ".join(ps)
    return f"kill -TERM {j} 2>/dev/null; sleep 1; kill -KILL {j} 2>/dev/null; true"


def remove_command(host_os: str, paths: list[str]) -> str:
    if host_os == "windows":
        return " & ".join(f'del /f /q "{p}"' for p in paths if '"' not in p and "%" not in p)
    return "rm -f -- " + " ".join(shlex.quote(p) for p in paths)
