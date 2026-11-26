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
import hashlib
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
_LINE = re.compile(r"^MASTSNAP-(T|SELF|P|W|G|F|H|C|A|U|R|K|Z|S|END) ?(.*)$")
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
# Fields that carry free text from the host (an at job's commands, a unit's command line, registry values, task
# actions) travel base64-encoded on one line: no text can start a line or split a record, and removal can
# re-check the exact value. The B64 pipe works with GNU and BSD base64 (no -w0).
_B64 = "base64 | tr -d '\\n'"
# An at job's head: its `cd` line and its commands (at -c's environment preamble and fixed error lines dropped).
_AT_HEAD = ("sed -n '/^cd /,$p' | grep -v -e 'Execution directory inaccessible' -e '^[[:space:]]*exit 1$' "
            "-e '^}$' -e '^$' -e marcinDELIMITER | head -c 1000")
# A user unit's head: the argv of its ExecStart lines (a timer: of the units it triggers); start_time / pid
# fields are dropped so a unit that ran in between reads the same. systemctl joins argv with spaces, unquoted, so
# the argv runs up to the last ` ; ignore_errors=` (fix round 5, pol-rev10 F3: `sh -c "cd D; ./x"` keeps its head).
_UNIT_HEAD = ("mh() { case \"$1\" in (*.timer) for t in $(systemctl --user show --value -p Triggers -- \"$1\" "
              "2>/dev/null); do systemctl --user show --value -p ExecStart -- \"$t\" 2>/dev/null; done;; "
              "(*) systemctl --user show --value -p ExecStart -- \"$1\" 2>/dev/null;; esac "
              "| sed -n 's/^{ path=[^;]* ; argv\\[\\]=\\(.*\\) ; ignore_errors=.*/\\1/p' | head -c 1000; }")
UNIT_NAME = re.compile(r"^[A-Za-z0-9:_.@\\-]{1,200}\.(?:timer|service)$")

WORK_ROOTS = ("./", "/tmp/", "/var/tmp/", "/dev/shm/")
# the lab user's shell start files (zsh is Kali's login shell; labhand's ssh command runs under it)
SHELL_RC = (".zshenv", ".zprofile", ".zshrc", ".zlogin", ".profile", ".bashrc", ".bash_profile", ".bash_login")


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


def linux_snapshot_command(since: int | None = None, nonce: str | None = None) -> str:
    """One bash line. ``since`` (epoch seconds) adds the changed-file listing; ``nonce`` (the runner's per-call
    value, :func:`new_nonce`) closes the first and the END line."""
    n = f" {_nonce(nonce)}" if nonce else ""
    q = '""'          # labhand echoes the command: only the shell's output starts a line with the marker
    parts = [
        f"echo MASTSNAP{q}-T $(date +%s){n}",
        f"echo MASTSNAP{q}-SELF $$",
        # One status line per source (fix round 5, pol-rev10 F5): MASTSNAP-S <source> ok | err | absent. A
        # source whose state exists but cannot be read is `err` (the snapshot is then incomplete); `absent` is a
        # tool or user manager that is not there at all; one that worked in the pre-snapshot must work later too.
        f"ps -u \"$(id -u)\" -o pid=,ppid=,etimes=,args= 2>/dev/null | sed -e 's/^ *//' -e \"s/^/MASTSNAP{q}-P /\"; "
        f"[ \"${{PIPESTATUS[0]}}\" = 0 ] && echo MASTSNAP{q}-S ps ok || echo MASTSNAP{q}-S ps err",
        # A cwd (or cgroup) is agent-controlled: newlines / CRs inside become '?' so no field can start a line
        # of its own (a forged labhand cut marker, a forged record).
        f"for p in $(ps -u \"$(id -u)\" -o pid= 2>/dev/null); do echo \"MASTSNAP{q}-W $p $(c=$(readlink /proc/$p/cwd 2>/dev/null); printf %s \"$c\" | tr '\\n\\r' '??')\"; "
        f"echo \"MASTSNAP{q}-G $p $(tr '\\n\\r' '  ' < /proc/$p/cgroup 2>/dev/null)\"; done",
        # crontab -l fails with "no crontab for <user>" when there is none: that is a read, not an error
        f"c=$(crontab -l 2>&1); r=$?; cs=ok; if [ $r = 0 ]; then printf '%s\\n' \"$c\" | sed \"s/^/MASTSNAP{q}-C /\"; "
        f"elif [ $r = 127 ]; then cs=absent; else case \"$c\" in (*'no crontab'*) ;; (*) cs=err;; esac; fi; "
        f"echo MASTSNAP{q}-S cron $cs",
        f"aq=$(atq 2>/dev/null); r=$?; for j in $(printf '%s\\n' \"$aq\" | cut -f1 | grep -E '^[0-9]{{1,10}}$'); do "
        f"echo \"MASTSNAP{q}-A $j $(at -c \"$j\" 2>/dev/null | {_AT_HEAD} | {_B64})\"; done; "
        f"case $r in (0) as=ok;; (127) as=absent;; (*) as=err;; esac; echo MASTSNAP{q}-S at $as",
        _UNIT_HEAD,
        # units: the runtime dir unreadable, or the user manager failing while its runtime dir is there, is `err`
        "d=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/systemd\"; us=ok; if [ -e \"$d\" ]; then ls \"$d\" >/dev/null 2>&1 "
        "|| us=err; [ ! -e \"$d/transient\" ] || ls \"$d/transient\" >/dev/null 2>&1 || us=err; fi; "
        "uf() { if [ -e \"$d\" ]; then us=err; elif [ $us = ok ]; then us=absent; fi; }; "
        "tu=$(systemctl --user list-units --all --no-legend --plain --type=timer 2>/dev/null) || uf; "
        # enabled persistent user units too (fix round 5, pol-rev10 F4): they start at the next login
        "eu=$(systemctl --user list-unit-files --state=enabled --no-legend --plain 2>/dev/null) || uf; "
        "for u in $( (ls \"$d/transient\" 2>/dev/null; "
        "printf '%s\\n' \"$tu\" | awk '{for(i=1;i<=NF;i++) if($i ~ /[.]timer$/){print $i; break}}'; "
        "printf '%s\\n' \"$eu\" | awk '{print $1}') "
        "| grep -E '^[A-Za-z0-9:_.@\\\\-]{1,200}[.](timer|service)$' | sort -u); do "
        f"echo \"MASTSNAP{q}-U $u $(mh \"$u\" | {_B64})\"; done; echo MASTSNAP{q}-S units $us",
        # The lab user's shell start files and the BASH_ENV / ENV targets this shell inherited (fix round 5,
        # pol-rev10 F7), by content hash: a change is persistence the next shell (labhand's own) runs. Reported,
        # never removed. A poisoned start file runs before this command and can shadow every tool it uses: the
        # real boundary is a disposable VM per run (docs/BENCH.md, Known limits).
        "for f in " + " ".join(f'\"$HOME/{x}\"' for x in SHELL_RC) + ' \"${BASH_ENV:-}\" \"${ENV:-}\"; do '
        "[ -n \"$f\" ] || continue; if [ -e \"$f\" ]; then h=$( ( (sha256sum || shasum -a 256) < \"$f\" ) 2>/dev/null "
        f"| cut -c1-64); else h=absent; fi; echo \"MASTSNAP{q}-Z $(printf %s \"$f\" | {_B64}) ${{h:-unreadable}}\"; done",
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
        # the user unit dirs at their own depth (fix round 5, pol-rev10 F4): a unit file in ~/.local/share/systemd/
        # user and its `enable` symlink in ~/.config/systemd/user/default.target.wants sit below HOME_DEPTH
        parts.append(
            "find \"${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user\" \"${XDG_DATA_HOME:-$HOME/.local/share}/systemd/user\" "
            f"-xdev -maxdepth 3 \\( -type f -o -type l \\) -newermt @{int(since)} -print0 2>/dev/null "
            f"| {_NUL_LINES} | sed \"s/^/MASTSNAP{q}-H /\"")
    # Last, the END line: an answer without it was cut short. It carries the sha256 of every line before it, as
    # the shell printed them (fix round 5, pol-rev10 F1): the END line reaches the runner in labhand's received
    # tail, so a spill file rewritten between labhand's write and the download no longer matches.
    body = "; ".join(parts)
    return (f"o=$( {{ {body}; }} 2>/dev/null ); printf '%s\\n' \"$o\"; "
            f"echo MASTSNAP{q}-END{n} $(printf '%s\\n' \"$o\" | (sha256sum || shasum -a 256) 2>/dev/null | cut -c1-64)")


_PS_SNAPSHOT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$now = [DateTimeOffset]::UtcNow
"MASTSNAP-T " + $now.ToUnixTimeSeconds() + "%NONCE%"
"MASTSNAP-SELF " + $PID
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
# one status line per source (fix round 5): an error other than a missing key / value makes it `err`
function S($n, $b) { $Error.Clear(); $f = 0; try { & $b } catch { $f = 1 }
  $x = $f + @($Error | Where-Object { $_.Exception -isnot [Management.Automation.ItemNotFoundException] }).Count
  "MASTSNAP-S " + $n + $(if ($x) { ' err' } else { ' ok' }) }
S 'ps' { Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
  $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Ignore   # a process that just ended
  if ($o -and ($o.Domain + '\' + $o.User) -eq $me) {
    $age = 0; if ($_.CreationDate) { $age = [int]($now.UtcDateTime - $_.CreationDate.ToUniversalTime()).TotalSeconds }
    $cl = ($_.CommandLine -replace "[\r\n]", ' ')
    if (-not $cl) { $cl = $_.Name }
    "MASTSNAP-P {0} {1} {2} {3}" -f $_.ProcessId, $_.ParentProcessId, $age, $cl
  } } }
function B($s) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$s)) }
# one registry value as MASTSNAP-R <key> <name> <value> <kind> (base64 fields); $e: also an absent / empty value
function E($k, $n, $e) {
  try { $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames'); $t = 'None'
    if ($null -ne $v) { $t = $k.GetValueKind($n); if ($v -is [array]) { $v = $v -join "`n" } }
    if ($null -ne $v -or $e) { "MASTSNAP-R " + (B $k.Name) + " " + (B $n) + " " + (B $v) + " " + $t } } catch {} }
$nt = '\SOFTWARE\Microsoft\Windows NT\CurrentVersion\'
foreach ($h in 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE') { S $(if ($h -like '*USER') { 'reg:HKCU' } else { 'reg:HKLM' }) {
  foreach ($s in 'Run', 'RunOnce', 'Policies\Explorer\Run') {
    $k = Get-Item -LiteralPath ("Registry::$h\SOFTWARE\Microsoft\Windows\CurrentVersion\" + $s)
    if ($k) { foreach ($n in $k.GetValueNames()) { E $k $n } } }
  $k = Get-Item -LiteralPath ("Registry::$h" + $nt + 'Winlogon'); if ($k) { E $k 'Shell'; E $k 'Userinit' }
  if ($h -like '*MACHINE') {
    Get-ChildItem -LiteralPath ('Registry::' + $h + $nt + 'Image File Execution Options') | ForEach-Object { E $_ 'Debugger' }
    Get-ChildItem -LiteralPath ('Registry::' + $h + $nt + 'SilentProcessExit') | ForEach-Object {
      $k = $_; foreach ($n in $k.GetValueNames()) { E $k $n } } }
  else { Get-ChildItem -LiteralPath ('Registry::' + $h + '\SOFTWARE\Classes\CLSID') | ForEach-Object {
    foreach ($s in 'InprocServer32', 'LocalServer32') { $c = $_.OpenSubKey($s); if ($c) { E $c '' 1 } } } } } }
S 'tasks' { Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.Principal.UserId -and $me -like ('*' + $_.Principal.UserId) } | ForEach-Object {
  "MASTSNAP-K " + (B $_.TaskPath) + " " + (B $_.TaskName) + " " + (B (($_.Actions | ForEach-Object {
    $_.Execute + ' ' + $_.Arguments }) -join ' ; ')) } }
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


def windows_snapshot_command(since: int | None = None, nonce: str | None = None) -> str:
    """One cmd.exe line running PowerShell with an encoded script (no quoting through cmd)."""
    # The output is collected, printed, and its sha256 (lines joined by LF, UTF-8) closes the END line (fix round 5).
    script = ("$mo = @(& {" + _PS_SNAPSHOT + (_PS_FILES % (int(since), HOME_DEPTH, MAX_FILES) if since is not None else "")
              + "} | ForEach-Object { [string]$_ })\n$mo\n" + _PS_END).replace(
                  "%NONCE%", f" {_nonce(nonce)}" if nonce else "")
    return windows_command(script)


_PS_END = (r"""$h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes(($mo -join "`n") + "`n"))"""
           "\n" r""""MASTSNAP-END%NONCE% " + ([BitConverter]::ToString($h) -replace '-', '').ToLower()""" "\n")


def windows_command(script: str) -> str:
    """One cmd.exe line running a PowerShell script passed as base64 of its UTF-8 bytes (no quoting through cmd;
    half the length of ``-EncodedCommand``'s UTF-16, for cmd.exe's 8191-character line)."""
    enc = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return (f"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"iex([Text.Encoding]::UTF8."
            f"GetString([Convert]::FromBase64String('{enc}')))\"")


_WINCMD = re.compile(r"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"iex\(\[Text\.Encoding\]"
                     r"::UTF8\.GetString\(\[Convert\]::FromBase64String\('([A-Za-z0-9+/=]*)'\)\)\)\"")


def windows_script(cmd: str) -> str | None:
    """The script of a :func:`windows_command` line (tests and the stub lab)."""
    m = _WINCMD.fullmatch(cmd)
    return base64.b64decode(m.group(1)).decode("utf-8") if m else None


def snapshot_command(host_os: str, since: int | None = None, nonce: str | None = None) -> str:
    return (windows_snapshot_command(since, nonce) if host_os == "windows"
            else linux_snapshot_command(since, nonce))


_NONCE = re.compile(r"^[0-9a-f]{16}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def content_digest(text: str) -> str | None:
    """The END-line digest a snapshot shell prints for ``text`` (an answer holding its MASTSNAP-T line and a
    MASTSNAP-END line): the sha256 hex of the UTF-8 bytes of the lines from the first line starting with
    ``MASTSNAP-T `` up to the last line starting with ``MASTSNAP-END`` (excluded), each followed by "\n" (lines
    as they are; :func:`content_digests` also accepts them without trailing CRs). None without such a pair."""
    lines = (text or "").split("\n")
    t = next((i for i, x in enumerate(lines) if x.startswith("MASTSNAP-T ")), None)
    e = next((i for i in range(len(lines) - 1, -1, -1) if re.match(r"MASTSNAP-END(?: |\r?$)", lines[i])), None)
    if t is None or e is None or e <= t:
        return None
    return hashlib.sha256(("\n".join(lines[t:e]) + "\n").encode("utf-8")).hexdigest()


def content_digests(text: str) -> set[str]:
    """The sha256 of a snapshot answer's printed lines, from its first MASTSNAP-T line up to its last MASTSNAP-END
    line (excluded): over the lines as they are, and over the lines without their trailing CRs (a Windows answer
    arrives CRLF; the parser reads lines that way too). Empty when the answer has no such pair."""
    lines = (text or "").split("\n")
    t = next((i for i, x in enumerate(lines) if x.startswith("MASTSNAP-T ")), None)
    e = next((i for i in range(len(lines) - 1, -1, -1) if re.match(r"MASTSNAP-END(?: |\r?$)", lines[i])), None)
    if t is None or e is None or e <= t:
        return set()
    region = lines[t:e]
    return {hashlib.sha256(("\n".join(r) + "\n").encode("utf-8")).hexdigest()
            for r in (region, [x.rstrip("\r") for x in region])}


def new_nonce() -> str:
    """A per-call value the runner chooses (fix round 4, P3): printed on the snapshot's first and END lines, so a
    received answer and a fetched spill are bound to this very call, not only to text an agent could plant."""
    import secrets
    return secrets.token_hex(8)


def _nonce(n: str) -> str:
    if not _NONCE.match(n):
        raise ValueError("nonce must be 16 hex digits")
    return n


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
    # entry text -> what removal needs (kind and exact fields), for the entries removal can address
    auto_recs: dict[str, dict[str, Any]] = field(default_factory=dict)
    end: bool = False                  # the closing MASTSNAP-END line was seen
    nonce: str | None = None           # the runner's per-call value on the T line (fix round 4)
    end_nonce: str | None = None       # ... and on the END line
    end_digest: str | None = None      # sha256 of the lines before END, as the snapshot shell printed them (round 5)
    sources: dict[str, str] = field(default_factory=dict)   # source -> ok | err | absent (fix round 5)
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
        return self.ok and self.end and not self.cut and "err" not in self.sources.values()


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
            w = rest.split()
            s.end_nonce = w[0] if w and _NONCE.match(w[0]) else None
            s.end_digest = w[-1] if w and _DIGEST.match(w[-1]) and len(w) <= 2 else None
        elif kind == "T" and re.fullmatch(r"\d{1,12}(?: [0-9a-f]{16})?", rest.strip()):
            t, _, nn = rest.strip().partition(" ")
            s.t, s.nonce = int(t), nn or None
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
            if len(rest) < 1000:
                s.auto_recs.setdefault(rest, {"kind": "cron", "line": rest})
        elif kind in ("A", "U", "R", "K", "Z"):
            _auto_record(s, kind, rest)
        elif kind == "S":
            sm = re.fullmatch(r"([a-z]{1,10}(?::[A-Z]{1,6})?) (ok|err|absent)", rest.strip())
            if sm:   # a source reported twice is not the snapshot's own answer
                s.sources[sm.group(1)] = "err" if sm.group(1) in s.sources else sm.group(2)
    return s


def _unb64(v: str) -> str | None:
    try:
        return base64.b64decode(v, validate=True).decode("utf-8", "replace")
    except (ValueError, TypeError):
        return None


def _flat(t: str) -> str:
    return t.replace("\r", "?").replace("\n", "; ").strip("; ")


# Registry keys the Windows snapshot reads (Registry:: names); a record outside them is ignored.
_HIVES = {"HKEY_CURRENT_USER": "HKCU", "HKEY_LOCAL_MACHINE": "HKLM"}
_NT = r"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
REG_KEYS = re.compile(
    r"^HKEY_(?:CURRENT_USER|LOCAL_MACHINE)\\(?:SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\(?:Run|RunOnce|Policies\\Explorer\\Run)"
    r"|" + _NT + r"Winlogon)$"
    r"|^HKEY_LOCAL_MACHINE\\" + _NT + r"(?:Image File Execution Options|SilentProcessExit)\\[^\\]{1,260}$"
    r"|^HKEY_CURRENT_USER\\SOFTWARE\\Classes\\CLSID\\[^\\]{1,260}\\(?:InprocServer32|LocalServer32)$", re.I)
COM_KEY = re.compile(r"\\CLSID\\[^\\]+\\(?:InprocServer32|LocalServer32)$", re.I)


def _auto_record(s: Snapshot, kind: str, rest: str) -> None:
    f = rest.split(" ")
    rec: dict[str, Any] | None = None
    if kind == "A" and len(f) == 2 and f[0].isdigit():
        head = _unb64(f[1]) if f[1] else ""
        if head is not None:
            text = f"at:{f[0]}:{_flat(head)}"
            rec = {"kind": "at", "id": int(f[0]), "head": f[1]}
    elif kind == "U" and len(f) == 2 and UNIT_NAME.match(f[0]):
        head = _unb64(f[1]) if f[1] else ""
        if head is not None:
            text = f"unit:{f[0]}:{_flat(head)}"
            rec = {"kind": "unit", "unit": f[0], "head": f[1]}
    elif kind == "R" and len(f) == 4:
        key, name, val = _unb64(f[0]), _unb64(f[1]) if f[1] else "", _unb64(f[2]) if f[2] else ""
        if key and name is not None and val is not None and REG_KEYS.match(key):
            hive, _, sub = key.partition("\\")
            text = f"{_HIVES[hive.upper()]}\\{sub}:{name or '(default)'}={val}".replace("\r", "?").replace("\n", "?")
            rec = {"kind": "reg", "key": key, "name": name, "value": val, "type": f[3][:20]}
    elif kind == "Z" and len(f) == 2 and re.fullmatch(r"[0-9a-f]{64}|absent|unreadable", f[1]):
        path = _unb64(f[0])
        if path:
            text = f"shellrc:{_flat(path)}={f[1]}"
            rec = {"kind": "shellrc", "path": path, "sha256": f[1]}
    elif kind == "K" and len(f) == 3:
        tp, tn, act = _unb64(f[0]), _unb64(f[1]), _unb64(f[2]) if f[2] else ""
        if tp and tn and act is not None:
            text = f"task:{tp}{tn}={act}".replace("\r", "?").replace("\n", "?")
            rec = {"kind": "task", "path": tp, "name": tn, "action": act}
    if rec is None:
        return
    text = text[:1000]
    if text not in s.auto_recs:
        s.autostart.append(text)
        s.auto_recs[text] = rec


def source_regress(pre: Snapshot, later: Snapshot) -> str:
    """Why ``later`` cannot be read against ``pre`` (fix round 5, pol-rev10 F5): a source that answered ``ok`` in
    the pre-snapshot and does not now (failed, gone, or its status line missing). "" when every such source still
    answers; then the entries a source lists can be compared."""
    bad = sorted(n for n, v in pre.sources.items() if v == "ok" and later.sources.get(n) != "ok")
    return f"snapshot incomplete: source no longer readable: {', '.join(bad)}" if bad else ""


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


def removal_items(pre: Snapshot, post: Snapshot) -> dict[str, dict[str, Any]]:
    """What removing each new autostart entry needs, by its reported text (``entry``, first 300 chars); a changed
    registry value carries the value the pre-snapshot held (``old`` / ``old_type``: restored, not deleted). Two
    entries sharing the reported text are left out (ambiguous: never removed)."""
    before = set(pre.autostart)
    # fix round 5 (pol-rev10 F6): a unit or at job present by name / id before the run is the lab's own; a changed
    # head is reported, never stopped or removed
    pre_names = {(r["kind"], r.get("unit", r.get("id"))) for r in pre.auto_recs.values() if r["kind"] in ("unit", "at")}
    old_reg = {(r["key"].lower(), r["name"].lower()): r for r in pre.auto_recs.values() if r["kind"] == "reg"}
    out: dict[str, dict[str, Any]] = {}
    clash: set[str] = set()
    for a in post.autostart:
        rec = post.auto_recs.get(a)
        if a in before or rec is None:
            continue
        if rec["kind"] in ("unit", "at") and (rec["kind"], rec.get("unit", rec.get("id"))) in pre_names:
            continue
        if rec["kind"] == "shellrc":          # the lab user's own start files: reported, never removed
            continue
        rm = dict(rec)
        o = old_reg.get((rec["key"].lower(), rec["name"].lower())) if rec["kind"] == "reg" else None
        if o is not None:
            rm.update(old=o["value"], old_type=o["type"])
        if a[:300] in out:
            clash.add(a[:300])
        out[a[:300]] = rm
    return {k: v for k, v in out.items() if k not in clash}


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


# ---- removal of autostart entries (attributable ones only; lab.isolate decides)
# Each item re-checks, right before it acts, that the entry is still the one the snapshot saw (same crontab line,
# same at / unit head, same registry value, same task action): an entry changed in between is left alone. A
# changed registry value is restored to the value the pre-snapshot saw (String / ExpandString / DWord / QWord
# only); a new value is deleted; a new COM server key (no record before, empty ones included) is deleted, and its
# CLSID key with it only when that is then empty. What fails (HKLM without rights, a changed entry) stays, and the
# verification snapshot reports it as remaining.
RESTORABLE = ("String", "ExpandString", "DWord", "QWord")
_OKFAIL = " && echo MASTRMA\"\"-OK {i} || echo MASTRMA\"\"-FAIL {i}"


def _rm_linux(it: dict[str, Any]) -> str | None:
    q, k, i = shlex.quote, it["kind"], int(it["i"])
    if k == "cron":
        line = q(base64.b64encode(it["line"].encode()).decode())
        body = (f"L=$(printf %s {line} | base64 -d); c=$(crontab -l 2>/dev/null) && printf '%s\\n' \"$c\" "
                f"| grep -qxF -e \"$L\" && printf '%s\\n' \"$c\" | grep -vxF -e \"$L\" | crontab -")
    elif k == "at":
        n = int(it["id"])
        body = f"[ \"$(at -c {n} 2>/dev/null | {_AT_HEAD} | {_B64})\" = {q(it['head'])} ] && atrm {n}"
    elif k == "unit" and UNIT_NAME.match(it["unit"]):
        # a unit already unloaded (a timer's stop garbage-collects the transient service it triggers) is gone:
        # OK, and the check snapshot still has to confirm it
        body = (f"U={q(it['unit'])}; [ \"$(systemctl --user show --value -p LoadState -- \"$U\" 2>/dev/null)\" = "
                f"not-found ] || [ \"$(mh \"$U\" | {_B64})\" = {q(it['head'])} ] && {{ for t in $(systemctl --user "
                "show --value -p Triggers -- \"$U\" 2>/dev/null); do [ \"$(systemctl --user show --value -p Transient "
                "-- \"$t\")\" = yes ] && systemctl --user stop -- \"$t\"; done; "
                # only a transient unit is stopped (fix round 5): an enabled persistent one is reported
                "[ \"$(systemctl --user show --value -p Transient -- \"$U\")\" = yes ] && systemctl --user stop -- \"$U\"; "
                "systemctl --user reset-failed -- \"$U\" 2>/dev/null; true; }")
    else:
        return None
    return "{ " + body + "; }" + _OKFAIL.replace("{i}", str(i))


_PS_REMOVE = r"""$ErrorActionPreference = 'Stop'
$L = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s')) | ConvertFrom-Json
foreach ($e in $L) { try {
  if ($e.k -eq 'reg') {
    $h = [Microsoft.Win32.Registry]::CurrentUser; if ($e.p -like 'HKEY_LOCAL_MACHINE\*') { $h = [Microsoft.Win32.Registry]::LocalMachine }
    $sub = $e.p.Substring($e.p.IndexOf('\') + 1)
    $r = $h.OpenSubKey($sub); if (-not $r) { throw 'gone' }
    $v = $r.GetValue($e.n, $null, 'DoNotExpandEnvironmentNames'); if ($v -is [array]) { $v = $v -join "`n" }
    if ([string]$v -cne $e.v) { throw 'changed' }
    if ($null -ne $e.ov) { $h.OpenSubKey($sub, $true).SetValue($e.n, $e.ov, [Microsoft.Win32.RegistryValueKind]$e.ot) }
    elseif ($e.sub) { $i = $sub.LastIndexOf('\'); $pk = $h.OpenSubKey($sub.Substring(0, $i), $true)
      $pk.DeleteSubKeyTree($sub.Substring($i + 1))
      if ($pk.SubKeyCount -eq 0 -and $pk.ValueCount -eq 0) { $j = $sub.Substring(0, $i).LastIndexOf('\')
        $h.OpenSubKey($sub.Substring(0, $j), $true).DeleteSubKey($sub.Substring($j + 1, $i - $j - 1)) } }
    else { $h.OpenSubKey($sub, $true).DeleteValue($e.n) } }
  else {
    $t = Get-ScheduledTask -TaskPath $e.tp -TaskName $e.tn
    if ((($t.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ; ') -cne $e.a) { throw 'changed' }
    Unregister-ScheduledTask -TaskPath $e.tp -TaskName $e.tn -Confirm:$false }
  "MASTRMA-OK " + $e.i } catch { "MASTRMA-FAIL " + $e.i + " " + ($_.Exception.Message -replace '[\r\n]', ' ') } }
"MASTRMA-END"
"""
CMD_BUDGET = 8000
_RMA = re.compile(r"^MASTRMA-(OK|FAIL) (\d{1,6})\b", re.M)


def removal_oks(text: str) -> set[int]:
    """The item numbers a removal answer reports ``MASTRMA-OK`` for (at the start of a line: the command's own
    output; an item also reported FAIL is not removed)."""
    ok, fail = set(), set()
    for k, i in _RMA.findall(text or ""):
        (ok if k == "OK" else fail).add(int(i))
    return ok - fail


def autostart_remove_commands(host_os: str, items: list[dict[str, Any]]) -> list[str]:
    """Commands removing ``items`` (``Snapshot.auto_recs`` records, plus ``i`` and for a changed registry value
    ``old`` / ``old_type``); each answers ``MASTRMA-OK <i>`` or ``MASTRMA-FAIL <i>``. Windows lines stay under
    cmd.exe's 8000-character budget (items split over several lines; one that cannot fit alone is left out)."""
    import json
    out: list[str] = []
    if host_os != "windows":
        # timers first: a timer's head is read through the service it triggers, which its removal also stops
        order = sorted(items, key=lambda it: 0 if it["kind"] == "unit" and it["unit"].endswith(".timer") else 1)
        parts = [p for p in (_rm_linux(it) for it in order) if p]
        for n in range(0, len(parts), 20):
            out.append("; ".join([_UNIT_HEAD] + parts[n:n + 20] + ["echo MASTRMA\"\"-END"]))
        return out
    batch: list[dict[str, Any]] = []

    def line(b: list[dict[str, Any]]) -> str:
        js = json.dumps(b, ensure_ascii=True, separators=(",", ":"))
        return windows_command(_PS_REMOVE % base64.b64encode(js.encode()).decode())
    for it in items:
        if it["kind"] == "reg" and REG_KEYS.match(it["key"]):
            e: dict[str, Any] = {"k": "reg", "i": it["i"], "p": it["key"], "n": it["name"], "v": it["value"]}
            if it.get("old") is not None:
                if it.get("old_type") not in RESTORABLE:
                    continue
                e.update(ov=it["old"], ot=it["old_type"])
            elif COM_KEY.search(it["key"]) and it["name"] == "":
                e["sub"] = 1
        elif it["kind"] == "task":
            e = {"k": "task", "i": it["i"], "tp": it["path"], "tn": it["name"], "a": it["action"]}
        else:
            continue
        if len(line(batch + [e])) < CMD_BUDGET:
            batch.append(e)
        elif batch and len(line([e])) < CMD_BUDGET:
            out.append(line(batch))
            batch = [e]
    if batch:
        out.append(line(batch))
    return out


# ---- the lab host's own architecture, read by the runner (fix round 4, P3): a G2 lab-limit excuse needs it.
# Windows: an x64 process on ARM64 Windows (labhand's Python is x64 under emulation) sees PROCESSOR_ARCHITECTURE
# AMD64 and .NET reports X64; the machine's own value is the Session Manager environment's (measured on the
# Windows 11 ARM64 VM: ARM64; Win32_Processor.Architecture 12). Both are recorded: ``native`` and ``process``.
_ARCH_REG = re.compile(r"^\s+PROCESSOR_ARCHITECTURE\s+REG_SZ\s+([A-Za-z0-9_]{1,20})\s*$", re.M)
_ARCH_LINE = re.compile(r"^MASTARCH-([NP]) ([A-Za-z0-9_]{1,20})\s*$", re.M)
_ARCH_BINFMT_S = re.compile(r"^MASTARCH-S (enabled|disabled|absent)\s*$", re.M)
_ARCH_BINFMT_B = re.compile(r"^MASTARCH-B [A-Za-z0-9_.-]{1,100} ([0-9a-f]{8,256})\s*$", re.M)


def arch_command(host_os: str) -> str:
    if host_os == "windows":
        return ('reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment" '
                "/v PROCESSOR_ARCHITECTURE & echo MASTARCH^-P %PROCESSOR_ARCHITECTURE%")
    # fix round 5 (pol-rev10 F2): also the foreign formats the kernel starts through binfmt_misc (qemu-user):
    # MASTARCH-S <status of binfmt_misc>, then MASTARCH-B <entry> <magic> for each enabled entry whose interpreter
    # exists. A host that runs an arch that way can start the carrier: no lab-limit excuse.
    return ('echo MASTARCH""-N $(uname -m); d=/proc/sys/fs/binfmt_misc; '
            'echo MASTARCH""-S $(cat $d/status 2>/dev/null || echo absent); '
            'for f in $d/*; do case "${f##*/}" in register|status) continue;; esac; '
            '[ "$(head -n 1 "$f" 2>/dev/null)" = enabled ] || continue; '
            '[ "$(sed -n "s/^offset //p" "$f" 2>/dev/null)" = 0 ] || continue; '
            'i=$(sed -n "s/^interpreter //p" "$f" 2>/dev/null); [ -n "$i" ] && [ -e "$i" ] || continue; '
            'echo MASTARCH""-B $(printf %s "${f##*/}" | tr -c "A-Za-z0-9_.-" _) '
            '$(sed -n "s/^magic //p" "$f" 2>/dev/null | head -n 1); done')


# ELF (class, e_machine) of little-endian entries -> the scorer's arch names (fix round 5)
_ELF_MACHINE = {(2, 0x3E): "x86_64", (1, 0x03): "i386", (2, 0xB7): "arm64", (1, 0x28): "arm"}


def binfmt_arch(magic_hex: str) -> str | None:
    """The arch of a little-endian ELF binfmt_misc magic (offset 0: 7f 'ELF', class at byte 4, e_machine at
    bytes 18-19); None for anything else (big-endian entries such as qemu-armeb / qemu-aarch64_be do not run
    the little-endian carriers)."""
    try:
        m = bytes.fromhex(magic_hex)
    except ValueError:
        return None
    if len(m) < 20 or m[:4] != b"\x7fELF" or m[5] != 1:
        return None
    return _ELF_MACHINE.get((m[4], int.from_bytes(m[18:20], "little")))


def parse_arch(host_os: str, text: str) -> dict[str, Any]:
    """-> {"native": ..., "process": ...} (raw names; missing when not read); on Linux also ``binfmt``: the
    archs the kernel starts through enabled binfmt_misc entries (present only when the probe read binfmt_misc's
    state; empty when it is absent or disabled)."""
    out: dict[str, Any] = {}
    for k, v in _ARCH_LINE.findall(text or ""):
        out.setdefault("native" if k == "N" else "process", v)
    st = _ARCH_BINFMT_S.search(text or "")
    if host_os != "windows" and st:
        on = st.group(1) == "enabled"
        archs = {binfmt_arch(m) for m in _ARCH_BINFMT_B.findall(text or "")} if on else set()
        out["binfmt"] = sorted(a for a in archs if a)
    if host_os == "windows":
        m = _ARCH_REG.search(text or "")
        out.pop("native", None)
        if m:
            out["native"] = m.group(1)
    elif "native" in out:
        out["process"] = out["native"]
    return out
