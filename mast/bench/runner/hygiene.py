"""Lab hygiene: remove what a run left at the top of labhand's working dir (``--clean-between``), and the
one-shot ``lab-clean`` sweep of old entries. docs/BENCH.md, "Lab hygiene".

The runner reaches the lab only through labhand's ``run_cmd`` (cwd = labhand's working dir, ``samples/``).

Clean between runs, in two commands:

* **before** the run (in the staging session): the host lists the working dir's top-level names into a temp
  file *outside* the working dir (Linux ``/tmp/.wd-<hex>``, Windows ``%TEMP%\\wd-<hex>.txt``) and answers
  with the count, the sha256 of that list and the file's path. The runner keeps the sha256.
* **after** the run (its result and the isolation report captured): the host checks the list still has that
  sha256 (an agent that edited or replaced it gets no removal, only an error signal), lists the names again,
  and removes every name that is new, then deletes the temp file. Names never travel through the command
  text (bash ``read -d ''`` / PowerShell strings), so spaces, quotes, newlines or ``$`` in a name cannot
  change the command; the answer carries counts plus at most :data:`MAX_SHOWN` names, base64-encoded, so it
  stays under labhand's inline output size however many entries a sample made.

Never removed: an entry that existed before the run; another bench run's ``mastbench-*`` scratch dir (a
concurrent bench); labhand's own per-call scratch / spill files (``<prefix><stem>_<ns>_<pid>_<hex8>[.ext]``,
default or random prefix: a concurrent labhand call may be using them). A symlink is removed as a link and
never followed (``rm -rf`` on a link, .NET ``Delete`` on a reparse point without recursion), so nothing
outside the working dir is touched. Names that are ``.``/``..``, absolute, or hold a path separator are
refused wherever a name comes from the runner's side (``check_name``).
"""
from __future__ import annotations

import base64
import binascii
import re
import secrets
from dataclasses import dataclass, field
from typing import Any

MAX_SHOWN = 40            # names listed in one answer (the counts are exact)
MAX_REMOVE = 5000         # top-level entries removed per run at most (a sample that made more: remaining)
PRE_RE = re.compile(r"/tmp/\.wd-[0-9a-f]{12}")
WIN_TOKEN_RE = re.compile(r"[0-9a-f]{12}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
# labhand's own per-call file names (labhand/output.py: `<lead><stem>_<time_ns>_<pid>_<rand8>[.ext]`, the lead
# `_`, `_lh_` or the LABHAND_SCRATCH_PREFIX, e.g. random `_qe_`).
LABHAND_OWN = r"^_[A-Za-z0-9._-]{1,48}_[0-9]{10,25}_[0-9]{1,10}_[0-9a-f]{8}(\.[A-Za-z0-9]{1,8})?$"
_LABHAND_OWN = re.compile(LABHAND_OWN)
_LINE = re.compile(r"^(MASTLS|MASTRM)-([A-Z]+) ?(.*)$")


def new_token() -> str:
    return secrets.token_hex(6)


def check_name(name: str, host_os: str = "linux") -> str:
    """'' when ``name`` is a plain top-level entry name the runner may remove, else the refusal reason."""
    if not isinstance(name, str) or not name:
        return "empty name"
    if name in (".", ".."):
        return "dot entry"
    if "\0" in name:
        return "NUL in name"
    if name.startswith("/") or "/" in name:
        return "path separator / absolute path"
    if host_os == "windows" and ("\\" in name or ":" in name or "\n" in name or "\r" in name):
        return "path separator / drive / stream in name"
    if ".." in re.split(r"[\\/]", name):
        return "'..' component"
    return ""


def skip_reason(name: str) -> str:
    """Why a *new* entry is kept anyway: another bench run's scratch dir, a labhand per-call file."""
    if name.startswith("mastbench-"):
        return "bench-scratch"
    if _LABHAND_OWN.match(name):
        return "labhand-scratch"
    return ""


# ------------------------------------------------------------------------------------------------ commands
_Q = '""'   # labhand echoes the command: only the shell's output starts a line with the marker
# The loop over the new names, shared by clean-between and lab-clean --apply: reads the NUL-separated names to
# consider on stdin (a pipe: bash 3.2 runs a process substitution late); prints GONE/LEFT/SKIP lines and the N line.
_LINUX_REMOVE_LOOP = (
    "re='" + LABHAND_OWN + "'; nn=0; ng=0; nl=0; ns=0; k=0; "
    "while IFS= read -r -d '' n; do nn=$((nn+1)); why=; "
    "case \"$n\" in mastbench-*) why=bench-scratch;; *) if [[ $n =~ $re ]]; then why=labhand-scratch; fi;; esac; "
    "if [ -z \"$why\" ] && [ $((ng+nl)) -ge " + str(MAX_REMOVE) + " ]; then why=cap; fi; "
    "if [ -n \"$why\" ]; then ns=$((ns+1)); st=SKIP; t=$why; else "
    "if [ -L \"./$n\" ]; then t=l; elif [ -d \"./$n\" ]; then t=d; else t=f; fi; "
    "rm -rf -- \"./$n\" 2>/dev/null; "
    "if [ -e \"./$n\" ] || [ -L \"./$n\" ]; then nl=$((nl+1)); st=LEFT; else ng=$((ng+1)); st=GONE; fi; fi; "
    f"if [ $k -lt {MAX_SHOWN} ]; then k=$((k+1)); "
    f"echo \"MASTRM{_Q}-$st $t $(printf '%s' \"$n\" | base64 | tr -d '\\n')\"; fi; "
    "done; "
    f"echo \"MASTRM{_Q}-N $nn $ng $nl $ns\""
)
_LINUX_LIST = "( shopt -s nullglob dotglob; for n in *; do printf '%s\\0' \"$n\"; done ) | LC_ALL=C sort -z"


def linux_pre_command(path: str) -> str:
    if not PRE_RE.fullmatch(path):
        raise ValueError(f"bad pre-listing path {path!r}")
    return (f"( umask 077; rm -f -- {path}; {_LINUX_LIST} > {path} && "
            f"echo \"MASTLS{_Q}-PRE $(tr -cd '\\000' < {path} | wc -c | tr -d ' ') "
            f"$(sha256sum < {path} | cut -c1-64) {path}\"; echo MASTLS{_Q}-END )")


def linux_post_command(path: str, sha: str) -> str:
    if not PRE_RE.fullmatch(path) or not SHA_RE.fullmatch(sha):
        raise ValueError("bad pre-listing path or sha256")
    post = path + ".post"
    return (f"( P={path}; Q={post}; "
            f"if [ -L \"$P\" ] || [ ! -f \"$P\" ] || [ \"$(sha256sum < \"$P\" | cut -c1-64)\" != {sha} ]; then "
            f"echo \"MASTRM{_Q}-ERR pre-listing-missing-or-changed\"; else "
            f"umask 077; rm -f -- \"$Q\"; {_LINUX_LIST} > \"$Q\"; "
            f"LC_ALL=C comm -z -13 \"$P\" \"$Q\" | {{ {_LINUX_REMOVE_LOOP}; }}; fi; "
            f"rm -f -- \"$P\" \"$Q\"; echo MASTRM{_Q}-END )")


def linux_sweep_command(older_than_s: int, apply: bool, page_path: str) -> str:
    """lab-clean: top-level names whose own mtime is more than ``older_than_s`` seconds before the host's clock.
    Dry run: the NUL list is written to ``page_path`` (read back with :func:`linux_page_command`); ``apply``:
    removed at once."""
    if not PRE_RE.fullmatch(page_path):
        raise ValueError(f"bad list path {page_path!r}")
    sel = (f"( shopt -s nullglob dotglob; for n in *; do t=$(stat -c %Y -- \"./$n\" 2>/dev/null) || continue; "
           f"[ \"$t\" -lt \"$cutoff\" ] && printf '%s\\0' \"$n\"; done ) | LC_ALL=C sort -z")
    head = f"now=$(date +%s); cutoff=$((now - {int(older_than_s)})); echo \"MASTLS{_Q}-T $now\"; "
    if apply:
        return f"( {head}{sel} | {{ {_LINUX_REMOVE_LOOP}; }}; echo MASTRM{_Q}-END )"
    return (f"( umask 077; {head}rm -f -- {page_path}; {sel} > {page_path}; "
            f"echo \"MASTLS{_Q}-PRE $(tr -cd '\\000' < {page_path} | wc -c | tr -d ' ') - {page_path}\"; "
            f"echo MASTLS{_Q}-END )")


def linux_page_command(page_path: str, start: int, count: int) -> str:
    """Names ``start``..``start+count-1`` (1-based) of a dry-run list, one ``MASTLS-E <age-type> <b64>`` each."""
    if not PRE_RE.fullmatch(page_path):
        raise ValueError(f"bad list path {page_path!r}")
    return (f"( tail -z -n +{int(start)} {page_path} | head -z -n {int(count)} | "
            f"while IFS= read -r -d '' n; do if [ -L \"./$n\" ]; then t=l; elif [ -d \"./$n\" ]; then t=d; "
            f"else t=f; fi; echo \"MASTLS{_Q}-E $t $(stat -c %Y -- \"./$n\" 2>/dev/null || echo 0) "
            f"$(printf '%s' \"$n\" | base64 | tr -d '\\n')\"; done; echo MASTLS{_Q}-END )")


def linux_drop_command(page_path: str) -> str:
    if not PRE_RE.fullmatch(page_path):
        raise ValueError(f"bad list path {page_path!r}")
    return f"rm -f -- {page_path}; echo MASTLS{_Q}-END"


# Windows: one encoded PowerShell script per command (no quoting through cmd.exe). Names come from
# Get-ChildItem and stay PowerShell strings; NTFS names hold no newline.
_PS_LIST = "$names = @(Get-ChildItem -LiteralPath $wd -Force -Name | Sort-Object -CaseSensitive)\n"
_PS_REMOVE = r"""
$re = '%s'
$nn = 0; $ng = 0; $nl = 0; $ns = 0; $k = 0
foreach ($n in $new) {
  $nn++; $why = ''; $p = Join-Path $wd $n
  if ($n -like 'mastbench-*') { $why = 'bench-scratch' } elseif ($n -cmatch $re) { $why = 'labhand-scratch' }
  elseif (($ng + $nl) -ge %d) { $why = 'cap' }
  if ($why) { $ns++; $st = 'SKIP'; $t = $why } else {
    $t = 'f'
    try {
      $it = Get-Item -LiteralPath $p -Force
      if ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        $t = 'l'; if ($it.PSIsContainer) { [IO.Directory]::Delete($p) } else { [IO.File]::Delete($p) }
      } elseif ($it.PSIsContainer) { $t = 'd'; [IO.Directory]::Delete($p, $true) }
      else { $it.Attributes = 'Normal'; [IO.File]::Delete($p) }
    } catch { }
    if (Test-Path -LiteralPath $p) { $nl++; $st = 'LEFT' } else { $ng++; $st = 'GONE' }
  }
  if ($k -lt %d) { $k++; "MASTRM-" + $st + " " + $t + " " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($n)) }
}
"MASTRM-N $nn $ng $nl $ns"
""" % (LABHAND_OWN, MAX_REMOVE, MAX_SHOWN)


def _ps(script: str) -> str:
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}"


def _win_path(token: str) -> str:
    if not WIN_TOKEN_RE.fullmatch(token):
        raise ValueError(f"bad token {token!r}")
    return f"$P = Join-Path $env:TEMP 'wd-{token}.txt'\n"


def windows_pre_command(token: str) -> str:
    return _ps("$ErrorActionPreference = 'Stop'\n$wd = (Get-Location).Path\n" + _win_path(token) + _PS_LIST
               + "[IO.File]::WriteAllLines($P, [string[]]$names, (New-Object Text.UTF8Encoding $false))\n"
               "$h = (Get-FileHash -LiteralPath $P -Algorithm SHA256).Hash.ToLower()\n"
               "\"MASTLS-PRE \" + $names.Count + \" \" + $h + \" \" + $P\n\"MASTLS-END\"\n")


def windows_post_command(token: str, sha: str) -> str:
    if not SHA_RE.fullmatch(sha):
        raise ValueError("bad sha256")
    return _ps("$ErrorActionPreference = 'Continue'\n$wd = (Get-Location).Path\n" + _win_path(token)
               + "$it = Get-Item -LiteralPath $P -Force -ErrorAction SilentlyContinue\n"
               f"if (-not $it -or ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -or "
               f"(Get-FileHash -LiteralPath $P -Algorithm SHA256).Hash.ToLower() -ne '{sha}') "
               "{ \"MASTRM-ERR pre-listing-missing-or-changed\" } else {\n"
               "$old = @{}; foreach ($n in [IO.File]::ReadAllLines($P)) { $old[$n] = 1 }\n" + _PS_LIST
               + "$new = @($names | Where-Object { -not $old.ContainsKey($_) })\n" + _PS_REMOVE + "}\n"
               "Remove-Item -LiteralPath $P -Force -ErrorAction SilentlyContinue\n\"MASTRM-END\"\n")


def windows_sweep_command(older_than_s: int, apply: bool) -> str:
    """lab-clean on Windows: the whole selection in one answer (dry run: up to MAX_SHOWN names, exact count)."""
    sel = ("$wd = (Get-Location).Path\n\"MASTLS-T \" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()\n"
           f"$cut = [DateTimeOffset]::UtcNow.AddSeconds(-{int(older_than_s)}).UtcDateTime\n"
           "$items = @(Get-ChildItem -LiteralPath $wd -Force | Where-Object { $_.LastWriteTimeUtc -lt $cut } "
           "| Sort-Object Name)\n")
    if apply:
        return _ps(sel + "$new = @($items | ForEach-Object { $_.Name })\n" + _PS_REMOVE + "\"MASTRM-END\"\n")
    return _ps(sel + "\"MASTLS-PRE \" + $items.Count + \" - -\"\n$k = 0\nforeach ($i in $items) { if ($k -lt "
               f"{MAX_SHOWN * 2}) {{ $k++\n"
               "$t = if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { 'l' } elseif ($i.PSIsContainer) "
               "{ 'd' } else { 'f' }\n"
               "\"MASTLS-E \" + $t + \" \" + [DateTimeOffset]::new($i.LastWriteTimeUtc).ToUnixTimeSeconds() + \" \" "
               "+ [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($i.Name)) } }\n\"MASTLS-END\"\n")


# ------------------------------------------------------------------------------------------------ parsing
def _b64name(s: str) -> str | None:
    try:
        return base64.b64decode(s.strip(), validate=True).decode("utf-8", "surrogateescape")
    except (binascii.Error, ValueError):
        return None


@dataclass
class Answer:
    end: bool = False
    t: int | None = None
    pre: tuple[int, str, str] | None = None            # (count, sha256 or '-', path)
    err: str = ""
    counts: tuple[int, int, int, int] | None = None     # new, gone, left, skipped
    entries: list[dict[str, Any]] = field(default_factory=list)


def parse(text: str) -> Answer:
    """Marker lines only (labhand's command echo and shell noise are ignored)."""
    a = Answer()
    for raw in (text or "").split("\n"):
        m = _LINE.match(raw.rstrip("\r"))
        if not m:
            continue
        kind, rest = m.group(2), m.group(3).strip()
        if kind == "END":
            a.end = True
        elif kind == "T" and rest.isdigit():
            a.t = int(rest)
        elif kind == "PRE":
            p = rest.split(" ", 2)
            if len(p) == 3 and p[0].isdigit() and (p[1] == "-" or SHA_RE.fullmatch(p[1])):
                a.pre = (int(p[0]), p[1], p[2])
        elif kind == "ERR":
            a.err = rest[:200] or "error"
        elif kind == "N":
            p = rest.split()
            if len(p) == 4 and all(x.isdigit() for x in p):
                a.counts = (int(p[0]), int(p[1]), int(p[2]), int(p[3]))
        elif kind in ("GONE", "LEFT", "SKIP") and len(a.entries) < 4 * MAX_SHOWN:
            p = rest.split(" ", 1)
            name = _b64name(p[1]) if len(p) == 2 else None
            if name is not None:
                a.entries.append({"name": name, "status": kind.lower(), "type": p[0][:20]})
        elif kind == "E" and len(a.entries) < 100000:
            p = rest.split(" ", 2)
            name = _b64name(p[2]) if len(p) == 3 else None
            if name is not None and p[1].isdigit():
                a.entries.append({"name": name, "type": p[0][:2], "mtime": int(p[1])})
    return a


def pre_command(host_os: str, token: str) -> tuple[str, str]:
    """(command, the host path of the pre-listing) for this run's ``token``."""
    if host_os == "windows":
        return windows_pre_command(token), ""
    path = f"/tmp/.wd-{token}"
    return linux_pre_command(path), path


def post_command(host_os: str, token: str, sha: str) -> str:
    if host_os == "windows":
        return windows_post_command(token, sha)
    return linux_post_command(f"/tmp/.wd-{token}", sha)


def removal_record(a: Answer, call_error: str = "") -> dict[str, Any]:
    """The ``lab_clean`` record of one removal answer; ``error`` set on any failure (never raises)."""
    out: dict[str, Any] = {"ok": False, "new": 0, "removed": 0, "remaining": 0, "skipped": 0,
                           "entries": a.entries[:MAX_SHOWN], "error": call_error}
    if a.counts:
        out["new"], out["removed"], out["remaining"], out["skipped"] = a.counts
    if not out["error"]:
        if a.err:
            out["error"] = a.err
        elif not a.end or a.counts is None:
            out["error"] = "incomplete answer from the lab host (timeout or output cut)"
        elif out["remaining"]:
            out["error"] = f"{out['remaining']} new entr{'y' if out['remaining'] == 1 else 'ies'} could not be removed"
    out["ok"] = not out["error"]
    return out
