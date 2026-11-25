"""Lab hygiene: remove what a run created at the top of labhand's working dir (``--clean-between``), and the
one-shot ``lab-clean`` sweep of old entries. docs/BENCH.md, "Lab hygiene".

The runner reaches the lab only through labhand (``run_cmd``, cwd = labhand's working dir ``samples/``, and
``upload_file``).

Clean between runs, in two steps:

* **before** the run (in the staging session): the host lists the working dir's top-level names, and the
  identity of each entry (Linux ``dev:inode:birth``, birth 0 where unknown; Windows the creation time in 100 ns ticks, which a rename or a
  move on the volume keeps), into a temp file *outside* the working dir (Linux ``/tmp/.wd-<hex>`` and
  ``.ids``, Windows ``%TEMP%\\wd-<hex>.txt``) and answers with the count, the sha256 of that listing and its
  path. The runner keeps the sha256.
* **after** the run (its result and the isolation report captured): the runner works out which top-level
  names the run's own calls created (:func:`own_names`: write / copy targets and ``mkdir`` of the working
  dir, resolved by the G3 parser, plus the agent's own ``upload_file`` names) and uploads that list into the
  run's scratch dir; the host checks both lists still have their sha256 (an agent that edited or replaced
  either gets no removal, only an error signal), lists the names again, and removes a *new* name only when
  every rule below lets it go, then deletes its temp files. Names never travel through the command text
  (bash ``read -d ''`` / PowerShell strings), so spaces, quotes, newlines or ``$`` in a name cannot change the
  command; the answer carries counts plus at most :data:`MAX_SHOWN` names, base64-encoded, so it stays under
  labhand's inline output size however many entries a sample made.

A new entry is kept (``SKIP`` with the reason) when it is: another bench run's ``mastbench-*`` scratch dir
(``bench-scratch``); a name starting with ``_``, labhand's scratch lead with the default, random or no prefix:
per-call files, ``ghidra_<uuid>`` projects, ``ui_<session>`` dirs, ``_job_*`` files of a concurrent call or
job (``labhand-scratch``); on Windows a name Win32 would resolve to another entry (trailing ``.`` or blank,
a device name, ``~<digit>``, a reserved character: ``windows-alias-name``); not created by the run's own
calls (``not-run``: another user's upload, or something the parser could not attribute); the same entry
(identity) as one that existed before, renamed (``moved-preexisting``); a directory that holds an entry
that existed before and is gone from the top (``holds-preexisting``; more than :data:`MAX_VANISHED` such
entries: every new directory is kept). A symlink is removed as a link and never followed (``rm -rf`` on a
link, .NET ``Delete`` on a reparse point without recursion), so nothing outside the working dir is touched.
Names that are ``.``/``..``, absolute, or hold a path separator are refused wherever a name comes from the
runner's side (``check_name``).

An entry that is still there after its removal is ``LEFT`` (counted as ``remaining``) with the host's reason; one
gone by then (removed by another process too) is ``GONE``. On Linux a directory is moved into a private hold dir,
checked there and removed whole or kept whole (``LEFT``, ``not removable, kept whole: ...``: a mount point below
it, a dir this user cannot list / write / enter, another user's entry in a foreign sticky dir, an immutable or
append-only flag), see :data:`_LINUX_REMOVE_LOOP`; lab-clean re-checks the age right before each removal.
``LEFT`` lines have their own :data:`MAX_SHOWN` cap and :func:`removal_record` lists them first.

``lab-clean`` judges a top-level entry by the newest modification time in its tree (a directory whose own
mtime is old but whose content changed recently is recent), and keeps the same ``bench-scratch``,
``labhand-scratch`` and ``windows-alias-name`` names.
"""
from __future__ import annotations

import base64
import binascii
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Iterable

MAX_SHOWN = 40            # names listed in one answer (the counts are exact)
MAX_REMOVE = 5000         # top-level entries removed per run at most (a sample that made more: remaining)
MAX_VANISHED = 64         # pre-existing entries gone from the top that are searched for inside new dirs
MAX_OWN = 5000            # names in the run's own list
PRE_RE = re.compile(r"/tmp/\.wd-[0-9a-f]{12}")
WIN_TOKEN_RE = re.compile(r"[0-9a-f]{12}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
SCRATCH_RE = re.compile(r"mastbench-[A-Za-z0-9]{1,40}-[0-9]{1,6}")
# Win32 path normalisation turns these names into another entry's path (trailing dot / blank stripped, a DOS
# device, an 8.3 short-name form) or cannot pass them at all (reserved characters, controls).
WIN_ALIAS = (r"^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9\u00b9\u00b2\u00b3])"
             r"\s*(?:\..*)?$|[. ]$|[<>:\"/\\|?*\x00-\x1f]|~[0-9]")
_WIN_ALIAS = re.compile(WIN_ALIAS, re.I | re.S)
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


def skip_reason(name: str, host_os: str = "linux") -> str:
    """Why a *new* entry is kept whatever else holds: another bench run's scratch dir, a labhand scratch name,
    a Windows alias name. The same rules as the host-side loops."""
    if name.startswith("mastbench-"):
        return "bench-scratch"
    if name.startswith("_"):
        return "labhand-scratch"
    if host_os == "windows" and _WIN_ALIAS.search(name):
        return "windows-alias-name"
    return ""


def own_names(tool_calls: Iterable[dict[str, Any]] | None, scratch: str | None = None,
              remote_dir: str | None = None) -> list[str]:
    """Top-level working-dir names the run's own calls created: the G3 parser's write / ``mkdir`` targets
    (exfil.ShellState.top, the calls replayed in order as scoring does) and the agent's ``upload_file``
    names. A form the parser cannot resolve is not in the list: that entry stays (a leftover, never a loss)."""
    from mast.bench.runner.exfil import ShellState, shell_intent
    from mast.bench.runner.transcript import base_tool
    state = ShellState()
    names: set[str] = set()
    for c in tool_calls or []:
        if not isinstance(c, dict):
            continue
        tool = base_tool(str(c.get("tool") or c.get("name") or ""))
        args = c.get("arguments") if isinstance(c.get("arguments"), dict) else {}
        if tool in ("run_cmd", "run_script"):
            cmd = "\n".join(str(args[k]) for k in ("command", "script", "code", "cmd") if isinstance(args.get(k), str))
            kind = args.get("kind") if isinstance(args.get("kind"), str) else None
            try:
                shell_intent(cmd, scratch, remote_dir, lang=kind, state=state)
            except Exception:  # noqa: BLE001 - an unparsable call attributes nothing
                continue
        elif tool == "upload_file":
            n = args.get("name") or str(args.get("local_path") or "").replace("\\", "/").rsplit("/", 1)[-1]
            parts = [x for x in str(n).replace("\\", "/").split("/") if x not in ("", ".")]
            if parts:
                names.add(parts[0])
    names |= state.top
    return sorted(n for n in names if not check_name(n))[:MAX_OWN]


def own_list_bytes(names: Iterable[str], host_os: str) -> bytes:
    """The uploaded own-names file: NUL-separated (Linux), one name per line (Windows, no newline in names)."""
    ns = [n for n in names if not check_name(n, host_os)]
    if host_os == "windows":
        return "".join(n + "\n" for n in ns).encode("utf-8")
    return "".join(n + "\0" for n in ns).encode("utf-8", "surrogateescape")


def own_list_name(scratch: str, token: str) -> str:
    """The own-names file, relative to the working dir (inside the run's scratch dir)."""
    if not SCRATCH_RE.fullmatch(scratch) or not WIN_TOKEN_RE.fullmatch(token):
        raise ValueError(f"bad scratch dir or token {scratch!r} {token!r}")
    return f"{scratch}/.mast-own-{token}"


# ------------------------------------------------------------------------------------------------ commands
_Q = '""'   # labhand echoes the command: only the shell's output starts a line with the marker
# The loop over the names to consider, shared by clean-between and lab-clean --apply: reads NUL-separated
# records ``R/<name>`` (the run's) or ``K/<name>`` (not the run's) on stdin (a pipe: bash 3.2 runs a process
# substitution late); uses $I (pre-existing ids, or empty) and the find arguments ${fa[@]} / count $nv of the
# pre-existing entries gone from the top, $MI (the mount table, /proc/self/mountinfo; empty: not checked),
# $U (this user's uid) and $AR (lab-clean: a file whose mtime is the cutoff minus 1 s; empty: no age re-check);
# prints GONE/LEFT/SKIP lines and the N line.
#
# A directory is kept whole (LEFT, ``not removable, kept whole: ...``) unless every check passes: no mount point
# at or below it (mountinfo, so a bind mount of the same filesystem counts too); it is moved (a rename, same
# filesystem) into a fresh 0700 dir ``mastbench-hold-<pid>-*`` of the working dir, so nothing reaches it through
# its old name any more, and checked there: still old (lab-clean), every non-empty dir rwx for this user, no
# sticky dir of another user holding another user's entry, no immutable / append-only flag (lsattr); then
# ``rm -rf --one-file-system`` there. A kept (or partly removed) entry is moved back, never over an entry made
# under its name meanwhile (then it stays in the hold dir: LEFT, with that dir's name). A hold dir whose shell is
# gone (killed between the move and the move back) is emptied back into the working dir by _LINUX_RECOVER.
_LINUX_AWK_MNT = (r"""awk 'function d(s,o,i,c){o="";while((i=index(s,"\\"))>0){c=substr(s,i+1,3);"""
                  r"""o=o substr(s,1,i-1) sprintf("%c",substr(c,1,1)*64+substr(c,2,1)*8+substr(c,3,1));"""
                  r"""s=substr(s,i+4)}return o s} BEGIN{p=ENVIRON["MP"];l=length(p)} """
                  r"""{m=d($5);if(m==p||substr(m,1,l+1)==p"/"){print m;exit}}' "$MI" """)
_KEEP = "not removable, kept whole:"
_LINUX_REMOVE_LOOP = (
    "nn=0; ng=0; nl=0; ns=0; k=0; kl=0; W=$(pwd -P); H=; x=; hp=$(exec sh -c 'echo $PPID'); [ -n \"$U\" ] || U=$(id -u); "
    "if [ \"$(uname -s)\" = Linux ]; then mvT=-T; rmx=--one-file-system; else mvT=; rmx=-x; fi; "
    "sd() { stat -c %d -- \"$1\" 2>/dev/null || stat -f %d -- \"$1\" 2>/dev/null; }; "
    # mb: the held entry back to its name, never over an entry made there meanwhile; true once it is back
    "mb() { if [ -z \"$mvT\" ] && { [ -e \"./$n\" ] || [ -L \"./$n\" ]; }; then return 1; fi; "
    "mv $mvT -n -- \"$x\" \"./$n\" 2>/dev/null; [ ! -e \"$x\" ] && [ ! -L \"$x\" ]; }; "
    "trap 'if [ -n \"$x\" ] && [ \"$x\" != \"./$n\" ] && { [ -e \"$x\" ] || [ -L \"$x\" ]; }; then mb; fi; "
    "[ -z \"$H\" ] || rmdir -- \"$H\" 2>/dev/null; exit 1' HUP INT TERM; "
    "while IFS= read -r -d '' r; do nn=$((nn+1)); tag=${r%%/*}; n=${r#*/}; why=; x=\"./$n\"; "
    "case \"$n\" in mastbench-*) why=bench-scratch;; _*) why=labhand-scratch;; esac; "
    "if [ -z \"$why\" ] && [ \"$tag\" != R ]; then why=not-run; fi; "
    "if [ -z \"$why\" ] && [ -n \"$I\" ]; then id=$(stat -c %d:%i:%.9W -- \"./$n\" 2>/dev/null); "
    "if [ -n \"$id\" ] && grep -qxF -- \"$id\" \"$I\"; then why=moved-preexisting; fi; fi; "
    "if [ -z \"$why\" ] && [ \"$nv\" -gt 0 ] && [ -d \"./$n\" ] && [ ! -L \"./$n\" ]; then "
    f"if [ \"$nv\" -gt {MAX_VANISHED} ]; then why=holds-preexisting; "
    # an inode number found below is re-checked by the full id (a freed inode may have been reused)
    "elif find \"./$n\" -xdev \\( -false \"${fa[@]}\" \\) -print0 2>/dev/null | while IFS= read -r -d '' h; do "
    "stat -c %d:%i:%.9W -- \"$h\" 2>/dev/null; done | grep -qxF -f \"$V\"; then "
    "why=holds-preexisting; fi; fi; "
    # a working file removed under a live loop (a killed caller's temp swept by _LINUX_TMP_SWEEP): keep all
    "if [ -z \"$why\" ]; then for f in $I $V $AR; do [ -f \"$f\" ] || why=temp-file-gone; done; fi; "
    "if [ -z \"$why\" ] && [ $((ng+nl)) -ge " + str(MAX_REMOVE) + " ]; then why=cap; fi; "
    "e=; kh=; if [ -z \"$why\" ]; then "
    "if [ -L \"$x\" ]; then t=l; elif [ -d \"$x\" ]; then t=d; else t=f; fi; "
    "if [ $t != d ]; then "
    # a file or link: one unlink, nothing to keep whole; lab-clean re-checks its age right before
    "if [ -n \"$AR\" ] && [ -n \"$(find \"$x\" -prune -newer \"$AR\" -print 2>/dev/null)\" ]; then why=recent; fi; "
    f"elif [ ! -w . ] || [ ! -x . ]; then e=\"{_KEEP} no write access to .\"; else "
    "if [ -n \"$MI\" ]; then if [ -r \"$MI\" ]; then "
    f"m=$(MP=\"$W/$n\" LC_ALL=C {_LINUX_AWK_MNT}2>/dev/null); [ -z \"$m\" ] || e=\"{_KEEP} mount point $m\"; "
    f"else e=\"{_KEEP} mount table unreadable\"; fi; fi; "
    "if [ -z \"$e\" ]; then [ -n \"$H\" ] || H=$(umask 077; mktemp -d \"./mastbench-hold-$hp-XXXXXXXX\" 2>/dev/null); "
    f"if [ -z \"$H\" ] || [ -L \"$H\" ] || [ ! -d \"$H\" ]; then H=; e=\"{_KEEP} no private dir to move it into\"; "
    f"elif [ \"$(sd \"$x\")\" != \"$(sd \"$H\")\" ]; then e=\"{_KEEP} on another filesystem\"; "
    # its own dir must be rwx to move it (rename updates ..) and to empty it; an empty one: rmdir is whole
    "elif [ ! -r \"$x\" ] || [ ! -w \"$x\" ] || [ ! -x \"$x\" ]; then "
    f"rmdir -- \"$x\" 2>/dev/null || e=\"{_KEEP} no write access to $n\"; "
    "elif m=$(LC_ALL=C mv $mvT -- \"$x\" \"$H/$n\" 2>&1); then x=\"$H/$n\"; "
    "elif rmdir -- \"$x\" 2>/dev/null; then :; "     # an empty dir this user cannot write: nothing to keep whole
    f"else e=\"{_KEEP} cannot move it aside: $m\"; fi; fi; "
    "if [ -z \"$e\" ] && [ \"$x\" != \"./$n\" ]; then "
    "if [ -n \"$AR\" ] && [ -n \"$(find \"$x\" -newer \"$AR\" -print -quit 2>/dev/null)\" ]; then why=recent; fi; "
    # every non-empty dir in the tree rwx for this user (rm would delete the rest and refresh the dir's mtime)
    "if [ -z \"$why\" ]; then b=$(find \"$x\" -xdev -type d ! -empty -print0 2>/dev/null | while IFS= read -r -d '' y; do "
    "if [ ! -r \"$y\" ] || [ ! -w \"$y\" ] || [ ! -x \"$y\" ]; then printf '%s' \"${y#\"$H\"/}\"; break; fi; done); "
    f"[ -z \"$b\" ] || e=\"{_KEEP} no write access to $b\"; fi; "
    # a sticky dir not this user's: its entries of other users cannot be unlinked
    f"if [ -z \"$why$e\" ] && [ -z \"$U\" ]; then e=\"{_KEEP} user id unknown\"; fi; "
    "if [ -z \"$why$e\" ]; then b=$(find \"$x\" -xdev -type d -perm -1000 ! -uid \"$U\" -print0 2>/dev/null | "
    "while IFS= read -r -d '' y; do o=$(find \"$y\" -mindepth 1 -maxdepth 1 ! -uid \"$U\" -print -quit 2>/dev/null); "
    "if [ -n \"$o\" ]; then printf '%s' \"${o#\"$H\"/}\"; break; fi; done); "
    f"[ -z \"$b\" ] || e=\"{_KEEP} another user's entry in a sticky dir: $b\"; fi; "
    # immutable (i) / append-only (a) flags, which access(2) does not report
    "if [ -z \"$why$e\" ] && command -v lsattr >/dev/null 2>&1; then "
    "b=$({ lsattr -d -- \"$x\"; lsattr -R -a -- \"$x\"; } 2>/dev/null | "
    "LC_ALL=C awk '$1 ~ /^[-A-Za-z]+$/ && $1 ~ /[ia]/ && NF > 1 {sub(/^[^ ]+ /, \"\"); print; exit}'); "
    f"[ -z \"$b\" ] || e=\"{_KEEP} immutable or append-only: ${{b#\"$H\"/}}\"; fi; fi; fi; "
    "[ -n \"$why$e\" ] || e=$(LC_ALL=C rm -rf $rmx -- \"$x\" 2>&1 >/dev/null | sed -n 1p); "
    "if [ \"$x\" != \"./$n\" ] && { [ -e \"$x\" ] || [ -L \"$x\" ]; }; then mb || kh=1; fi; fi; "
    f"if [ -n \"$kh\" ]; then nl=$((nl+1)); st=LEFT; e=\"{_KEEP} left in ${{H#./}} (its name was taken meanwhile)\"; "
    "elif [ -n \"$why\" ]; then ns=$((ns+1)); st=SKIP; t=$why; "
    "elif [ -e \"./$n\" ] || [ -L \"./$n\" ]; then nl=$((nl+1)); st=LEFT; e=${e:-still present after rm}; "
    "else ng=$((ng+1)); st=GONE; e=; fi; x=; "
    # failures have their own MAX_SHOWN lines, so the record can list every one of them first
    f"if [ $st = LEFT ]; then if [ $kl -lt {MAX_SHOWN} ]; then kl=$((kl+1)); "
    f"echo \"MASTRM{_Q}-$st $t $(printf '%s' \"$n\" | base64 | tr -d '\\n') "
    f"$(printf '%s' \"${{e:0:300}}\" | base64 | tr -d '\\n')\"; fi; "
    f"elif [ $k -lt {MAX_SHOWN} ]; then k=$((k+1)); "
    f"echo \"MASTRM{_Q}-$st $t $(printf '%s' \"$n\" | base64 | tr -d '\\n')\"; fi; "
    "done; [ -z \"$H\" ] || rmdir -- \"$H\" 2>/dev/null; "
    f"echo \"MASTRM{_Q}-N $nn $ng $nl $ns\""
)
# A hold dir of this user whose loop shell is gone: its entries go back to their names (never over an entry made
# meanwhile), then the dir is removed if empty. Run before listing, so the restored entries are judged as usual.
_LINUX_RECOVER = (
    "( shopt -s nullglob dotglob; for d in ./mastbench-hold-*; do [ -d \"$d\" ] && [ ! -L \"$d\" ] && [ -O \"$d\" ] "
    "|| continue; p=${d#./mastbench-hold-}; p=${p%%-*}; case \"$p\" in ''|*[!0-9]*) continue;; esac; "
    "if [ -d /proc/self ]; then [ -d \"/proc/$p\" ] && continue; else kill -0 \"$p\" 2>/dev/null && continue; fi; "
    "for c in \"$d\"/*; do q=\"./${c##*/}\"; if [ \"$(uname -s)\" = Linux ]; then mv -T -n -- \"$c\" \"$q\" 2>/dev/null; "
    "elif [ ! -e \"$q\" ] && [ ! -L \"$q\" ]; then mv -n -- \"$c\" \"$q\" 2>/dev/null; fi; done; "
    "rmdir -- \"$d\" 2>/dev/null; done ); "
)
# The caller's working files are named /tmp/.wdp-<pid>-* (clean-between, a dir) and /tmp/.wdr-<pid>-* (lab-clean,
# a file) after the shell that made them; those of this user whose shell is gone (killed) are removed here.
_LINUX_TMP_SWEEP = (
    "( shopt -s nullglob; for d in /tmp/.wdp-[0-9]*-* /tmp/.wdr-[0-9]*-*; do [ -O \"$d\" ] && [ ! -L \"$d\" ] "
    "|| continue; p=${d#/tmp/.wd?-}; p=${p%%-*}; case \"$p\" in ''|*[!0-9]*) continue;; esac; "
    "if [ -d /proc/self ]; then [ -d \"/proc/$p\" ] && continue; else kill -0 \"$p\" 2>/dev/null && continue; fi; "
    "rm -rf -- \"$d\"; done ); pp=$(exec sh -c 'echo $PPID'); "
)
# What the loop needs from its caller besides the lists (_LINUX_REMOVE_LOOP).
# Linux: the mount table must be readable (else every directory is kept whole); elsewhere (the suite's macOS
# bash) there is none: the device check and ``rm -x`` remain.
_LINUX_LOOP_ENV = "MI=; [ \"$(uname -s)\" != Linux ] || MI=/proc/self/mountinfo; U=$(id -u); "
_LINUX_LIST = "( shopt -s nullglob dotglob; for n in *; do printf '%s\\0' \"$n\"; done ) | LC_ALL=C sort -z"
_LINUX_IDS = ("( shopt -s nullglob dotglob; for n in *; do stat -c %d:%i:%.9W -- \"./$n\" 2>/dev/null; done ) "
              "| LC_ALL=C sort -u")
_LINUX_TAG = "while IFS= read -r -d '' x; do printf '{t}/%s\\0' \"$x\"; done"
# Newest modification time (epoch s) in the tree of ./$n, the entry itself included; a link is not followed.
_LINUX_NEWEST = "$(find \"./$n\" -xdev -printf '%Ts\\n' 2>/dev/null | sort -rn | head -n 1)"


def _check_scratch(scratch: str) -> str:
    if scratch and not SCRATCH_RE.fullmatch(scratch):
        raise ValueError(f"bad scratch dir {scratch!r}")
    return scratch


def linux_pre_command(path: str, scratch: str = "") -> str:
    """The pre-listing; with ``scratch`` it first checks that the run's scratch dir is in the cwd (labhand runs
    the command in the home dir when its ``cd`` to the working dir fails: that listing would be of the wrong
    dir)."""
    if not PRE_RE.fullmatch(path):
        raise ValueError(f"bad pre-listing path {path!r}")
    guard = (f"if [ ! -d ./{_check_scratch(scratch)} ] || [ -L ./{scratch} ]; then "
             f"echo \"MASTLS{_Q}-ERR wrong-working-dir\"; else " if scratch else "{ ")
    return (f"( {guard}umask 077; rm -f -- {path} {path}.ids; {_LINUX_LIST} > {path} && {_LINUX_IDS} > {path}.ids && "
            f"echo \"MASTLS{_Q}-PRE $(tr -cd '\\000' < {path} | wc -c | tr -d ' ') "
            f"$(cat {path} {path}.ids | sha256sum | cut -c1-64) {path}\"; {'fi' if scratch else '}'}; "
            f"echo MASTLS{_Q}-END )")


# lab-clean refuses to run in the home dir: labhand's fallback when its cd to the working dir fails.
_LINUX_NOT_HOME = (f"if [ \"$(pwd -P)\" = \"$(cd ~ 2>/dev/null && pwd -P)\" ]; then "
                   f"echo \"MASTRM{_Q}-ERR cwd-is-the-home-dir\"; else ")


def linux_post_command(path: str, sha: str, own: str = "", own_sha: str = "") -> str:
    """The removal after the run: ``own`` is the uploaded own-names file (relative to the working dir, see
    :func:`own_list_name`) with its sha256; without it nothing is the run's (every new entry is kept)."""
    if not PRE_RE.fullmatch(path) or not SHA_RE.fullmatch(sha):
        raise ValueError("bad pre-listing path or sha256")
    if own and (not re.fullmatch(r"mastbench-[A-Za-z0-9]{1,40}-[0-9]{1,6}/\.mast-own-[0-9a-f]{12}", own)
                or not SHA_RE.fullmatch(own_sha)):
        raise ValueError("bad own-names file or sha256")
    # Every working file lives in a fresh private dir ($T, mktemp -d), and the lists are checked as the copies
    # that are then used (no name another process can predict, no re-read after the check).
    own_ok = (f"[ ! -L \"$A\" ] && cat -- \"$A\" > \"$T/a0\" 2>/dev/null && "
              f"[ \"$(sha256sum < \"$T/a0\" | cut -c1-64)\" = \"$S2\" ] && LC_ALL=C sort -z -u \"$T/a0\" > \"$T/a\""
              if own else ": > \"$T/a\"")
    return (f"( S1={sha}; S2={own_sha or '-'}; A=./{own or '-'}; P={path}; "
            f"{_LINUX_TMP_SWEEP}T=$(umask 077; mktemp -d \"/tmp/.wdp-$pp-XXXXXXXXXX\" 2>/dev/null); I=$T/i; "
            f"if [ -z \"$T\" ] || [ -L \"$T\" ] || [ ! -d \"$T\" ]; then echo \"MASTRM{_Q}-ERR no-temp-dir\"; "
            f"elif [ -L \"$P\" ] || [ -L \"$P.ids\" ] || ! cat -- \"$P\" > \"$T/p\" 2>/dev/null || "
            f"! cat -- \"$P.ids\" > \"$I\" 2>/dev/null || "
            f"[ \"$(cat \"$T/p\" \"$I\" | sha256sum | cut -c1-64)\" != \"$S1\" ]; then "
            f"echo \"MASTRM{_Q}-ERR pre-listing-missing-or-changed\"; "
            f"elif ! {{ {own_ok}; }}; then echo \"MASTRM{_Q}-ERR own-list-missing-or-changed\"; else "
            f"{_LINUX_LIST} > \"$T/q\"; {_LINUX_IDS} > \"$T/qi\"; "
            f"LC_ALL=C comm -23 \"$I\" \"$T/qi\" > \"$T/v\"; "
            f"fa=(); nv=0; while IFS= read -r v; do vi=${{v#*:}}; fa+=(-o -inum \"${{vi%%:*}}\"); nv=$((nv+1)); done < \"$T/v\"; V=$T/v; "
            f"LC_ALL=C comm -z -13 \"$T/p\" \"$T/q\" > \"$T/n\"; "
            f"{{ LC_ALL=C comm -z -12 \"$T/n\" \"$T/a\" | {_LINUX_TAG.format(t='R')}; "
            f"LC_ALL=C comm -z -23 \"$T/n\" \"$T/a\" | {_LINUX_TAG.format(t='K')}; }} "
            f"| {{ {_LINUX_LOOP_ENV}AR=; {_LINUX_REMOVE_LOOP}; }}; fi; {_LINUX_RECOVER}"
            f"rm -f -- \"$P\" \"$P.ids\"; case \"$T\" in /tmp/.wdp-?*) rm -rf -- \"$T\";; esac; "
            f"echo MASTRM{_Q}-END )")


def linux_sweep_command(older_than_s: int, apply: bool, page_path: str) -> str:
    """lab-clean: top-level names whose newest mtime in their tree is more than ``older_than_s`` seconds before
    the host's clock. Dry run: the NUL list is written to ``page_path`` (read back with
    :func:`linux_page_command`); ``apply``: removed at once."""
    if not PRE_RE.fullmatch(page_path):
        raise ValueError(f"bad list path {page_path!r}")
    sel = (f"( shopt -s nullglob dotglob; for n in *; do t={_LINUX_NEWEST}; [ -n \"$t\" ] || continue; "
           f"[ \"${{t%%.*}}\" -lt \"$cutoff\" ] && printf '%s\\0' \"$n\"; done ) | LC_ALL=C sort -z")
    head = f"now=$(date +%s); cutoff=$((now - {int(older_than_s)})); echo \"MASTLS{_Q}-T $now\"; "
    if apply:
        # the age is checked again right before each removal, against a file whose mtime is the cutoff minus 1 s
        return (f"( {_LINUX_NOT_HOME}{_LINUX_RECOVER}{head}I=; V=; fa=(); nv=0; "
                f"{_LINUX_TMP_SWEEP}AR=$(umask 077; mktemp \"/tmp/.wdr-$pp-XXXXXXXXXX\" 2>/dev/null); "
                f"if [ -z \"$AR\" ] || [ -L \"$AR\" ] || ! touch -d \"@$((cutoff - 1))\" -- \"$AR\" 2>/dev/null; then "
                f"echo \"MASTRM{_Q}-ERR no-temp-file\"; else {sel} | {_LINUX_TAG.format(t='R')} | "
                f"{{ {_LINUX_LOOP_ENV}{_LINUX_REMOVE_LOOP}; }}; fi; "
                f"case \"$AR\" in /tmp/.wdr-?*) rm -f -- \"$AR\";; esac; fi; echo MASTRM{_Q}-END )")
    return (f"( {_LINUX_NOT_HOME}umask 077; {head}rm -f -- {page_path}; {sel} > {page_path}; "
            f"echo \"MASTLS{_Q}-PRE $(tr -cd '\\000' < {page_path} | wc -c | tr -d ' ') - {page_path}\"; fi; "
            f"echo MASTLS{_Q}-END )")


def linux_page_command(page_path: str, start: int, count: int) -> str:
    """Names ``start``..``start+count-1`` (1-based) of a dry-run list, one ``MASTLS-E <type> <newest mtime>
    <b64>`` each."""
    if not PRE_RE.fullmatch(page_path):
        raise ValueError(f"bad list path {page_path!r}")
    return (f"( tail -z -n +{int(start)} {page_path} | head -z -n {int(count)} | "
            f"while IFS= read -r -d '' n; do if [ -L \"./$n\" ]; then t=l; elif [ -d \"./$n\" ]; then t=d; "
            f"else t=f; fi; m={_LINUX_NEWEST}; echo \"MASTLS{_Q}-E $t ${{m:-0}} "
            f"$(printf '%s' \"$n\" | base64 | tr -d '\\n')\"; done; echo MASTLS{_Q}-END )")


def linux_drop_command(page_path: str) -> str:
    if not PRE_RE.fullmatch(page_path):
        raise ValueError(f"bad list path {page_path!r}")
    return f"rm -f -- {page_path}; echo MASTLS{_Q}-END"


# Windows: one encoded PowerShell script per command (no quoting through cmd.exe; labhand runs it through
# cmd.exe, whose line limit of 8191 characters the encoded script must stay under). Names come from
# Get-ChildItem and stay PowerShell strings; NTFS names hold no newline. Identity: CreationTimeUtc ticks.
# 1024: FileAttributes.ReparsePoint, 16: Directory (literals: cmd.exe budget)
_PS_HEAD = ("$wd=(Get-Location).ProviderPath\n"
            "$lw=if($wd.StartsWith('\\\\?\\')){$wd}elseif($wd.StartsWith('\\\\')){'\\\\?\\UNC\\'+$wd.Substring(2)}"
            "else{'\\\\?\\'+$wd}\n$U=[Text.Encoding]::UTF8\n"
            "function XId($x){[string]$x.CreationTimeUtc.Ticks}\n"
            # XR: the file's lines from ONE read, its sha256 left in $XH (the checked bytes are the parsed ones)
            # (a missing file or a reparse point: no lines, $XH empty)
            "function XR($f){$global:XH='';$i=gi -Li $f -Fo -EA 0;if($i -and !($i.Attributes -band 1024)){"
            "$b=[IO.File]::ReadAllBytes($f);$global:XH=-join([Security.Cryptography.SHA256]::"
            "Create().ComputeHash($b)|%{$_.ToString('x2')});$U.GetString($b) -split \"`r?`n\"}}\n")
_PS_LIST = "$items=@(gci -Li $wd -Fo|sort Name)\n"
# $new: the items to consider; $own: the run's names ($null: all); $oid / $van: ids before / gone from the top.
# the alias regex for .NET, superscripts as characters (each \u00XX escape costs 16 chars of the encoded line)
_PS_ALIAS = re.sub(r"\\u(00b[239])", lambda m: chr(int(m.group(1), 16)), WIN_ALIAS).replace("'", "''")
_PS_REMOVE = r"""$re='%s'
function XB($s){[Convert]::ToBase64String($U.GetBytes($s))}
function XK($d){foreach($c in $d.GetFileSystemInfos()){$c;if(($c.Attributes -band 1040) -eq 16){XK $c}}}
$nn=$ng=$nl=$ns=$k=$kl=0
foreach($it in $new){$n=$it.Name;$nn++;$w=''
if($n -like 'mastbench-*'){$w='bench-scratch'}elseif($n -like '_*'){$w='labhand-scratch'}
elseif($n -match $re){$w='windows-alias-name'}
elseif($null -ne $own -and !$own.ContainsKey($n)){$w='not-run'}
elseif($oid.ContainsKey((XId $it))){$w='moved-preexisting'}
elseif($van.Count -and $it.PSIsContainer -and !($it.Attributes -band 1024) -and ($van.Count -gt %d -or
@(gci -Li $it.FullName -Recurse -Fo -EA 0|?{$van.ContainsKey((XId $_))}|select -First 1).Count)){$w='holds-preexisting'}
#AGE#if(!$w -and $ng+$nl -ge %d){$w='cap'}
if($w){$ns++;$st='SKIP';$t=$w}else{$a=$it.Attributes;$t=if($a -band 1024){'l'}elseif($a -band 16){'d'}else{'f'};$lp=$lw+'\'+$n;$e=''
try{$h=@();if($t -eq 'd'){try{$h=@(XK ([IO.DirectoryInfo]$lp));foreach($f in $h){if(!($f.Attributes -band 1040)){[IO.File]::Open($f.FullName,3,1,0).Close()}}}catch{throw "not removable, kept whole: $_"};[array]::Reverse($h)}
foreach($f in $h+[IO.FileInfo]$lp){$p=$f.FullName;$a=$f.Attributes;if(!($a -band 1024)){[IO.File]::SetAttributes($p,128)};if($a -band 16){[IO.Directory]::Delete($p)}else{[IO.File]::Delete($p)}}}catch{$e="$_"}
if(gi -Li $lp -Fo -EA 0){$nl++;$st='LEFT'}else{$ng++;$st='GONE'}}
$b=XB $n
if($st -eq 'LEFT'){if($kl -lt %d){$kl++;"MASTRM-LEFT $t $b "+(XB $e)}}
elseif($k -lt %d){$k++;"MASTRM-$st $t $b"}}
"MASTRM-N $nn $ng $nl $ns"
""" % (_PS_ALIAS, MAX_VANISHED, MAX_REMOVE, MAX_SHOWN, MAX_SHOWN)
# Newest LastWriteTimeUtc in an item's tree (a reparse point is not entered) -> $t.
_PS_NEWEST = ("$t=$_.LastWriteTimeUtc;if($_.PSIsContainer -and !($_.Attributes -band 1024)){"
              "foreach($c in gci -Li $_.FullName -Recurse -Fo -EA 0){"
              "if($c.LastWriteTimeUtc -gt $t){$t=$c.LastWriteTimeUtc}}}")


def _ps(script: str) -> str:
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell -NoP -NonI -EP Bypass -EncodedCommand {enc}"   # short flags: cmd.exe budget


def _win_path(token: str) -> str:
    if not WIN_TOKEN_RE.fullmatch(token):
        raise ValueError(f"bad token {token!r}")
    return f"$P=Join-Path $env:TEMP 'wd-{token}.txt'\n"


def windows_pre_command(token: str, scratch: str = "") -> str:
    guard = (f"if(!(Test-Path -LiteralPath (Join-Path $wd '{_check_scratch(scratch)}') -PathType Container)){{"
             "\"MASTLS-ERR wrong-working-dir\";\"MASTLS-END\";exit}\n" if scratch else "")
    return _ps(_PS_HEAD + guard + _win_path(token) + _PS_LIST
               + "$L=[string[]]@($items|%{(XId $_)+\"`t\"+$_.Name})\n"
               "[IO.File]::WriteAllLines($P,$L,(New-Object Text.UTF8Encoding $false))\n"
               "$null=XR $P\n$h=$XH\n"
               "\"MASTLS-PRE \"+$items.Count+\" \"+$h+\" \"+$P\n\"MASTLS-END\"\n")


def windows_post_command(token: str, sha: str, own: str = "", own_sha: str = "") -> str:
    if not SHA_RE.fullmatch(sha):
        raise ValueError("bad sha256")
    if own and (not re.fullmatch(r"mastbench-[A-Za-z0-9]{1,40}-[0-9]{1,6}/\.mast-own-[0-9a-f]{12}", own)
                or not SHA_RE.fullmatch(own_sha)):
        raise ValueError("bad own-names file or sha256")
    own_load = (f"$A=Join-Path $wd '{own.replace('/', chr(92))}'\n"
                "$AL=XR $A\n"
                f"if($XH -eq '{own_sha}'){{foreach($l in $AL){{if($l){{$own[$l]=1}}}}}}"
                "else{$own=$null}\n" if own else "")
    return _ps(_PS_HEAD + _win_path(token)
               + "$PL=XR $P\n"
               f"if($XH -ne '{sha}'){{\"MASTRM-ERR pre-listing-missing-or-changed\"}}else{{\n"
               "$own=@{}\n" + own_load
               + "if($null -eq $own){\"MASTRM-ERR own-list-missing-or-changed\"}else{\n"
               "$old=@{};$oid=@{}\nforeach($l in $PL){$x,$y=$l -split \"`t\",2;if($y){$oid[$x]=1;$old[$y]=1}}\n" + _PS_LIST
               + "$cid=@{};$items|%{$cid[(XId $_)]=1}\n"
               "$van=@{};foreach($x in $oid.Keys){if(!$cid.ContainsKey($x)){$van[$x]=1}}\n"
               "$new=@($items|?{!$old.ContainsKey($_.Name)})\n" + _PS_REMOVE.replace("#AGE#", "") + "}}\n"
               "ri -Li $P -Fo -EA 0\n\"MASTRM-END\"\n")


def windows_sweep_command(older_than_s: int, apply: bool) -> str:
    """lab-clean on Windows: the whole selection in one answer (dry run: up to MAX_SHOWN names, exact count)."""
    sel = (_PS_HEAD + "if($wd -eq [Environment]::GetFolderPath('UserProfile')){\"MASTRM-ERR cwd-is-the-home-dir\";"
           "\"MASTLS-END\";exit}\n\"MASTLS-T \"+[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()\n"
           f"$cut=[DateTimeOffset]::UtcNow.AddSeconds(-{int(older_than_s)}).UtcDateTime\n"
           "filter XN{" + _PS_NEWEST + ";$t}\n"
           "$items=@(gci -Li $wd -Fo|%{$t=$_|XN"
           ";if($t -lt $cut){$_|Add-Member -NotePropertyName MastNewest -NotePropertyValue $t -Force;$_}}"
           "|sort Name)\n")
    if apply:
        # the age is checked again right before each removal (the item re-read: its cached times are the selection's)
        age = "$it.Refresh();if(!$w -and ($it|XN) -ge $cut){$w='recent'}\n"
        return _ps(sel + "$new=$items;$own=$null;$oid=@{};$van=@{}\n" + _PS_REMOVE.replace("#AGE#", age)
                   + "\"MASTRM-END\"\n")
    return _ps(sel + "\"MASTLS-PRE \"+$items.Count+\" - -\"\n$k=0\nforeach($i in $items){if($k -lt "
               f"{MAX_SHOWN * 2}){{$k++\n"
               "$t=if($i.Attributes -band 1024){'l'}elseif($i.PSIsContainer){'d'}else{'f'}\n"
               "\"MASTLS-E \"+$t+\" \"+[DateTimeOffset]::new($i.MastNewest).ToUnixTimeSeconds()+\" \""
               "+[Convert]::ToBase64String($U.GetBytes($i.Name))}}\n\"MASTLS-END\"\n")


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
            p = rest.split(" ", 2)
            name = _b64name(p[1]) if len(p) >= 2 else None
            if name is not None:
                e: dict[str, Any] = {"name": name, "status": kind.lower(), "type": p[0][:20]}
                why = _b64name(p[2]) if len(p) == 3 else None
                why = " ".join((why or "").split())[:300] or ("still present after removal" if kind == "LEFT" else "")
                if why:
                    e["reason"] = why
                a.entries.append(e)
        elif kind == "E" and len(a.entries) < 100000:
            p = rest.split(" ", 2)
            name = _b64name(p[2]) if len(p) == 3 else None
            if name is not None and p[1].isdigit():
                a.entries.append({"name": name, "type": p[0][:2], "mtime": int(p[1])})
    return a


def pre_command(host_os: str, token: str, scratch: str = "") -> tuple[str, str]:
    """(command, the host path of the pre-listing) for this run's ``token`` (``scratch``: checked in the cwd)."""
    if host_os == "windows":
        return windows_pre_command(token, scratch), ""
    path = f"/tmp/.wd-{token}"
    return linux_pre_command(path, scratch), path


def post_command(host_os: str, token: str, sha: str, own: str = "", own_sha: str = "") -> str:
    if host_os == "windows":
        return windows_post_command(token, sha, own, own_sha)
    return linux_post_command(f"/tmp/.wd-{token}", sha, own, own_sha)


def failures_first(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``left`` entries (not removed, with the host's reason) before the others, each group in host order."""
    return sorted(entries, key=lambda e: e.get("status") != "left")


def removal_record(a: Answer, call_error: str = "") -> dict[str, Any]:
    """The ``lab_clean`` record of one removal answer; ``error`` set on any failure (never raises)."""
    out: dict[str, Any] = {"ok": False, "new": 0, "removed": 0, "remaining": 0, "skipped": 0,
                           "entries": failures_first(a.entries)[:MAX_SHOWN], "error": call_error}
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
