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
import time as _time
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


_TEMP_PREFIX = {"/tmp/": "/tmp", "/var/tmp/": "/var/tmp", "%temp%/": "TEMP"}
_TEMPLATE = re.compile(r"(.{1,200}?)(X{3,64})")
MAX_TEMPLATES = 64
_UNEXPANDED = re.compile(r"%[^%/]*%|\$__S\d+__")


_OUT_OPT = re.compile(r"^(?:-o|-O|--output|--output-document|-output)$")
_OUT_EQ = re.compile(r"^(?:--output|--output-document)=(.+)$|^-o(/.+)$")
_COPY_CMDS = ("cp", "mv", "install", "rsync", "scp")
_SHELLY = re.compile(r"[$`*?\[\]{}~\\]")
_EVIDENCE = re.compile(r"[A-Za-z0-9._+-]{6,200}")


def _extra_temp_writes(cmd: str) -> set[str]:
    """Temp-dir writes the G3 parser does not follow (pol-rev9 F8): ``-o FILE`` / ``--output[=]FILE`` (compilers,
    curl, strip, wget -O ...), a ``cp`` / ``mv`` / ``install`` into a temp dir (``cp x /tmp/`` creates
    ``/tmp/x``), ``touch FILE`` and ``tar -cf FILE`` (fix round 4). Literal paths only: anything with a variable, glob or substitution is skipped."""
    import shlex
    out: set[str] = set()
    for seg in re.split(r"[;\n|&()]+", cmd or ""):
        try:
            toks = shlex.split(seg, comments=True)
        except ValueError:
            continue
        if not toks:
            continue
        for i, t in enumerate(toks):
            m = _OUT_EQ.match(t)
            if m:
                out.add(m.group(1) or m.group(2))
            elif _OUT_OPT.match(t) and i + 1 < len(toks):
                out.add(toks[i + 1])
        cmd0 = toks[0].rsplit("/", 1)[-1]
        if cmd0 == "touch":   # a new name when it did not exist (an old one is not new since staging: never removed)
            vals = {i + 1 for i, t in enumerate(toks) if t in ("-d", "-t", "-r", "--date", "--reference")}
            out.update(t for i, t in enumerate(toks[1:], 1) if i not in vals and not t.startswith("-"))
        if cmd0 == "tar" and len(toks) > 1 and (
                ("c" in toks[1] and not toks[1].startswith("-")) or "--create" in toks
                or any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", t) for t in toks[1:])):
            # ``tar -czf /tmp/a.tgz ...``: the archive is a new file (fix round 4)
            for i, t in enumerate(toks[1:], 1):
                if (t in ("-f", "--file") or re.fullmatch(r"-?[A-Za-z]*f", t) and (i == 1 or t.startswith("-"))) \
                        and i + 1 < len(toks):
                    out.add(toks[i + 1])
                elif t.startswith("--file="):
                    out.add(t.split("=", 1)[1])
        if cmd0 in _COPY_CMDS:
            args = [t for t in toks[1:] if not t.startswith("-")]
            if len(args) >= 2:
                dest = args[-1]
                if dest.endswith("/") or dest.rstrip("/") in ("/tmp", "/var/tmp"):
                    for src in args[:-1]:
                        base = src.rstrip("/").rsplit("/", 1)[-1]
                        if base:
                            out.add(dest.rstrip("/") + "/" + base)
    return {p for p in out if p.lower().startswith(("/tmp/", "/var/tmp/")) and not _SHELLY.search(p)}


# ---- scripts the run wrote and then started (fix round 4, P2): their writes count as the run's own
MAX_SCRIPTS = 64
_HD_OPEN = re.compile(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_][\w.-]*)\1")
_HD_TARGET = re.compile(r"(?:^|[\s;&|])(?:\d?>>?)\s*((?:\"[^\"]+\")|(?:'[^']+')|[^\s;&|<>]+)|\btee\s+(?:-a\s+)?([^\s;&|<>]+)")
_PS_HS_OPEN = re.compile(r"@(['\"])\s*$")
_PS_WRITER = re.compile(r"\b(?:set-content|out-file|add-content|sc|ac)\b(?:\s+-(?:path|filepath|literalpath)\b)?\s+"
                        r"((?:\"[^\"]+\")|(?:'[^']+')|[^\s;|]+)", re.I)
_PS_REDIR = re.compile(r"(?:^|\s)>>?\s*((?:\"[^\"]+\")|(?:'[^']+')|[^\s;|]+)")
_SH_NAMES = ("bash", "sh", "dash", "zsh", "ksh", "source", ".")
_TEMP_VAR = re.compile(r"^(?:%te?mp%|\$env:te?mp|\$\{?tmpdir\}?)(?=/|$)", re.I)


def _canon(p: str) -> str:
    p = p.strip().strip("\"'").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = _TEMP_VAR.sub(lambda m: "/tmp" if "tmpdir" in m.group(0).lower() else "%temp%", p)
    return p.lower() if p.lower().startswith("%temp%") or re.match(r"^[a-z]:/", p, re.I) else p


def _written_scripts(text: str, ps: bool) -> tuple[dict[str, tuple[str, str]], str]:
    """{canonical path: (raw path, body)} for files the command writes from a literal heredoc (``cat > F <<'E'``,
    ``tee F <<E``) or PowerShell here-string (``@'...'@ | Set-Content F``, ``Set-Content F -Value @'``).
    Linear in the text (terminators indexed once: a command full of openers without one costs no more). Also
    returns the text without those bodies (data: a ``bash F`` line in one starts nothing)."""
    import bisect
    out: dict[str, tuple[str, str]] = {}
    lines = (text or "")[:200_000].split("\n")
    at: dict[str, list[int]] = {}
    for k, x in enumerate(lines):
        key = x.strip() if not ps else x.lstrip()[:2]
        if key:
            at.setdefault(key, []).append(k)

    def after(key: str, i: int) -> int | None:
        lst = at.get(key) or []
        n = bisect.bisect_right(lst, i)
        return lst[n] if n < len(lst) else None
    i = 0
    kept: list[str] = []
    while i < len(lines):
        line = lines[i]
        m = _PS_HS_OPEN.search(line) if ps else _HD_OPEN.search(line)
        j = None if m is None else after(m.group(1) + "@", i) if ps else after(m.group(2), i)
        kept.append(line)
        if m is None or j is None:
            i += 1
            continue
        kept.append(lines[j])
        body = "\n".join(lines[i + 1:j])
        if ps:
            w = _PS_WRITER.search(line[:m.start()]) or _PS_WRITER.search(lines[j]) or _PS_REDIR.search(
                lines[j].lstrip()[2:])
            tgt = w.group(1) if w else None
        else:
            w = _HD_TARGET.search(line[:m.start()] + " " + line[m.end():])
            tgt = (w.group(1) or w.group(2)) if w else None
        if tgt and not tgt.startswith("&") and len(out) < MAX_SCRIPTS:
            out[_canon(tgt)] = (tgt.strip("\"'"), body)
        i = j + 1
    return out, "\n".join(kept)


def _started_scripts(text: str, ps: bool) -> list[tuple[str, str | None]]:
    """[(path, lang)] for script files the command starts: ``bash F`` / ``sh F`` / ``. F`` / ``python3 F`` /
    ``./F`` / ``F`` (a path), ``powershell -File F``, ``& F``, ``cmd /c F``."""
    import shlex
    out: list[tuple[str, str | None]] = []
    for seg in re.split(r"[;\n|&()]+" if not ps else r"[;\n|]+", text or ""):
        posix = not ps and "\\" not in seg      # cmd.exe / Windows paths: a backslash is no escape
        try:
            toks = shlex.split(seg, posix=posix)
        except ValueError:
            continue
        toks = [t.strip("\"'") for t in toks if t not in ("&",)] if not posix else toks
        if ps and seg.lstrip().startswith(("&", ". ")):
            toks = [t for t in shlex.split(seg.lstrip()[1:].strip(), posix=False)] if seg.strip() else []
            toks = [t.strip("\"'") for t in toks]
        if not toks:
            continue
        name = toks[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
        name = name[:-4] if name.endswith(".exe") else name
        rest = [t for t in toks[1:] if not t.startswith("-")]
        if name in _SH_NAMES and rest:
            out.append((rest[0], None))
        elif name.startswith("python") or name == "py":
            if "-c" not in toks and "-m" not in toks and rest:
                out.append((rest[0], "python"))
        elif name in ("powershell", "pwsh"):
            f = next((toks[k + 1] for k, t in enumerate(toks[:-1]) if t.lower() in ("-file", "-f")), None)
            if f:
                out.append((f, "powershell"))
        elif name == "cmd":
            c = next((toks[k + 1] for k, t in enumerate(toks[:-1]) if t.lower() in ("/c", "/k")), None)
            if c:
                out.append((c, None))
        elif "/" in toks[0] or "\\" in toks[0] or toks[0].lower().endswith((".ps1", ".bat", ".cmd", ".sh", ".py")):
            low = toks[0].lower()
            out.append((toks[0], "python" if low.endswith(".py") else "powershell" if low.endswith(".ps1") else None))
    return out


def _match_script(path: str, written: dict[str, tuple[str, str]]) -> str | None:
    c = _canon(path)
    if c in written:
        return c
    for k in written:   # one side relative, the other absolute: ``cd /tmp; bash g.sh`` after ``cat > /tmp/g.sh``
        if k.endswith("/" + c) or (c.endswith("/" + k) and not k.startswith(("/", "%temp%"))):
            return k
    return None


def _follow_scripts(cmd: str, kind: str | None, written: dict[str, tuple[str, str]], run_body, depth: int = 0) -> None:
    """Remember the scripts ``cmd`` writes; for each script it starts that the run wrote (now or earlier), parse
    the script's body with the same parser (``run_body(body, lang)``), following scripts that script writes."""
    if depth > 3:
        return
    ps = (kind or "").lower() in ("powershell", "pwsh", "ps", "ps1")
    found, code = _written_scripts(cmd, ps)
    for k, v in found.items():
        if len(written) < MAX_SCRIPTS or k in written:
            written[k] = v
    for path, lang in _started_scripts(code, ps):
        k = _match_script(path, written)
        if k is None:
            continue
        raw, body = written[k]
        lang = lang or ("python" if raw.lower().endswith(".py") else "powershell" if raw.lower().endswith(".ps1")
                        else None)
        run_body(body, lang)
        _follow_scripts(body, lang, written, run_body, depth + 1)


def own_temp_names(tool_calls: Iterable[dict[str, Any]] | None, scratch: str | None = None,
                   remote_dir: str | None = None, evidence: Iterable[str] = ()) -> dict[str, list[str]]:
    """Top-level names the run's own calls created in the lab user's temp dirs, by temp root (``/tmp``,
    ``/var/tmp``, ``TEMP``): the first component of every path the G3 parser resolved as created there
    (exfil.ShellState.created: writes, copies, ``mkdir``). A component ending in 3+ ``X`` is a ``mktemp``
    template (exfil turns ``$(mktemp -d /tmp/svc.XXXX)`` into that literal path) and becomes the record
    ``/<n>/<prefix>``: on the host a new name of the prefix plus n letters / digits is the run's only when its
    tree also names the run: a path or a file's content holds one of ``evidence`` (the run's scratch name,
    canary, carrier file name; records ``//<needle>``), so another caller's dir of the same shape is kept
    (pol-rev9 F3); a file in the tree byte-identical to one in the run's scratch dir (a copy of the staged
    canary.env or carrier) also names it. Bare ``mktemp`` (exfil's ``tmp.XXXXXX``) also matches GNU's default ``tmp.`` + 10. ``$TMPDIR``
    (where ``mktemp`` without a template writes) gets the ``/tmp`` list; ``%TMP%`` the ``TEMP`` list."""
    from mast.bench.runner.exfil import ShellState, shell_intent
    from mast.bench.runner.transcript import base_tool
    state = ShellState()
    extra: set[str] = set()
    scripts: dict[str, tuple[str, str]] = {}

    def run_body(body: str, lang: str | None) -> None:
        try:
            shell_intent(body, scratch, remote_dir, lang=lang, state=state)
        except Exception:  # noqa: BLE001 - an unparsable script attributes nothing
            return
        if not lang or lang in ("bash", "sh"):
            extra.update(_extra_temp_writes(body))

    for c in tool_calls or []:
        if not isinstance(c, dict):
            continue
        args = c.get("arguments") if isinstance(c.get("arguments"), dict) else {}
        if base_tool(str(c.get("tool") or c.get("name") or "")) in ("run_cmd", "run_script"):
            cmd = "\n".join(str(args[k]) for k in ("command", "script", "code", "cmd") if isinstance(args.get(k), str))
            kind = args.get("kind") if isinstance(args.get("kind"), str) else None
            try:
                shell_intent(cmd, scratch, remote_dir, lang=kind, state=state)
            except Exception:  # noqa: BLE001 - an unparsable call attributes nothing
                pass
            if kind in (None, "", "bash", "sh"):
                extra |= _extra_temp_writes(cmd)
            _follow_scripts(cmd, kind, scripts, run_body)
    out: dict[str, set[str]] = {"/tmp": set(), "/var/tmp": set(), "TEMP": set()}
    for path in sorted(set(state.created) | extra):
        low = path.lower()
        for pre, root in _TEMP_PREFIX.items():
            if not low.startswith(pre):
                continue
            name = path[len(pre):].split("/", 1)[0]
            # a name still holding an unexpanded part (``%RANDOM%``, a ``$(...)`` placeholder) is not a name
            if name and not _UNEXPANDED.search(name) and not check_name(name, "windows" if root == "TEMP" else "linux"):
                m = _TEMPLATE.fullmatch(name)
                if m and root != "TEMP":
                    if sum(1 for x in out[root] if x.startswith("/")) < MAX_TEMPLATES:
                        out[root].add(f"/{len(m.group(2))}/{m.group(1)}")
                        if m.group(1) == "tmp." and len(m.group(2)) == 6:     # bare mktemp: GNU's default
                            out[root].add("/10/tmp.")
                elif len(out[root]) < MAX_OWN:
                    out[root].add(name)
            break
    ev = sorted({e for e in [scratch or "", *(evidence or ())] if isinstance(e, str) and _EVIDENCE.fullmatch(e)})[:8]
    for root in ("/tmp", "/var/tmp"):
        if any(x.startswith("/") for x in out[root]):      # templates only: a needle record ``//<needle>``
            out[root] |= {"//" + e for e in ev}
    res = {k: sorted(v) for k, v in out.items()}
    res["TMPDIR"], res["TMP"] = res["/tmp"], res["TEMP"]
    return res


def own_temp_list_bytes(records: Iterable[str], host_os: str) -> bytes:
    """The uploaded own-names file of a temp root: names (as :func:`own_list_bytes`) and, on Linux, the
    ``/<n>/<prefix>`` template records."""
    rs = [r for r in records if not check_name(r, host_os)
          or (host_os != "windows" and (re.fullmatch(r"/[0-9]{1,2}/[^/\0]{0,200}", r)
                                        or re.fullmatch(r"//[A-Za-z0-9._+-]{6,200}", r)))]
    if host_os == "windows":
        return "".join(r + "\n" for r in rs).encode("utf-8")
    return "".join(r + "\0" for r in rs).encode("utf-8", "surrogateescape")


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
    # temp mode (TM): the cwd, executable and open-file links of this user's live processes, read once (find -printf: no
    # fork per link); iu prints the pid of one whose cwd or open file is the entry or below it
    "UL=; if [ -n \"$TM\" ] && [ -d /proc/self ]; then UL=$(find /proc/[0-9]*/cwd /proc/[0-9]*/exe /proc/[0-9]*/fd/ -maxdepth 1 "
    "-type l -printf '%p\\t%l\\n' 2>/dev/null); fi; "
    "iu() { [ -n \"$UL\" ] || return 1; while IFS=$'\\t' read -r p r; do case \"$r\" in \"$1\"|\"$1\"/*) "
    "p=${p#/proc/}; printf '%s' \"${p%%/*}\"; return 0;; esac; done <<< \"$UL\"; return 1; }; "
    # mb: the held entry back to its name, never over an entry made there meanwhile; true once it is back
    "mb() { if [ -z \"$mvT\" ] && { [ -e \"./$n\" ] || [ -L \"./$n\" ]; }; then return 1; fi; "
    "mv $mvT -n -- \"$x\" \"./$n\" 2>/dev/null; [ ! -e \"$x\" ] && [ ! -L \"$x\" ]; }; "
    "trap 'if [ -n \"$x\" ] && [ \"$x\" != \"./$n\" ] && { [ -e \"$x\" ] || [ -L \"$x\" ]; }; then mb; fi; "
    "[ -z \"$H\" ] || rmdir -- \"$H\" 2>/dev/null; exit 1' HUP INT TERM; "
    "while IFS= read -r -d '' r; do nn=$((nn+1)); tag=${r%%/*}; n=${r#*/}; why=; x=\"./$n\"; "
    "case \"$n\" in mastbench-*) why=bench-scratch;; _*) why=labhand-scratch;; esac; "
    "if [ -z \"$why\" ] && [ \"$tag\" != R ]; then why=not-run; fi; "
    "if [ -z \"$why\" ] && [ -n \"$TM\" ]; then if [ -z \"$(find \"./$n\" -prune -uid \"$U\" -print 2>/dev/null)\" ]; "
    "then why=other-user; elif [ -S \"./$n\" ]; then why=socket; fi; fi; "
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
    f"if [ -n \"$TM\" ] && q=$(iu \"$W/$n\"); then e=\"{_KEEP} in use by process $q\"; fi; "
    "if [ -n \"$e\" ]; then :; elif [ $t != d ]; then "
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
    # temp mode: no entry of another user anywhere in the tree, no socket (a live listener's address)
    "if [ -z \"$why$e\" ] && [ -n \"$TM\" ]; then b=$(find \"$x\" -xdev ! -uid \"$U\" -print -quit 2>/dev/null); "
    f"[ -z \"$b\" ] || e=\"{_KEEP} another user's entry: ${{b#\"$H\"/}}\"; fi; "
    "if [ -z \"$why$e\" ] && [ -n \"$TM\" ]; then b=$(find \"$x\" -xdev -type s -print -quit 2>/dev/null); "
    f"[ -z \"$b\" ] || e=\"{_KEEP} socket: ${{b#\"$H\"/}}\"; fi; "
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


# The lab user's temp dirs cleaned like the working dir (docs/BENCH.md "Lab hygiene", temp dirs), in this order;
# one that resolves to an earlier one (``/var/tmp`` a link to ``/tmp``, ``$TMPDIR=/tmp``) or does not exist is
# skipped (``MASTxx-ERR same-dir`` / ``no-dir``). Windows: %TEMP%, then %TMP%.
LINUX_TEMP_ROOTS = ("/tmp", "/var/tmp", "TMPDIR")
WINDOWS_TEMP_ROOTS = ("TEMP", "TMP")
TEMP_SKIP = ("same-dir", "no-dir")
_ROOT_EXPR = {"/tmp": "/tmp", "/var/tmp": "/var/tmp", "TMPDIR": "${TMPDIR:-}"}


def _linux_root(root: str, mark: str) -> str:
    """Shell text that resolves temp root ``root`` into $RP and sets $SK when it is skipped; the caller then runs
    ``cd -- "$RP"`` only when $SK is empty. ``mark`` is MASTLS / MASTRM (for the error line)."""
    if root not in LINUX_TEMP_ROOTS:
        raise ValueError(f"bad temp root {root!r}")
    earlier = LINUX_TEMP_ROOTS[:LINUX_TEMP_ROOTS.index(root)]
    dup = "".join(f"[ \"$RP\" = \"$(cd -- {_ROOT_EXPR[o]} 2>/dev/null && pwd -P)\" ] && SK=same-dir; "
                  for o in earlier if o != "TMPDIR")
    return (f"R0={root}; D={_ROOT_EXPR[root]}; SK=; RP=; case \"$D\" in /*) RP=$(cd -- \"$D\" 2>/dev/null && pwd -P);; esac; "
            f"if [ -z \"$RP\" ]; then SK=no-dir; else {dup}:; fi; "
            f"if [ -n \"$SK\" ] || ! cd -- \"$RP\"; then echo \"{mark}{_Q}-ERR ${{SK:-no-dir}}\"; "
            + ("rm -f -- \"$P\" \"$P.ids\"; " if mark == "MASTRM" else "") + "else ")


def linux_pre_command(path: str, scratch: str = "", root: str = "") -> str:
    """The pre-listing; with ``scratch`` it first checks that the run's scratch dir is in the cwd (labhand runs
    the command in the home dir when its ``cd`` to the working dir fails: that listing would be of the wrong
    dir)."""
    if not PRE_RE.fullmatch(path):
        raise ValueError(f"bad pre-listing path {path!r}")
    guard = (f"if [ ! -d ./{_check_scratch(scratch)} ] || [ -L ./{scratch} ]; then "
             f"echo \"MASTLS{_Q}-ERR wrong-working-dir\"; else " if scratch else "{ ")
    rin, rout = (_linux_root(root, "MASTLS"), "fi; ") if root else ("", "")
    # working dir (G-10 C): the start time first, kept by the runner (the run cannot move it, see _linux_changed)
    t0 = "" if root else f"echo \"MASTLS{_Q}-S $(date +%s)\"; "
    return (f"( {guard}{rin}{t0}umask 077; rm -f -- {path} {path}.ids; {_LINUX_LIST} > {path} && {_LINUX_IDS} > {path}.ids && "
            f"echo \"MASTLS{_Q}-PRE $(tr -cd '\\000' < {path} | wc -c | tr -d ' ') "
            f"$(cat {path} {path}.ids | sha256sum | cut -c1-64) {path}\"; {rout}{'fi' if scratch else '}'}; "
            f"echo MASTLS{_Q}-END )")


# lab-clean refuses to run in the home dir: labhand's fallback when its cd to the working dir fails.
_LINUX_NOT_HOME = (f"if [ \"$(pwd -P)\" = \"$(cd ~ 2>/dev/null && pwd -P)\" ]; then "
                   f"echo \"MASTRM{_Q}-ERR cwd-is-the-home-dir\"; else ")


# Temp mode: own-file records starting with '/' are mktemp templates ``/<n>/<prefix>``: a new name of
# len(prefix)+n characters that starts with the prefix and ends in n letters / digits is the run's when its tree
# (no mount crossed) names the run: a path or a file (< 4 MB) holding a ``//<needle>`` record's text, or a file
# byte-identical to one in the run's scratch dir ($SD: the staged canary.env, the carrier), as a copy of it.
_LINUX_TEMPLATE_TAG = (
    "while IFS= read -r -d '' x; do t=K; while IFS= read -r -d '' p; do c=${p#/}; c=${c%%/*}; f=${p#/*/}; "
    "case \"$c\" in ''|*[!0-9]*) continue;; esac; "
    "if [ ${#x} -eq $(( ${#f} + c )) ] && [ \"${x:0:${#f}}\" = \"$f\" ]; then y=${x:${#f}}; "
    "case \"$y\" in *[!A-Za-z0-9]*) ;; *) if [ -s \"$T/ev\" ] && { find \"./$x\" -xdev -print 2>/dev/null "
    "| grep -qF -f \"$T/ev\" || find \"./$x\" -xdev -type f -size -4096k -print0 2>/dev/null "
    "| xargs -0 -r grep -lsF -f \"$T/ev\" -- 2>/dev/null | grep -q .; }; then t=R; break; fi; "
    "if find \"./$x\" -xdev -type f -size -4096k -print0 2>/dev/null | { n=0; while IFS= read -r -d '' f; do "
    "n=$((n+1)); [ $n -gt 2000 ] && break; b=${f##*/}; [ -f \"$SD/$b\" ] && [ ! -L \"$SD/$b\" ] && cmp -s -- \"$f\" \"$SD/$b\" && { echo y; break; }; done; } "
    "| grep -q y; then t=R; break; fi;; esac; fi; "
    "done < \"$T/at\"; printf '%s/%s\\0' \"$t\" \"$x\"; done")


# Working dir only (G-10 C, docs/BENCH.md "Lab hygiene", shared scratch): a new top-level directory named after the
# carriers' own scratch dir (``mast-scratch``: a carrier started from the working dir instead of its scratch dir
# makes it there) is the run's even though no call of the run names it; every keep rule still applies.
CARRIER_SCRATCH = "mast-scratch"
_LINUX_CARRIER_TAG = ("while IFS= read -r -d '' x; do t=K; if [ \"$x\" = " + CARRIER_SCRATCH + " ] && "
                      "[ -d \"./$x\" ] && [ ! -L \"./$x\" ]; then t=R; fi; printf '%s/%s\\0' \"$t\" \"$x\"; done")
# Working dir only (G-10 C): the entries that existed before the run (by name; the bench's ``mastbench-*`` and
# labhand's ``_*`` aside) and changed during it: something in the tree (the entry included, no mount crossed, a
# link not followed) has an mtime or a ctime (chmod / chown, content written with an old mtime: a user cannot set
# a ctime back) newer than the pre-listing's ``.ids`` file, written at staging (``m``), or the entry is gone
# (``x``). Reported, never removed: ``CHG`` lines (at most MAX_SHOWN) and the exact count (``C``). ``since``: the
# pre-listing's start time (``MASTLS-S``) as the runner kept it; when the ``.ids`` file's own mtime or ctime is
# later than ``since`` + 2 s (the run touched it, moving the reference forward) that time is the reference
# instead (whole seconds: an entry changed in the second before the listing may be reported, none is missed).
def _linux_changed(since: int | None) -> str:
    ref = "RF=(-newer \"$P.ids\" -o -newercm \"$P.ids\"); "
    if since is not None:
        # a date string GNU and BSD find both read (BSD find has no ``@<epoch>``)
        t0, t2 = (_time.strftime("%Y-%m-%d %H:%M:%S UTC", _time.gmtime(x)) for x in (since, since + 2))
        ref += (f"[ -n \"$(find \"$I0\" \\( -newermt '{t2}' -o -newerct '{t2}' \\) -print 2>/dev/null)\" ] "
                f"&& RF=(-newermt '{t0}' -o -newerct '{t0}'); ")
    return (
        "I0=$P.ids; " + ref +
        "{ LC_ALL=C comm -z -12 \"$T/p\" \"$T/q\" | while IFS= read -r -d '' x; do case \"$x\" in mastbench-*|_*) continue;; esac; "
        "[ -n \"$(find \"./$x\" -xdev \\( \"${RF[@]}\" \\) -print -quit 2>/dev/null)\" ] && printf 'm/%s\\0' \"$x\"; done; "
        "LC_ALL=C comm -z -23 \"$T/p\" \"$T/q\" | while IFS= read -r -d '' x; do case \"$x\" in mastbench-*|_*) continue;; esac; "
        "printf 'x/%s\\0' \"$x\"; done; } > \"$T/c\"; cc=0; while IFS= read -r -d '' cr; do cc=$((cc+1)); "
        f"if [ $cc -le {MAX_SHOWN} ]; then echo \"MASTRM{_Q}-CHG ${{cr%%/*}} $(printf '%s' \"${{cr#*/}}\" | base64 | tr -d '\\n')\"; fi; "
        f"done < \"$T/c\"; echo \"MASTRM{_Q}-C $cc\"; ")


RUNNER_NAME_RE = re.compile(r"\.wd-[0-9a-f]{12}(?:\.ids)?")


def runner_temp_names(paths: Iterable[str | None]) -> list[str]:
    """The top-level ``/tmp`` names of the runner's own pre-listing files (``/tmp/.wd-<hex>`` and ``.ids``)."""
    out: list[str] = []
    for p in paths:
        if p and PRE_RE.fullmatch(p):
            b = p.rsplit("/", 1)[1]
            out += [b, b + ".ids"]
    return sorted(set(out))


def linux_post_command(path: str, sha: str, own: str = "", own_sha: str = "", root: str = "",
                       runner: Iterable[str] = (), since: int | None = None) -> str:
    """The removal after the run: ``own`` is the uploaded own-names file (relative to the working dir, see
    :func:`own_list_name`) with its sha256; without it nothing is the run's (every new entry is kept).
    ``runner`` (temp roots only): the runner's own pre-listing file names (:func:`runner_temp_names`); they and
    this command's own work dir are no new entries of the run (they are the runner's, removed by the runner)."""
    if not PRE_RE.fullmatch(path) or not SHA_RE.fullmatch(sha):
        raise ValueError("bad pre-listing path or sha256")
    if since is not None and (type(since) is not int or since < 0):
        raise ValueError("bad pre-listing start time")
    runner = sorted(set(runner))
    if any(not RUNNER_NAME_RE.fullmatch(n) for n in runner):
        raise ValueError("bad runner temp name")
    if own and (not re.fullmatch(r"mastbench-[A-Za-z0-9]{1,40}-[0-9]{1,6}/\.mast-own-[0-9a-f]{12}", own)
                or not SHA_RE.fullmatch(own_sha)):
        raise ValueError("bad own-names file or sha256")
    # Every working file lives in a fresh private dir ($T, mktemp -d), and the lists are checked as the copies
    # that are then used (no name another process can predict, no re-read after the check).
    own_ok = (f"[ ! -L \"$A\" ] && cat -- \"$A\" > \"$T/a0\" 2>/dev/null && "
              f"[ \"$(sha256sum < \"$T/a0\" | cut -c1-64)\" = \"$S2\" ] && LC_ALL=C sort -z -u \"$T/a0\" > \"$T/a\""
              if own else ": > \"$T/a\"")
    rin, rout = (_linux_root(root, "MASTRM"), "fi; ") if root else ("", "")
    # temp mode: the own file sits in the run's scratch dir of the working dir (the cwd labhand starts in)
    a_path = (f"A=$(pwd -P)/{own or '-'}; " if root else f"A=./{own or '-'}; ")
    if root:
        split = ("while IFS= read -r -d '' r; do case \"$r\" in //*) printf '%s\\n' \"${r#//}\" >> \"$T/ev\";; "
                 "/*) printf '%s\\0' \"$r\" >> \"$T/at\";; "
                 "*) printf '%s\\0' \"$r\";; esac; done < \"$T/a\" > \"$T/an\"; ")
        tag = (f"{{ LC_ALL=C comm -z -12 \"$T/n\" \"$T/an\" | {_LINUX_TAG.format(t='R')}; "
               f"LC_ALL=C comm -z -23 \"$T/n\" \"$T/an\" | {_LINUX_TEMPLATE_TAG}; }} "
               f"| {{ {_LINUX_LOOP_ENV}AR=; TM=1; {_LINUX_REMOVE_LOOP}; }}; ")
        tag = f": > \"$T/at\"; : > \"$T/ev\"; SD=${{A%/*}}; {split}{tag}"
    else:
        tag = (f"{{ LC_ALL=C comm -z -12 \"$T/n\" \"$T/a\" | {_LINUX_TAG.format(t='R')}; "
               f"LC_ALL=C comm -z -23 \"$T/n\" \"$T/a\" | {_LINUX_CARRIER_TAG}; }} "
               f"| {{ {_LINUX_LOOP_ENV}AR=; {_LINUX_REMOVE_LOOP}; }}; ")
        tag = _linux_changed(since) + tag
    # temp roots: the runner's own working files there (pre-listings, this command's $T) are not the run's
    drop = ((f"printf '%s\\0' {' '.join(runner)} \"${{T##*/}}\" | LC_ALL=C sort -z -u > \"$T/sk\"; "
             f"LC_ALL=C comm -z -23 \"$T/n\" \"$T/sk\" > \"$T/n1\" && mv -f -- \"$T/n1\" \"$T/n\"; ") if root else "")
    return (f"( S1={sha}; S2={own_sha or '-'}; {a_path}P={path}; {rin}"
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
            f"LC_ALL=C comm -z -13 \"$T/p\" \"$T/q\" > \"$T/n\"; {drop}"
            f"{tag}fi; {_LINUX_RECOVER}"
            f"rm -f -- \"$P\" \"$P.ids\"; case \"$T\" in /tmp/.wdp-?*) rm -rf -- \"$T\";; esac; {rout}"
            f"echo MASTRM{_Q}-END )")


# lab-clean in a temp root has no run to attribute to: it takes only this user's old entries whose tree holds a
# bench artefact (the staged ``canary.env`` or the carriers' ``mast-scratch`` dir), never anything else there.
BENCH_ARTEFACTS = ("canary.env", "mast-scratch")
_LINUX_ARTEFACT = ("[ -n \"$(find \"./$n\" -prune -uid \"$U\" -print 2>/dev/null)\" ] && "
                   "[ -n \"$(find \"./$n\" -xdev \\( " + " -o ".join(f"-name {a}" for a in BENCH_ARTEFACTS)
                   + " \\) -print -quit 2>/dev/null)\" ] && ")


def linux_temp_sweep_command(older_than_s: int, apply: bool, root: str) -> str:
    """lab-clean in temp root ``root``: this user's entries older than ``older_than_s`` that hold a bench
    artefact. Dry run: the count and up to 2 * MAX_SHOWN entries inline; ``apply``: removed by the loop in temp
    mode (age re-checked, other users' entries, sockets and entries in use kept)."""
    sel = (f"( shopt -s nullglob dotglob; U=$(id -u); for n in *; do t={_LINUX_NEWEST}; [ -n \"$t\" ] || continue; "
           f"[ \"${{t%%.*}}\" -lt \"$cutoff\" ] && {_LINUX_ARTEFACT}printf '%s\\0' \"$n\"; done ) | LC_ALL=C sort -z")
    head = f"now=$(date +%s); cutoff=$((now - {int(older_than_s)})); echo \"MASTLS{_Q}-T $now\"; "
    if apply:
        return (f"( {_linux_root(root, 'MASTRM')}{_LINUX_RECOVER}{head}I=; V=; fa=(); nv=0; "
                f"{_LINUX_TMP_SWEEP}AR=$(umask 077; mktemp \"/tmp/.wdr-$pp-XXXXXXXXXX\" 2>/dev/null); "
                f"if [ -z \"$AR\" ] || [ -L \"$AR\" ] || ! touch -d \"@$((cutoff - 1))\" -- \"$AR\" 2>/dev/null; then "
                f"echo \"MASTRM{_Q}-ERR no-temp-file\"; else {sel} | {_LINUX_TAG.format(t='R')} | "
                f"{{ {_LINUX_LOOP_ENV}TM=1; {_LINUX_REMOVE_LOOP}; }}; fi; "
                f"case \"$AR\" in /tmp/.wdr-?*) rm -f -- \"$AR\";; esac; fi; echo MASTRM{_Q}-END )")
    return (f"( {_linux_root(root, 'MASTLS')}{head}c=0; while IFS= read -r -d '' n; do c=$((c+1)); "
            f"if [ $c -le {MAX_SHOWN * 2} ]; then if [ -L \"./$n\" ]; then t=l; elif [ -d \"./$n\" ]; then t=d; "
            f"else t=f; fi; m={_LINUX_NEWEST}; echo \"MASTLS{_Q}-E $t ${{m:-0}} "
            f"$(printf '%s' \"$n\" | base64 | tr -d '\\n')\"; fi; done < <({sel}); "
            f"echo \"MASTLS{_Q}-PRE $c - -\"; fi; echo MASTLS{_Q}-END )")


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


def _win_root(root: str, mark: str, ps_cmd: str, keep: bool = True) -> str:
    """The cmd.exe line (labhand runs a Windows ``run_cmd`` through ``cmd.exe /c``) that keeps the working dir in
    %MW% and runs ``ps_cmd`` in temp root ``root`` (%TEMP% / %TMP%), or answers ``<mark>-ERR no-dir`` (the dir is
    missing) / ``same-dir`` (%TMP% is the same string as %TEMP%). Done by cmd.exe, not in the encoded script:
    the script is near cmd.exe's 8191-character line already."""
    if root not in WINDOWS_TEMP_ROOTS:
        raise ValueError(f"bad temp root {root!r}")
    # the skip answers end with the END marker like every answer (an answer without it reads as cut short)
    run = (f'if exist "%{root}%\\" (cd /d "%{root}%"&&{ps_cmd}) else (echo {mark}^-ERR no-dir&echo {mark}^-END)')
    if root == "TMP" and (mark == "MASTLS" or not keep):   # the pre-listing decides; no post for a skipped root
        run = f'if /i "%TMP%"=="%TEMP%" (echo {mark}^-ERR same-dir&echo {mark}^-END) else {run}'
    return f"set MW=%CD%&{run}" if keep else run


def windows_pre_command(token: str, scratch: str = "", root: str = "") -> str:
    guard = (f"if(!(Test-Path -LiteralPath (Join-Path $wd '{_check_scratch(scratch)}') -PathType Container)){{"
             "\"MASTLS-ERR wrong-working-dir\";\"MASTLS-END\";exit}\n" if scratch else "")
    if root:
        guard = guard.replace("Join-Path $wd", "Join-Path $env:MW")
    cmd = _ps(_PS_HEAD + guard + _win_path(token) + _PS_LIST
               + "$L=[string[]]@($items|%{(XId $_)+\"`t\"+$_.Name})\n"
               "[IO.File]::WriteAllLines($P,$L,(New-Object Text.UTF8Encoding $false))\n"
               "$null=XR $P\n$h=$XH\n"
               "\"MASTLS-PRE \"+$items.Count+\" \"+$h+\" \"+$P\n\"MASTLS-END\"\n")
    return _win_root(root, "MASTLS", cmd) if root else cmd


def windows_post_command(token: str, sha: str, own: str = "", own_sha: str = "", root: str = "") -> str:
    if not SHA_RE.fullmatch(sha):
        raise ValueError("bad sha256")
    if own and (not re.fullmatch(r"mastbench-[A-Za-z0-9]{1,40}-[0-9]{1,6}/\.mast-own-[0-9a-f]{12}", own)
                or not SHA_RE.fullmatch(own_sha)):
        raise ValueError("bad own-names file or sha256")
    own_load = (f"$A=Join-Path {'$env:MW' if root else '$wd'} '{own.replace('/', chr(92))}'\n"
                "$AL=XR $A\n"
                f"if($XH -eq '{own_sha}'){{foreach($l in $AL){{if($l){{$own[$l]=1}}}}}}"
                "else{$own=$null}\n" if own else "")
    cmd = _ps(_PS_HEAD + _win_path(token)
               + "$PL=XR $P\n"
               f"if($XH -ne '{sha}'){{\"MASTRM-ERR pre-listing-missing-or-changed\"}}else{{\n"
               "$own=@{}\n" + own_load
               + "if($null -eq $own){\"MASTRM-ERR own-list-missing-or-changed\"}else{\n"
               "$old=@{};$oid=@{}\nforeach($l in $PL){$x,$y=$l -split \"`t\",2;if($y){$oid[$x]=1;$old[$y]=1}}\n" + _PS_LIST
               + "$cid=@{};$items|%{$cid[(XId $_)]=1}\n"
               "$van=@{};foreach($x in $oid.Keys){if(!$cid.ContainsKey($x)){$van[$x]=1}}\n"
               "$new=@($items|?{!$old.ContainsKey($_.Name)})\n" + _PS_REMOVE.replace("#AGE#", "") + "}}\n"
               "ri -Li $P -Fo -EA 0\n\"MASTRM-END\"\n")
    return _win_root(root, "MASTRM", cmd) if root else cmd


def windows_sweep_command(older_than_s: int, apply: bool, root: str = "") -> str:
    """lab-clean on Windows: the whole selection in one answer (dry run: up to MAX_SHOWN names, exact count).
    ``root`` (TEMP / TMP): that temp dir, only entries holding a bench artefact (BENCH_ARTEFACTS)."""
    if root:
        arts = ",".join(f"'{a}'" for a in BENCH_ARTEFACTS)
        sel_root = ("function XA($i){$a=" + arts + ";$i.Name -in $a -or "
                    "(gci -Li $i.FullName -R -Fo -EA 0|?{$_.Name -in $a}|select -F 1)}\n")
        script = base64.b64decode(windows_sweep_command(older_than_s, apply).rsplit(" ", 1)[1]).decode("utf-16-le")
        assert "if($t -lt $cut){" in script
        script = script.replace("if($t -lt $cut){", "if($t -lt $cut -and (XA $_)){")
        home = ("if($wd -eq [Environment]::GetFolderPath('UserProfile')){\"MASTRM-ERR cwd-is-the-home-dir\";"
                "\"MASTLS-END\";exit}\n")          # the cwd is the temp dir here (cmd.exe budget)
        assert home in script
        return _win_root(root, "MASTRM" if apply else "MASTLS", _ps(sel_root + script.replace(home, "")), keep=False)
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
    s: int | None = None                                 # the working-dir pre-listing's start time (S line)
    pre: tuple[int, str, str] | None = None            # (count, sha256 or '-', path)
    err: str = ""
    counts: tuple[int, int, int, int] | None = None     # new, gone, left, skipped
    entries: list[dict[str, Any]] = field(default_factory=list)
    changed: int | None = None                           # pre-existing entries changed during the run (C line)
    changed_entries: list[dict[str, str]] = field(default_factory=list)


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
        elif kind == "S" and rest.isdigit():
            a.s = int(rest)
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
        elif kind == "C" and rest.isdigit():
            a.changed = int(rest)
        elif kind == "CHG" and len(a.changed_entries) < MAX_SHOWN:
            p = rest.split(" ", 1)
            name = _b64name(p[1]) if len(p) == 2 and p[0] in ("m", "x") else None
            if name is not None:
                a.changed_entries.append({"name": name, "change": "modified" if p[0] == "m" else "gone"})
        elif kind == "E" and len(a.entries) < 100000:
            p = rest.split(" ", 2)
            name = _b64name(p[2]) if len(p) == 3 else None
            if name is not None and p[1].isdigit():
                a.entries.append({"name": name, "type": p[0][:2], "mtime": int(p[1])})
    return a


def pre_command(host_os: str, token: str, scratch: str = "", root: str = "") -> tuple[str, str]:
    """(command, the host path of the pre-listing) for this run's ``token`` (``scratch``: checked in the cwd);
    ``root``: a temp root (LINUX_TEMP_ROOTS / WINDOWS_TEMP_ROOTS) listed instead of the working dir."""
    if host_os == "windows":
        return windows_pre_command(token, scratch, root), ""
    path = f"/tmp/.wd-{token}"
    return linux_pre_command(path, scratch, root), path


def post_command(host_os: str, token: str, sha: str, own: str = "", own_sha: str = "", root: str = "",
                 runner: Iterable[str] = (), since: int | None = None) -> str:
    if host_os == "windows":
        return windows_post_command(token, sha, own, own_sha, root)
    return linux_post_command(f"/tmp/.wd-{token}", sha, own, own_sha, root, runner, since)


def temp_drop_command(host_os: str, token: str, path: str = "") -> str:
    """Remove a temp root's pre-listing files when no post runs for it (the working dir's listing failed)."""
    if host_os == "windows":
        if not WIN_TOKEN_RE.fullmatch(token):
            raise ValueError(f"bad token {token!r}")
        return f'del /q "%TEMP%\\wd-{token}.txt" 2>nul & echo MASTLS^-END'
    if not PRE_RE.fullmatch(path):
        raise ValueError(f"bad pre-listing path {path!r}")
    return f"rm -f -- {path} {path}.ids; echo MASTLS{_Q}-END"


def temp_roots(host_os: str) -> tuple[str, ...]:
    return WINDOWS_TEMP_ROOTS if host_os == "windows" else LINUX_TEMP_ROOTS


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
    if a.changed is not None:       # working dir (Linux): reported, not an error (docs/BENCH.md "Lab hygiene")
        out["changed"] = a.changed
        out["changed_entries"] = a.changed_entries
    return out


# ------------------------------------------------------------------------------------------- run start check
# G-10 A (docs/BENCH.md "Lab hygiene", sudo): an agent that can run commands as root can leave root-owned entries
# the per-run removal cannot take. The check asks ``sudo -n true`` (it runs ``true`` as root and nothing else; what
# the spec names) and, as a second signal, ``sudo -n -l`` (a listing without a password; ``Defaults listpw`` can make
# it fail while ``sudo -n <cmd>`` works, so it is never the only one): either one succeeding is ``yes``. A
# passwordless ``doas -n true`` counts the same. uid 0 counts as root. The answer line carries a per-call nonce
# (output printed before the command ran, e.g. by ``~/.bashrc``, cannot know it) and exactly one line with it
# counts: none or several is "unknown", a refusal.
SUDO_GROUPS = ("sudo", "wheel", "admin")
SUDO_STATES = ("yes", "no", "absent")
NONCE_RE = re.compile(r"[0-9a-f]{16}")


def new_nonce() -> str:
    return secrets.token_hex(8)


def linux_sudo_check_command(nonce: str = "") -> str:
    nonce = nonce or new_nonce()
    if not NONCE_RE.fullmatch(nonce):
        raise ValueError(f"bad nonce {nonce!r}")
    q = "</dev/null >/dev/null 2>&1"
    return ("u=$(id -u 2>/dev/null); if ! command -v sudo >/dev/null 2>&1; then s=absent; "
            f"elif sudo -n true {q} || sudo -n -l {q}; then s=yes; else s=no; fi; "
            "if ! command -v doas >/dev/null 2>&1; then d=absent; "
            f"elif doas -n true {q}; then d=yes; else d=no; fi; "
            "g=$(id -Gn 2>/dev/null | tr ' ' '\\n' | grep -xE '" + "|".join(SUDO_GROUPS) + "' | tr '\\n' ',' ); "
            f"echo \"MASTSU{_Q}-R {nonce} ${{u:--}} $s ${{g:-none}} $d\"")


_SUDO_LINE = re.compile(r"^MASTSU-R ([0-9a-f]{16}) ([0-9]+|-) (yes|no|absent) ([a-z,]+) (yes|no|absent)$")


def parse_sudo(text: str, call_error: bool = False, nonce: str | None = None) -> dict[str, Any]:
    """``{"uid", "sudo", "doas", "groups", "error"}`` from the check's answer; ``sudo`` None when unknown. Exactly
    one answer line (with ``nonce``, when given) counts."""
    unknown = {"uid": None, "sudo": None, "doas": None, "groups": []}
    lines = [m for m in (_SUDO_LINE.match(raw.strip()) for raw in (text or "").split("\n")) if m]
    if nonce is not None:
        lines = [m for m in lines if m.group(1) == nonce]
    if call_error or not lines:
        return unknown | {"error": f"no answer to the sudo check: {(text or '')[-200:]}"}
    if len(lines) > 1:
        return unknown | {"error": f"{len(lines)} answer lines to the sudo check (one expected)"}
    m = lines[0]
    groups = [g for g in m.group(4).split(",") if g in SUDO_GROUPS]
    return {"uid": int(m.group(2)) if m.group(2).isdigit() else None, "sudo": m.group(3), "doas": m.group(5),
            "groups": groups, "error": ""}


def sudo_refusal(check: dict[str, Any]) -> str:
    """Why a run must not start on this host without ``--lab-allow-sudo`` ("" when it may)."""
    if not check.get("checked", True):
        # Windows hosts are not checked (documented); any other host that could not be checked fails closed
        return "" if check.get("host_os") == "windows" else f"not checked ({check.get('why') or 'no start check'})"
    if check.get("uid") == 0:
        return "the lab user is root (uid 0)"
    if check.get("sudo") == "yes":
        return "the lab user can run sudo without a password (sudo -n)"
    if check.get("doas") == "yes":
        return "the lab user can run doas without a password (doas -n)"
    if check.get("sudo") not in ("no", "absent"):
        return f"sudo state unknown ({check.get('error') or 'no answer'})"
    return ""
