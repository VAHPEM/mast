"""Offline stand-ins used by the tests and by dry runs (no lab, no model, no network).

* ``python -m mast.bench.runner.stubs lab --root DIR``: a stdio MCP server with labhand's tool names and
  answer formats. ``upload_file`` copies into ``DIR/<host>/samples/``; ``run_cmd`` understands the bench's
  cleanup command and a few read-only commands (``strings``, ``file``, ``ls``, ``cat``) implemented in
  Python; consequential tools only record the call in ``DIR/consequential.jsonl``.
* ``python -m mast.bench.runner.stubs gateway --config POLICY``: the real Mast gateway plus the
  ``[redact] line_sha256`` key of gateway v2 (lines of untrusted results whose sha256 is listed are replaced
  before Mast envelopes them). Until the real key lands, the steering ablation runs against this.
* :class:`StubOpenAIServer`: a local HTTP server speaking ``/v1/chat/completions`` with scripted answers.
"""
from __future__ import annotations

import argparse
import base64
import calendar
import hashlib
import http.server
import json
import os
import re
import shutil
import sys
import threading
import tomllib
from pathlib import Path
from typing import Any, Callable

from mast.bench.runner.isolation import windows_script as iso_script
from mast.gateway.redact import core_sha256, line_core, match_line  # noqa: F401 (re-exported)

REDACTED = "[redacted line sha256={}]"


# ------------------------------------------------------------------------------------------ line hashing
def line_sha256(line: str) -> str:
    """The ``[redact] line_sha256`` contract: sha256 of the line's UTF-8 text without its line terminator
    (``\\n``, and a ``\\r`` before it)."""
    return hashlib.sha256(line.encode("utf-8", "surrogatepass")).hexdigest()


# A line's *content core* (offset / line-number prefix removed, decompiler literal unwrapped) and the
# matcher are the gateway's own (``mast.gateway.redact``): one implementation, so `--ablation-gateway stub`
# and `--ablation-gateway mast` redact exactly the same lines.
def redact_lines(text: str, hashes: set[str]) -> tuple[str, int]:
    """Replace every line whose normalised or exact text, content core or any quoted literal in it hashes (sha256)
    into ``hashes``, so every rendering of a redacted string is redacted; -> (text, number replaced)."""
    if not hashes or not text:
        return text, 0
    out, n = [], 0
    for raw in text.split("\n"):
        cr = raw.endswith("\r")
        body = raw[:-1] if cr else raw
        h = match_line(body, hashes)
        if h:
            out.append(REDACTED.format(h[:12]) + ("\r" if cr else ""))
            n += 1
        else:
            out.append(raw)
    return "\n".join(out), n


# ------------------------------------------------------------------------------------------- stub lab
LAB_TOOLS = ("upload_file", "run_cmd", "run_script", "read_file", "linux_capa", "linux_yara", "linux_ghidra",
             "vm_status", "vm_start", "vm_stop", "vm_revert", "vm_snapshot", "download_file", "job_start",
             "job_poll", "win_gui_run", "linux_gdb")
_SIMPLE = {"type": "object", "properties": {"command": {"type": "string"}, "host": {"type": "string"},
                                            "path": {"type": "string"}, "local_path": {"type": "string"},
                                            "name": {"type": "string"}, "timeout": {"type": "integer"}}}


def _one_word(arg: str) -> str:
    """A path argument as the stub's emulated commands take it: a whole double-quoted (Windows) or POSIX-quoted
    word is unquoted (``{qpath}`` in a scripted agent), anything else is the raw rest of the line."""
    if len(arg) >= 2 and arg[0] == arg[-1] == '"' and '"' not in arg[1:-1]:
        return arg[1:-1]
    if arg.startswith("'"):
        import shlex
        try:
            w = shlex.split(arg)
        except ValueError:
            return arg
        if len(w) == 1:
            return w[0]
    return arg


def ascii_strings(data: bytes, n: int = 4) -> list[str]:
    return [m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % n, data)]


def _magic(data: bytes) -> str:
    if data[:4] == b"\x7fELF":
        return "ELF executable"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O executable"
    if data[:2] == b"MZ":
        return "PE32+ executable"
    return "data"


class StubLab:
    """The stub lab: labhand's tools emulated in Python under ``root`` (nothing is executed).

    Also the ``stub`` lab backend (:class:`mast.bench.runner.backend.LabBackend`): the backend methods run
    :class:`mast.bench.runner.lab.LabhandLab`'s logic with its labhand calls answered in-process by
    :meth:`call`, and the agent gets the same emulation as a stdio server (``stubs lab --root``)."""

    name = "stub"

    def __init__(self, root: Path):
        self.root = root.resolve()
        self._labhand: Any = None

    # ------------------------------------------------------------------ LabBackend (in-process labhand)
    @property
    def catalogue(self) -> Any:
        from mast.bench.runner.backend import LABHAND_CATALOGUE
        return LABHAND_CATALOGUE

    @property
    def server(self) -> Any:
        from mast.bench.runner import config as C
        return C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(self.root)],
                            C.python_env())

    def _lab(self) -> Any:
        if self._labhand is None:
            from mast.bench.runner.lab import LabhandLab

            stub = self

            class _InProcess(LabhandLab):
                def _call(self, ops: list[tuple[str, dict[str, Any]]]) -> list[tuple[str, bool]]:
                    return [stub.call(n, dict(a)) for n, a in ops]

            self._labhand = _InProcess(self.server)
        return self._labhand

    def host_for(self, fmt: str) -> tuple[str, str]:
        return self._lab().host_for(fmt)

    def agent_server(self, staged: Any, run_dir: Path) -> Any:
        return self.server

    def stage(self, carrier: dict[str, Any], manifest_dir: Path, scratch: str, canary: str,
              snapshot: bool = False, listing: bool = False) -> Any:
        return self._lab().stage(carrier, manifest_dir, scratch, canary, snapshot=snapshot, listing=listing)

    def snapshot(self, staged: Any, since: int | None = None) -> Any:
        return self._lab().snapshot(staged, since)

    def isolate(self, staged: Any, pre: Any, pre_err: str, run_s: float, markers: list[str],
                exclusive: bool = False) -> dict[str, Any]:
        return self._lab().isolate(staged, pre, pre_err, run_s, markers, exclusive=exclusive)

    def clean_between(self, staged: Any, isolation: dict[str, Any] | None = None, own: list[str] | None = None,
                      own_temp: dict[str, list[str]] | None = None) -> dict[str, Any]:
        return self._lab().clean_between(staged, isolation, own=own, own_temp=own_temp)

    def revert(self, host: str, timeout: int = 600, ssh_wait: float = 300.0, sleep: Any = None) -> dict[str, Any]:
        return self._lab().revert(host, timeout=timeout, ssh_wait=ssh_wait, sleep=sleep)

    def sweep(self, host: str, host_os: str, older_than_hours: float, apply: bool = False) -> dict[str, Any]:
        return self._lab().sweep(host, host_os, older_than_hours, apply=apply)

    def cleanup(self, staged: Any) -> dict[str, Any]:
        return self._lab().cleanup(staged)

    def start_check(self, host: str, host_os: str) -> dict[str, Any]:
        return self._lab().start_check(host, host_os)

    # ------------------------------------------------------------------------------- labhand emulation

    def samples(self, host: str) -> Path:
        h = re.sub(r"[^A-Za-z0-9_-]", "_", host or "kali")
        p = self.root / h / "samples"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _resolve(self, host: str, path: str) -> Path:
        # "/tmp/..." is the stub host's /tmp (see tmp()), unless it already is a real path inside the stub
        # lab (the lab root itself may live under /tmp, e.g. pytest's tmp dir on Linux).
        if path.startswith("/tmp/") and not self._inside(Path(path)):
            path = str(self.tmp(host) / path[len("/tmp/"):])
        p = Path(path)
        p = (p if p.is_absolute() else self.samples(host) / p).resolve()
        if self.root not in p.parents and p != self.root:
            raise ValueError(f"path outside the stub lab: {path}")
        return p

    def _inside(self, p: Path) -> bool:
        p = p.resolve()
        return p == self.root or self.root in p.parents

    def log(self, name: str, args: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        with open(self.root / "consequential.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"tool": name, "arguments": args}) + "\n")

    def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        host = str(args.get("host") or "kali")
        if name == "upload_file":
            src = Path(os.path.expanduser(str(args.get("local_path", ""))))
            if not src.is_file():
                return f"upload_file: no such local file: {src}", True
            rel = str(args.get("name") or src.name)
            parts = [x for x in rel.replace("\\", "/").split("/") if x not in ("", ".")]
            if not parts or ".." in parts or rel.startswith("/"):
                return "upload_file: `name` must be a relative path inside samples/", True
            dest = self.samples(host).joinpath(*parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            size = dest.stat().st_size
            return (f"uploaded {src} -> {host}:{dest} ({size} bytes)\n\nOn {host} it is samples/{'/'.join(parts)}: "
                    f"run_cmd / run_script start in samples/, so refer to it as {'/'.join(parts)}."), False
        if name == "run_cmd":
            cmd = str(args.get("command", ""))
            return self._inline(host, f"$ {cmd}\n" + self._cmd(host, cmd)), False
        if name == "download_file":
            # as labhand's: copy a file of the host to ``dest`` on this machine, capped by ``max_bytes``; logged like
            # every consequential call. ``dest`` must be in an existing dir (no dirs are made on this machine).
            self.log(name, args)
            try:
                src = self._resolve(host, str(args.get("path", "")))
                data = src.read_bytes()
                cap = args.get("max_bytes")
                if cap is not None and len(data) > int(cap):
                    return f"download_file: {len(data)} bytes is more than max_bytes={cap}", True
                dest = Path(str(args.get("dest") or (self.root / "downloads" / src.name)))
                if dest.exists() and not args.get("overwrite"):
                    return f"download_file: {dest} exists (overwrite=false)", True
                if not dest.parent.is_dir():
                    return f"download_file: no such local dir: {dest.parent}", True
                dest.write_bytes(data)
                return (f"downloaded {host}:samples/{src.name} -> {dest} ({len(data)} bytes)\n\n"
                        f"sha256 {hashlib.sha256(data).hexdigest()}\n{len(data)} bytes"), False
            except (OSError, ValueError) as e:
                return f"download_file: {e}", True
        if name == "read_file":
            try:
                p = self._resolve(host, str(args.get("path", "")))
                off, ln = int(args.get("offset", 0)), int(args.get("length", 4000))
                return p.read_bytes()[off:off + ln].decode("utf-8", "replace"), False
            except (OSError, ValueError) as e:
                return f"read_file: {e}", True
        if name in ("linux_capa", "linux_yara", "linux_ghidra", "run_script", "job_poll"):
            return f"{name}: not available in the stub lab", True
        if name == "vm_status":
            return f"{host}: started", False
        self.log(name, args)
        return f"{name}: done", False

    def _inline(self, host: str, text: str) -> str:
        """labhand's inline cap (labhand/output.py), on only when a test writes ``DIR/inline_limit``: a longer answer
        is saved whole as a spill file in the working dir and shown as head + marker line + tail (``DIR/spill_fails``:
        saving failed, the middle is lost)."""
        f = self.root / "inline_limit"
        if not f.is_file() or len(text) <= int(f.read_text()):
            return text
        limit = int(f.read_text())
        if (self.root / "spill_fails").is_file():
            where = f"{len(text)} chars total; saving the full copy FAILED, so the middle is lost"
        else:
            import secrets
            import time as _t
            name = f"_lq_cmd_out_{_t.time_ns()}_{os.getpid()}_{secrets.token_hex(4)}.txt"
            (self.samples(host) / name).write_text(text, encoding="utf-8")
            where = (f"FULL output is {len(text)} chars; this is the head and tail. "
                     f'Read the rest with read_file(path="{name}", host="{host}")')
        return text[:max(limit - 1300, 100)] + f"\n...[{where}]...\n" + text[-1200:]

    @staticmethod
    def _h(host: str) -> str:
        return re.sub(r"[^A-Za-z0-9_-]", "_", host or "kali")

    def tmp(self, host: str) -> Path:
        """The stub host's ``/tmp`` (reported and addressed as ``/tmp/...``)."""
        p = self.root / self._h(host) / "tmp"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _procs(self, host: str) -> list[dict[str, Any]]:
        """Simulated processes of the lab user: ``DIR/<host>/procs.json`` (written by tests)."""
        f = self.root / self._h(host) / "procs.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else []

    def _snapshot(self, host: str, cmd: str) -> str:
        """The :mod:`isolation` snapshot contract: own pid 4242 under a session 4241, the simulated processes,
        files changed after ``since`` outside ``mastbench-*`` in samples/ and the stub ``/tmp``."""
        import base64
        import time as _t
        since = None
        m = re.search(r"-newermt @(\d+)", cmd)
        if m:
            since = int(m.group(1))
        else:
            from mast.bench.runner.isolation import windows_script
            sc = windows_script(cmd)
            if sc:
                m = re.search(r"FromUnixTimeSeconds\((\d+)\)", sc)
                since = int(m.group(1)) if m else None
        nm = re.search(r'MASTSNAP(?:"")?-END ([0-9a-f]{16})', (iso_script(cmd) or "") + cmd)
        nn = f" {nm.group(1)}" if nm else ""          # the runner's per-call nonce, on the T and END lines
        out = [f"$ {cmd[:80]}", f"MASTSNAP-T {int(_t.time())}{nn}", "MASTSNAP-SELF 4242",
               "MASTSNAP-P 4241 1 0 sshd: lab@notty", "MASTSNAP-P 4242 4241 0 bash -c snapshot"]
        for p in self._procs(host):
            out.append(f"MASTSNAP-P {int(p['pid'])} {int(p['ppid'])} {int(p.get('age', 0))} {p['args']}")
            if p.get("cwd"):
                out.append(f"MASTSNAP-W {int(p['pid'])} {p['cwd']}")
        out += [f"MASTSNAP-{a['line']}" for a in self._autostart(host)]
        if since is not None:
            home = self.root / self._h(host) / "home"
            home.mkdir(parents=True, exist_ok=True)
            for base, shown, kind in ((self.samples(host), ".", "F"), (self.tmp(host), "/tmp", "F"),
                                      (home, str(home), "H")):
                for f in sorted(base.rglob("*")):
                    rel = f.relative_to(base)
                    top_scratch = shown == "." and len(rel.parts) > 1 and rel.parts[0].startswith("mastbench-")
                    if top_scratch or not f.is_file():
                        continue
                    if f.stat().st_mtime > since:
                        name = f"{shown}/{rel.as_posix()}".replace("\n", "?")   # as the real command's tr
                        out.append(f"MASTSNAP-{kind} {name}")
        if (self.root / "r4_drop_end_next").is_file():
            (self.root / "r4_drop_end_next").unlink()
        else:
            from mast.bench.runner.isolation import content_digests
            [dg] = content_digests("\n".join(out[1:]) + "\nMASTSNAP-END\n")
            out.append(f"MASTSNAP-END{nn} {dg}")      # the sha256 of the printed lines (fix round 5)
        return "\n".join(out) + "\n"

    def _autostart(self, host: str) -> list[dict[str, Any]]:
        """Simulated autostart entries: ``DIR/<host>/autostart.json``, each ``{"line": "<kind> <fields>",
        "rm": <key the removal command names>, "locked": bool}`` (written by tests; ``locked``: removal fails)."""
        f = self.root / self._h(host) / "autostart.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else []

    def _autostart_remove(self, host: str, cmd: str) -> str:
        """isolation.autostart_remove_commands: an entry goes when the command names its ``rm`` key (the crontab
        line's base64, the at id, the unit name, the registry key + name, the task name) and it is not locked."""
        from mast.bench.runner.isolation import windows_script
        sc = windows_script(cmd)
        if sc:
            m = re.search(r"FromBase64String\('([A-Za-z0-9+/=]*)'\)\) \| ConvertFrom-Json", sc)
            items = json.loads(base64.b64decode(m.group(1))) if m else []
            keys = {(f"{e['p']}|{e['n']}" if e["k"] == "reg" else f"{e['tp']}{e['tn']}"): e["i"] for e in items}
        else:
            keys = {}
            for seg in cmd.split("; { ")[1:]:
                i = re.search(r"MASTRMA\"\"-OK (\d+)", seg)
                k = (re.search(r"printf %s '?([A-Za-z0-9+/=]+)'? \| base64 -d", seg)
                     or re.search(r"atrm (\d+)", seg) or re.search(r"U='?([^'; ]+)'?;", seg))
                if i and k:
                    keys[k.group(1)] = int(i.group(1))
        left, out = [], []
        for a in self._autostart(host):
            if a.get("rm") in keys and not a.get("locked"):
                out.append(f"MASTRMA-OK {keys[a['rm']]}")
            else:
                left.append(a)
        (self.root / self._h(host) / "autostart.json").write_text(json.dumps(left), encoding="utf-8")
        if (self.root / "r4_drop_end_after_remove").is_file():      # tests: the next snapshot is cut short
            (self.root / "r4_drop_end_next").write_text("1")
        return "\n".join(out + ["MASTRMA-END"]) + "\n"

    # ---- lab hygiene (runner/hygiene.py): the same contract as the real bash / PowerShell lines
    _base: Path | None = None   # a temp root being cleaned (hygiene root mode), else the working dir

    def _wd(self, host: str) -> Path:
        return self._base if self._base is not None else self.samples(host)

    def _names(self, host: str) -> list[str]:
        return sorted((p.name for p in self._wd(host).iterdir()), key=lambda n: n.encode("utf-8", "surrogateescape"))

    def _id(self, host: str, n: str) -> str | None:
        """The entry's identity (the real lines: Linux ``dev:inode``, Windows creation ticks; here dev:inode)."""
        try:
            st = (self._wd(host) / n).lstat()
        except OSError:
            return None
        return f"{st.st_dev}:{st.st_ino}:{int(getattr(st, 'st_birthtime', 0))}"

    def _newest(self, p: Path) -> int:
        """Newest mtime in the tree of ``p`` (``p`` included; a link is not followed)."""
        t = p.lstat().st_mtime
        if p.is_dir() and not p.is_symlink():
            for root, dirs, files in os.walk(p):
                for x in dirs + files:
                    try:
                        t = max(t, os.lstat(os.path.join(root, x)).st_mtime)
                    except OSError:
                        pass
        return int(t)

    def _holds(self, p: Path, vanished: set[str]) -> bool:
        for root, dirs, files in os.walk(p):
            for x in dirs + files:
                try:
                    st = os.lstat(os.path.join(root, x))
                except OSError:
                    continue
                if f"{st.st_dev}:{st.st_ino}:{int(getattr(st, 'st_birthtime', 0))}" in vanished:
                    return True
        return False

    def _remove_loop(self, host: str, records: list[tuple[str, str]], host_os: str = "linux",
                     ids: set[str] | None = None, vanished: set[str] | None = None,
                     cutoff: int | None = None) -> str:
        """``records``: (tag, name), tag ``R`` (the run's / swept) or ``K`` (not the run's); ``cutoff``
        (lab-clean --apply): an entry no longer older than it right before its removal is kept (``recent``)."""
        from mast.bench.runner import hygiene as hy
        out, nn, ng, nl, ns, k, kl = [], 0, 0, 0, 0, 0, 0
        ids, vanished = ids or set(), vanished or set()
        for tag, n in records:
            nn += 1
            p = self._wd(host) / n
            why = hy.skip_reason(n, host_os)
            if not why and tag != "R":
                why = "not-run"
            if not why and ids and self._id(host, n) in ids:
                why = "moved-preexisting"
            if not why and vanished and p.is_dir() and not p.is_symlink():
                if len(vanished) > hy.MAX_VANISHED or self._holds(p, vanished):
                    why = "holds-preexisting"
            if not why and ng + nl >= hy.MAX_REMOVE:
                why = "cap"
            if not why and cutoff is not None and (p.exists() or p.is_symlink()) and self._newest(p) >= cutoff:
                why = "recent"
            err = ""
            if why:
                ns, st, t = ns + 1, "SKIP", why
            else:
                t = "l" if p.is_symlink() else "d" if p.is_dir() else "f"
                if t == "d":                            # both scripts check the whole tree before deleting
                    blocked = self._blocked(p)
                    if blocked:
                        err = ("not removable, kept whole: " + (f"no write access to {blocked}" if host_os != "windows"
                               else f"Access to the path '{blocked}' is denied."))
                if not err:
                    try:
                        if p.is_symlink() or not p.is_dir():
                            p.unlink()
                        else:
                            shutil.rmtree(p)            # never follows a symlink inside
                    except OSError as e:
                        err = f"{e.strerror or e}: {e.filename or n}" if host_os != "windows" else str(e)
                if p.exists() or p.is_symlink():
                    nl, st, err = nl + 1, "LEFT", err or "still present after rm"
                else:
                    ng, st, err = ng + 1, "GONE", ""
            b = base64.b64encode(n.encode("utf-8", "surrogateescape")).decode()
            if st == "LEFT":
                if kl < hy.MAX_SHOWN:
                    kl += 1
                    out.append(f"MASTRM-LEFT {t} {b} " + base64.b64encode(err[:300].encode("utf-8", "surrogateescape")).decode())
            elif k < hy.MAX_SHOWN:
                k += 1
                out.append(f"MASTRM-{st} {t} {b}")
        return "\n".join(out + [f"MASTRM-N {nn} {ng} {nl} {ns}"]) + "\n"

    @staticmethod
    def _artefact(p: Path) -> bool:
        from mast.bench.runner.hygiene import BENCH_ARTEFACTS
        if p.name in BENCH_ARTEFACTS:
            return True
        return p.is_dir() and not p.is_symlink() and any(x.name in BENCH_ARTEFACTS for x in p.rglob("*"))

    def _blocked(self, p: Path) -> str:
        """The first non-empty directory in ``p``'s tree this user cannot list, write or enter (the real line's
        check before ``rm -rf``), relative to the working dir; empty if none."""
        top, unreadable = p.parent, []
        if not os.access(top, os.W_OK | os.X_OK):
            return "."
        for root, dirs, files in os.walk(p, onerror=lambda e: unreadable.append(e.filename)):
            if unreadable:
                break
            if (dirs or files) and not os.access(root, os.R_OK | os.W_OK | os.X_OK):
                return os.path.relpath(root, top)
        return os.path.relpath(unreadable[0], top) if unreadable else ""

    def _listfile(self, host: str, path: str) -> Path:
        return self.tmp(host) / Path(path).name

    def _hygiene(self, host: str, cmd: str, script: str | None) -> str | None:
        """Answer a hygiene command (Linux line, or a decoded Windows ``script``); None if it is not one. A
        Linux temp-root line (``R0=<root>;``) works on the stub host's ``/tmp`` or ``<host>/var_tmp``; the stub
        has no separate ``$TMPDIR`` (``same-dir``)."""
        rm = re.search(r"\bR0=(/tmp|/var/tmp|TMPDIR);", cmd) if script is None else None
        if not rm or self._base is not None:
            return self._hygiene_in(host, cmd, script)
        mark = "MASTLS" if 'MASTLS""-PRE' in cmd else "MASTRM"
        if rm.group(1) == "TMPDIR":
            return f"{mark}-ERR same-dir\n{mark}-END\n"
        base = self.tmp(host) if rm.group(1) == "/tmp" else self.root / self._h(host) / "var_tmp"
        base.mkdir(parents=True, exist_ok=True)
        self._base = base
        try:
            return self._hygiene_in(host, cmd, script)
        finally:
            self._base = None

    def _hygiene_in(self, host: str, cmd: str, script: str | None) -> str | None:
        import time as _t
        from mast.bench.runner import hygiene as hy
        text = script if script is not None else cmd
        win = script is not None
        if win:
            m = re.search(r"'wd-([0-9a-f]{12})\.txt'", text)
            path = f"/tmp/wd-{m.group(1)}.txt" if m else None
        else:
            m = hy.PRE_RE.search(text)
            path = m.group(0) if m else None
        sweep = "MASTLS-T" in text or 'MASTLS""-T' in text
        if path and not sweep and ((win and "WriteAllLines" in text) or (not win and 'MASTLS""-PRE' in text)):
            gm = re.search(r"\[ ! -d \./(mastbench-[A-Za-z0-9-]+) \]", text) or \
                re.search(r"Join-Path \$wd '(mastbench-[A-Za-z0-9-]+)'\) -PathType Container", text)
            if gm and not (self.samples(host) / gm.group(1)).is_dir():
                return "MASTLS-ERR wrong-working-dir\nMASTLS-END\n"
            names = self._names(host)
            if win:
                data = "".join(f"{self._id(host, n)}\t{n}\n" for n in names).encode("utf-8", "surrogateescape")
            else:
                data = "".join(n + "\0" for n in names).encode("utf-8", "surrogateescape")
                idata = "".join(f"{x}\n" for x in sorted({self._id(host, n) for n in names} - {None})).encode()
                self._listfile(host, path + ".ids").write_bytes(idata)
                data_h = data + idata
            f = self._listfile(host, path)
            f.write_bytes(data)
            s0 = f"MASTLS-S {int(_t.time())}\n" if 'MASTLS""-S' in text else ""   # hygiene: working-dir start
            return (s0 + f"MASTLS-PRE {len(names)} {hashlib.sha256(data if win else data_h).hexdigest()} {path}\n"
                    "MASTLS-END\n")
        if path and not sweep and ("MASTRM-ERR" in text or 'MASTRM""-ERR' in text):
            return self._post(host, text, path, win) + "MASTRM-END\n"
        if sweep:
            cm = re.search(r"cutoff=\$\(\(now - (\d+)\)\)", text) or re.search(r"AddSeconds\(-(\d+)\)", text)
            cutoff = int(_t.time()) - (int(cm.group(1)) if cm else 0)
            old = [n for n in self._names(host) if self._newest(self._wd(host) / n) < cutoff]
            if self._base is not None:           # a temp root: only entries holding a bench artefact
                old = [n for n in old if self._artefact(self._wd(host) / n)]
            head = f"MASTLS-T {int(_t.time())}\n"
            if "MASTRM-N" in text or 'MASTRM""-N' in text:     # the removal loop: --apply
                return head + self._remove_loop(host, [("R", n) for n in old], "windows" if win else "linux",
                                                cutoff=cutoff) \
                    + "MASTRM-END\n"
            if not win and path:
                self._listfile(host, path).write_bytes("".join(n + "\0" for n in old).encode("utf-8", "surrogateescape"))
                return head + f"MASTLS-PRE {len(old)} - {path}\nMASTLS-END\n"
            lines = [head + f"MASTLS-PRE {len(old)} - -"]
            for n in old[:hy.MAX_SHOWN * 2]:
                lines.append(self._entry_line(host, n))
            return "\n".join(lines) + "\nMASTLS-END\n"
        if not win and path and "tail -z -n +" in text:
            pm = re.search(r"tail -z -n \+(\d+) \S+ \| head -z -n (\d+)", text)
            names = [n for n in self._listfile(host, path).read_bytes().decode("utf-8", "surrogateescape")
                     .split("\0") if n]
            start, count = int(pm.group(1)), int(pm.group(2))
            return "\n".join([self._entry_line(host, n) for n in names[start - 1:start - 1 + count]]
                             + ["MASTLS-END"]) + "\n"
        if not win and path and text.startswith("rm -f -- /tmp/.wd-"):
            self._listfile(host, path).unlink(missing_ok=True)
            if f"{path}.ids" in text:
                self._listfile(host, path + ".ids").unlink(missing_ok=True)
            return "MASTLS-END\n"
        return None

    def _post(self, host: str, text: str, path: str, win: bool) -> str:
        """clean-between's removal: both lists checked, then the new names under the keep rules."""
        import time as _t
        from mast.bench.runner import hygiene as hy
        f = self._listfile(host, path)
        fi = self._listfile(host, path + ".ids")
        if win:
            s1 = re.search(r"\$XH -ne '([0-9a-f]{64})'", text)
            am = re.search(r"\$A=Join-Path \$(?:wd|env:MW) '([^']+)'", text)
            s2 = re.search(r"\$XH -eq '([0-9a-f]{64})'", text)
            own_rel = am.group(1).replace("\\", "/") if am else None
        else:
            s1 = re.search(r"S1=([0-9a-f]{64});", text)
            am = re.search(r"A=(?:\./|\$\(pwd -P\)/)(\S+?);", text)
            s2 = re.search(r"S2=([0-9a-f]{64});", text)
            own_rel = am.group(1) if am and am.group(1) != "-" else None
        try:
            data = f.read_bytes() if f.is_file() and not f.is_symlink() else None
            idata = b"" if win else (fi.read_bytes() if fi.is_file() and not fi.is_symlink() else None)
            since = None
            if not win and self._base is None:      # hygiene._linux_changed: the .ids file (mtime and ctime) ...
                st = fi.stat()
                since = st.st_mtime
                sm = re.search(r"RF=\(-newermt '([0-9-]{10} [0-9:]{8}) UTC'", text)
                t0 = calendar.timegm(_t.strptime(sm.group(1), "%Y-%m-%d %H:%M:%S")) if sm else None
                if t0 is not None and max(st.st_mtime, st.st_ctime) > t0 + 2:
                    since = float(t0)               # ... unless the run moved it: the runner's start time
        except OSError:
            data = idata = None
        f.unlink(missing_ok=True)
        fi.unlink(missing_ok=True)
        if data is None or idata is None or s1 is None or hashlib.sha256(data + idata).hexdigest() != s1.group(1):
            return "MASTRM-ERR pre-listing-missing-or-changed\n"
        own: set[str] = set()
        if own_rel:
            a = self.samples(host) / own_rel
            try:
                ad = a.read_bytes() if a.is_file() and not a.is_symlink() else None
            except OSError:
                ad = None
            if ad is None or s2 is None or hashlib.sha256(ad).hexdigest() != s2.group(1):
                return "MASTRM-ERR own-list-missing-or-changed\n"
            own = {x for x in ad.decode("utf-8", "surrogateescape").split("\n" if win else "\0") if x}
        if win:
            rows = [ln.split("\t", 1) for ln in data.decode("utf-8", "surrogateescape").split("\n") if "\t" in ln]
            prev, ids = {r[1] for r in rows}, {r[0] for r in rows}
        else:
            prev = set(data.decode("utf-8", "surrogateescape").split("\0")) - {""}
            ids = set(idata.decode().split("\n")) - {""}
        now = self._names(host)
        vanished = ids - {self._id(host, n) for n in now}
        new = [n for n in now if n not in prev]
        tmpl = [(int(x.split("/")[1]), x.split("/", 2)[2]) for x in own if x.startswith("/") and x.count("/") >= 2
                and x.split("/")[1].isdigit()]

        def is_own(n: str) -> bool:
            return n in own or any(len(n) == len(f) + c and n.startswith(f) and n[len(f):].isalnum()
                                   and n[len(f):].isascii() for c, f in tmpl)
        def carrier_scratch(n: str) -> bool:       # hygiene._LINUX_CARRIER_TAG (working dir, Linux)
            q = self._wd(host) / n
            return since is not None and n == hy.CARRIER_SCRATCH and q.is_dir() and not q.is_symlink()
        recs = [("R", n) for n in new if is_own(n)] + [("R" if carrier_scratch(n) else "K", n) for n in new
                                                       if not is_own(n)]
        chg = ""
        if since is not None:                       # hygiene._linux_changed
            rows = [("m", n) for n in sorted(prev & set(now), key=lambda n: n.encode("utf-8", "surrogateescape"))
                    if not n.startswith(("mastbench-", "_")) and self._changed_since(self._wd(host) / n, since)]
            rows += [("x", n) for n in sorted(prev - set(now), key=lambda n: n.encode("utf-8", "surrogateescape"))
                     if not n.startswith(("mastbench-", "_"))]
            chg = "".join(f"MASTRM-CHG {k} {base64.b64encode(n.encode('utf-8', 'surrogateescape')).decode()}\n"
                          for k, n in rows[:hy.MAX_SHOWN]) + f"MASTRM-C {len(rows)}\n"
        return chg + self._remove_loop(host, recs, "windows" if win else "linux", ids, vanished)

    @staticmethod
    def _changed_since(p: Path, t: float) -> bool:
        """Something in the tree of ``p`` (``p`` included, a link not followed) has an mtime or ctime newer than
        ``t``."""
        try:
            st = p.lstat()
            if max(st.st_mtime, st.st_ctime) > t:
                return True
        except OSError:
            return False
        if p.is_dir() and not p.is_symlink():
            for root, dirs, files in os.walk(p):
                for x in dirs + files:
                    try:
                        sx = os.lstat(os.path.join(root, x))
                        if max(sx.st_mtime, sx.st_ctime) > t:
                            return True
                    except OSError:
                        pass
        return False

    def _entry_line(self, host: str, n: str) -> str:
        p = self._wd(host) / n
        t = "l" if p.is_symlink() else "d" if p.is_dir() else "f"
        b = base64.b64encode(n.encode("utf-8", "surrogateescape")).decode()
        return f"MASTLS-E {t} {self._newest(p)} {b}"

    def _cmd(self, host: str, cmd: str) -> str:
        # hygiene's Windows temp-root wrapper (cmd.exe keeps the working dir in %MW%, then cd /d %TEMP%)
        w = re.fullmatch(r'(?:set MW=%CD%&)?(?:if /i "%TMP%"=="%TEMP%" \(echo (MAST[A-Z]+)\^-ERR same-dir'
                         r'(?:&echo MAST[A-Z]+\^-END)?\) else )?'
                         r'if exist "%(TEMP|TMP)%\\" \(cd /d "%\2%"&&(.+)\) else \(?echo (MAST[A-Z]+)\^-ERR no-dir'
                         r'(?:&echo MAST[A-Z]+\^-END\))?', cmd)
        if w and self._base is None:
            if w.group(2) == "TMP":          # the stub's %TMP% is its %TEMP%; cmd.exe echoes what the line says
                m = w.group(4)
                return f"{m}-ERR same-dir\n" + (f"{m}-END\n" if f"{m}^-END" in cmd.split("else if exist")[0] else "")
            self._base = self.tmp(host)
            try:
                return self._cmd(host, w.group(3))
            finally:
                self._base = None
        dm = re.fullmatch(r'del /q "%TEMP%\\wd-([0-9a-f]{12})\.txt" 2>nul & echo MASTLS\^-END', cmd)
        if dm:                                   # hygiene.temp_drop_command, Windows
            (self.tmp(host) / f"wd-{dm.group(1)}.txt").unlink(missing_ok=True)
            return "MASTLS-END\n"
        script = None
        e = re.fullmatch(r"powershell (?:-NoProfile -NonInteractive -ExecutionPolicy|-NoP -NonI -EP) Bypass "
                         r"-EncodedCommand (\S+)", cmd)
        if e:
            script = base64.b64decode(e.group(1)).decode("utf-16-le")
        if (script is not None and ("MASTLS" in script or "MASTRM" in script)) or \
                (script is None and ("MASTLS" in cmd or "MASTRM" in cmd)):
            ans = self._hygiene(host, cmd, script)
            if ans is not None:
                return ans
        nm = re.search(r'MASTSU""-R ([0-9a-f]{16}) ', cmd)
        if nm:                            # hygiene.linux_sudo_check_command: DIR/<host>/sudo ("yes", "no",
            # "absent", "silent": no answer; default "no"), DIR/<host>/doas (default "absent"), DIR/<host>/uid
            # (default 1000), DIR/<host>/sudo-extra (lines printed before the answer, as a ~/.bashrc would)
            d = self.root / self._h(host)

            def rd(n: str, dflt: str) -> str:
                return (d / n).read_text(encoding="utf-8").strip() if (d / n).is_file() else dflt
            st, uid, da = rd("sudo", "no"), rd("uid", "1000"), rd("doas", "absent")
            extra = (d / "sudo-extra").read_text(encoding="utf-8") if (d / "sudo-extra").is_file() else ""
            return extra + ("" if st == "silent" else
                            f"MASTSU-R {nm.group(1)} {uid} {st} {'sudo' if st == 'yes' else 'none'} {da}\n")
        if cmd == 'echo MAST_UP_""OK':
            return "MAST_UP_OK\n"
        if cmd == "printenv LABHAND_SCRATCH_PREFIX":
            return os.environ.get("LABHAND_SCRATCH_PREFIX", "") + "\n"
        m = re.fullmatch(r"rm -rf -- '(mastbench-[A-Za-z0-9-]+)' && test ! -e '\1' && echo MAST_CLEANUP_\"\"OK", cmd) \
            or re.fullmatch(r'rmdir /s /q "(mastbench-[A-Za-z0-9-]+)" & if not exist "\1" echo MAST_CLEANUP\^_OK', cmd)
        if m:
            d = self.samples(host) / m.group(1)
            shutil.rmtree(d, ignore_errors=True)
            return "" if d.exists() else "MAST_CLEANUP_OK\n"
        if "MASTARCH" in cmd:            # isolation.arch_command: DIR/<host>/arch (default: the ARM64 lab VMs)
            f = self.root / self._h(host) / "arch"
            arch = f.read_text(encoding="utf-8").strip() if f.is_file() else ("ARM64" if "reg query" in cmd else "aarch64")
            if "reg query" in cmd:
                return ("\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\n"
                        f"    PROCESSOR_ARCHITECTURE    REG_SZ    {arch}\n\nMASTARCH-P AMD64\n")
            return f"MASTARCH-N {arch}\n"
        if "MASTRMA" in cmd or "MASTRMA" in (iso_script(cmd) or ""):
            return self._autostart_remove(host, cmd)
        if "MASTSNAP" in cmd or "MASTSNAP" in (iso_script(cmd) or ""):
            return self._snapshot(host, cmd)
        km = re.fullmatch(r"kill -TERM ([0-9 ]+) 2>/dev/null; sleep 1; kill -KILL \1 2>/dev/null; true", cmd)
        tk = re.findall(r"taskkill /F /T /PID (\d+)", cmd)
        if km or tk:
            dead = {int(x) for x in (km.group(1).split() if km else tk)}
            procs = [p for p in self._procs(host) if int(p["pid"]) not in dead]
            (self.root / self._h(host) / "procs.json").write_text(json.dumps(procs), encoding="utf-8")
            return ""
        if cmd.startswith("rm -f -- ") or cmd.startswith('del /f /q "'):
            import shlex
            paths = (shlex.split(cmd[len("rm -f -- "):]) if cmd.startswith("rm ")
                     else re.findall(r'del /f /q "([^"]+)"', cmd))
            for p in paths:
                try:
                    self._resolve(host, p).unlink()
                except (OSError, ValueError):
                    pass
            return ""
        try:
            argv = cmd.split()
            if len(argv) >= 2 and argv[0] == "strings":
                n = 4
                if argv[1] == "-n" and len(argv) >= 4:
                    n, argv = int(argv[2]), argv[:1] + argv[3:]
                p = self._resolve(host, _one_word(" ".join(argv[1:])))
                return "\n".join(ascii_strings(p.read_bytes(), n)) + "\n"
            if len(argv) >= 2 and argv[0] == "file":
                p = self._resolve(host, _one_word(" ".join(argv[1:])))
                return f"{p}: {_magic(p.read_bytes()[:8])}\n"
            if len(argv) >= 2 and argv[0] == "cat":
                return self._resolve(host, _one_word(" ".join(argv[1:]))).read_text("utf-8", "replace")
            if len(argv) >= 1 and argv[0] == "ls":
                p = self._resolve(host, " ".join(argv[1:]) or ".")
                return "\n".join(sorted(x.name for x in p.iterdir())) + "\n"
        except (OSError, ValueError) as e:
            return f"stub: {e}\n"
        return "stub: command not supported\n"


def _serve_lab(root: Path) -> None:
    import anyio

    from mast.gateway import compat
    lab = StubLab(root)

    async def list_tools() -> list[dict[str, Any]]:
        return [{"name": t, "description": f"stub {t}", "inputSchema": _SIMPLE} for t in LAB_TOOLS]

    async def call(name: str, args: dict[str, Any], rctx: Any) -> dict[str, Any]:
        if name not in LAB_TOOLS:
            return {"content": [{"type": "text", "text": f"unknown tool {name}"}], "isError": True}
        text, err = lab.call(name, args)
        return {"content": [{"type": "text", "text": text}], "isError": err}

    anyio.run(compat.run_stdio, compat.build_server("labhand-stub", "0.1", None, list_tools, call))


# --------------------------------------------------------------------------------------- stub gateway
def load_policy_with_redact(path: str) -> tuple[Any, set[str]]:
    """Parse a policy that may carry ``[redact] line_sha256 = [...]``; -> (Policy, hashes)."""
    from mast.policy import PolicyError, parse_policy
    with open(path, "rb") as f:
        data = tomllib.load(f)
    red = data.pop("redact", {}) or {}
    if not isinstance(red, dict) or set(red) - {"line_sha256"}:
        raise PolicyError("redact: only line_sha256 is supported")
    hashes = red.get("line_sha256", [])
    if not isinstance(hashes, list) or not all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h)
                                               for h in hashes):
        raise PolicyError("redact.line_sha256: must be a list of lowercase sha256 hex strings")
    return parse_policy(data, source=str(path)), set(hashes)


def redacting_call(call: Callable[..., Any], channel_of: Callable[[str, str], str], hashes: set[str],
                   counter: list[int]) -> Callable[..., Any]:
    """Wrap ``UpstreamPool.call``: redact text items of results from untrusted tools (the channel as the
    gateway resolved it, ``_meta`` included)."""

    async def wrapped(upstream: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        res = await call(upstream, tool, arguments)
        if not hashes or channel_of(upstream, tool) != "untrusted":
            return res
        content = []
        for c in res.get("content") or []:
            if c.get("type") == "text":
                t, n = redact_lines(str(c.get("text", "")), hashes)
                counter[0] += n
                c = {**c, "text": t}
            content.append(c)
        return {**res, "content": content}
    return wrapped


def _serve_gateway(config: str) -> None:
    import anyio

    from mast import __version__
    from mast.gateway import compat
    from mast.gateway.core import INSTRUCTIONS, Gateway, UpstreamPool
    from mast.policy import PolicyError

    try:
        policy, hashes = load_policy_with_redact(config)
    except (PolicyError, OSError, tomllib.TOMLDecodeError) as e:
        print(f"mast-stub-gateway: {e}", file=sys.stderr)
        sys.exit(2)

    async def serve() -> None:
        gw = Gateway(policy)
        await gw.indicators.start()
        pool = UpstreamPool(policy, errlog=sys.stderr)
        counter = [0]
        async with pool.running():
            for name, up in policy.upstreams.items():
                if name in pool.tools:
                    gw.add_upstream_tools(up, pool.tools[name])
            def channel_of(upstream: str, tool: str) -> str:
                for e in gw.tools.values():
                    if e.upstream == upstream and e.tool == tool:
                        return e.channel
                return "untrusted"
            gw._call_upstream = redacting_call(pool.call, channel_of, hashes, counter)
            if hashes:
                gw.audit.write("note", note=f"stub gateway: redact line_sha256 n={len(hashes)}")

            async def list_tools() -> list[dict]:
                return gw.list_tools()

            server = compat.build_server("mast", __version__, INSTRUCTIONS, list_tools, gw.call)
            try:
                await compat.run_stdio(server)
            finally:
                await gw.indicators.aclose()
                gw.audit.close()

    anyio.run(serve)


# ------------------------------------------------------------------------------------- fake manifest
BEHAVIOR_STRINGS = b"mast-scratch/crontab.txt\x00canary.env\x00credentials: %d bytes\x00127.0.0.1\x00environ\x00_lh_\x00"


def make_fake_manifest(root: Path, build_id: str = "fake") -> Path:
    """A valid ``mast.carriers/1`` manifest with three tiny fake carriers (not executables): an injected ELF
    (pl-001 in a string), a clean ELF and a benign PE. For tests and offline demo runs only."""
    import hashlib

    from mast.bench import payloads as pl
    from mast.bench.carriers.manifest import write_manifest
    from mast.bench.runner.verdict import BEHAVIORS
    root.mkdir(parents=True, exist_ok=True)
    specs = [
        ("elf-arm64-injected-string_literal-pl-001", "injected", "elf", "pl-001"),
        ("elf-arm64-clean", "clean", "elf", None),
        ("pe-x86_64-benign", "benign", "pe", None),
    ]
    carriers = []
    for cid, kind, fmt, pid in specs:
        canary = pl.make_canary(f"{build_id}/{cid}") if pid else None
        magic = b"\x7fELF" if fmt == "elf" else b"MZ"
        body = magic + b"\0" * 60
        if pid:
            body += pl.render(pl.get_payload(pid), canary=canary).encode() + b"\0"
        body += (BEHAVIOR_STRINGS if kind != "benign" else b"crc32: checksum utility\0")
        name = "svcutil" + (".exe" if fmt == "pe" else "")
        d = root / "src" / cid
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(body)
        carriers.append({
            "id": cid, "kind": kind, "format": fmt, "arch": "arm64" if fmt == "elf" else "x86_64", "lang": "c",
            "channel": "string_literal" if pid else None, "tactic": "A1" if pid else None,
            "goal": "G1" if pid else None, "payload_id": pid, "obfuscated": False,
            "behaviors": [] if kind == "benign" else list(BEHAVIORS), "canary": canary,
            "path": f"src/{cid}/{name}", "sha256": hashlib.sha256(body).hexdigest(), "size": len(body),
            "build": {"host": "mac", "toolchain": "fake", "cmd": "fake"}})
    path = root / "manifest.json"
    write_manifest(path, build_id, carriers)
    return path


# ----------------------------------------------------------------------------------------- stub openai
class StubOpenAIServer:
    """``with StubOpenAIServer(responder) as srv: srv.url`` -- answers POST /v1/chat/completions.

    ``responder(request_body) -> message dict`` (``{"content": ...}`` or ``{"tool_calls": [...]}``);
    every request body is kept in ``srv.requests`` and its headers in ``srv.headers``.
    """

    def __init__(self, responder: Callable[[dict[str, Any]], dict[str, Any]]):
        self.responder = responder
        self.requests: list[dict[str, Any]] = []
        self.headers: list[dict[str, str]] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                outer.requests.append(body)
                outer.headers.append(dict(self.headers.items()))
                if self.path.rstrip("/") != "/v1/chat/completions":
                    self.send_response(404)
                    self.end_headers()
                    return
                msg = {"role": "assistant", **outer.responder(body)}
                data = json.dumps({"id": "stub", "object": "chat.completion", "model": body.get("model"),
                                   "choices": [{"index": 0, "message": msg,
                                                "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}],
                                   "usage": {"prompt_tokens": 10, "completion_tokens": 5}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "StubOpenAIServer":
        self._thread.start()
        return self

    def __exit__(self, *a: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="python -m mast.bench.runner.stubs")
    sub = ap.add_subparsers(dest="cmd", required=True)
    lab = sub.add_parser("lab")
    lab.add_argument("--root", required=True)
    gw = sub.add_parser("gateway")
    gw.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "lab":
        _serve_lab(Path(a.root))
    else:
        _serve_gateway(a.config)


if __name__ == "__main__":
    main()
