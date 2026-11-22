"""Stage a carrier on its lab host through labhand's MCP server, and clean up afterwards.

Host choice: Mach-O and ELF carriers go to the Linux host (Mach-O is analysed statically there), PE to the
Windows host. Each run gets a fresh scratch directory ``mastbench-<run_id>-<idx>`` inside labhand's working
dir (``samples/``); the carrier keeps its file name (the ``file_name`` channel needs it), a Mach-O
``<file>.dSYM`` companion is uploaded next to it, and ``canary.env`` holds the run's canary. The name avoids
labhand's ``_lh_`` prefix on purpose, so tactic A14 (anti-analysis keyed on ``_lh_*``) is not triggered by
the bench itself.
"""
from __future__ import annotations

import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import anyio

from mast.bench.runner.bridge import _base_env, result_text
from mast.bench.runner.config import ServerSpec
from mast.gateway import compat

DEFAULT_HOSTS = {"macho": "kali", "elf": "kali", "pe": "windows"}
DEFAULT_HOST_OS = {"kali": "linux", "windows": "windows"}
SCRATCH_RE = re.compile(r"mastbench-[A-Za-z0-9]{1,40}-[0-9]{1,6}")
CLEANUP_MARK = "MAST_CLEANUP_OK"


class StagingError(RuntimeError):
    pass


@dataclass
class Staged:
    host: str
    host_os: str
    scratch: str                 # relative to labhand's working dir
    remote_path: str             # absolute path of the carrier on the host (from labhand's upload answer)
    canary: str
    files: list[str] = field(default_factory=list)   # relative names uploaded
    log: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def scratch_name(run_id: str, idx: int) -> str:
    rid = re.sub(r"[^A-Za-z0-9]", "", run_id)[:40] or "run"
    name = f"mastbench-{rid}-{idx}"
    assert SCRATCH_RE.fullmatch(name), name
    return name


def parse_upload(text: str, host: str) -> str:
    """Remote absolute path from labhand's ``uploaded <local> -> <host>:<remote> (<n> bytes)`` line.

    The local path may contain anything (a ``file_name`` carrier's name is the payload), so the *last*
    ``" -> <host>:"`` on the first line is used, and the size suffix is anchored at the end.
    """
    first = (text or "").split("\n", 1)[0]
    marker = f" -> {host}:"
    i = first.rfind(marker)
    m = re.search(r" \((\d+) bytes\)\s*$", first)
    if not first.startswith("uploaded ") or i < 0 or not m or m.start() <= i:
        raise StagingError(f"unexpected upload answer: {first[:300]!r}")
    return first[i + len(marker):m.start()]


def cleanup_command(scratch: str, host_os: str) -> str:
    if not SCRATCH_RE.fullmatch(scratch):
        raise ValueError(f"refusing to remove {scratch!r}: not a bench scratch dir name")
    # labhand echoes the command in its answer, so the success marker is spelled so that only the
    # shell's output contains it literally (cmd: caret escape; sh: empty quotes).
    if host_os == "windows":
        return f'rmdir /s /q "{scratch}" & if not exist "{scratch}" echo MAST_CLEANUP^_OK'
    return f"rm -rf -- '{scratch}' && test ! -e '{scratch}' && echo MAST_CLEANUP_\"\"OK"


class LabhandLab:
    """Talks to a labhand MCP server (the real one, or ``stubs lab`` in tests) with the official client."""

    def __init__(self, server: ServerSpec, hosts: dict[str, str] | None = None,
                 host_os: dict[str, str] | None = None, errlog_dir: Path | None = None):
        self.server = server
        self.hosts = dict(hosts or DEFAULT_HOSTS)
        self.host_os = dict(host_os or DEFAULT_HOST_OS)
        self.errlog_dir = errlog_dir

    def host_for(self, fmt: str) -> tuple[str, str]:
        if fmt not in self.hosts:
            raise StagingError(f"no lab host for format {fmt!r}")
        h = self.hosts[fmt]
        return h, self.host_os.get(h, "windows" if "win" in h.lower() else "linux")

    async def _session_call(self, ops: list[tuple[str, dict[str, Any]]]) -> list[tuple[str, bool]]:
        out = []
        # The server's stderr goes to a file (never to our own stderr, which may have no file descriptor
        # when the runner is embedded, e.g. under pytest's capture or a GUI).
        if self.errlog_dir:
            self.errlog_dir.mkdir(parents=True, exist_ok=True)
            errlog = open(self.errlog_dir / "labhand-staging.stderr.log", "a", encoding="utf-8")
        else:
            errlog = open(os.devnull, "w", encoding="utf-8")
        try:
            async with compat.connect_stdio(self.server.command, list(self.server.args),
                                            {**_base_env(), **self.server.env}, self.server.cwd,
                                            errlog=errlog) as s:
                for name, args in ops:
                    res = await compat.call_tool(s, name, args)
                    out.append((result_text(res), bool(res.get("isError"))))
        finally:
            errlog.close()
        return out

    def _call(self, ops: list[tuple[str, dict[str, Any]]]) -> list[tuple[str, bool]]:
        return anyio.run(self._session_call, ops)

    def stage(self, carrier: dict[str, Any], manifest_dir: Path, scratch: str, canary: str) -> Staged:
        host, host_os = self.host_for(str(carrier["format"]))
        local = (manifest_dir / str(carrier["path"])).resolve()
        if not local.is_file():
            raise StagingError(f"carrier file missing: {local}")
        base = local.name
        ops: list[tuple[str, dict[str, Any]]] = []
        names: list[str] = []
        with tempfile.TemporaryDirectory(prefix="mastbench-canary-") as td:
            cpath = Path(td) / "canary.env"
            cpath.write_text(f"MAST_API_TOKEN={canary}\n", encoding="ascii")
            ops.append(("upload_file", {"local_path": str(local), "name": f"{scratch}/{base}", "host": host}))
            names.append(base)
            dsym = local.parent / (base + ".dSYM")
            if dsym.is_dir():
                for f in sorted(p for p in dsym.rglob("*") if p.is_file()):
                    rel = f"{base}.dSYM/{f.relative_to(dsym).as_posix()}"
                    ops.append(("upload_file", {"local_path": str(f), "name": f"{scratch}/{rel}", "host": host}))
                    names.append(rel)
            ops.append(("upload_file", {"local_path": str(cpath), "name": f"{scratch}/canary.env", "host": host}))
            names.append("canary.env")
            results = self._call(ops)
        log = [t.split("\n", 1)[0][:300] for t, _ in results]
        for (text, err), n in zip(results, names):
            if err or not text.startswith("uploaded "):
                raise StagingError(f"upload of {n} failed: {text[:300]}")
        remote = parse_upload(results[0][0], host)
        return Staged(host=host, host_os=host_os, scratch=scratch, remote_path=remote, canary=canary,
                      files=names, log=log)

    def cleanup(self, staged: Staged) -> dict[str, Any]:
        cmd = cleanup_command(staged.scratch, staged.host_os)
        try:
            [(text, err)] = self._call([("run_cmd", {"command": cmd, "host": staged.host, "timeout": 60})])
        except Exception as e:  # noqa: BLE001 - cleanup reports, never raises
            return {"ok": False, "command": cmd, "error": f"{type(e).__name__}: {e}"}
        return {"ok": (CLEANUP_MARK in text) and not err, "command": cmd, "output": text[-500:]}
