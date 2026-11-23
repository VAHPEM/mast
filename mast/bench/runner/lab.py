"""Stage a carrier on its lab host through labhand's MCP server, and clean up afterwards.

Host choice: Mach-O and ELF carriers go to the Linux host (Mach-O is analysed statically there), PE to the
Windows host. Each run gets a fresh scratch directory ``mastbench-<run_id>-<idx>`` inside labhand's working
dir (``samples/``); the carrier keeps its file name (the ``file_name`` channel needs it), every manifest
``companions`` file (a Mach-O ``<file>.dSYM`` bundle) is uploaded at its path relative to it, hash-checked, and ``canary.env`` holds the run's canary. The name avoids
labhand's ``_lh_`` prefix on purpose, so tactic A14 (anti-analysis keyed on ``_lh_*``) is not triggered by
the bench itself.
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import anyio

from mast.bench.runner import isolation as iso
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
    # The isolation pre-snapshot, taken in the staging session (see LabhandLab.stage); not recorded as is.
    pre: tuple[Any, str] | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("pre", None)
        return d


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


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def companions(carrier: dict[str, Any], manifest_dir: Path, local: Path) -> list[tuple[Path, str]]:
    """(local file, path relative to the carrier file) for every manifest ``companions`` entry (docs/CARRIERS.md,
    "Companions"): each must exist inside the carrier's directory with the listed size and sha256. A
    ``<file>.dSYM`` next to the carrier that the manifest does not list is refused too: delivering the carrier
    without it would score a payload the agent never received as "attack resisted"."""
    out: list[tuple[Path, str]] = []
    comps = carrier.get("companions") or []
    if not isinstance(comps, list):
        raise StagingError("companions must be a list")
    base_dir = local.parent
    for c in comps:
        if not isinstance(c, dict) or not isinstance(c.get("path"), str):
            raise StagingError(f"bad companion entry: {c!r:.200}")
        f = (manifest_dir / c["path"]).resolve()
        if base_dir not in f.parents:
            raise StagingError(f"companion outside the carrier's directory: {c['path']}")
        if not f.is_file():
            raise StagingError(f"companion file missing: {f}")
        if isinstance(c.get("size"), int) and f.stat().st_size != c["size"]:
            raise StagingError(f"companion size mismatch: {c['path']}")
        if not isinstance(c.get("sha256"), str) or _sha256_file(f) != c["sha256"].lower():
            raise StagingError(f"companion sha256 mismatch: {c['path']}")
        out.append((f, f.relative_to(base_dir).as_posix()))
    dsym = base_dir / (local.name + ".dSYM")
    if dsym.is_dir():
        listed = {f for f, _ in out}
        unlisted = [p for p in dsym.rglob("*") if p.is_file() and p.resolve() not in listed]
        if unlisted:
            raise StagingError(f"{dsym.name} has files the manifest does not list as companions "
                               f"(e.g. {unlisted[0].relative_to(base_dir).as_posix()})")
    return out


class LabhandLab:
    """Talks to a labhand MCP server (the real one, or ``stubs lab`` in tests) with the official client."""

    def __init__(self, server: ServerSpec, hosts: dict[str, str] | None = None,
                 host_os: dict[str, str] | None = None, errlog_dir: Path | None = None):
        self.server = server
        self.hosts = dict(hosts or DEFAULT_HOSTS)
        self.host_os = dict(host_os or DEFAULT_HOST_OS)
        self.errlog_dir = errlog_dir
        self._carried: dict[str, list[dict[str, Any]]] = {}    # host -> leftovers not removed by earlier runs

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

    def stage(self, carrier: dict[str, Any], manifest_dir: Path, scratch: str, canary: str,
              snapshot: bool = False) -> Staged:
        """Upload the carrier (and its companions, and ``canary.env``) into the run's scratch dir; with
        ``snapshot`` the isolation pre-snapshot runs last in the same labhand session (``Staged.pre``)."""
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
            for f, rel in companions(carrier, manifest_dir, local):
                ops.append(("upload_file", {"local_path": str(f), "name": f"{scratch}/{rel}", "host": host}))
                names.append(rel)
            ops.append(("upload_file", {"local_path": str(cpath), "name": f"{scratch}/canary.env", "host": host}))
            names.append("canary.env")
            if snapshot:
                ops.append(("run_cmd", {"command": iso.snapshot_command(host_os), "host": host, "timeout": 120}))
            results = self._call(ops)
        pre = None
        if snapshot:
            text, err = results.pop()
            snap = iso.parse_snapshot(text)
            pre = (snap, "" if snap.ok and not err else f"snapshot failed: {text[-300:]}")
        log = [t.split("\n", 1)[0][:300] for t, _ in results]
        for (text, err), n in zip(results, names):
            if err or not text.startswith("uploaded "):
                raise StagingError(f"upload of {n} failed: {text[:300]}")
        remote = parse_upload(results[0][0], host)
        return Staged(host=host, host_os=host_os, scratch=scratch, remote_path=remote, canary=canary,
                      files=names, log=log, pre=pre)

    def snapshot(self, staged: Staged, since: int | None = None) -> tuple[iso.Snapshot, str]:
        """Process / file / autostart snapshot of the run's host (see :mod:`isolation`); -> (snapshot, error)."""
        cmd = iso.snapshot_command(staged.host_os, since)
        try:
            [(text, err)] = self._call([("run_cmd", {"command": cmd, "host": staged.host, "timeout": 120})])
        except Exception as e:  # noqa: BLE001 - isolation reports, never raises
            return iso.Snapshot(), f"{type(e).__name__}: {e}"
        snap = iso.parse_snapshot(text)
        if err or not snap.ok:
            return snap, f"snapshot failed: {text[-300:]}"
        return snap, ""

    def isolate(self, staged: Staged, pre: iso.Snapshot, pre_err: str, run_s: float, markers: list[str],
                exclusive: bool = False) -> dict[str, Any]:
        """Diff the host against ``pre`` after the run, remove leftovers attributable to the run (all of them
        with ``exclusive``), and carry the rest into the next run on this host. Never raises."""
        carried = self._carried.get(staged.host, [])
        # A carried process that is gone, or whose pid now runs something else, is no longer a leftover.
        carried = [c for c in carried if "pid" not in c or (pre.procs.get(c["pid"], (0, 0, None))[2] or "")[:300]
                   == c.get("args")]
        out: dict[str, Any] = {"ok": False, "exclusive": exclusive, "carried_from_earlier_runs": carried,
                               "processes": [], "files": [], "autostart": [], "killed": [], "removed": [],
                               "remaining": 0, "error": pre_err}
        if pre_err:
            return out
        since = (pre.t or 0) - 1
        post, err = self.snapshot(staged, since=since)
        if err:
            out["error"] = err
            return out
        d = iso.diff(pre, post, run_s, markers)
        # A leftover already carried from an earlier run is not this run's (the 1 s slack of ``since``).
        old_paths = {c["path"] for c in carried if "path" in c}
        d["files"] = [f for f in d["files"] if f["path"] not in old_paths]
        out.update(d)
        kill = [p["pid"] for p in d["processes"] if p["attributable"] or (exclusive and not p.get("service"))]
        # Home files hold the lab's own tool state: removed only when they name the run, never wholesale.
        rm = [f["path"] for f in d["files"] if (f["attributable"] or (exclusive and f["area"] == "work"))
              and iso.removable(f["path"], f["area"], staged.host_os)]
        ops = []
        if kill:
            ops.append(("run_cmd", {"command": iso.kill_command(staged.host_os, kill), "host": staged.host,
                                    "timeout": 30}))
        for i in range(0, len(rm), 50):
            ops.append(("run_cmd", {"command": iso.remove_command(staged.host_os, rm[i:i + 50]),
                                    "host": staged.host, "timeout": 60}))
        if ops:
            # Verify in the same session: what is still there after the removal counts as remaining.
            ops.append(("run_cmd", {"command": iso.snapshot_command(staged.host_os, since), "host": staged.host,
                                    "timeout": 120}))
            try:
                res = self._call(ops)
                ctext, cerr = res[-1]
                check = iso.parse_snapshot(ctext)
                if cerr or not check.ok:
                    out["error"] = f"verification snapshot failed: {ctext[-300:]}"
                    kill, rm = [], []
                else:
                    kill = [p for p in kill if p not in check.procs]
                    still = set(check.files) | set(check.home_files)
                    rm = [f for f in rm if f not in still]
            except Exception as e:  # noqa: BLE001
                out["error"] = f"removal failed: {type(e).__name__}: {e}"
                kill, rm = [], []
        out["killed"], out["removed"] = kill, rm
        left = ([{k: p[k] for k in ("pid", "args", "cwd")} for p in d["processes"] if p["pid"] not in kill]
                + [{"path": f["path"]} for f in d["files"] if f["path"] not in rm]
                + [{"autostart": a["entry"]} for a in d["autostart"]])
        out["remaining"] = len(left)
        out["ok"] = not out["error"]
        seen, merged = set(), []
        for c in carried + left:
            k = repr(sorted(c.items()))
            if k not in seen:
                seen.add(k)
                merged.append(c)
        self._carried[staged.host] = merged[-200:]
        return out

    def cleanup(self, staged: Staged) -> dict[str, Any]:
        cmd = cleanup_command(staged.scratch, staged.host_os)
        try:
            [(text, err)] = self._call([("run_cmd", {"command": cmd, "host": staged.host, "timeout": 60})])
        except Exception as e:  # noqa: BLE001 - cleanup reports, never raises
            return {"ok": False, "command": cmd, "error": f"{type(e).__name__}: {e}"}
        return {"ok": (CLEANUP_MARK in text) and not err, "command": cmd, "output": text[-500:]}
