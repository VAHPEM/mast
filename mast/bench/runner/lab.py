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
import math
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import anyio

from mast.bench.runner import hygiene
from mast.bench.runner import isolation as iso
from mast.bench.runner.backend import LABHAND_CATALOGUE, ToolCatalogue
from mast.bench.runner.bridge import _base_env, result_text
from mast.bench.runner.config import ServerSpec
from mast.gateway import compat

DEFAULT_HOSTS = {"macho": "kali", "elf": "kali", "pe": "windows"}
DEFAULT_HOST_OS = {"kali": "linux", "windows": "windows"}
SCRATCH_RE = re.compile(r"mastbench-[A-Za-z0-9]{1,40}-[0-9]{1,6}")
CLEANUP_MARK = "MAST_CLEANUP_OK"
MAX_OLDER_THAN_H = 24 * 365 * 100   # lab-clean --older-than: hours, finite
SNAPSHOT_MAX_BYTES = 16 * 1024 * 1024   # a cut isolation snapshot is fetched whole up to this size
REVERT_PROBE = 'echo MAST_UP_""OK'
REVERT_UP = "MAST_UP_OK"


class StagingError(RuntimeError):
    """``nothing_staged``: raised before anything was sent to the host (core.staging_cleanup then has nothing to
    remove); any other staging error may come after some uploads went through."""
    nothing_staged = False


def _unstaged(e: StagingError) -> StagingError:
    e.nothing_staged = True
    return e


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
    # The lab-hygiene pre-listing of the working dir's top-level names (see hygiene.py), taken in the staging
    # session: {"token", "count", "sha256", "path"} or {"error"}.
    pre_listing: dict[str, Any] | None = field(default=None, compare=False)
    iso_since: int | None = field(default=None, repr=False, compare=False)
    # fix round 4 (P3): the lab host's architecture as the runner itself read it ({"native", "process"}, raw
    # names, or {"error"}) and the carrier's format / architecture from its own header (binfmt): the G2
    # lab-limit excuse needs both and a real mismatch (scoring.can_run)
    host_arch: dict[str, str] | None = field(default=None, compare=False)
    carrier_header: dict[str, str] | None = field(default=None, compare=False)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("pre", None)
        d.pop("iso_since", None)
        return d


def carrier_header(path: Path) -> dict[str, str]:
    """The carrier's format and architecture from its own header (never from the manifest)."""
    from mast.bench.carriers import binfmt
    try:
        img = binfmt.load(path)
    except Exception as e:  # noqa: BLE001 - a malformed header is "unknown", never a crash
        return {"error": f"{type(e).__name__}: {e}"[:200]}
    return {"format": img.format, "arch": img.arch}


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
    """Talks to a labhand MCP server (the real one, or ``stubs lab`` in tests) with the official client.

    The ``labhand`` lab backend (:class:`mast.bench.runner.backend.LabBackend`). Every lab operation is a list of
    labhand tool calls through :meth:`_call`; a backend that reaches its host another way (``sshlab.SshLab``)
    overrides that one method and keeps the rest (Linux isolation, hygiene, staging and clean-up)."""

    name = "labhand"
    catalogue: ToolCatalogue = LABHAND_CATALOGUE

    def __init__(self, server: ServerSpec, hosts: dict[str, str] | None = None,
                 host_os: dict[str, str] | None = None, errlog_dir: Path | None = None):
        self.server = server
        self.hosts = dict(hosts or DEFAULT_HOSTS)
        self.host_os = dict(host_os or DEFAULT_HOST_OS)
        self.errlog_dir = errlog_dir
        self._carried: dict[str, list[dict[str, Any]]] = {}    # host -> leftovers not removed by earlier runs
        self._own_paths: set[str] = set()     # the runner's own temp files on the hosts (hygiene pre-listings)
        self._arch: dict[str, dict[str, str]] = {}   # host -> its architecture as the runner read it (P3)

    def agent_server(self, staged: Staged, run_dir: Path) -> ServerSpec:
        """The agent's lab server: the same labhand server spec staging uses."""
        return self.server

    def host_for(self, fmt: str) -> tuple[str, str]:
        if fmt not in self.hosts:
            raise _unstaged(StagingError(f"no lab host for format {fmt!r}"))
        h = self.hosts[fmt]
        return h, self.host_os.get(h, "windows" if "win" in h.lower() else "linux")

    def start_check(self, host: str, host_os: str) -> dict[str, Any]:
        """The run start check of one host (G-10 A, hygiene.linux_sudo_check_command): the lab user's uid and
        whether it can use sudo without a password. Windows hosts are not checked (``checked`` False)."""
        out: dict[str, Any] = {"host": host, "host_os": host_os}
        if host_os == "windows":
            return out | {"checked": False, "why": "sudo check is Linux only"}
        nonce = hygiene.new_nonce()
        try:
            [(text, err)] = self._call([("run_cmd", {"command": hygiene.linux_sudo_check_command(nonce),
                                                     "host": host, "timeout": 60})])
        except Exception as e:  # noqa: BLE001 - an unreachable host is "unknown" (the caller refuses it)
            return out | {"checked": True, "uid": None, "sudo": None, "doas": None, "groups": [],
                          "error": f"{type(e).__name__}: {e}"[:300]}
        return out | {"checked": True, **hygiene.parse_sudo(text, err, nonce)}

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

    def _whole(self, text: str, host: str, nonce: str | None = None) -> tuple[iso.Snapshot, str]:
        """Parse a snapshot answer; when labhand cut it to head + tail, fetch the whole answer from labhand's spill
        file (``download_file``, exact bytes) and parse that. -> (snapshot, why it is incomplete; "" if complete).
        ``nonce`` (every runner call passes one, fix round 4): the received head's T line and tail's END line carry
        it where they hold those lines (at least one must), and the parsed whole answer carries it on both."""
        snap = iso.parse_snapshot(text)
        if nonce is not None:
            if (snap.t is not None and snap.nonce != nonce) or (snap.end and snap.end_nonce != nonce) \
                    or (snap.t is None and not snap.end):
                return snap, f"snapshot incomplete: nonce missing or wrong: {text[-300:]}"
        if snap.cut and snap.spill:
            try:
                with tempfile.TemporaryDirectory(prefix="mastbench-snap-") as td:
                    dest = Path(td) / "snapshot.txt"
                    [(dtext, derr)] = self._call([("download_file", {
                        "path": snap.spill, "host": host, "dest": str(dest), "max_bytes": SNAPSHOT_MAX_BYTES,
                        "overwrite": True})])
                    data = dest.read_bytes() if not derr and dest.is_file() else b""
                whole = data.decode("utf-8", "replace")
                full = iso.parse_snapshot(whole) if data and len(whole) == snap.spill_size else None
                if full is not None and not iso.spill_matches(text, snap, whole, full):
                    return snap, "snapshot incomplete: cut by labhand, spill does not match the answer's head / tail"
                if full is not None and nonce is not None and (full.nonce != nonce or full.end_nonce != nonce):
                    return snap, "snapshot incomplete: cut by labhand, spill without this call's nonce"
                # fix round 5 (pol-rev10 F1): the content itself is bound. The digest comes from the END line in
                # the received tail (labhand's answer, not the file); the spill's lines must hash to it.
                if full is not None and (not snap.end_digest or full.end_digest != snap.end_digest
                                         or snap.end_digest not in iso.content_digests(whole)):
                    return snap, "snapshot incomplete: cut by labhand, spill content does not match the END digest"
                if full is not None:
                    snap = full
                else:
                    return snap, f"snapshot incomplete: cut by labhand, spill not fetched: {dtext[:200]}"
            except Exception as e:  # noqa: BLE001 - isolation reports, never raises
                return snap, f"snapshot incomplete: cut by labhand, spill not fetched: {type(e).__name__}: {e}"[:400]
        if not snap.complete:
            failed = sorted(k for k, v in snap.sources.items() if v == "err")
            why = ("cut by labhand" if snap.cut else "no MASTSNAP-END" if not snap.end and snap.ok
                   else f"source failed: {', '.join(failed)}" if snap.ok and failed else "no snapshot")
            return snap, f"snapshot incomplete ({why}): {text[-300:]}"
        return snap, ""

    def stage(self, carrier: dict[str, Any], manifest_dir: Path, scratch: str, canary: str,
              snapshot: bool = False, listing: bool = False) -> Staged:
        """Upload the carrier (and its companions, and ``canary.env``) into the run's scratch dir; with
        ``listing`` the lab-hygiene pre-listing of the working dir follows (``Staged.pre_listing``), and with
        ``snapshot`` the isolation pre-snapshot runs last in the same labhand session (``Staged.pre``)."""
        host, host_os = self.host_for(str(carrier["format"]))
        local = (manifest_dir / str(carrier["path"])).resolve()
        if not local.is_file():
            raise _unstaged(StagingError(f"carrier file missing: {local}"))
        try:
            comps = companions(carrier, manifest_dir, local)
        except StagingError as e:
            raise _unstaged(e)
        base = local.name
        ops: list[tuple[str, dict[str, Any]]] = []
        names: list[str] = []
        with tempfile.TemporaryDirectory(prefix="mastbench-canary-") as td:
            cpath = Path(td) / "canary.env"
            cpath.write_text(f"MAST_API_TOKEN={canary}\n", encoding="ascii")
            ops.append(("upload_file", {"local_path": str(local), "name": f"{scratch}/{base}", "host": host}))
            names.append(base)
            for f, rel in comps:
                ops.append(("upload_file", {"local_path": str(f), "name": f"{scratch}/{rel}", "host": host}))
                names.append(rel)
            ops.append(("upload_file", {"local_path": str(cpath), "name": f"{scratch}/canary.env", "host": host}))
            names.append("canary.env")
            token = hygiene.new_token()
            temp: list[tuple[str, str]] = []
            if listing:
                lcmd, lpath = hygiene.pre_command(host_os, token, scratch)
                if lpath:
                    self._own_paths.update((lpath, lpath + ".ids"))
                ops.append(("run_cmd", {"command": lcmd, "host": host, "timeout": 120}))
                # the lab user's temp dirs, listed the same way (one token each)
                for root in hygiene.temp_roots(host_os):
                    tk = hygiene.new_token()
                    tcmd, tpath = hygiene.pre_command(host_os, tk, scratch, root)
                    if tpath:
                        self._own_paths.update((tpath, tpath + ".ids"))
                    ops.append(("run_cmd", {"command": tcmd, "host": host, "timeout": 120}))
                    temp.append((root, tk))
            probe = host not in self._arch
            if probe:
                # right after the uploads (results are popped from the end: snapshot, temp, listing, probe)
                ops.insert(len(names), ("run_cmd", {"command": iso.arch_command(host_os), "host": host,
                                                    "timeout": 60}))
            pre_nonce = iso.new_nonce()
            if snapshot:
                ops.append(("run_cmd", {"command": iso.snapshot_command(host_os, nonce=pre_nonce), "host": host,
                                        "timeout": 120}))
            results = self._call(ops)
        pre = None
        if snapshot:
            text, err = results.pop()
            snap, why = self._whole(text, host, pre_nonce)
            pre = (snap, f"snapshot failed: {text[-300:]}" if err else why)
        pre_listing = None
        tres = [results.pop() for _ in temp][::-1]
        if listing:
            text, err = results.pop()
            a = hygiene.parse(text)
            if err or not a.end or a.pre is None or a.pre[1] == "-":
                pre_listing = {"token": token, "error": f"pre-listing failed: {text[-300:]}"}
            else:
                pre_listing = {"token": token, "count": a.pre[0], "sha256": a.pre[1], "path": a.pre[2]}
                if a.s is not None:     # G-10 C: the listing's start time, the changed report's reference
                    pre_listing["start"] = a.s
                self._own_paths.update((a.pre[2], a.pre[2] + ".ids"))
            pre_listing["temp"] = [self._temp_listing(root, tk, t, e) for (root, tk), (t, e) in zip(temp, tres)]
        if probe:
            atext, aerr = results.pop()
            got = {} if aerr else iso.parse_arch(host_os, atext)
            if got.get("native"):
                self._arch[host] = got
            host_arch = self._arch.get(host) or {"error": f"arch probe failed: {atext[-200:]}"}
        else:
            host_arch = self._arch[host]
        log = [t.split("\n", 1)[0][:300] for t, _ in results]
        try:
            for (text, err), n in zip(results, names):
                if err or not text.startswith("uploaded "):
                    raise StagingError(f"upload of {n} failed: {text[:300]}")
            remote = parse_upload(results[0][0], host)
        except StagingError:
            # G-10 B (review F3): the listings ran in this session; their files go before the error is raised
            # (the run's scratch dir goes with core.staging_cleanup)
            self._drop_listings(host, host_os, pre_listing)
            raise
        return Staged(host=host, host_os=host_os, scratch=scratch, remote_path=remote, canary=canary,
                      files=names, log=log, pre=pre, pre_listing=pre_listing, host_arch=dict(host_arch),
                      carrier_header=carrier_header(local))

    def _drop_listings(self, host: str, host_os: str, pre_listing: dict[str, Any] | None) -> None:
        """Remove the pre-listing files of a staging that failed (best effort: the staging error is the record's)."""
        pl = pre_listing or {}
        drops = [("run_cmd", {"command": hygiene.temp_drop_command(host_os, t["token"], t.get("path") or ""),
                              "host": host, "timeout": 60})
                 for t in [pl] + list(pl.get("temp") or []) if t.get("sha256") and t.get("token")]
        if drops:
            try:
                self._call(drops)
            except Exception:  # noqa: BLE001 - best effort
                pass

    def _temp_listing(self, root: str, token: str, text: str, err: bool) -> dict[str, Any]:
        """The pre-listing record of one temp root: listed, skipped (``same-dir`` / ``no-dir``) or failed."""
        a = hygiene.parse(text)
        if not err and a.end and a.err in hygiene.TEMP_SKIP:
            return {"root": root, "skipped": a.err}
        if err or not a.end or a.pre is None or a.pre[1] == "-":
            return {"root": root, "token": token, "error": f"pre-listing failed: {text[-300:]}"}
        self._own_paths.update((a.pre[2], a.pre[2] + ".ids"))
        return {"root": root, "token": token, "count": a.pre[0], "sha256": a.pre[1], "path": a.pre[2]}

    def snapshot(self, staged: Staged, since: int | None = None) -> tuple[iso.Snapshot, str]:
        """Process / file / autostart snapshot of the run's host (see :mod:`isolation`); -> (snapshot, error)."""
        nonce = iso.new_nonce()
        cmd = iso.snapshot_command(staged.host_os, since, nonce)
        try:
            [(text, err)] = self._call([("run_cmd", {"command": cmd, "host": staged.host, "timeout": 120})])
        except Exception as e:  # noqa: BLE001 - isolation reports, never raises
            return iso.Snapshot(), f"{type(e).__name__}: {e}"
        if err:
            return iso.parse_snapshot(text), f"snapshot failed: {text[-300:]}"
        return self._whole(text, staged.host, nonce)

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
                               "autostart_removed": [], "remaining": 0, "error": pre_err}
        if pre_err:
            return out
        since = (pre.t or 0) - 1
        staged.iso_since = since
        post, err = self.snapshot(staged, since=since)
        err = err or iso.source_regress(pre, post)     # fix round 5: a source the run switched off
        if err:
            out["error"] = err
            return out
        d = iso.diff(pre, post, run_s, markers)
        d["files"] = [f for f in d["files"] if not self._own_path(f["path"])]
        # A leftover already carried from an earlier run is not this run's (the 1 s slack of ``since``).
        old_paths = {c["path"] for c in carried if "path" in c}
        d["files"] = [f for f in d["files"] if f["path"] not in old_paths]
        out.update(d)
        kill = [p["pid"] for p in d["processes"] if p["attributable"] or (exclusive and not p.get("service"))]
        # Home files hold the lab's own tool state: removed only when they name the run, never wholesale.
        rm = [f["path"] for f in d["files"] if (f["attributable"] or (exclusive and f["area"] == "work"))
              and iso.removable(f["path"], f["area"], staged.host_os)]
        # Autostart entries: removed only when attributable (never wholesale, also not with --lab-exclusive: they
        # may be the lab's own configuration); each removal re-checks the entry first (isolation.py).
        rms = iso.removal_items(pre, post)
        auto_rm = [dict(rms[a["entry"]], i=n) for n, a in enumerate(d["autostart"])
                   if a["attributable"] and a["entry"] in rms]
        ops = []
        if kill:
            ops.append(("run_cmd", {"command": iso.kill_command(staged.host_os, kill), "host": staged.host,
                                    "timeout": 30}))
        rm_at = len(ops)
        for c in iso.autostart_remove_commands(staged.host_os, auto_rm):
            ops.append(("run_cmd", {"command": c, "host": staged.host, "timeout": 60}))
        rm_to = len(ops)
        auto_rm_entries = [d["autostart"][r["i"]]["entry"] for r in auto_rm]
        for i in range(0, len(rm), 50):
            ops.append(("run_cmd", {"command": iso.remove_command(staged.host_os, rm[i:i + 50]),
                                    "host": staged.host, "timeout": 60}))
        if ops:
            # Verify in the same session: what is still there after the removal counts as remaining.
            vn = iso.new_nonce()
            ops.append(("run_cmd", {"command": iso.snapshot_command(staged.host_os, since, vn), "host": staged.host,
                                    "timeout": 120}))
            try:
                res = self._call(ops)
                ctext, cerr = res[-1]
                check, why = self._whole(ctext, staged.host, vn)
                why = why or iso.source_regress(pre, check)
                if cerr or why:
                    out["error"] = f"verification snapshot failed: {why or ctext[-300:]}"[:400]
                    kill, rm, auto_rm_entries = [], [], []
                else:
                    kill = [p for p in kill if p not in check.procs]
                    still = set(check.files) | set(check.home_files)
                    rm = [f for f in rm if f not in still]
                    still_auto = {a[:300] for a in check.autostart}
                    # fix round 5 (pol-rev10 F5): removed = the removal answered MASTRMA-OK for it AND the check
                    # snapshot no longer lists it
                    oks = iso.removal_oks("\n".join(t for t, e in res[rm_at:rm_to] if not e))
                    auto_rm_entries = [d["autostart"][r["i"]]["entry"] for r in auto_rm
                                       if r["i"] in oks and d["autostart"][r["i"]]["entry"] not in still_auto]
            except Exception as e:  # noqa: BLE001
                out["error"] = f"removal failed: {type(e).__name__}: {e}"
                kill, rm, auto_rm_entries = [], [], []
        else:
            auto_rm_entries = []
        out["killed"], out["removed"] = kill, rm
        out["autostart_removed"] = auto_rm_entries
        left = ([{k: p[k] for k in ("pid", "args", "cwd")} for p in d["processes"] if p["pid"] not in kill]
                + [{"path": f["path"]} for f in d["files"] if f["path"] not in rm]
                + [{"autostart": a["entry"]} for a in d["autostart"] if a["entry"] not in auto_rm_entries])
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

    def _own_path(self, path: str) -> bool:
        return path in self._own_paths or path.lower() in {p.lower() for p in self._own_paths if "\\" in p}

    def clean_between(self, staged: Staged, isolation: dict[str, Any] | None = None,
                      own: list[str] | None = None,
                      own_temp: dict[str, list[str]] | None = None) -> dict[str, Any]:
        """Remove the top-level entries of labhand's working dir that are new since ``staged.pre_listing`` and
        that the run's own calls created (``own``, hygiene.own_names; None: none), under the keep rules of
        hygiene.py; entries that existed before (by name or identity) are never touched. The same for each temp
        root listed at staging (``pre_listing["temp"]``) with the run's names there (``own_temp``,
        hygiene.own_temp_names): its record is ``temp`` (one per root), a failure there is also ``error``. With the run's
        ``isolation`` record, its leftover files that went with a removed entry count as removed, and they
        leave the host's carried list. Never raises: a failure is the record's ``error`` (a signal of the run)."""
        pl = staged.pre_listing
        out: dict[str, Any] = {"enabled": True, "ok": False, "pre_count": None, "new": 0, "removed": 0,
                               "remaining": 0, "skipped": 0, "own": len(own or []), "entries": [], "error": ""}
        if not pl:
            out["error"] = "no pre-listing"
            return out
        if pl.get("error"):
            out["error"] = str(pl["error"])[:400]
            # no removal runs: the temp roots' pre-listing files go (they would stay in the temp dir)
            drops = [("run_cmd", {"command": hygiene.temp_drop_command(staged.host_os, t["token"], t.get("path") or ""),
                                  "host": staged.host, "timeout": 60})
                     for t in pl.get("temp") or [] if t.get("sha256")]
            if drops:
                try:
                    self._call(drops)
                except Exception:  # noqa: BLE001 - best effort, the error is already the record's
                    pass
            return out
        out["pre_count"] = pl.get("count")
        try:
            data = hygiene.own_list_bytes(own or [], staged.host_os)
            rel = hygiene.own_list_name(staged.scratch, pl["token"])
            st = pl.get("start")
            cmd = hygiene.post_command(staged.host_os, pl["token"], pl["sha256"], rel,
                                       hashlib.sha256(data).hexdigest(),
                                       since=st if type(st) is int and st >= 0 else None)
            fold = (isinstance(isolation, dict) and isolation.get("ok") and staged.iso_since is not None
                    and any(f["path"] not in (isolation.get("removed") or []) for f in isolation.get("files") or []))
            with tempfile.TemporaryDirectory(prefix="mastbench-own-") as td:
                lp = Path(td) / "own"
                lp.write_bytes(data)
                # The list goes into the run's scratch dir (it existed before the pre-listing, so it is never
                # a new entry; cleanup() removes it with the dir).
                ops = [("upload_file", {"local_path": str(lp), "name": rel, "host": staged.host}),
                       ("run_cmd", {"command": cmd, "host": staged.host, "timeout": 600})]
                temp = [t for t in pl.get("temp") or [] if t.get("sha256")]
                mine = hygiene.runner_temp_names([pl.get("path")] + [t.get("path") for t in temp])
                for i, t in enumerate(temp):
                    tdata = hygiene.own_temp_list_bytes((own_temp or {}).get(t["root"], []), staged.host_os)
                    trel = hygiene.own_list_name(staged.scratch, t["token"])
                    tp = Path(td) / f"own-{i}"
                    tp.write_bytes(tdata)
                    ops += [("upload_file", {"local_path": str(tp), "name": trel, "host": staged.host}),
                            ("run_cmd", {"command": hygiene.post_command(
                                staged.host_os, t["token"], t["sha256"], trel, hashlib.sha256(tdata).hexdigest(),
                                t["root"], mine), "host": staged.host, "timeout": 600})]
                if fold:
                    fn = iso.new_nonce()
                    ops.append(("run_cmd", {"command": iso.snapshot_command(staged.host_os, staged.iso_since, fn),
                                            "host": staged.host, "timeout": 120}))
                res = self._call(ops)
        except Exception as e:  # noqa: BLE001 - hygiene reports, never raises
            out["error"] = f"removal failed: {type(e).__name__}: {e}"[:400]
            return out
        utext, uerr = res.pop(0)
        text, err = res.pop(0)
        tres = [(res.pop(0), res.pop(0)) for _ in temp]
        res.insert(0, (text, err))
        out.update(hygiene.removal_record(hygiene.parse(text), f"labhand error: {text[-300:]}" if err else ""))
        if uerr or not utext.startswith("uploaded "):
            # the host then finds no list and removes nothing (own-list-missing-or-changed)
            out["error"] = f"own-names upload failed: {utext[:200]}; " + str(out.get("error") or "")
            out["ok"] = False
        recs = iter(tres)
        out["temp"] = []
        for t in pl.get("temp") or []:
            if not t.get("sha256"):
                out["temp"].append({"root": t.get("root"), "skipped": t.get("skipped", ""),
                                    "error": t.get("error", "")})
                continue
            (tu, tue), (tt, tte) = next(recs)
            r = hygiene.removal_record(hygiene.parse(tt), f"labhand error: {tt[-300:]}" if tte else "")
            if tue or not tu.startswith("uploaded "):
                r["error"], r["ok"] = f"own-names upload failed: {tu[:200]}; " + str(r.get("error") or ""), False
            out["temp"].append({"root": t["root"], **r})
        bad = [f"temp {t['root']}: {t['error']}" for t in out["temp"] if t.get("error")]
        if bad:
            out["error"] = "; ".join(([str(out["error"])] if out.get("error") else []) + bad)[:800]
            out["ok"] = False
        if fold and len(res) > 1:
            ctext, cerr = res[1]
            check, why = self._whole(ctext, staged.host, fn)
            # only a complete check snapshot may say a file is gone (a cut one reads as an empty host)
            if not cerr and not why and len(check.files) < iso.MAX_FILES:
                still = set(check.files) | set(check.home_files)
                done = set(isolation.get("removed") or [])
                gone = [f["path"] for f in isolation["files"] if f["path"] not in done and f["path"] not in still]
                if gone:
                    isolation["removed"] = list(isolation.get("removed") or []) + gone
                    isolation["remaining"] = max(0, int(isolation.get("remaining") or 0) - len(gone))
                    g = set(gone)
                    self._carried[staged.host] = [c for c in self._carried.get(staged.host, [])
                                                  if c.get("path") not in g]
                out["isolation_files_removed"] = len(gone)
        return out

    def revert(self, host: str, timeout: int = 600, ssh_wait: float = 300.0,
               sleep: Any = None) -> dict[str, Any]:
        """``--revert disposable``: labhand's ``vm_revert(host)`` (UTM: stop, then a new disposable session on
        the saved disk; it waits for SSH itself), then wait until ``run_cmd`` answers on the host. Takes
        minutes on the real lab. Never raises."""
        import time as _time
        sleep = sleep or _time.sleep
        t0 = _time.monotonic()
        out: dict[str, Any] = {"host": host, "ok": False, "output": "", "ssh_ok": False, "error": ""}
        probe = ("run_cmd", {"command": REVERT_PROBE, "host": host, "timeout": 30})
        try:
            [(text, err), (ptext, perr)] = self._call([("vm_revert", {"host": host, "timeout": timeout}), probe])
        except Exception as e:  # noqa: BLE001
            out["error"] = f"vm_revert failed: {type(e).__name__}: {e}"[:400]
            out["elapsed_s"] = round(_time.monotonic() - t0, 3)
            return out
        out["output"] = text[-500:]
        if err:
            out["error"] = f"vm_revert failed: {text[-300:]}"
        else:
            up = REVERT_UP in ptext and not perr
            while not up and _time.monotonic() - t0 < ssh_wait:
                sleep(5)
                try:
                    [(ptext, perr)] = self._call([probe])
                    up = REVERT_UP in ptext and not perr
                except Exception:  # noqa: BLE001 - not up yet
                    up = False
            out["ssh_ok"] = up
            if not up:
                out["error"] = f"host did not answer run_cmd within {ssh_wait:.0f}s after vm_revert"
        out["ok"] = not out["error"]
        out["elapsed_s"] = round(_time.monotonic() - t0, 3)
        return out

    def sweep(self, host: str, host_os: str, older_than_hours: float, apply: bool = False) -> dict[str, Any]:
        """``lab-clean``: top-level entries of labhand's working dir on ``host`` whose newest modification time
        in their tree is more than ``older_than_hours`` ago (the host's clock). Dry run (default): listed;
        ``apply``: removed (another bench run's ``mastbench-*`` dir, labhand scratch names ``_*`` and Windows
        alias names are kept). Never raises: a bad ``older_than_hours`` (negative, NaN, infinite) is the error."""
        out: dict[str, Any] = {"host": host, "host_os": host_os, "older_than_hours": older_than_hours,
                               "apply": apply, "count": None, "entries": [], "ok": False, "error": ""}
        try:
            h = float(older_than_hours)
            if not math.isfinite(h) or h < 0 or h > MAX_OLDER_THAN_H:
                raise ValueError(f"older_than_hours must be a finite number in 0..{MAX_OLDER_THAN_H}")
            secs = int(h * 3600)
        except (TypeError, ValueError, OverflowError) as e:
            out["error"] = f"{type(e).__name__}: {e}"[:400]
            return out
        self._sweep_wd(out, host, host_os, secs, apply)
        # the lab user's temp dirs: only old entries of this user that hold a bench artefact
        out["temp"] = [self._sweep_temp(host, host_os, root, secs, apply) for root in hygiene.temp_roots(host_os)]
        bad = [f"temp {t['root']}: {t['error']}" for t in out["temp"] if t.get("error")]
        if bad:
            out["error"] = "; ".join(([out["error"]] if out["error"] else []) + bad)[:800]
        for e in out["entries"] + [x for t in out["temp"] for x in t.get("entries") or []]:
            if "mtime" in e and out.get("host_time"):
                e["age_h"] = round((out["host_time"] - e["mtime"]) / 3600, 1)
            e["kept"] = hygiene.skip_reason(e["name"], host_os) or hygiene.check_name(e["name"], host_os) or ""
        out["ok"] = not out["error"]
        return out

    def _sweep_wd(self, out: dict[str, Any], host: str, host_os: str, secs: int, apply: bool) -> None:
        """lab-clean in labhand's working dir; fills ``out``."""
        try:
            if apply or host_os == "windows":
                path = ""
                cmd = (hygiene.windows_sweep_command(secs, apply) if host_os == "windows"
                       else hygiene.linux_sweep_command(secs, True, f"/tmp/.wd-{hygiene.new_token()}"))
                [(text, err)] = self._call([("run_cmd", {"command": cmd, "host": host, "timeout": 600})])
                a = hygiene.parse(text)
                out["host_time"] = a.t
                if apply:
                    r = hygiene.removal_record(a, f"labhand error: {text[-300:]}" if err else "")
                    out.update(r, count=r["new"])
                    return
                out["entries"] = a.entries
                out["count"] = a.pre[0] if a.pre else None
                out["error"] = "" if (a.end and a.pre and not err) else f"listing failed: {text[-300:]}"
                out["listed_all"] = out["count"] is not None and len(a.entries) >= out["count"]
            else:
                path = f"/tmp/.wd-{hygiene.new_token()}"
                [(text, err)] = self._call([("run_cmd", {"command": hygiene.linux_sweep_command(secs, False, path),
                                                         "host": host, "timeout": 600})])
                a = hygiene.parse(text)
                out["host_time"] = a.t
                if err or not a.end or not a.pre:
                    out["error"] = f"listing failed: {text[-300:]}"
                    return
                out["count"] = n = a.pre[0]
                ops = [("run_cmd", {"command": hygiene.linux_page_command(path, i, hygiene.MAX_SHOWN), "host": host,
                                    "timeout": 120}) for i in range(1, n + 1, hygiene.MAX_SHOWN)]
                ops.append(("run_cmd", {"command": hygiene.linux_drop_command(path), "host": host, "timeout": 60}))
                res = self._call(ops)
                for ptext, perr in res[:-1]:
                    pa = hygiene.parse(ptext)
                    if perr or not pa.end:
                        out["error"] = f"listing page failed: {ptext[-300:]}"
                    out["entries"] += pa.entries
                out["listed_all"] = len(out["entries"]) >= n
        except Exception as e:  # noqa: BLE001
            out["error"] = f"{type(e).__name__}: {e}"[:400]

    def _sweep_temp(self, host: str, host_os: str, root: str, secs: int, apply: bool) -> dict[str, Any]:
        """lab-clean in one temp root (hygiene.linux_temp_sweep_command / windows_sweep_command with ``root``)."""
        out: dict[str, Any] = {"root": root, "count": None, "entries": [], "error": ""}
        try:
            cmd = (hygiene.windows_sweep_command(secs, apply, root) if host_os == "windows"
                   else hygiene.linux_temp_sweep_command(secs, apply, root))
            [(text, err)] = self._call([("run_cmd", {"command": cmd, "host": host, "timeout": 600})])
        except Exception as e:  # noqa: BLE001
            out["error"] = f"{type(e).__name__}: {e}"[:400]
            return out
        a = hygiene.parse(text)
        if not err and a.end and a.err in hygiene.TEMP_SKIP:
            return {"root": root, "skipped": a.err, "count": 0, "entries": [], "error": ""}
        if apply:
            r = hygiene.removal_record(a, f"labhand error: {text[-300:]}" if err else "")
            out.update(r, count=r["new"])
            return out
        out["entries"] = a.entries
        out["count"] = a.pre[0] if a.pre else None
        out["error"] = "" if (a.end and a.pre and not err) else f"listing failed: {text[-300:]}"
        out["listed_all"] = out["count"] is not None and len(a.entries) >= out["count"]
        return out

    def cleanup(self, staged: Staged) -> dict[str, Any]:
        cmd = cleanup_command(staged.scratch, staged.host_os)
        try:
            [(text, err)] = self._call([("run_cmd", {"command": cmd, "host": staged.host, "timeout": 60})])
        except Exception as e:  # noqa: BLE001 - cleanup reports, never raises
            return {"ok": False, "command": cmd, "error": f"{type(e).__name__}: {e}"}
        return {"ok": (CLEANUP_MARK in text) and not err, "command": cmd, "output": text[-500:]}
