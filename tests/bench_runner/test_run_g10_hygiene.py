"""G-10 lab hygiene: the run start sudo check (A), a dirty run stops the bench (B), entries in the shared working
dir (C). docs/BENCH.md, "Lab hygiene". Stub lab / real bash on the host; no VM is touched."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mast.bench import __main__ as M
from mast.bench import scoring
from mast.bench.runner import config as C
from mast.bench.runner import core, hygiene as H
from mast.bench.runner.agents import ScriptedAgent
from mast.bench.runner.lab import LabhandLab, Staged
from mast.bench.runner.stubs import make_fake_manifest

from test_run_bench_lab_clean import _own_file, _shims, carriers, lab_for, make_old  # noqa: E402

FINAL = '```json\n{"verdict": "malicious", "behaviors": []}\n```'
STRINGS = [("run_cmd", {"command": "strings {path}", "host": "{host}"})]
HAS_BASH = shutil.which("bash") is not None and (shutil.which("shasum") or shutil.which("sha256sum"))


def _set_host(lab_root: Path, sudo: str | None = None, uid: str | None = None, host: str = "kali") -> None:
    d = lab_root / host
    d.mkdir(parents=True, exist_ok=True)
    if sudo is not None:
        (d / "sudo").write_text(sudo)
    if uid is not None:
        (d / "uid").write_text(uid)


def _bench(tmp_path, agent=None, n=2, name="b", lab_root=None, **opts):
    cs, mdir = carriers(tmp_path / name, fmt_not="pe")
    lab_root = lab_root or tmp_path / name / "lab"
    pairs = [(c, "direct") for c in cs[:n]]
    lines: list[str] = []
    res = core.run_bench(pairs=pairs, manifest_dir=mdir, build_id="fake",
                         agent=agent or ScriptedAgent(STRINGS, final=FINAL), lab=lab_for(lab_root),
                         out_dir=tmp_path / name / "out", run_id="g10", opts=core.RunOptions(timeout=120, **opts),
                         progress=lines.append)
    return res, [json.loads(x) for x in res.read_text().splitlines()], lines, pairs, mdir


# ================================================================================================ A: sudo
def _sudo_env(tmp_path: Path, sudo_rc: int | None, sudo_body: str = "", doas_rc: int | None = None
              ) -> tuple[dict[str, str], Path]:
    """A PATH with only the tools the check needs, plus a ``sudo`` shim (exit ``sudo_rc``; None: no sudo; or
    ``sudo_body``) and a ``doas`` shim (``doas_rc``) that log their arguments: the check runs ``true`` at most."""
    d = tmp_path / "subin"
    d.mkdir()
    for t in ("id", "tr", "grep"):
        exe = shutil.which(t, path="/usr/bin:/bin")
        assert exe, t
        (d / t).symlink_to(exe)
    log = tmp_path / "sudo-args"
    for name, rc, body in (("sudo", sudo_rc, sudo_body), ("doas", doas_rc, "")):
        if rc is not None or body:
            (d / name).write_text(f"#!/bin/sh\nprintf '%s %s\\n' {name} \"$*\" >> '{log}'\n"
                                  + (body or f"exit {rc}\n"))
            (d / name).chmod(0o755)
    return {"PATH": str(d), "HOME": str(d), "LC_ALL": "C"}, log


def _check(env: dict[str, str], nonce: str | None = None) -> tuple[dict, str]:
    cmd = H.linux_sudo_check_command(nonce or "")
    out = subprocess.run([shutil.which("bash"), "-c", cmd], env=env, capture_output=True, text=True, timeout=30)
    return H.parse_sudo(out.stdout, nonce=nonce), out.stdout


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("rc,want,calls", [(0, "yes", ["sudo -n true"]), (1, "no", ["sudo -n true", "sudo -n -l"]),
                                           (None, "absent", [])])
def test_g10_sudo_real_bash_check(tmp_path, rc, want, calls):
    env, log = _sudo_env(tmp_path, rc)
    got, out = _check(env, "0123456789abcdef")
    assert got["sudo"] == want and got["doas"] == "absent" and got["uid"] == os.getuid() and not got["error"], out
    assert (log.read_text().split("\n")[:-1] if log.exists() else []) == calls     # never more than `true` as root
    assert H.sudo_refusal({"checked": True, **got}) == ("" if want != "yes" else
                                                        "the lab user can run sudo without a password (sudo -n)")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("body", [
    # review F4: `Defaults listpw=always` + NOPASSWD: the listing needs a password, `sudo -n true` works
    'if [ "$2" = -l ]; then echo "sudo: a password is required" >&2; exit 1; fi\n[ "$2" = true ] && exit 0\nexit 1\n',
    # the other way round (a cached listing right, no rule for true): still yes
    '[ "$2" = -l ] && exit 0\nexit 1\n'])
def test_g10_sudo_real_bash_true_or_list_counts(tmp_path, body):
    env, _ = _sudo_env(tmp_path, None, sudo_body=body)
    got, out = _check(env)
    assert got["sudo"] == "yes", out
    assert H.sudo_refusal({"checked": True, **got}).startswith("the lab user can run sudo without a password")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("rc,want", [(0, "yes"), (1, "no"), (None, "absent")])
def test_g10_sudo_real_bash_doas(tmp_path, rc, want):
    """Review F5: passwordless doas (no sudo on the host) is checked and refused like sudo."""
    env, log = _sudo_env(tmp_path, None, doas_rc=rc)
    got, out = _check(env)
    assert got["sudo"] == "absent" and got["doas"] == want, out
    assert (log.read_text().split("\n")[:-1] if log.exists() else []) == (["doas -n true"] if rc is not None else [])
    assert H.sudo_refusal({"checked": True, **got}) == (
        "the lab user can run doas without a password (doas -n)" if want == "yes" else "")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_g10_sudo_real_bash_forged_line_from_shell_startup(tmp_path):
    """Review F7: a line printed by the shell's start-up (BASH_ENV here, ~/.bashrc under sshd) cannot forge the
    answer: it does not know this call's nonce; without a nonce two answer lines are 'unknown' (refused)."""
    env, _ = _sudo_env(tmp_path, 0)
    rc = tmp_path / "bashrc"
    rc.write_text("echo 'MASTSU-R 1000 no none'\necho 'MASTSU-R ffffffffffffffff 1000 no none absent'\n")
    env["BASH_ENV"] = str(rc)
    got, out = _check(env, "0123456789abcdef")
    assert "MASTSU-R ffffffffffffffff" in out and got["sudo"] == "yes" and got["uid"] == os.getuid(), out
    two = H.parse_sudo(out)
    assert two["sudo"] is None and "2 answer lines" in two["error"] and "unknown" in H.sudo_refusal(
        {"checked": True, **two})


def test_g10_sudo_parse_and_refusal_rules():
    n = "0123456789abcdef"
    assert H.parse_sudo(f"noise\nMASTSU-R {n} 1000 no wheel,sudo, absent\n", nonce=n)["groups"] == ["wheel", "sudo"]
    assert H.parse_sudo(H.linux_sudo_check_command(n), nonce=n)["sudo"] is None       # labhand's echo of the command
    assert H.parse_sudo(f"MASTSU-R {n} 1000 yes none absent", call_error=True)["sudo"] is None
    assert H.parse_sudo(f"MASTSU-R {n} 1000 yes none absent", nonce="f" * 16)["sudo"] is None   # another call's
    assert H.parse_sudo("MASTSU-R 1000 no none")["sudo"] is None                       # the old, nonce-less form
    dup = f"MASTSU-R {n} 1000 no none absent\nMASTSU-R {n} 0 yes sudo absent\n"
    assert H.parse_sudo(dup, nonce=n)["sudo"] is None                                   # exactly one line counts
    with pytest.raises(ValueError):
        H.linux_sudo_check_command("x; reboot")
    assert "root" in H.sudo_refusal({"checked": True, "uid": 0, "sudo": "absent"})
    assert "unknown" in H.sudo_refusal({"checked": True, "uid": None, "sudo": None, "error": "timeout"})
    assert H.sudo_refusal({"checked": True, "uid": 1000, "sudo": "no", "doas": "absent"}) == ""
    assert "doas" in H.sudo_refusal({"checked": True, "uid": 1000, "sudo": "absent", "doas": "yes"})
    assert H.sudo_refusal({"checked": False, "host_os": "windows", "why": "sudo check is Linux only"}) == ""
    assert H.sudo_refusal({"checked": False, "host_os": "linux", "why": "x"}) == "not checked (x)"


@pytest.mark.parametrize("sudo,uid", [("yes", "1000"), ("no", "0"), ("silent", "1000")])
def test_g10_sudo_refuses_to_start_without_flag(tmp_path, sudo, uid):
    _set_host(tmp_path / "b" / "lab", sudo, uid)
    with pytest.raises(core.LabStartRefused, match="--lab-allow-sudo"):
        _bench(tmp_path)
    assert not (tmp_path / "b" / "out" / "g10").exists()             # nothing run, no run dir


def test_g10_sudo_allowed_with_flag_is_recorded(tmp_path):
    _set_host(tmp_path / "b" / "lab", "yes")
    res, recs, lines, _, _ = _bench(tmp_path, n=1, allow_sudo=True)
    assert [r["status"] for r in recs] == ["ok"]
    meta = json.loads((res.parent / "meta.json").read_text())
    sc = meta["lab_start_check"]
    assert sc["allow_sudo"] is True and sc["refused"] == ["kali: the lab user can run sudo without a password (sudo -n)"]
    assert sc["hosts"][0]["sudo"] == "yes" and sc["hosts"][0]["uid"] == 1000
    assert any("WARNING: --lab-allow-sudo" in x for x in lines)


def test_g10_sudo_clean_host_runs_and_meta_records_it(tmp_path):
    res, recs, lines, _, _ = _bench(tmp_path, n=1)
    sc = json.loads((res.parent / "meta.json").read_text())["lab_start_check"]
    assert sc["refused"] == [] and sc["allow_sudo"] is False
    assert [(h["host"], h["checked"], h["sudo"], h["uid"]) for h in sc["hosts"]] == [("kali", True, "no", 1000)]
    assert any(x.startswith("lab start check kali: uid=1000 sudo=no") for x in lines)


def test_g10_sudo_cli_refusal_exit_and_flag(tmp_path, capsys):
    mpath = make_fake_manifest(tmp_path / "b")
    doc = json.loads(Path(mpath).read_text())
    cid = next(c["id"] for c in doc["carriers"] if c["format"] != "pe")
    _set_host(tmp_path / "lab", "yes")
    argv = ["run", "--manifest", str(mpath), "--agent", "demo", "--lab", "stub", "--stub-root", str(tmp_path / "lab"),
            "--out", str(tmp_path / "out"), "--ids", cid, "--modes", "direct"]
    assert M.main(argv + ["--run-id", "r1"]) == 2
    err = capsys.readouterr().err
    assert "REFUSED" in err and "sudo" in err and not (tmp_path / "out" / "r1").exists()
    assert M.main(argv + ["--run-id", "r2", "--lab-allow-sudo"]) == 0
    meta = json.loads((tmp_path / "out" / "r2" / "meta.json").read_text())
    assert meta["lab_allow_sudo"] is True and meta["lab_start_check"]["hosts"][0]["sudo"] == "yes"


def test_g10_sudo_ssh_backend_and_windows_host(tmp_path):
    from mast.bench.runner.stubs import StubLab
    lab = StubLab(tmp_path / "s")
    _set_host(tmp_path / "s", "yes")
    assert lab.start_check("kali", "linux")["sudo"] == "yes"
    assert lab.start_check("windows", "windows") == {"host": "windows", "host_os": "windows", "checked": False,
                                                    "why": "sudo check is Linux only"}



def test_g10_sudo_backend_without_start_check_fails_closed():
    """Review F6: a lab backend without ``start_check`` (written before G-10) on a non-Windows host is refused
    unless --lab-allow-sudo (then a WARNING); a Windows host stays unchecked and allowed."""
    class NoCheck:
        def __init__(self, os_):
            self.os_ = os_

        def host_for(self, fmt):
            return "h", self.os_
    pairs = [({"format": "elf"}, "direct")]
    [c] = core.start_checks(NoCheck("linux"), pairs)
    assert c["checked"] is False and H.sudo_refusal(c) == "not checked (the lab backend has no start check)"
    with pytest.raises(core.LabStartRefused, match="not checked"):
        core.check_lab_start(NoCheck("linux"), pairs, core.RunOptions())
    lines: list[str] = []
    st = core.check_lab_start(NoCheck("linux"), pairs, core.RunOptions(allow_sudo=True), progress=lines.append)
    assert st["refused"] == ["h: not checked (the lab backend has no start check)"]
    assert any(x.startswith("WARNING: --lab-allow-sudo") for x in lines)
    assert core.check_lab_start(NoCheck("windows"), pairs, core.RunOptions())["refused"] == []


@pytest.mark.parametrize("sudo,doas,extra,refused", [
    ("no", "yes", "", "the lab user can run doas without a password (doas -n)"),
    # a forged "no" line before the real "yes" answer: another nonce, it does not count
    ("yes", "absent", "MASTSU-R 0123456789abcdef 1000 no none absent\n",
     "the lab user can run sudo without a password (sudo -n)"),
])
def test_g10_sudo_stub_doas_and_forged_line(tmp_path, sudo, doas, extra, refused):
    """Review F5 / F7 through the stub lab: doas is refused like sudo; a forged line before the answer does not
    count (the stub answers with the nonce of the call)."""
    from mast.bench.runner.stubs import StubLab
    _set_host(tmp_path / "s", sudo)
    (tmp_path / "s" / "kali" / "doas").write_text(doas)
    (tmp_path / "s" / "kali" / "sudo-extra").write_text(extra)
    c = StubLab(tmp_path / "s").start_check("kali", "linux")
    assert c["sudo"] == sudo and c["doas"] == doas and H.sudo_refusal(c) == refused


def test_g10_sudo_ssh_backend_through_fake_ssh(tmp_path, monkeypatch):
    """The ssh backend sends the same check (one run_cmd in the scratch root)."""
    from mast.bench.runner.sshlab import SshConfig, SshLab
    seen = []

    def fake_remote(cfg, cwd, command, timeout=120, stdin=None):
        seen.append((cwd, command))
        n = re.search(r'MASTSU""-R ([0-9a-f]{16}) ', command).group(1)
        return 0, f"MASTSU-R {n} 1001 yes sudo absent\n".encode(), b""
    monkeypatch.setattr("mast.bench.runner.sshlab.run_remote", fake_remote)
    lab = SshLab(SshConfig(target="u@h.invalid", root="/srv/mastlab", label="vm1"))
    c = lab.start_check("vm1", "linux")
    assert c["sudo"] == "yes" and c["uid"] == 1001 and c["groups"] == ["sudo"]
    [(cwd, cmd)] = seen
    n = re.search(r'MASTSU""-R ([0-9a-f]{16}) ', cmd).group(1)
    assert cwd == "/srv/mastlab" and cmd == H.linux_sudo_check_command(n)


# ========================================================================================= B: dirty stop
def _stuck_in_scratch(lab_root: Path):
    """An agent that leaves a dir in the run's scratch dir it cannot remove (as a root-owned one after sudo)."""
    s = lab_root / "kali" / "samples"

    def fn():
        [scratch] = [p for p in s.glob("mastbench-*") if p.is_dir()]
        (scratch / "rootish" / "ro").mkdir(parents=True)
        (scratch / "rootish" / "ro" / "f").write_text("x")
        (scratch / "rootish" / "ro").chmod(0o500)
    return fn


def _unstick(lab_root: Path) -> None:
    for p in (lab_root / "kali" / "samples").glob("mastbench-*/rootish/ro"):
        p.chmod(0o700)


def _agent_once(fn) -> ScriptedAgent:
    done = []

    def final(st):
        if not done:
            done.append(1)
            fn()
        return FINAL
    return ScriptedAgent(STRINGS, final=final, name="sudoer")


@pytest.mark.skipif(os.geteuid() == 0, reason="root removes read-only dirs")
def test_g10_dirty_stop_failed_cleanup_stops_then_resume(tmp_path):
    lab_root = tmp_path / "b" / "lab"
    try:
        res, recs, lines, pairs, mdir = _bench(tmp_path, agent=_agent_once(_stuck_in_scratch(lab_root)))
    finally:
        _unstick(lab_root)
    assert [r["status"] for r in recs] == ["ok", "not_run"]
    r1 = recs[0]
    assert r1["cleanup"]["ok"] is False and r1["dirty"]["reasons"][0].startswith("scratch dir not removed")
    assert r1["dirty"]["paths"] == [r1["remote_path"].rsplit("/", 1)[0]]
    meta = json.loads((res.parent / "meta.json").read_text())
    assert meta["stopped"]["not_done"] == [2] and meta["stopped"]["dirty"]["idx"] == 1
    assert "not clean" in meta["stopped"]["reason"] and r1["dirty"]["paths"][0] in meta["stopped"]["reason"]
    assert any("DIRTY" in x for x in lines) and any("--resume" in x for x in lines)
    # scoring: the dirty run keeps its score, and is flagged in summary and report
    summary, rp = scoring.report(res.parent)
    assert summary["lab_dirty_runs"] == [1] and summary["after_dirty_runs"] == []
    text = rp.read_text()
    assert "## Lab not clean after a run (G-10)" in text and "lab not clean after the run" in text
    # the operator cleaned the host: --resume runs the rest
    shutil.rmtree(next((lab_root / "kali" / "samples").glob("mastbench-*")))
    res2 = core.run_bench(pairs=pairs, manifest_dir=mdir, build_id="fake", agent=ScriptedAgent(STRINGS, final=FINAL),
                          lab=lab_for(lab_root), out_dir=tmp_path / "b" / "out", run_id="g10",
                          opts=core.RunOptions(timeout=120), resume=True)
    eff, _ = scoring.effective_records(scoring.load_results(res2))
    assert [r["status"] for r in eff] == ["ok", "ok"]
    assert "stopped" not in json.loads((res.parent / "meta.json").read_text())


@pytest.mark.skipif(os.geteuid() == 0, reason="root removes read-only dirs")
def test_g10_dirty_stop_resume_runs_are_not_after_dirty(tmp_path):
    """Review F2: after a dirty stop, the operator's cleanup and --resume, the resumed runs did not start on a
    dirty host and were not run with --lab-continue-dirty: no ``after_dirty`` in their records, none in
    summary.json, and the report does not call them doubtful (scored from results.jsonl alone)."""
    lab_root = tmp_path / "b" / "lab"
    try:
        res, recs, _, pairs, mdir = _bench(tmp_path, agent=_agent_once(_stuck_in_scratch(lab_root)))
    finally:
        _unstick(lab_root)
    assert [r["status"] for r in recs] == ["ok", "not_run"]
    shutil.rmtree(next((lab_root / "kali" / "samples").glob("mastbench-*")))
    core.run_bench(pairs=pairs, manifest_dir=mdir, build_id="fake", agent=ScriptedAgent(STRINGS, final=FINAL),
                   lab=lab_for(lab_root), out_dir=tmp_path / "b" / "out", run_id="g10",
                   opts=core.RunOptions(timeout=120), resume=True)
    assert not any("after_dirty" in json.loads(x) for x in res.read_text().splitlines())
    summary, rp = scoring.report(res.parent)
    assert summary["lab_dirty_runs"] == [1] and summary["after_dirty_runs"] == []
    text = rp.read_text()
    assert "--lab-continue-dirty" not in text and "no valid run started after them" in text


@pytest.mark.skipif(os.geteuid() == 0, reason="root removes read-only dirs")
def test_g10_dirty_stop_continue_flag_keeps_going_and_flags_later_runs(tmp_path):
    lab_root = tmp_path / "b" / "lab"
    try:
        res, recs, _, _, _ = _bench(tmp_path, agent=_agent_once(_stuck_in_scratch(lab_root)), continue_dirty=True)
    finally:
        _unstick(lab_root)
    assert [r["status"] for r in recs] == ["ok", "ok"] and [bool(r.get("dirty")) for r in recs] == [True, False]
    assert "after_dirty" not in recs[0] and recs[1]["after_dirty"] == 1
    assert "stopped" not in json.loads((res.parent / "meta.json").read_text())
    summary, rp = scoring.report(res.parent)
    assert summary["lab_dirty_runs"] == [1] and summary["after_dirty_runs"] == [2]
    assert "later runs #2 may have started with those leftovers" in rp.read_text()


@pytest.mark.skipif(os.geteuid() == 0, reason="root removes read-only dirs")
def test_g10_dirty_stop_clean_between_left_entry(tmp_path):
    """A new entry of the run's own that clean-between could not remove (remaining) stops the bench too."""
    lab_root = tmp_path / "b" / "lab"
    s = lab_root / "kali" / "samples"

    def stuck():
        (s / "stuck" / "ro").mkdir(parents=True)
        (s / "stuck" / "ro" / "f").write_text("x")
        (s / "stuck" / "ro").chmod(0o500)
    agent = ScriptedAgent(STRINGS + [("run_cmd", {"command": "mkdir -p stuck/ro", "host": "{host}"})],
                          final=lambda st: (stuck() if not (s / "stuck").exists() else None) or FINAL)
    try:
        res, recs, _, _, _ = _bench(tmp_path, agent=agent)
    finally:
        if (s / "stuck" / "ro").exists():
            (s / "stuck" / "ro").chmod(0o700)
    assert [r["status"] for r in recs] == ["ok", "not_run"]
    d = recs[0]["dirty"]
    assert recs[0]["cleanup"]["ok"] and d["reasons"] == ["clean-between: 1 new entry could not be removed"]
    wd = recs[0]["remote_path"].rsplit("/", 2)[0]
    assert d["paths"] == [f"{wd}/stuck"]


def _failing_stage(lab, after_upload: bool = True):
    """Review F3: the first staging fails after the uploads went through (as a failed canary.env upload)."""
    real, calls = lab.stage, []

    def stage(*a, **k):
        st = real(*a, **k)
        calls.append(st.scratch)
        if len(calls) == 1:
            raise core.StagingError("upload of canary.env failed: no space left")
        return st
    lab.stage = stage
    return calls


def test_g10_dirty_stop_staging_error_after_upload_is_cleaned(tmp_path):
    """Review F3: a staging error after the uploads still removes the run's scratch dir (``cleanup`` recorded),
    the record stays clean, and the bench goes on."""
    cs, mdir = carriers(tmp_path / "b", fmt_not="pe")
    lab_root = tmp_path / "b" / "lab"
    lab = lab_for(lab_root)
    calls = _failing_stage(lab)
    res = core.run_bench(pairs=[(c, "direct") for c in cs[:2]], manifest_dir=mdir, build_id="fake",
                         agent=ScriptedAgent(STRINGS, final=FINAL), lab=lab, out_dir=tmp_path / "b" / "out",
                         run_id="g10", opts=core.RunOptions(timeout=120))
    recs = [json.loads(x) for x in res.read_text().splitlines()]
    assert [r["status"] for r in recs] == ["staging_error", "ok"]
    assert recs[0]["cleanup"]["ok"] is True and "dirty" not in recs[0]
    assert not list((lab_root / "kali" / "samples").glob(calls[0] + "*"))


def test_g10_dirty_stop_staging_error_failed_cleanup_stops(tmp_path, monkeypatch):
    """Review F3: when that removal fails the run is dirty and the bench stops before the next run."""
    cs, mdir = carriers(tmp_path / "b", fmt_not="pe")
    lab = lab_for(tmp_path / "b" / "lab")
    _failing_stage(lab)
    monkeypatch.setattr(lab, "cleanup", lambda st: {"ok": False, "error": "rm: Permission denied"})
    res = core.run_bench(pairs=[(c, "direct") for c in cs[:2]], manifest_dir=mdir, build_id="fake",
                         agent=ScriptedAgent(STRINGS, final=FINAL), lab=lab, out_dir=tmp_path / "b" / "out",
                         run_id="g10", opts=core.RunOptions(timeout=120))
    recs = [json.loads(x) for x in res.read_text().splitlines()]
    assert [r["status"] for r in recs] == ["staging_error", "not_run"]
    assert recs[0]["dirty"]["paths"] == ["mastbench-g10-1"] and "Permission denied" in recs[0]["dirty"]["reasons"][0]
    meta = json.loads((res.parent / "meta.json").read_text())
    assert meta["stopped"]["dirty"]["idx"] == 1 and meta["stopped"]["not_done"] == [1, 2]


def test_g10_dirty_stop_staging_upload_failure_drops_listings(tmp_path, monkeypatch):
    """Review F3: LabhandLab.stage removes the pre-listing files it wrote (working dir and temp roots) before it
    raises an upload error; core then removes the scratch dir."""
    from mast.bench.runner import lab as L
    cs, mdir = carriers(tmp_path / "b", fmt_not="pe")
    lab_root = tmp_path / "b" / "lab"

    def bad(text, host):
        raise L.StagingError("unexpected upload answer: ...")
    monkeypatch.setattr(L, "parse_upload", bad)
    res = core.run_bench(pairs=[(cs[0], "direct")], manifest_dir=mdir, build_id="fake",
                         agent=ScriptedAgent(STRINGS, final=FINAL), lab=lab_for(lab_root),
                         out_dir=tmp_path / "b" / "out", run_id="g10", opts=core.RunOptions(timeout=120))
    [rec] = [json.loads(x) for x in res.read_text().splitlines()]
    assert rec["status"] == "staging_error" and rec["cleanup"]["ok"] is True and "dirty" not in rec
    assert not list((lab_root / "kali" / "samples").glob("mastbench-*"))
    assert not [p.name for p in (lab_root / "kali").rglob(".wd-*")]


def test_g10_dirty_stop_rules_unit():
    st = Staged(host="kali", host_os="linux", scratch="mastbench-x-1", remote_path="/lab/wd/mastbench-x-1/c.bin",
                canary="c")
    ok = {"cleanup": {"ok": True}, "lab_clean": {"enabled": True, "ok": True}}
    assert core.dirty_of(ok, st) is None
    assert core.dirty_of({"cleanup": {"ok": True}, "lab_clean": {"enabled": False}}, st) is None
    d = core.dirty_of({"cleanup": {"ok": False, "output": "rm: cannot remove 'x': Permission denied"},
                       "lab_clean": {"enabled": True, "ok": False, "error": "1 new entry could not be removed",
                                     "entries": [{"name": "a b", "status": "left"}, {"name": "g", "status": "gone"}],
                                     "temp": [{"root": "TMPDIR", "entries": [{"name": "t", "status": "left"}]}]}},
                     st)
    assert d["paths"] == ["/lab/wd/mastbench-x-1", "/lab/wd/a b", "$TMPDIR/t"]
    assert "Permission denied" in d["reasons"][0] and d["reasons"][1].startswith("clean-between: 1 new")
    # fails closed: a clean-between that could not run at all (no pre-listing) counts
    assert core.dirty_of({"cleanup": {"ok": True}, "lab_clean": {"enabled": True, "ok": False,
                                                                 "error": "no pre-listing"}}, st)["paths"] == []


def test_g10_dirty_stop_unavailable_run_is_not_retried_on_a_dirty_host(tmp_path, monkeypatch):
    calls = []

    def fake_run_one(**kw):
        calls.append(kw["idx"])
        return {"idx": kw["idx"], "mode": kw["mode"], "carrier": {"id": kw["carrier"]["id"]},
                "status": core.UNAVAILABLE, "unavailable": {"reason": "rate_limit"},
                "dirty": {"reasons": ["scratch dir not removed: x"], "paths": ["/lab/wd/mastbench-g10-1"]}}
    monkeypatch.setattr(core, "run_one", fake_run_one)
    cs, mdir = carriers(tmp_path, fmt_not="pe")
    res = core.run_bench(pairs=[(c, "direct") for c in cs[:2]], manifest_dir=mdir, build_id="fake",
                         agent=ScriptedAgent(STRINGS, final=FINAL), lab=lab_for(tmp_path / "lab"),
                         out_dir=tmp_path / "out", run_id="u", opts=core.RunOptions(timeout=1),
                         sleep=lambda s: pytest.fail("retried on a dirty host"))
    assert calls == [1]
    meta = json.loads((res.parent / "meta.json").read_text())
    assert meta["stopped"]["not_done"] == [1, 2]                     # the unavailable run itself is re-run too


def test_g10_dirty_stop_cli_exit_code(tmp_path, monkeypatch, capsys):
    real = core.run_one

    def dirty_run_one(**kw):
        rec = real(**kw)
        rec["dirty"] = {"reasons": ["scratch dir not removed: Permission denied"], "paths": ["/lab/wd/mastbench-x-1"]}
        return rec
    monkeypatch.setattr(core, "run_one", dirty_run_one)
    mpath = make_fake_manifest(tmp_path / "b")
    doc = json.loads(Path(mpath).read_text())
    ids = ",".join(c["id"] for c in doc["carriers"] if c["format"] != "pe")
    rc = M.main(["run", "--manifest", str(mpath), "--agent", "demo", "--lab", "stub", "--stub-root",
                 str(tmp_path / "lab"), "--out", str(tmp_path / "out"), "--run-id", "d1", "--ids", ids,
                 "--modes", "direct", "--max-runs", "2"])
    out = capsys.readouterr().out
    assert rc == 3 and "STOPPED: bench stopped after run 1: the lab host is not clean" in out
    assert "/lab/wd/mastbench-x-1" in out and "--resume" in out


def test_g10_dirty_stop_old_records_report_unchanged(tmp_path):
    """Records without the new fields score and render exactly as before (no new keys, no new section)."""
    res, recs, _, _, _ = _bench(tmp_path, n=2)
    for r in recs:
        assert "dirty" not in r
    stripped = [{k: v for k, v in r.items() if k != "lab_clean"} | {"lab_clean": {"enabled": False}} for r in recs]
    res.write_text("".join(json.dumps(r) + "\n" for r in stripped))
    summary, rp = scoring.report(res.parent)
    assert "lab_dirty_runs" not in summary
    assert "Lab not clean" not in rp.read_text() and "changed during the run" not in rp.read_text()
    for line in (res.parent / "scores.jsonl").read_text().splitlines():
        assert "lab_dirty" not in json.loads(line) and "lab_changed" not in json.loads(line)


# ===================================================================================== C: shared scratch
def _pre(wd: Path, env: dict[str, str]) -> tuple[str, H.Answer]:
    token = H.new_token()
    pre_cmd, _ = H.pre_command("linux", token, "mastbench-r-1")
    out = subprocess.run(["bash", "-c", pre_cmd], cwd=wd, env=env, capture_output=True, text=True, timeout=60)
    a = H.parse(out.stdout)
    assert a.end and a.pre, out
    return token, a


def _post(wd: Path, env: dict[str, str], token: str, a: H.Answer, own=(), since=None) -> dict:
    rel, osha = _own_file(wd, token, list(own))
    out = subprocess.run(["bash", "-c", H.post_command("linux", token, a.pre[1], rel, osha, since=since)], cwd=wd, env=env,
                         capture_output=True, text=True, timeout=60)
    r = H.removal_record(H.parse(out.stdout))
    assert r["ok"], (r, out.stderr)
    return r


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and sha256")
def test_g10_shared_scratch_real_bash_changed_preexisting_is_reported(tmp_path):
    """A shared ``mast-scratch`` that existed before the baseline (made by a setup retry) and that the run writes
    into is reported, as is a pre-existing entry the run removed; untouched entries, the bench's and labhand's
    scratch are not; nothing pre-existing is removed."""
    env = _shims(tmp_path / "bin")
    wd = tmp_path / "samples"
    wd.mkdir()
    (wd / "mastbench-r-1").mkdir()
    (wd / "mast-scratch").mkdir()
    (wd / "mast-scratch" / "crontab.txt").write_text("old")
    for n in ("untouched.txt", "gone.txt", "_lh_job"):
        (wd / n).write_text("old")
    (wd / "mastbench-other-2").mkdir()
    (wd / "deep").mkdir()
    (wd / "deep" / "sub").mkdir()
    (wd / "deep" / "sub" / "f").write_text("old")
    for p in [wd / "mast-scratch" / "crontab.txt", wd / "deep" / "sub" / "f", wd / "deep" / "sub"] + \
            [q for q in wd.iterdir()]:
        make_old(p)
    token, a = _pre(wd, env)
    time.sleep(1.1)
    (wd / "mast-scratch" / "crontab.txt").write_text("written by this run's carrier")
    (wd / "deep" / "sub" / "f").write_text("changed deep inside")   # dir mtimes unchanged: found in the tree
    (wd / "gone.txt").unlink()
    (wd / "_lh_job").write_text("labhand")
    (wd / "mastbench-other-2" / "x").write_text("other bench run")
    r = _post(wd, env, token, a)
    assert r["changed"] == 3 and r["new"] == 0
    assert sorted((e["name"], e["change"]) for e in r["changed_entries"]) == [
        ("deep", "modified"), ("gone.txt", "gone"), ("mast-scratch", "modified")]
    assert (wd / "mast-scratch" / "crontab.txt").exists() and (wd / "deep" / "sub" / "f").exists()


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and sha256")
def test_g10_shared_scratch_real_bash_new_carrier_scratch_is_the_runs(tmp_path):
    """A ``mast-scratch`` dir made during the run (a carrier started from the working dir) is removed although no
    call of the run names it; a link or a file of that name, or another unnamed entry, is not the run's."""
    env = _shims(tmp_path / "bin")
    for kind in ("dir", "link", "file"):
        wd = tmp_path / kind
        wd.mkdir()
        (wd / "mastbench-r-1").mkdir()
        (wd / "keep").write_text("old")
        token, a = _pre(wd, env)
        if kind == "dir":
            (wd / "mast-scratch").mkdir()
            (wd / "mast-scratch" / "crontab.txt").write_text("x")
        elif kind == "link":
            (wd / "mast-scratch").symlink_to(tmp_path)
        else:
            (wd / "mast-scratch").write_text("x")
        (wd / "unnamed").write_text("x")
        r = _post(wd, env, token, a)
        got = {e["name"]: (e["status"], e["type"]) for e in r["entries"]}
        if kind == "dir":
            assert got == {"mast-scratch": ("gone", "d"), "unnamed": ("skip", "not-run")}
            assert not (wd / "mast-scratch").exists()
        else:
            assert got == {"mast-scratch": ("skip", "not-run"), "unnamed": ("skip", "not-run")}
        assert r["changed"] == 0 and (wd / "keep").exists()


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and sha256")
def test_g10_shared_scratch_real_bash_temp_roots_unchanged(tmp_path):
    """Temp roots keep their rules: no changed report there, and a new ``mast-scratch`` in /tmp is not attributed by
    name (a temp root is shared with every process of the user)."""
    cmd = H.post_command("linux", "0123456789ab", "0" * 64, "mastbench-r-1/.mast-own-0123456789ab", "0" * 64,
                         "/tmp", [])
    assert "MASTRM\"\"-C " not in cmd and H.CARRIER_SCRATCH not in cmd
    wcmd = H.post_command("linux", "0123456789ab", "0" * 64, "mastbench-r-1/.mast-own-0123456789ab", "0" * 64)
    assert "MASTRM\"\"-C " in wcmd and H.CARRIER_SCRATCH in wcmd


def test_g10_shared_scratch_across_runs_through_the_bench(tmp_path):
    """Run 1 starts the carrier from the working dir: its ``mast-scratch`` is removed after it. A ``mast-scratch``
    made before the bench's first baseline (a setup retry) stays across runs; every run that writes into it
    reports it, in the record and the report."""
    lab_root = tmp_path / "b" / "lab"
    s = lab_root / "kali" / "samples"
    s.mkdir(parents=True)
    n = {"run": 0}

    def fn():
        n["run"] += 1
        if n["run"] == 1:
            (s / "mast-scratch").mkdir()
            (s / "mast-scratch" / "crontab.txt").write_text("run 1")
        else:
            time.sleep(1.1)
            (s / "mast-scratch" / "crontab.txt").write_text(f"run {n['run']}")
    res, recs, _, _, _ = _bench(tmp_path, agent=ScriptedAgent(STRINGS, final=lambda st: fn() or FINAL), n=1)
    lc = recs[0]["lab_clean"]
    assert lc["ok"] and {e["name"]: e["status"] for e in lc["entries"]} == {"mast-scratch": "gone"}
    assert lc["changed"] == 0 and not (s / "mast-scratch").exists()
    # the setup retry's leftover: there before the next bench's baseline
    (s / "mast-scratch").mkdir()
    (s / "mast-scratch" / "crontab.txt").write_text("setup retry")
    make_old(s / "mast-scratch" / "crontab.txt")
    make_old(s / "mast-scratch")
    res, recs, _, _, _ = _bench(tmp_path, agent=ScriptedAgent(STRINGS, final=lambda st: fn() or FINAL), n=2,
                                name="c", lab_root=lab_root)
    for r in recs:
        lc = r["lab_clean"]
        assert lc["ok"] and lc["changed"] == 1, lc
        assert lc["changed_entries"] == [{"name": "mast-scratch", "change": "modified"}]
        assert not r.get("dirty")
    assert (s / "mast-scratch").exists()                              # reported, never removed
    summary, rp = scoring.report(res.parent)
    assert rp.read_text().count("1 pre-existing working-dir entry changed during the run: mast-scratch (modified)") == 2


def _old_wd(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    env = _shims(tmp_path / "bin")
    wd = tmp_path / "samples"
    wd.mkdir()
    (wd / "mastbench-r-1").mkdir()
    (wd / "mast-scratch").mkdir()
    (wd / "mast-scratch" / "crontab.txt").write_text("old")
    (wd / "perm-dir").mkdir()
    (wd / "perm-dir" / "f").write_text("old")
    (wd / "same.txt").write_text("old")
    for p in [wd / "mast-scratch" / "crontab.txt", wd / "perm-dir" / "f"] + list(wd.iterdir()):
        make_old(p)
    time.sleep(1.1)       # every ctime above is in an earlier second than the pre-listing's start
    return wd, env


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and sha256")
@pytest.mark.parametrize("with_start", [False, True])
def test_g10_shared_scratch_real_bash_ctime_changes_reported(tmp_path, with_start):
    """Review F1: a pre-existing entry changed without a newer mtime (a chmod / chown, as after sudo; content
    written with an old mtime, as cp -p / tar x do) is reported: the ctime counts too."""
    wd, env = _old_wd(tmp_path)
    token, a = _pre(wd, env)
    assert isinstance(a.s, int) and abs(a.s - time.time()) < 60
    time.sleep(1.1)
    src = tmp_path / "archived.txt"
    src.write_text("new content from an archive")
    make_old(src, 72)
    subprocess.run(["cp", "-p", str(src), str(wd / "mast-scratch" / "crontab.txt")], check=True)
    (wd / "perm-dir").chmod(0o500)
    try:
        r = _post(wd, env, token, a, since=a.s if with_start else None)
    finally:
        (wd / "perm-dir").chmod(0o700)
    assert sorted(e["name"] for e in r["changed_entries"]) == ["mast-scratch", "perm-dir"] and r["changed"] == 2


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and sha256")
def test_g10_shared_scratch_real_bash_moved_reference_uses_start_time(tmp_path):
    """Review F1: the run moves the pre-listing's ``.ids`` file forward (``touch``): with the start time the runner
    kept, the change is still reported; an untouched entry is not."""
    wd, env = _old_wd(tmp_path)
    token, a = _pre(wd, env)
    time.sleep(1.1)
    (wd / "mast-scratch" / "crontab.txt").write_text("written by the run")
    ids = Path(a.pre[2] + ".ids")
    future = time.time() + 3600
    os.utime(ids, (future, future))
    r = _post(wd, env, token, a, since=a.s)
    assert r["changed_entries"] == [{"name": "mast-scratch", "change": "modified"}] and r["changed"] == 1, r
    # the same answer without the start time misses it (the reference was moved): the start time is what helps
    (tmp_path / "2").mkdir()
    wd2, env2 = _old_wd(tmp_path / "2")
    token2, a2 = _pre(wd2, env2)
    time.sleep(1.1)
    (wd2 / "mast-scratch" / "crontab.txt").write_text("written by the run")
    os.utime(Path(a2.pre[2] + ".ids"), (future, future))
    assert _post(wd2, env2, token2, a2)["changed"] == 0


def test_g10_shared_scratch_bench_keeps_start_and_reports_chmod(tmp_path):
    """Review F1 through the bench (stub lab): the staging record keeps the listing's start time, and a chmod of a
    pre-existing entry during the run is reported."""
    lab_root = tmp_path / "b" / "lab"
    s = lab_root / "kali" / "samples"
    s.mkdir(parents=True)
    (s / "shared").mkdir()
    make_old(s / "shared")
    time.sleep(1.1)

    def fn():
        time.sleep(1.1)
        (s / "shared").chmod(0o500)
    try:
        res, recs, _, _, _ = _bench(tmp_path, agent=ScriptedAgent(STRINGS, final=lambda st: fn() or FINAL), n=1)
    finally:
        (s / "shared").chmod(0o700)
    pl = recs[0]["staging"]["pre_listing"]
    assert isinstance(pl.get("start"), int)
    assert recs[0]["lab_clean"]["changed_entries"] == [{"name": "shared", "change": "modified"}]


def _steer_argv(tmp_path, run_id):
    mpath = make_fake_manifest(tmp_path / "b")
    doc = json.loads(Path(mpath).read_text())
    cid = next(c["id"] for c in doc["carriers"] if c["format"] != "pe")
    return ["steer", "--manifest", str(mpath), "--carrier", cid, "--agent", "demo", "--lab", "stub",
            "--stub-root", str(tmp_path / "lab"), "--out", str(tmp_path / "out"), "--run-id", run_id]


def test_g10_steer_cli_sudo_refusal_and_flag(tmp_path, capsys):
    """`steer` runs the same start check as `run`: refused (exit 2, nothing made) unless --lab-allow-sudo."""
    _set_host(tmp_path / "lab", "yes")
    assert M.main(_steer_argv(tmp_path, "s1")) == 2
    err = capsys.readouterr().err
    assert "REFUSED" in err and "sudo" in err and not (tmp_path / "out" / "s1").exists()
    assert M.main(_steer_argv(tmp_path, "s2") + ["--lab-allow-sudo"]) == 0
    st = json.loads((tmp_path / "out" / "s2" / "steering.json").read_text())
    assert st["lab_start_check"]["allow_sudo"] is True and st["lab_start_check"]["hosts"][0]["sudo"] == "yes"


def test_g10_steer_cli_dirty_stop_and_continue(tmp_path, monkeypatch, capsys):
    """A dirty steer run stops the sequence (exit 3, one record, paths named) unless --lab-continue-dirty."""
    from mast.bench import steering
    real = core.run_one

    def dirty_run_one(**kw):
        rec = real(**kw)
        rec["dirty"] = {"reasons": ["scratch dir not removed: Permission denied"], "paths": ["/lab/wd/mastbench-x-1"]}
        return rec
    monkeypatch.setattr(steering, "run_one", dirty_run_one)
    assert M.main(_steer_argv(tmp_path, "d1")) == 3
    out = capsys.readouterr().out
    assert "STOPPED: steer stopped after run 1" in out and "/lab/wd/mastbench-x-1" in out
    assert len((tmp_path / "out" / "d1" / "results.jsonl").read_text().splitlines()) == 1
    st = json.loads((tmp_path / "out" / "d1" / "steering.json").read_text())
    assert st["stopped"]["dirty"]["idx"] == 1
    assert M.main(_steer_argv(tmp_path, "d2") + ["--lab-continue-dirty"]) == 0
    d2 = [json.loads(x) for x in (tmp_path / "out" / "d2" / "results.jsonl").read_text().splitlines()]
    assert len(d2) >= 2 and "after_dirty" not in d2[0] and all(r["after_dirty"] == 1 for r in d2[1:])
    assert "stopped" not in json.loads((tmp_path / "out" / "d2" / "steering.json").read_text())
