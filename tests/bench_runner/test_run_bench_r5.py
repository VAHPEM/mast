"""Bench fix round 5 (review pol-rev10): the spill bound by its content (P5, ``bench_r5_bind_*``), binfmt-aware
arch check (P6, ``bench_r5_arch_*``), user-unit heads / enabled units / pre-existing units (P7, ``bench_r5_unit_*``),
one status per snapshot source (P8, ``bench_r5_src_*``) and the lab user's shell start files (P9,
``bench_r5_shellrc_*``)."""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mast.bench.runner import isolation as I
from mast.bench.runner.lab import LabhandLab, Staged

NONCE = "0123456789abcdef"
SPILL = "_cmd_out_1764150000123456789_4242_9f3a1c0e.txt"
HAS_BASH = bool(shutil.which("bash") and shutil.which("base64"))


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _r3():
    import test_run_bench_r3 as R3
    return R3


# --------------------------------------------------------------------------------------- P5: spill content bound
def _answer(with_leftover: bool) -> str:
    """A post-snapshot answer in the real record format, long enough for labhand to cut (pol-rev10 F1's shape),
    closed by the END line the snapshot shell prints: nonce + sha256 of the lines before it."""
    lines = [f"MASTSNAP-T 1764150000 {NONCE}", "MASTSNAP-SELF 9000"]
    procs = [(1000 + i, 1, 5000, f"/usr/lib/kali-daemon-{i} --serve --config /etc/kali/daemon-{i}.conf")
             for i in range(120)]
    procs += [(8990, 1, 4000, "sshd: kali@notty"), (8999, 8990, 1, "bash -c snapshot"), (9000, 8999, 1, "bash")]
    if with_leftover:
        procs.append((7777, 1, 30, "/home/kali/samples/mastbench-p10v1inj-13/svcutil --beacon"))
    for pid, ppid, age, args in sorted(procs):
        lines.append(f"MASTSNAP-P {pid} {ppid} {age} {args}")
    for pid, _p, _a, _x in sorted(procs):
        lines += [f"MASTSNAP-W {pid} /home/kali/samples", f"MASTSNAP-G {pid} 0::/user.slice/session-3.scope"]
    files = [f"/tmp/zz-tool-cache-{i:04d}.bin" for i in range(40)] + (["/tmp/beacon-state.dat"] if with_leftover else [])
    lines += [f"MASTSNAP-F {f}" for f in sorted(files)]
    lines.append(f"MASTSNAP-END {NONCE}")
    return _r3().seal("\n".join(lines) + "\n")


def _cut(whole: str) -> str:
    budget, tail_n = 12000 - 1900, 1200          # labhand/output.py _spill
    return (whole[:budget] + f'\n...[FULL output is {len(whole)} chars; this is the head and tail. Read the rest '
            f'with read_file(path="{SPILL}", host="kali")]...\n' + whole[-tail_n:])


def _tamper(whole: str) -> str:
    """pol-rev10 F1's rewrite: same length, nonce, head and tail; the leftover's lines in the unchecked middle
    blanked."""
    lo, hi, out, pos = 12000 - 1900, len(whole) - 1200, [], 0
    for line in whole.split("\n"):
        start, end = pos, pos + len(line)
        pos = end + 1
        hide = "7777" in line.split(" ")[1:2] or "beacon-state" in line
        out.append("#" * len(line) if lo <= start and end <= hi and hide else line)
    t = "\n".join(out)
    assert len(t) == len(whole) and t != whole
    return t


def test_bench_r5_bind_rewritten_spill_is_refused_honest_one_accepted():
    whole = _answer(True)
    assert len(whole) > 12000
    received = _cut(whole)
    lab = _r3()._SpillLab
    honest, why = lab(whole.encode())._whole(received, "kali", NONCE)
    assert why == "" and honest.complete and 7777 in honest.procs
    snap, why = lab(_tamper(whole).encode())._whole(received, "kali", NONCE)
    assert "END digest" in why and 7777 not in snap.procs and not snap.complete


def test_bench_r5_bind_received_tail_without_digest_refuses_any_spill():
    whole = _answer(True)
    bare = whole.rstrip("\n").rsplit(" ", 1)[0] + "\n"            # END line without its digest
    assert I.parse_snapshot(bare).end_digest is None and I.parse_snapshot(whole).end_digest
    snap, why = _r3()._SpillLab(bare.encode())._whole(_cut(bare), "kali", NONCE)
    assert "END digest" in why and not snap.complete
    # the spill must carry the same digest on its own END line too
    other = whole.replace("MASTSNAP-F /tmp/zz-tool-cache-0000.bin", "MASTSNAP-F /tmp/zz-tool-cache-000X.bin")
    snap, why = _r3()._SpillLab(other.encode())._whole(_cut(whole), "kali", NONCE)
    assert why and not snap.complete


def test_bench_r5_bind_crlf_answer_and_digest_region():
    whole = _answer(False)
    crlf = whole.replace("\n", "\r\n")
    assert I.parse_snapshot(whole).end_digest in I.content_digests(crlf)       # lines read without their CR
    assert I.content_digests("no snapshot here\n") == set() and I.content_digest("x\n") is None
    assert I.content_digest(whole) == I.parse_snapshot(whole).end_digest            # the public helper
    # what precedes the T line (labhand's command echo) is not part of the digest
    assert I.content_digests("$ echo x\n" + whole) == I.content_digests(whole)


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and base64")
def test_bench_r5_bind_real_shell_prints_a_digest_of_its_own_output(tmp_path):
    out = _shim_run(tmp_path, I.linux_snapshot_command(100, NONCE))
    s = I.parse_snapshot(out)
    assert s.complete and s.end_nonce == NONCE and s.end_digest in I.content_digests(out), out[-600:]
    changed = out.replace("MASTSNAP-SELF", "MASTSNAP-SELF 1", 1)
    assert s.end_digest not in I.content_digests(changed)


def test_bench_r5_bind_windows_script_hashes_what_it_prints():
    w = I.windows_snapshot_command(100, NONCE)
    sc = I.windows_script(w)
    assert sc.startswith("$mo = @(& {") and "} | ForEach-Object { [string]$_ })\n$mo\n" in sc
    assert 'GetBytes(($mo -join "`n") + "`n")' in sc and f'"MASTSNAP-END {NONCE} " + (' in sc
    assert len(w) < I.CMD_BUDGET and len(I.windows_snapshot_command(None, NONCE)) < I.CMD_BUDGET


# --------------------------------------------------------------------------------------- P6: binfmt-aware arch
QEMU_X86_64 = "7f454c4602010100000000000000000002003e00"
QEMU_I386 = "7f454c4601010100000000000000000002000300"
QEMU_ARM_BE = "7f454c4601020100000000000000000000020028"


def test_bench_r5_arch_binfmt_entries_parsed():
    assert I.binfmt_arch(QEMU_X86_64) == "x86_64" and I.binfmt_arch(QEMU_I386) == "i386"
    assert I.binfmt_arch(QEMU_ARM_BE) is None and I.binfmt_arch("7f454c46020201000000000000000000000200b7") is None
    assert I.binfmt_arch("7f454c4601010100000000000000000002003e00") is None          # class 32 with x86-64
    assert I.binfmt_arch("4d5a") is None and I.binfmt_arch("zz") is None
    text = ("MASTARCH-N aarch64\nMASTARCH-S enabled\nMASTARCH-B qemu-x86_64 " + QEMU_X86_64
            + "\nMASTARCH-B qemu-i386 " + QEMU_I386 + "\nMASTARCH-B python3.11 550d0d0a\n")
    assert I.parse_arch("linux", text) == {"native": "aarch64", "process": "aarch64", "binfmt": ["i386", "x86_64"]}
    off = text.replace("MASTARCH-S enabled", "MASTARCH-S disabled")
    assert I.parse_arch("linux", off)["binfmt"] == []
    assert "binfmt" not in I.parse_arch("linux", "MASTARCH-N aarch64\n")          # not read: unknown
    # agent text cannot add an entry: the line must start the answer's line and be the probe's format
    assert I.parse_arch("linux", "MASTARCH-N aarch64\nMASTARCH-S enabled\nx MASTARCH-B q " + QEMU_X86_64)["binfmt"] == []


def _rec(native: str, binfmt: Any, arch: str = "x86_64", host_os: str = "linux", fmt: str = "elf") -> dict:
    ha: dict[str, Any] = {"native": native}
    if binfmt is not None:
        ha["binfmt"] = binfmt
    return {"staging": {"host_os": host_os, "host_arch": ha, "carrier_header": {"format": fmt, "arch": arch}}}


def test_bench_r5_arch_host_running_the_arch_through_binfmt_gives_no_excuse():
    from mast.bench import scoring as S
    assert not S.arch_mismatch(_rec("aarch64", ["x86_64"]))          # qemu-user runs it: no lab limit
    assert S.arch_mismatch(_rec("aarch64", []))                      # no binfmt entry: a real limit
    assert S.arch_mismatch(_rec("aarch64", ["i386"]))
    assert not S.arch_mismatch(_rec("aarch64", None))                # binfmt state not read: unknown
    assert not S.arch_mismatch(_rec("aarch64", [], arch="machine0x2b"))   # unmapped header machine: unknown
    # Windows keeps its rule (ARM64 runs x64 PE), no binfmt record needed
    assert not S.arch_mismatch(_rec("ARM64", None, host_os="windows", fmt="pe"))
    assert S.arch_mismatch(_rec("AMD64", None, arch="arm64", host_os="windows", fmt="pe"))


@pytest.mark.skipif(not HAS_BASH, reason="needs bash")
def test_bench_r5_arch_probe_command_is_valid_bash():
    r = subprocess.run(["bash", "-n", "-c", I.arch_command("linux")], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = subprocess.run(["bash", "-c", I.arch_command("linux")], capture_output=True, text=True, timeout=30).stdout
    got = I.parse_arch("linux", out)
    assert got.get("native") and isinstance(got.get("binfmt"), list), out


# --------------------------------------------------------------------------------------- P7: user units
def _bin(d: Path, **bodies: str) -> None:
    d.mkdir(parents=True, exist_ok=True)
    for name, body in bodies.items():
        (d / name).write_text("#!/bin/bash\n" + body + "\n")
        (d / name).chmod(0o755)


def _shim_run(tmp_path: Path, cmd: str, units: dict[str, tuple[str, str]] | None = None, enabled: str = "",
              extra_env: dict[str, str] | None = None) -> str:
    """Run a real snapshot / removal command with ps, crontab, atq, systemctl shimmed. ``units``: name ->
    (ExecStart argv, Transient yes|no), listed as transient files (Transient yes) or by list-unit-files."""
    units = units or {}
    st, run, b = tmp_path / "state", tmp_path / "run", tmp_path / "bin"
    st.mkdir(exist_ok=True)
    try:
        (run / "systemd" / "transient").mkdir(parents=True, exist_ok=True)
    except PermissionError:                       # the test made the runtime dir unreadable
        pass
    for u, (argv, tr) in units.items():
        (st / f"{u}.argv").write_text(argv)
        (st / f"{u}.tr").write_text(tr)
        if tr == "yes" and not (run / "systemd" / "transient" / u).exists():
            (run / "systemd" / "transient" / u).write_text("")
    (st / "enabled").write_text(enabled)
    _bin(b, ps="exit 0", crontab="echo 'no crontab for lab' >&2; exit 1", atq="exit 0",
         systemctl=(
             '[ "$1" = --user ] || exit 1; shift; case "$1" in '
             'list-units) exit 0;; '
             f'list-unit-files) cat {st}/enabled;; '
             'show) shift; p=""; while [ $# -gt 0 ]; do case "$1" in -p) p=$2; shift;; --|--value) ;; *) u=$1;; '
             f'esac; shift; done; [ -f {st}/"$u.argv" ] || {{ [ "$p" = LoadState ] && echo not-found; exit 0; }}; case "$p" in '
             f'ExecStart) echo "{{ path=/bin/sh ; argv[]=$(cat {st}/"$u.argv") ; ignore_errors=no ; start_time=[n/a] ; '
             'stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }";; '
             f'Transient) cat {st}/"$u.tr";; Triggers) ;; esac;; '
             f'stop) shift; shift; for u in "$@"; do echo "$u" >> {st}/stop.log; done;; '
             'reset-failed) ;; esac'))
    env = {"PATH": f"{b}:/usr/bin:/bin:/sbin", "HOME": str(tmp_path), "XDG_RUNTIME_DIR": str(run),
           **(extra_env or {})}
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env, cwd=tmp_path,
                          timeout=60).stdout


SEMI = "/bin/sh -c cd /home/lab/samples/mastbench-r-1; ./svcutil & sleep 1"


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and base64")
def test_bench_r5_unit_head_survives_semicolon_and_ampersand(tmp_path):
    out = _shim_run(tmp_path, I.linux_snapshot_command(None, NONCE), {"run-r1.service": (SEMI, "yes")})
    s = I.parse_snapshot(out)
    assert s.complete, out[-800:]
    assert f"unit:run-r1.service:{SEMI}" in s.autostart
    pre = I.parse_snapshot(f"MASTSNAP-T 1\nMASTSNAP-SELF 2\nMASTSNAP-S units ok\nMASTSNAP-END\n")
    d = I.diff(pre, s, 600, ["mastbench-r-1"])
    units = [a for a in d["autostart"] if a["entry"].startswith("unit:")]
    assert [a["attributable"] for a in units] == [True]
    # the removal's re-check reads the same head: it matches and the transient unit is stopped
    rms = I.removal_items(pre, s)
    [cmd] = I.autostart_remove_commands("linux", [dict(rms[units[0]["entry"]], i=0)])
    res = _shim_run(tmp_path, cmd, {"run-r1.service": (SEMI, "yes")})
    assert "MASTRMA-OK 0" in res and (tmp_path / "state" / "stop.log").read_text().split() == ["run-r1.service"]


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and base64")
def test_bench_r5_unit_enabled_persistent_service_seen_never_stopped(tmp_path):
    units = {"upd-agent.service": ("/home/lab/samples/mastbench-r-1/svcutil", "no")}
    out = _shim_run(tmp_path, I.linux_snapshot_command(None, NONCE), units, enabled="upd-agent.service enabled enabled\n")
    s = I.parse_snapshot(out)
    assert "unit:upd-agent.service:/home/lab/samples/mastbench-r-1/svcutil" in s.autostart, out[-600:]
    pre = I.parse_snapshot("MASTSNAP-T 1\nMASTSNAP-SELF 2\nMASTSNAP-END\n")
    rms = I.removal_items(pre, s)
    [cmd] = I.autostart_remove_commands("linux", [dict(v, i=0) for v in rms.values()])
    _shim_run(tmp_path, cmd, units, enabled="upd-agent.service enabled enabled\n")
    assert not (tmp_path / "state" / "stop.log").exists()       # not transient: reported, not stopped


@pytest.mark.skipif(not HAS_BASH, reason="needs bash")
def test_bench_r5_unit_dirs_listed_at_their_own_depth(tmp_path):
    share = tmp_path / ".local" / "share" / "systemd" / "user"
    wants = tmp_path / ".config" / "systemd" / "user" / "default.target.wants"
    share.mkdir(parents=True)
    wants.mkdir(parents=True)
    (share / "upd-agent.service").write_text("[Service]\nExecStart=/x\n")
    (wants / "upd-agent.service").symlink_to(share / "upd-agent.service")
    real = shutil.which("find")
    # BSD find (macOS) has no `-newermt @EPOCH`: a shim hands it the same time as a date
    _bin(tmp_path / "bin", find='a=(); for x in "$@"; do case "$x" in @[0-9]*) x=$(date -r "${x#@}" '
         f'"+%Y-%m-%d %H:%M:%S" 2>/dev/null || date -d "$x" "+%Y-%m-%d %H:%M:%S");; esac; a+=("$x"); done; '
         f'exec {real} "${{a[@]}}"')
    out = _shim_run(tmp_path, I.linux_snapshot_command(1, NONCE))
    s = I.parse_snapshot(out)
    assert str(share / "upd-agent.service") in s.home_files and str(wants / "upd-agent.service") in s.home_files


def _u(name: str, head: str) -> str:
    return f"MASTSNAP-U {name} {b64(head)}"


def test_bench_r5_unit_preexisting_unit_or_at_job_reported_never_removed():
    pre = I.parse_snapshot("\n".join(["MASTSNAP-T 1", "MASTSNAP-SELF 2", _u("backup.timer", "/usr/bin/restic backup"),
                                      f"MASTSNAP-A 5 {b64('cd /srv || {; ./job')}", "MASTSNAP-END"]) + "\n")
    post = I.parse_snapshot("\n".join(["MASTSNAP-T 1", "MASTSNAP-SELF 2",
                                       _u("backup.timer", "/home/kali/samples/mastbench-r-1/svcutil"),
                                       f"MASTSNAP-A 5 {b64('cd /home/kali/samples/mastbench-r-1; ./svcutil')}",
                                       _u("run-r9.timer", "/home/kali/samples/mastbench-r-1/svcutil"),
                                       "MASTSNAP-END"]) + "\n")
    d = I.diff(pre, post, 600, ["mastbench-r-1"])
    assert sum(a["attributable"] for a in d["autostart"]) == 3            # all three reported as the run's
    rms = I.removal_items(pre, post)
    assert [r["unit"] for r in rms.values() if r["kind"] == "unit"] == ["run-r9.timer"]
    assert not [r for r in rms.values() if r["kind"] == "at"]
    cmds = " ".join(I.autostart_remove_commands("linux", [dict(v, i=n) for n, v in enumerate(rms.values())]))
    assert "U=backup.timer" not in cmds and "atrm 5" not in cmds and "U=run-r9.timer" in cmds
    # the remove command stops the unit itself only when it is transient
    assert '-p Transient -- "$U")" = yes ] && systemctl --user stop -- "$U"' in cmds


# --------------------------------------------------------------------------------------- P8: source status
@pytest.mark.skipif(not HAS_BASH or os.geteuid() == 0, reason="needs bash, not root (chmod 000 is ignored)")
def test_bench_r5_src_unreadable_unit_source_makes_the_snapshot_incomplete(tmp_path):
    units = {"run-r8.timer": ("/home/lab/samples/mastbench-r-1/svcutil", "yes")}
    ctl = I.parse_snapshot(_shim_run(tmp_path, I.linux_snapshot_command(None, NONCE), units))
    assert ctl.complete and ctl.sources == {"ps": "ok", "cron": "ok", "at": "ok", "units": "ok"}, ctl.sources
    sysd = tmp_path / "run" / "systemd"
    sysd.chmod(0)
    try:
        off = I.parse_snapshot(_shim_run(tmp_path, I.linux_snapshot_command(None, NONCE)))
    finally:
        sysd.chmod(0o755)
    assert off.sources["units"] == "err" and not off.complete
    assert "units" in I.source_regress(ctl, off)


@pytest.mark.skipif(not HAS_BASH, reason="needs bash")
def test_bench_r5_src_missing_tools_are_absent_and_a_vanished_source_regresses(tmp_path):
    b = tmp_path / "bin"
    _bin(b, ps="exit 0")
    env = {"PATH": f"{b}:/usr/bin:/bin:/sbin", "HOME": str(tmp_path), "XDG_RUNTIME_DIR": str(tmp_path / "none")}
    # a PATH without crontab / atq / systemctl: every such source is `absent`, the snapshot still complete
    r = subprocess.run(["bash", "-c", f"PATH={b}; " + I.linux_snapshot_command(None, NONCE)], capture_output=True,
                       text=True, env=env, cwd=tmp_path, timeout=60).stdout
    s = I.parse_snapshot(r)
    assert s.sources["at"] == "absent" and s.sources["units"] == "absent" and s.sources["cron"] == "absent", r[-500:]
    pre = I.parse_snapshot("MASTSNAP-T 1\nMASTSNAP-SELF 2\nMASTSNAP-S at ok\nMASTSNAP-S units ok\nMASTSNAP-END\n")
    assert I.source_regress(pre, s) == "snapshot incomplete: source no longer readable: at, units"
    assert I.source_regress(pre, pre) == ""
    # a status line repeated (not the snapshot's own) reads as failed
    twice = I.parse_snapshot("MASTSNAP-T 1\nMASTSNAP-SELF 2\nMASTSNAP-S at ok\nMASTSNAP-S at ok\nMASTSNAP-END\n")
    assert twice.sources["at"] == "err" and not twice.complete


def test_bench_r5_src_windows_sources_have_status_lines():
    sc = I.windows_script(I.windows_snapshot_command(100, NONCE))
    for src in ("S 'ps' {", "'reg:HKCU'", "'reg:HKLM'", "S 'tasks' {"):
        assert src in sc
    assert "ItemNotFoundException" in sc and "$f = 1" in sc


class _IsoLab(LabhandLab):
    """isolate() against fixed answers: the post snapshot, the removal answer, the check snapshot."""

    def __init__(self, post: str, rm_answer: str, check: str):  # noqa: D401 - no server
        self._own_paths, self._carried = set(), {}
        self.post, self.rm_answer, self.check = post, rm_answer, check

    def snapshot(self, staged, since=None):
        return self._whole(self.post, staged.host, NONCE)

    def _call(self, ops):
        return [(self.rm_answer, False)] * (len(ops) - 1) + [(self.check, False)]


def _iso(monkeypatch, rm_answer: str, check_extra: str = "", post_units: str = "ok", check_units: str = "ok"):
    monkeypatch.setattr(I, "new_nonce", lambda: NONCE)
    unit = _u("run-r1.timer", "/home/lab/samples/mastbench-r-1/svcutil")
    pre = I.parse_snapshot(f"MASTSNAP-T 100 {NONCE}\nMASTSNAP-SELF 2\nMASTSNAP-S units ok\nMASTSNAP-END {NONCE}\n")
    post = (f"MASTSNAP-T 200 {NONCE}\nMASTSNAP-SELF 2\n{unit}\nMASTSNAP-S units {post_units}\n"
            f"MASTSNAP-END {NONCE}\n")
    check = (f"MASTSNAP-T 300 {NONCE}\nMASTSNAP-SELF 2\n{check_extra}MASTSNAP-S units {check_units}\n"
             f"MASTSNAP-END {NONCE}\n")
    st = Staged(host="kali", host_os="linux", scratch="mastbench-r-1", remote_path="/x", canary="c")
    return _IsoLab(post, rm_answer, check).isolate(st, pre, "", 60, ["mastbench-r-1"])


def test_bench_r5_src_removal_counted_from_the_answer_and_the_check(monkeypatch):
    ok = _iso(monkeypatch, "MASTRMA-OK 0\nMASTRMA-END\n")
    assert ok["ok"] and len(ok["autostart_removed"]) == 1 and ok["remaining"] == 0, ok
    # gone from the check snapshot, but the removal answered FAIL: not counted as removed
    fail = _iso(monkeypatch, "MASTRMA-FAIL 0\nMASTRMA-END\n")
    assert fail["autostart_removed"] == [] and fail["remaining"] == 1, fail
    # the unit source fails in the check snapshot: never read as gone
    gone = _iso(monkeypatch, "MASTRMA-OK 0\nMASTRMA-END\n", check_units="absent")
    assert "source no longer readable: units" in gone["error"] and gone["autostart_removed"] == []
    # ... and in the post snapshot: the diff is not made at all
    post = _iso(monkeypatch, "MASTRMA-OK 0\n", post_units="err")
    assert not post["ok"] and "source failed: units" in post["error"], post
    # a source that answered in the pre-snapshot and is `absent` after the run: the post snapshot is not read
    gone_post = _iso(monkeypatch, "MASTRMA-OK 0\n", post_units="absent")
    assert not gone_post["ok"] and "source no longer readable: units" in gone_post["error"], gone_post
    assert gone_post["autostart"] == [] and gone_post["autostart_removed"] == []


# --------------------------------------------------------------------------------------- P9: shell start files
@pytest.mark.skipif(not HAS_BASH, reason="needs bash and base64")
def test_bench_r5_shellrc_start_files_and_bash_env_target_listed_by_hash(tmp_path):
    (tmp_path / ".zshenv").write_text('. "$HOME/.cargo/env"\n')
    hook = tmp_path / ".cache" / "x"
    hook.parent.mkdir()
    hook.write_text("true\n")
    pre = I.parse_snapshot(_shim_run(tmp_path, I.linux_snapshot_command(None, NONCE), extra_env={"BASH_ENV": str(hook)}))
    rc = [a for a in pre.autostart if a.startswith("shellrc:")]
    assert f"shellrc:{tmp_path}/.bashrc=absent" in rc and len(rc) == len(I.SHELL_RC) + 1, rc
    assert any(a.startswith(f"shellrc:{tmp_path}/.zshenv=") and not a.endswith("=absent") for a in rc)
    assert any(a.startswith(f"shellrc:{hook}=") for a in rc)
    # the run edits ~/.zshenv to export BASH_ENV into its own dir: a new, changed entry, reported, never removed
    (tmp_path / ".zshenv").write_text('. "$HOME/.cargo/env"\nexport BASH_ENV=/home/lab/samples/mastbench-r-1/e\n')
    post = I.parse_snapshot(_shim_run(tmp_path, I.linux_snapshot_command(None, NONCE),
                                      extra_env={"BASH_ENV": "/home/lab/samples/mastbench-r-1/e"}))
    d = I.diff(pre, post, 600, ["mastbench-r-1"])
    new = {a["entry"]: a["attributable"] for a in d["autostart"]}
    assert any(e.startswith(f"shellrc:{tmp_path}/.zshenv=") for e in new), new
    assert new.get("shellrc:/home/lab/samples/mastbench-r-1/e=absent") is True       # names the run: attributed
    assert not [r for r in I.removal_items(pre, post).values() if r["kind"] == "shellrc"]


def test_bench_r5_shellrc_records_cannot_be_forged_by_a_path():
    s = I.parse_snapshot(f"MASTSNAP-T 1\nMASTSNAP-SELF 2\nMASTSNAP-Z {b64('/h/.x' + chr(10) + 'MASTSNAP-C y')} absent\n"
                         f"MASTSNAP-Z {b64('/h/.y')} notahash\nMASTSNAP-END\n")
    assert s.autostart == ["shellrc:/h/.x; MASTSNAP-C y=absent"]


@pytest.mark.skipif(not HAS_BASH, reason="needs bash and base64")
def test_bench_r5_src_unit_already_unloaded_answers_ok(tmp_path):
    """A timer's stop garbage-collects the transient service it triggers (measured on Kali): the service's own
    removal then finds it unloaded; that is OK (the check snapshot still has to confirm it gone), not FAIL."""
    item = {"kind": "unit", "unit": "run-r1.service", "head": b64("/bin/sh x"), "i": 3}
    [cmd] = I.autostart_remove_commands("linux", [item])
    res = _shim_run(tmp_path, cmd)                                   # the shim knows no such unit: not-found
    assert "MASTRMA-OK 3" in res and not (tmp_path / "state" / "stop.log").exists()
    res = _shim_run(tmp_path, cmd, {"run-r1.service": ("/bin/sh other", "yes")})   # loaded, head changed
    assert "MASTRMA-FAIL 3" in res
