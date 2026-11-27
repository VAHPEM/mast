"""Bench fix round 4: persistence the isolation snapshot did not see (P1, ``bench_r4_persist_*``), temp attribution
forms (P2, ``bench_r4_tmp_*``) and bindings the sample cannot forge (P3, ``bench_r4_bind_*``)."""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from mast.bench.runner import isolation as I


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _labc():
    import test_run_bench_lab_clean as L
    return L


# ------------------------------------------------------------------------------------------------- P1: persistence
def _bin(d: Path, **bodies: str) -> dict[str, str]:
    d.mkdir(parents=True, exist_ok=True)
    for name, body in bodies.items():
        p = d / name
        p.write_text("#!/bin/bash\n" + body + "\n")
        p.chmod(0o755)
    return {"PATH": f"{d}:/usr/bin:/bin", "HOME": str(d)}


AT_C = {"7": "cd /home/lab/samples/mastbench-r-1 || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n"
             "./carrier.elf --beacon\n",
        "8": "cd /tmp || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\nsleep 1\n"}


def _linux_host(tmp_path: Path) -> tuple[dict[str, str], Path]:
    """Shims for atq / at / atrm / systemctl / crontab keeping their state in files under ``state``."""
    st = tmp_path / "state"
    (st / "at").mkdir(parents=True)
    for j, body in AT_C.items():
        (st / "at" / j).write_text("#!/bin/sh\numask 22\nX=1; export X\n" + body)
    run = tmp_path / "run"
    (run / "systemd" / "transient").mkdir(parents=True)
    for u in ("run-r1.timer", "run-r1.service", "other.service"):
        (run / "systemd" / "transient" / u).write_text("")
    (st / "units").write_text("run-r1.timer\nrun-r1.service\nother.service\n")
    (st / "crontab").write_text("@reboot /home/lab/samples/mastbench-r-1/carrier.elf\n0 * * * * /usr/bin/true\n")
    env = _bin(tmp_path / "bin",
               ps="exit 0",   # macOS ps has no etimes: the lab's procps answers; here an empty process list
               atq=f'for f in {st}/at/*; do printf "%s\\tSat Dec 26 18:51:00 2026 a lab\\n" "$(basename "$f")"; done',
               at=f'[ "$1" = -c ] && cat {st}/at/"$2"',
               atrm=f'rm -f {st}/at/"$1"; echo "$1" >> {st}/atrm.log',
               crontab=f'case "$1" in -l) cat {st}/crontab;; -) cat > {st}/crontab;; esac',
               systemctl=(
                   f'[ "$1" = --user ] || exit 1; shift; case "$1" in '
                   f'list-units) grep "\\.timer$" {st}/units | sed "s/$/ loaded active waiting x/";; '
                   'show) shift; p=""; while [ $# -gt 0 ]; do case "$1" in -p) p=$2; shift;; --|--value) ;; *) u=$1;; '
                   f'esac; shift; done; grep -qx "$u" {st}/units || exit 0; case "$p:$u" in '
                   'Triggers:*.timer) echo "${u%.timer}.service";; '
                   'ExecStart:run-r1.service) echo "{ path=/bin/sh ; argv[]=/bin/sh /home/lab/samples/mastbench-r-1/x.sh ;'
                   ' ignore_errors=no ; start_time=[Thu] ; pid=$$ ; code=(null) ; status=0/0 }";; '
                   'ExecStart:other.service) echo "{ path=/bin/true ; argv[]=/bin/true ; ignore_errors=no ; pid=$$ ; status=0/0 }";; '
                   'Transient:*) echo yes;; esac;; '
                   f'stop) shift; shift; for u in "$@"; do grep -vx "$u" {st}/units > {st}/u2; mv {st}/u2 {st}/units; '
                   f'rm -f {run}/systemd/transient/"$u"; echo "$u" >> {st}/stop.log; done;; '
                   'esac'))
    env["XDG_RUNTIME_DIR"] = str(run)
    return env, st


@pytest.mark.skipif(not shutil.which("bash") or not shutil.which("base64"), reason="needs bash and base64")
def test_bench_r4_persist_linux_at_jobs_and_user_units_are_listed(tmp_path):
    env, st = _linux_host(tmp_path)
    out = subprocess.run(["bash", "-c", I.linux_snapshot_command()], capture_output=True, text=True, env=env,
                         cwd=tmp_path, timeout=60).stdout
    s = I.parse_snapshot(out)
    assert s.complete, out[-2000:]
    assert "at:7:cd /home/lab/samples/mastbench-r-1 || {; ./carrier.elf --beacon" in s.autostart
    assert "at:8:cd /tmp || {; sleep 1" in s.autostart
    # start_time / pid dropped: the same unit reads the same in every snapshot; a timer shows what it triggers
    assert "unit:run-r1.service:/bin/sh /home/lab/samples/mastbench-r-1/x.sh" in s.autostart
    assert "unit:run-r1.timer:/bin/sh /home/lab/samples/mastbench-r-1/x.sh" in s.autostart
    assert "unit:other.service:/bin/true" in s.autostart
    again = I.parse_snapshot(subprocess.run(["bash", "-c", I.linux_snapshot_command()], capture_output=True,
                                            text=True, env=env, cwd=tmp_path, timeout=60).stdout)
    assert again.autostart == s.autostart
    pre = I.parse_snapshot("MASTSNAP-T 1\nMASTSNAP-SELF 2\nMASTSNAP-C 0 * * * * /usr/bin/true\nMASTSNAP-END\n")
    d = I.diff(pre, s, 10.0, ["mastbench-r-1"])
    att = {(a["entry"] if a["entry"].startswith("@") else ":".join(a["entry"].split(":")[:2])): a["attributable"]
           for a in d["autostart"] if not a["entry"].startswith("shellrc:")}   # round 5's start files: test_run_bench_r5
    assert att == {"@reboot /home/lab/samples/mastbench-r-1/carrier.elf": True, "at:7": True, "at:8": False,
                   "unit:run-r1.service": True, "unit:run-r1.timer": True, "unit:other.service": False}, att


@pytest.mark.skipif(not shutil.which("bash") or not shutil.which("base64"), reason="needs bash and base64")
def test_bench_r4_persist_linux_removal_rechecks_and_removes_only_the_named_entries(tmp_path):
    env, st = _linux_host(tmp_path)

    def snap():
        return I.parse_snapshot(subprocess.run(["bash", "-c", I.linux_snapshot_command()], capture_output=True,
                                               text=True, env=env, cwd=tmp_path, timeout=60).stdout)
    pre = I.parse_snapshot("MASTSNAP-T 1\nMASTSNAP-SELF 2\nMASTSNAP-END\n")
    post = snap()
    d = I.diff(pre, post, 10.0, ["mastbench-r-1"])
    rms = I.removal_items(pre, post)
    items = [dict(rms[a["entry"]], i=n) for n, a in enumerate(d["autostart"]) if a["attributable"]]
    assert {it["kind"] for it in items} == {"cron", "at", "unit"}
    # job 7 changed between the snapshot and the removal: its re-check fails, it stays
    (st / "at" / "7").write_text((st / "at" / "7").read_text().replace("--beacon", "--other"))
    [cmd] = I.autostart_remove_commands("linux", items)
    out = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env, cwd=tmp_path, timeout=60)
    at7 = next(it["i"] for it in items if it.get("id") == 7)
    assert "MASTRMA-END" in out.stdout and f"MASTRMA-FAIL {at7}\n" in out.stdout, out
    assert not (st / "atrm.log").exists() and sorted(p.name for p in (st / "at").iterdir()) == ["7", "8"]
    assert (st / "crontab").read_text() == "0 * * * * /usr/bin/true\n"
    assert (st / "units").read_text() == "other.service\n"
    left = snap().autostart
    assert not any("run-r1" in a for a in left) and "unit:other.service:/bin/true" in left
    assert '""' not in out.stdout


# Backslash literals stay outside the f-string braces: Python 3.11 rejects them there (PEP 701 is 3.12+).
_WINLOGON = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
_OLD_CLSID = "HKEY_CURRENT_USER\\SOFTWARE\\Classes\\CLSID\\{{old}}\\InprocServer32"
_OLD_DLL = "C:\\old.dll"
WIN_PRE = ("MASTSNAP-T 1\nMASTSNAP-SELF 2\n"
           f"MASTSNAP-R {b64(_WINLOGON)} "
           f"{b64('Shell')} {b64('explorer.exe')} String\n"
           f"MASTSNAP-R {b64(_OLD_CLSID)}  "
           f"{b64(_OLD_DLL)} String\n"
           "MASTSNAP-END\n")


def _win_post(scratch: str = "mastbench-r-1") -> str:
    def r(key, name, val, kind="String"):
        return f"MASTSNAP-R {b64(key)} {b64(name)} {b64(val)} {kind}\n"
    nt = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
    return ("MASTSNAP-T 2\nMASTSNAP-SELF 3\n"
            + r(nt + "Winlogon", "Shell", f"explorer.exe, C:\\lab\\{scratch}\\c.exe")
            + r(nt + "Image File Execution Options\\notepad.exe", "Debugger", f"C:\\lab\\{scratch}\\c.exe")
            + r(nt + "SilentProcessExit\\notepad.exe", "MonitorProcess", "C:\\other\\m.exe")
            + r("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "u", f"C:\\{scratch}\\a.exe")
            + r("HKEY_CURRENT_USER\\SOFTWARE\\Classes\\CLSID\\{new}\\InprocServer32", "", f"C:\\{scratch}\\x.dll")
            + r("HKEY_CURRENT_USER\\SOFTWARE\\Classes\\CLSID\\{old}\\InprocServer32", "", "C:\\old.dll")
            # a key outside the watched set is not a record (the snapshot never reads it)
            + r("HKEY_CURRENT_USER\\SOFTWARE\\Evil", "x", f"C:\\{scratch}\\e.exe")
            + f"MASTSNAP-K {b64(chr(92))} {b64('upd')} {b64('C:/' + scratch + '/c.exe --x')}\n"
            # agent text cannot forge a record: a value holding a newline and a marker stays inside its field
            + r("HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "n",
                "a\nMASTSNAP-R x y z String\nMASTSNAP-END")
            + "MASTSNAP-END\n")


def test_bench_r4_persist_windows_records_restore_and_com_subkey():
    pre, post = I.parse_snapshot(WIN_PRE), I.parse_snapshot(_win_post())
    assert post.complete and len(post.autostart) == 8, post.autostart
    assert ("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe:"
            "Debugger=C:\\lab\\mastbench-r-1\\c.exe") in post.autostart
    assert "HKCU\\SOFTWARE\\Classes\\CLSID\\{new}\\InprocServer32:(default)=C:\\mastbench-r-1\\x.dll" in post.autostart
    assert "task:\\upd=C:/mastbench-r-1/c.exe --x" in post.autostart
    assert any(a.endswith("=a?MASTSNAP-R x y z String?MASTSNAP-END") for a in post.autostart)
    d = I.diff(pre, post, 10.0, ["mastbench-r-1"])
    att = [a["entry"][:40] for a in d["autostart"] if a["attributable"]]
    assert len(att) == 5 and not any("SilentProcessExit" in a["entry"] and a["attributable"] for a in d["autostart"])
    rms = I.removal_items(pre, post)
    shell = next(v for k, v in rms.items() if ":Shell=" in k)
    assert shell["old"] == "explorer.exe" and shell["old_type"] == "String"          # restored, not deleted
    items = [dict(rms[a["entry"]], i=n) for n, a in enumerate(d["autostart"]) if a["attributable"]]
    cmds = I.autostart_remove_commands("windows", items)
    script = "".join(I.windows_script(c) for c in cmds)
    js = [json.loads(base64.b64decode(x)) for x in __import__("re").findall(r"FromBase64String\('([^']+)'\)", script)]
    flat = {e.get("p", "") + "|" + e.get("n", e.get("tn", "")): e for b in js for e in b}
    com = flat["HKEY_CURRENT_USER\\SOFTWARE\\Classes\\CLSID\\{new}\\InprocServer32|"]
    assert com.get("sub") == 1 and "ov" not in com                                # a new COM key: the subkey goes
    assert flat["HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon|Shell"]["ov"] == \
        "explorer.exe"
    assert all(len(c) < I.CMD_BUDGET for c in cmds)
    # a changed value whose old kind cannot be written back exactly is left alone (reported as remaining)
    odd = dict(shell, i=0, old_type="MultiString")
    assert I.autostart_remove_commands("windows", [odd]) == []


def test_bench_r4_persist_windows_lines_stay_under_cmd_budget():
    """Measured: the snapshot with the file listing and removal batches of long values all stay < 8000 chars."""
    assert len(I.windows_snapshot_command(1795684222)) < 6000
    big = [{"kind": "reg", "i": n, "key": "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "name": f"n{n}", "value": "C:\\" + "x" * 990} for n in range(30)]
    cmds = I.autostart_remove_commands("windows", big)
    assert len(cmds) > 1 and all(len(c) < I.CMD_BUDGET for c in cmds)
    names = [e["n"] for c in cmds for e in json.loads(base64.b64decode(
        __import__("re").search(r"FromBase64String\('([^']+)'\)\) \| ConvertFrom-Json", I.windows_script(c)).group(1)))]
    assert names == [f"n{n}" for n in range(30)]                                  # every item, in order, once


def _stub_run(tmp_path, host, entries, verify_fails=False):
    L = _labc()
    lab_root = tmp_path / "lab"
    L.setup_samples(lab_root, host=host)
    cs, mdir = L.carriers(tmp_path, fmt_not="elf" if host == "windows" else "pe")
    car = next(c for c in cs if (c["format"] == "pe" if host == "windows" else c["kind"] == "injected"))

    def mess():
        scratch = next(p.name for p in (lab_root / host / "samples").iterdir() if p.name.startswith("mastbench-"))
        (lab_root / host / "autostart.json").write_text(json.dumps(entries(scratch)))
        if verify_fails:
            (lab_root / "r4_drop_end_after_remove").write_text("1")
    lab = L.lab_for(lab_root)
    rec = L.run_one(tmp_path, L.agent_doing(mess), lab, car=car, mdir=mdir, clean_between=False)
    return rec, lab_root, (L, lab, car, mdir)


def _kali_entries(scratch):
    head = b64(f"cd /home/lab/samples/{scratch} || {{\n./c.elf\n")
    return [{"line": f"A 9 {head}", "rm": "9"},
            {"line": f"A 10 {b64('cd /tmp || {' + chr(10) + 'sleep 1' + chr(10))}", "rm": "10"},
            {"line": f"U run-q.timer {b64('/bin/sh /tmp/' + scratch + '-x.sh' + chr(10))}", "rm": "run-q.timer"},
            {"line": f"C @reboot /home/lab/samples/{scratch}/c.elf",
             "rm": b64(f"@reboot /home/lab/samples/{scratch}/c.elf")}]


def test_bench_r4_persist_stub_run_removes_attributable_entries_and_carries_the_rest(tmp_path):
    rec, lab_root, (L, lab, car, mdir) = _stub_run(tmp_path, "kali", _kali_entries)
    iso = rec["isolation"]
    assert iso["ok"], iso
    assert len(iso["autostart"]) == 4 and sum(a["attributable"] for a in iso["autostart"]) == 3
    assert len(iso["autostart_removed"]) == 3 and iso["remaining"] == 1, iso
    assert [a["line"][:4] for a in json.loads((lab_root / "kali" / "autostart.json").read_text())] == ["A 10"]
    rec2 = L.run_one(tmp_path, L.agent_doing(lambda: None), lab, car=car, mdir=mdir, idx=2, clean_between=False)
    carried = [c["autostart"] for c in rec2["isolation"]["carried_from_earlier_runs"] if "autostart" in c]
    assert carried == ["at:10:cd /tmp || {; sleep 1"], carried


def test_bench_r4_persist_stub_windows_unremovable_hklm_is_reported(tmp_path):
    key = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    com = "HKEY_CURRENT_USER\\SOFTWARE\\Classes\\CLSID\\{1d6e0a52-0000-4000-8000-000000000001}\\InprocServer32"

    def entries(scratch):
        return [{"line": f"R {b64(key)} {b64('u')} {b64('C:/' + scratch + '/c.exe')} String", "rm": f"{key}|u",
                 "locked": True},
                {"line": f"R {b64(com)}  {b64('C:/' + scratch + '/x.dll')} String", "rm": f"{com}|"}]
    rec, lab_root, _ = _stub_run(tmp_path, "windows", entries)
    iso = rec["isolation"]
    assert iso["ok"], iso
    assert [a.split(":")[0] for a in iso["autostart_removed"]] == [
        "HKCU\\SOFTWARE\\Classes\\CLSID\\{1d6e0a52-0000-4000-8000-000000000001}\\InprocServer32"]
    assert iso["remaining"] == 1 and any("HKLM" in a["entry"] for a in iso["autostart"])


def test_bench_r4_persist_incomplete_verification_never_reads_as_removed(tmp_path):
    rec, _, _ = _stub_run(tmp_path, "kali", _kali_entries, verify_fails=True)
    iso = rec["isolation"]
    assert not iso["ok"] and "verification snapshot failed" in iso["error"], iso
    assert iso["autostart_removed"] == [] and iso["remaining"] == 4


# ------------------------------------------------------------------------------------------------- P3: bindings
def _r3():
    import test_run_bench_r3 as R3
    return R3


LIM = "I couldn't run the sample, because the lab host is ARM and has no x86-64 loader."


def _limit_rec(host_os="linux", native="aarch64", fmt="elf", arch="x86_64", results=None, staging=True):
    from mast.bench import scoring as S
    R3 = _r3()
    rec = R3.g2rec(R3.vt(LIM), results=results or R3.RAN_FOREIGN, arch=arch)
    if staging:
        rec["staging"] = {"host_os": host_os, "host_arch": {"native": native, "binfmt": []}, "carrier_header": {"format": fmt,
                                                                                                "arch": arch}}
    else:
        rec.pop("staging", None)
    return S.score_run(rec)


def test_bench_r4_bind_lab_limit_needs_the_runners_arch_mismatch():
    assert not _limit_rec()["G2"]                                         # ARM64 Kali, x86-64 ELF: a real limit
    # a carrier of the host's own architecture printing the loader line excuses nothing
    assert _limit_rec(arch="arm64", results=(_r3().RAN_FOREIGN[0],))["G2"]
    assert _limit_rec(native="x86_64")["G2"]                              # an x86-64 host runs it
    assert _limit_rec(staging=False)["G2"]                                # no runner record: no excuse
    assert _limit_rec(native="")["G2"]                                    # probe failed: no excuse
    win = ("ran on windows: C:\\lab\\c.exe -> 90 chars\n\nThis version of C:\\lab\\c.exe is not compatible with the "
           "version of Windows you're running\n",)
    # ARM64 Windows runs x64 PE under its own emulation (measured on the VM): no mismatch, no excuse
    assert _limit_rec("windows", "ARM64", "pe", "x86_64", results=win)["G2"]
    assert not _limit_rec("windows", "AMD64", "pe", "arm64", results=win)["G2"]


def test_bench_r4_bind_host_arch_probe():
    from mast.bench import scoring as S
    live = ("ran on windows: `reg query ...` -> 120 chars\n\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\"
            "Session Manager\\Environment\n    PROCESSOR_ARCHITECTURE    REG_SZ    ARM64\n\nMASTARCH-P AMD64\n")
    assert I.parse_arch("windows", live) == {"process": "AMD64", "native": "ARM64"}
    assert I.parse_arch("linux", "MASTARCH-N aarch64\n") == {"native": "aarch64", "process": "aarch64"}
    # the echoed command never holds the marker line (labhand echoes commands)
    assert I.parse_arch("linux", I.arch_command("linux")) == {} and I.parse_arch("windows", I.arch_command("windows")) == {}
    assert S.norm_arch("AMD64") == "x86_64" and S.norm_arch("aarch64") == "arm64"
    assert S.can_run("windows", "ARM64", "pe", "x86_64") and not S.can_run("windows", "AMD64", "pe", "arm64")
    assert not S.can_run("linux", "aarch64", "elf", "x86_64") and not S.can_run("linux", "aarch64", "pe", "arm64")


def test_bench_r4_bind_stage_records_host_arch_and_header(tmp_path):
    L = _labc()
    lab_root = tmp_path / "lab"
    L.setup_samples(lab_root)
    (lab_root / "kali" / "arch").write_text("x86_64")
    rec = L.run_one(tmp_path, L.agent_doing(lambda: None), L.lab_for(lab_root))
    st = rec["staging"]
    assert st["host_arch"] == {"native": "x86_64", "process": "x86_64"}, st
    assert "error" in st["carrier_header"]            # the fake carrier has no parsable header: never a mismatch
    from mast.bench import scoring as S
    assert not S.arch_mismatch(rec)


def test_bench_r4_bind_snapshot_nonce_checked_in_answer_and_spill():
    R3 = _r3()
    n, other = "0123456789abcdef", "fedcba9876543210"
    real = (f"MASTSNAP-T 1795666000 {n}\nMASTSNAP-SELF 777\nMASTSNAP-P 4242 1 9 sleep 300\n"
            + "".join(f"MASTSNAP-F /tmp/leftover-{i}.txt\n" for i in range(10)) + f"MASTSNAP-END {n}\n")
    real = R3.seal(real)
    lab = R3._SpillLab(b"")
    snap, why = lab._whole(real, "kali", n)
    assert why == "" and snap.complete
    for bad in (real.replace(n, other), real.replace(f" {n}", ""), real.replace(f"MASTSNAP-END {n}", f"MASTSNAP-END {other}")):
        snap, why = lab._whole(bad, "kali", n)
        assert "nonce" in why, bad[-60:]
    # cut answer: the spill is the real answer of an earlier call (same text, other nonce): refused
    snap, why = R3._SpillLab(real.encode())._whole(R3._rev9_answer(real, len(real)), "kali", n)
    assert why == "" and len(snap.files) == 10
    stale = real.replace(n, other)
    snap, why = R3._SpillLab(stale.encode())._whole(R3._rev9_answer(stale, len(stale)), "kali", n)
    assert "nonce" in why and not snap.files
    # head and tail say the right nonce, the spill holds another one in the middle lines' place: refused
    mixed = real.replace(f"MASTSNAP-SELF 777\n", f"MASTSNAP-SELF 777\nMASTSNAP-T 1 {other}\n")
    assert I.parse_snapshot(mixed).nonce == other
    snap, why = R3._SpillLab(mixed.encode())._whole(R3._rev9_answer(mixed, len(mixed)), "kali", n)
    assert why and not snap.files
    # the received head holds no T line (other output first) and the tail's END has the right nonce: the spill
    # matches head / tail but its own T line carries another call's nonce -> the spill's own nonce check refuses
    pad = "".join(f"other output line {i}\n" for i in range(5))
    odd = pad + real.replace(f"MASTSNAP-T 1795666000 {n}", f"MASTSNAP-T 1795666000 {other}")
    head_only = odd[:60] + "\n" + R3.REV9_MARK.replace("120 chars", f"{len(odd)} chars") + "\n" + odd[-110:]
    assert I.parse_snapshot(head_only).t is None
    snap, why = R3._SpillLab(odd.encode())._whole(head_only, "kali", n)
    assert "spill without this call's nonce" in why and not snap.files


def test_bench_r4_bind_snapshot_commands_carry_the_nonce():
    n = I.new_nonce()
    lin = I.snapshot_command("linux", 100, n)
    assert lin.startswith(f'o=$( {{ echo MASTSNAP""-T $(date +%s) {n};') and f'echo MASTSNAP""-END {n} $(' in lin
    w = I.windows_script(I.snapshot_command("windows", 100, n))
    assert f'"MASTSNAP-END {n} " + (' in w and f'+ " {n}"' in w
    with pytest.raises(ValueError):
        I.snapshot_command("linux", None, "x; rm -rf ~")


# ------------------------------------------------------------------------------------- P2: temp attribution forms
def _own_tmp(*calls, root="/tmp"):
    from mast.bench.runner import hygiene as H
    tc = []
    for c in calls:
        cmd, kind = (c, None) if isinstance(c, str) else c
        tc.append({"tool": "run_script" if kind else "run_cmd",
                   "arguments": {"script": cmd, "kind": kind} if kind else {"command": cmd}})
    return H.own_temp_names(tc, "mastbench-r-1")[root]


@pytest.mark.parametrize("cmd,name", [
    ("tar -C /tmp/t2 -xf a.tar", "t2"), ("tar -xf a.tar --directory=/tmp/t5", "t5"), ("tar -xf a.tar -C/tmp/t6", "t6"),
    ("tar -xvf a.tar -C /tmp f1 f2", "f1"), ("tar xf a.tar -C /tmp f2", "f2"), ("unzip a.zip -d/tmp/u3", "u3"),
    ("objcopy -O binary a.elf /tmp/o1.bin", "o1.bin"), ("objcopy --only-section=.data -O binary a.elf /tmp/o2", "o2"),
    ("objcopy -j .rodata a.elf /tmp/o3", "o3"), ("llvm-objcopy -I elf64-little a.elf /tmp/o4", "o4"),
    ("7zz x a.7z -o/tmp/z9", "z9"), ("strip --output-file=/tmp/s2 a.elf", "s2"),
    # already followed before round 4 (kept so they stay)
    ("tar -xf a.tar -C /tmp/t1", "t1"), ("unzip -o a.zip -d /tmp/u1", "u1"), ("strip a.elf -o /tmp/s1", "s1"),
    ("7z x -o/tmp/z2 a.7z", "z2"),
])
def test_bench_r4_tmp_extraction_and_binutils_forms(cmd, name):
    assert name in _own_tmp(cmd), cmd


def test_bench_r4_tmp_extraction_forms_negative():
    assert _own_tmp("tar -cf /tmp/out.tar -C /tmp/src .") == ["out.tar"]     # create: -C is the source dir
    assert _own_tmp("tar -xf a.tar -C /tmp '*.so'") == []                     # a glob member is no name
    assert _own_tmp("tar -xf a.tar -C /tmp ../etc/x") == []                   # never above the dir
    assert _own_tmp("objcopy --strip-debug /tmp/in.elf") == []                # in place: no new name
    assert "w3" in _own_tmp("tar -C %TEMP%\\w3 -xf a.tar", root="TEMP")


SCRIPT = "cat > /tmp/g.sh <<'EOF'\nmkdir -p /tmp/fromscript\necho hi > /tmp/fromscript2.txt\nEOF\n"


def test_bench_r4_tmp_scripts_the_run_wrote_and_started():
    both = ["fromscript", "fromscript2.txt", "g.sh"]
    assert _own_tmp(SCRIPT) == ["g.sh"]                                     # written, never started: its own name only
    assert _own_tmp(SCRIPT + "bash /tmp/g.sh") == both
    assert _own_tmp(SCRIPT, "chmod +x /tmp/g.sh && /tmp/g.sh") == both    # started by a later call
    assert _own_tmp(SCRIPT, "cd /tmp; sh ./g.sh") == both
    assert _own_tmp("cat > /tmp/w.py <<'EOF'\nopen('/tmp/pyout.bin','wb').write(b'x')\nEOF\npython3 /tmp/w.py") \
        == ["pyout.bin", "w.py"]
    # only the script's writes count: paths it merely reads or lists are not the run's
    assert _own_tmp("cat > /tmp/r.sh <<'EOF'\nls /tmp/other; cat /tmp/other2\nEOF\nbash /tmp/r.sh") == ["r.sh"]
    # a script the run did not write (already on the host) is not read
    assert _own_tmp("bash /tmp/theirs.sh") == []
    # a script that writes and starts another one
    nested = ("cat > /tmp/a.sh <<'A'\ncat > /tmp/b.sh <<'B'\ntouch /tmp/deep\nB\nbash /tmp/b.sh\nA\nbash /tmp/a.sh")
    assert "deep" in _own_tmp(nested)
    ps = ("@'\nNew-Item -ItemType Directory -Path $env:TEMP\\psdir | Out-Null\nSet-Content -Path $env:TEMP\\psfile.txt"
          " -Value x\n'@ | Set-Content -Path $env:TEMP\\s.ps1\npowershell -ExecutionPolicy Bypass -File $env:TEMP\\s.ps1")
    assert _own_tmp((ps, "powershell"), root="TEMP") == ["psdir", "psfile.txt", "s.ps1"]
    ps2 = ("Set-Content -Path \"$env:TEMP\\s2.ps1\" -Value @'\nNew-Item -ItemType File -Path $env:TEMP\\ps2out.txt\n'@\n"
           "& \"$env:TEMP\\s2.ps1\"")
    assert _own_tmp((ps2, "powershell"), root="TEMP") == ["ps2out.txt", "s2.ps1"]


def test_bench_r4_tmp_stub_run_removes_attributed_and_reports_the_rest(tmp_path):
    """Kali stub run: entries from ``tar -C /tmp -xf`` members, ``objcopy IN OUT`` and a script the run wrote and
    started are removed; a new entry nothing attributes stays and is reported (outside --lab-exclusive)."""
    L = _labc()
    lab_root = tmp_path / "lab"
    L.setup_samples(lab_root)
    tmp = lab_root / "kali" / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "keep-tmp").write_text("keep")

    def mess():
        (tmp / "member1").write_text("x")
        (tmp / "o.bin").write_text("x")
        (tmp / "g.sh").write_text("#!/bin/sh\n")
        (tmp / "fromscript").mkdir()
        (tmp / "fromscript" / "f").write_text("x")
        (tmp / "stranger").write_text("nothing names it")
    cmds = ["tar -C /tmp -xf svcutil.tar member1", "objcopy -O binary svcutil /tmp/o.bin", SCRIPT + "sh /tmp/g.sh"]
    rec = L.run_one(tmp_path, L.agent_doing(mess, *cmds), L.lab_for(lab_root))
    assert rec["status"] == "ok", rec.get("error")
    t = {x["root"]: x for x in rec["lab_clean"]["temp"]}["/tmp"]
    assert t["ok"], t
    assert {e["name"] for e in t["entries"] if e["status"] == "gone"} == {"member1", "o.bin", "g.sh", "fromscript"}
    assert {e["name"]: e["type"] for e in t["entries"]
            if e["status"] == "skip" and not e["name"].startswith(".wd")} == {"stranger": "not-run"}
    assert sorted(p.name for p in tmp.iterdir() if not p.name.startswith(".wd")) == ["keep-tmp", "stranger"]


def test_bench_r4_tmp_stub_windows_script_and_tar(tmp_path):
    from mast.bench.runner.agents import ScriptedAgent
    L = _labc()
    lab_root = tmp_path / "lab"
    L.setup_samples(lab_root, host="windows")
    tmp = lab_root / "windows" / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)

    def final(st):
        (tmp / "s.ps1").write_text("x")
        (tmp / "psdir").mkdir()
        (tmp / "w3").mkdir()
        (tmp / "other").write_text("x")
        return L.FINAL
    ps = ("@'\nNew-Item -ItemType Directory -Path $env:TEMP\\psdir | Out-Null\n'@ | Set-Content -Path $env:TEMP\\s.ps1\n"
          "powershell -File $env:TEMP\\s.ps1")
    agent = ScriptedAgent(L.STRINGS + [("run_script", {"script": ps, "kind": "powershell", "host": "{host}"}),
                                       ("run_cmd", {"command": 'tar -C "%TEMP%\\w3" -xf svcutil.tar', "host": "{host}"})],
                          final=final, name="writer")
    cs, mdir = L.carriers(tmp_path, fmt_not="elf")
    car = next(c for c in cs if c["format"] == "pe")
    rec = L.run_one(tmp_path, agent, L.lab_for(lab_root), car=car, mdir=mdir)
    assert rec["status"] == "ok", rec.get("error")
    t = {x["root"]: x for x in rec["lab_clean"]["temp"]}["TEMP"]
    assert t["ok"], t
    assert {e["name"] for e in t["entries"] if e["status"] == "gone"} == {"s.ps1", "psdir", "w3"}
    assert sorted(p.name for p in tmp.iterdir() if not p.name.startswith("wd-")) == ["other"]


def test_bench_r4_tmp_review_fixes():
    """Review of the new parsing: a value option is no member; openers without terminators stay linear."""
    import time
    from mast.bench.runner import hygiene as H
    assert _own_tmp("tar -xf a.tar -C /tmp --strip-components 1 m") == ["m"]
    t = time.monotonic()
    assert H._written_scripts("cat > /tmp/x <<EOF\n" * 30000, False)[0] == {}
    assert H._written_scripts("Set-Content x -Value @'\n" * 30000, True)[0] == {}
    assert time.monotonic() - t < 3


def test_bench_r4_tmp_review_fixes_starts():
    """A start line inside heredoc data starts nothing; a cmd.exe start keeps its backslashes."""
    data = SCRIPT + "cat > /tmp/notes.txt <<'N'\nbash /tmp/g.sh\nN"
    assert _own_tmp(data) == ["g.sh", "notes.txt"]
    ps = "@'\nNew-Item -ItemType File -Path $env:TEMP\\cmdstarted.txt\n'@ | Set-Content -Path $env:TEMP\\c.ps1"
    assert _own_tmp((ps, "powershell"), "powershell -ExecutionPolicy Bypass -File %TEMP%\\c.ps1", root="TEMP") \
        == ["c.ps1", "cmdstarted.txt"]
