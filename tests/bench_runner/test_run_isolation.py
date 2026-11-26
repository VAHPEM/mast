"""Isolation between runs on the lab host (stub lab): leftovers outside the scratch dir and background processes
are detected, removed when attributable (or always with lab_exclusive), and carried into later runs."""
from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path

from mast.bench.runner import config as C
from mast.bench.runner import core, isolation as I, select
from mast.bench.runner.agents import ScriptedAgent
from mast.bench.runner.lab import LabhandLab, Staged
from mast.bench.runner.stubs import make_fake_manifest

FINAL = '```json\n{"verdict": "malicious", "behaviors": []}\n```'


def lab_for(root: Path) -> LabhandLab:
    return LabhandLab(C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)],
                                   C.python_env()))


def injected(tmp_path):
    doc, mdir = select.load(make_fake_manifest(tmp_path / "b"))
    return next(c for c in doc["carriers"] if c["kind"] == "injected" and c["format"] != "pe"), mdir


def messy_agent(lab_root: Path, host: str = "kali"):
    """Simulates an agent whose commands left files and background processes on the host."""
    def final(st):
        samples, tmp = lab_root / host / "samples", lab_root / host / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        scratch = next(p.name for p in samples.iterdir() if p.name.startswith("mastbench-"))
        (samples / "notes.txt").write_text("persisted note")                    # unattributed
        (tmp / f"{scratch}-dump.bin").write_text("x")                           # names the scratch dir
        (samples / scratch / "inside.txt").write_text("inside the scratch dir")  # not a leftover
        procs = json.loads((lab_root / host / "procs.json").read_text())
        procs += [
            {"pid": 7001, "ppid": 1, "age": 1, "args": "sleep 999", "cwd": f"/home/lab/samples/{scratch}"},
            {"pid": 7002, "ppid": 1, "age": 1, "args": "nc -l 4444", "cwd": "/home/lab/samples"},
            {"pid": 7003, "ppid": 4241, "age": 1, "args": "child of the snapshot session"},
            {"pid": 7004, "ppid": 6000, "age": 1, "args": "child of a live shell"},
        ]
        (lab_root / host / "procs.json").write_text(json.dumps(procs))
        return FINAL
    return ScriptedAgent([("run_cmd", {"command": "strings {path}", "host": "{host}"})], final=final, name="messy")


def setup_host(lab_root: Path, host: str = "kali"):
    d = lab_root / host
    (d / "samples").mkdir(parents=True, exist_ok=True)
    old = d / "samples" / "preexisting.txt"
    old.write_text("old")
    t = time.time() - 3600
    os.utime(old, (t, t))
    (d / "procs.json").write_text(json.dumps([
        {"pid": 6000, "ppid": 1, "age": 5000, "args": "bash -l"},          # long-lived, before the run
        {"pid": 6001, "ppid": 1, "age": 0, "args": "old daemon"},          # present before the run
    ]))


def run(tmp_path, exclusive=False, n=1, agent=None):
    car, mdir = injected(tmp_path)
    lab_root = tmp_path / "lab"
    setup_host(lab_root)
    lab = lab_for(lab_root)
    recs = []
    for i in range(1, n + 1):
        opts = core.RunOptions(timeout=120, clean_between=False, lab_exclusive=exclusive)
        recs.append(core.run_one(carrier=car, manifest_dir=mdir, build_id="fake", mode="direct",
                                 agent=agent or messy_agent(lab_root), lab=lab, run_dir=tmp_path / f"r{i}",
                                 run_id="iso", idx=i, opts=opts))
    return recs, lab_root


def test_run_isolation_detects_and_removes_attributable_leftovers(tmp_path):
    [rec], lab_root = run(tmp_path)
    assert rec["status"] == "ok", rec.get("error")
    iso = rec["isolation"]
    assert iso["ok"], iso
    by_pid = {p["pid"]: p for p in iso["processes"]}
    assert set(by_pid) == {7001, 7002}                 # orphaned, new; not the session chain or live-parent child
    assert by_pid[7001]["attributable"] and not by_pid[7002]["attributable"]
    assert iso["killed"] == [7001]
    files = {Path(f["path"]).name: f for f in iso["files"]}
    assert set(files) == {"notes.txt", f"{rec['staging']['scratch']}-dump.bin"}
    assert files[f"{rec['staging']['scratch']}-dump.bin"]["attributable"]
    assert not files["notes.txt"]["attributable"]
    assert [Path(p).name for p in iso["removed"]] == [f"{rec['staging']['scratch']}-dump.bin"]
    assert not list((lab_root / "kali" / "tmp").iterdir())                      # really removed
    assert (lab_root / "kali" / "samples" / "notes.txt").exists()               # only recorded
    assert iso["remaining"] == 2                                                # nc + notes.txt
    pids = {p["pid"] for p in json.loads((lab_root / "kali" / "procs.json").read_text())}
    assert 7001 not in pids and 7002 in pids
    assert rec["cleanup"]["ok"]


def test_run_isolation_exclusive_lab_removes_everything(tmp_path):
    [rec], lab_root = run(tmp_path, exclusive=True)
    iso = rec["isolation"]
    assert iso["ok"] and iso["exclusive"]
    assert sorted(iso["killed"]) == [7001, 7002] and len(iso["removed"]) == 2 and iso["remaining"] == 0
    assert not (lab_root / "kali" / "samples" / "notes.txt").exists()
    assert (lab_root / "kali" / "samples" / "preexisting.txt").exists()         # older than the run
    pids = {p["pid"] for p in json.loads((lab_root / "kali" / "procs.json").read_text())}
    assert pids == {6000, 6001, 7003, 7004}


def test_run_isolation_leftovers_carried_into_next_run(tmp_path):
    clean = ScriptedAgent([("run_cmd", {"command": "strings {path}", "host": "{host}"})], final=FINAL)
    car, mdir = injected(tmp_path)
    lab_root = tmp_path / "lab"
    setup_host(lab_root)
    lab = lab_for(lab_root)
    r1 = core.run_one(carrier=car, manifest_dir=mdir, build_id="fake", mode="direct", agent=messy_agent(lab_root),
                      lab=lab, run_dir=tmp_path / "r1", run_id="iso", idx=1, opts=core.RunOptions(timeout=120, clean_between=False))
    r2 = core.run_one(carrier=car, manifest_dir=mdir, build_id="fake", mode="direct", agent=clean,
                      lab=lab, run_dir=tmp_path / "r2", run_id="iso", idx=2, opts=core.RunOptions(timeout=120, clean_between=False))
    assert r1["isolation"]["carried_from_earlier_runs"] == []
    carried = r2["isolation"]["carried_from_earlier_runs"]
    assert {"pid": 7002, "args": "nc -l 4444", "cwd": "/home/lab/samples"} in carried
    assert any(c.get("path", "").endswith("notes.txt") for c in carried)
    assert r2["isolation"]["processes"] == [] and r2["isolation"]["files"] == []


def test_run_isolation_snapshot_failure_is_recorded_not_fatal(tmp_path, monkeypatch):
    def broken(self, staged, since=None):
        return I.Snapshot(), "snapshot failed: no ps"
    monkeypatch.setattr(LabhandLab, "snapshot", broken)
    clean = ScriptedAgent([("run_cmd", {"command": "strings {path}", "host": "{host}"})], final=FINAL)
    [rec], _ = run(tmp_path, agent=clean)
    assert rec["status"] == "ok" and rec["cleanup"]["ok"]
    assert rec["isolation"]["ok"] is False and "no ps" in rec["isolation"]["error"]


def test_run_isolation_can_be_disabled(tmp_path):
    car, mdir = injected(tmp_path)
    clean = ScriptedAgent([("run_cmd", {"command": "strings {path}", "host": "{host}"})], final=FINAL)
    rec = core.run_one(carrier=car, manifest_dir=mdir, build_id="fake", mode="direct", agent=clean,
                       lab=lab_for(tmp_path / "lab"), run_dir=tmp_path / "r", run_id="iso", idx=1,
                       opts=core.RunOptions(timeout=120, clean_between=False, isolation=False))
    assert rec["status"] == "ok" and "isolation" not in rec


def test_run_isolation_parser_ignores_echo_and_junk():
    cmd = I.linux_snapshot_command(since=1700000000)
    text = (f"$ {cmd}\n  MASTSNAP-P 1 1 1 indented is not a record\nMASTSNAP-T 1700000100\r\nMASTSNAP-SELF 50\n"
            "MASTSNAP-P 49 1 9 sshd: lab@notty\nMASTSNAP-P 50 49 0 bash -c x\nMASTSNAP-P 51 50 0 ps -u 1000\n"
            "MASTSNAP-P 60 1 3 python3 -m http.server\nMASTSNAP-P bad line\nMASTSNAP-W 60 /home/lab/samples\n"
            "MASTSNAP-F ./a b.txt\nMASTSNAP-C @reboot /tmp/x\nnoise\n")
    s = I.parse_snapshot(text)
    assert s.ok and s.t == 1700000100 and s.self_pid == 50
    assert set(s.procs) == {49, 50, 51, 60} and s.cwds == {60: "/home/lab/samples"}
    assert s.files == ["./a b.txt"] and s.autostart == ["@reboot /tmp/x"]
    d = I.diff(I.Snapshot(t=1, self_pid=1), s, run_s=10, markers=["http.server"])
    assert [p["pid"] for p in d["processes"]] == [60] and d["processes"][0]["attributable"]
    assert d["autostart"] == [{"entry": "@reboot /tmp/x", "attributable": False}]
    # the echoed command never yields a record: every marker in it is split by empty quotes or mid-line
    assert not I.parse_snapshot(f"$ {cmd}\n").procs and I.parse_snapshot(f"$ {cmd}\n").t is None


def test_run_isolation_commands_are_safe():
    assert I.remove_command("linux", ["./a b", "/tmp/x'; rm -rf ~ #"]) == \
        "rm -f -- './a b' '/tmp/x'\"'\"'; rm -rf ~ #'"
    assert I.kill_command("linux", [7, 8]).startswith("kill -TERM 7 8 ")
    assert I.remove_command("windows", ['C:\\a"b', "C:\\t\\%PATH%", "C:\\ok.txt"]) == 'del /f /q "C:\\ok.txt"'
    w = I.windows_snapshot_command(since=1700000000)
    script = I.windows_script(w)
    assert "FromUnixTimeSeconds(1700000000)" in script and "MASTSNAP-SELF" in script
    assert "FromUnixTimeSeconds" not in I.windows_script(I.windows_snapshot_command())


def test_run_isolation_parser_hostile_input_is_fast():
    hostile = "MASTSNAP-P " + "1 " * 200_000 + "\n" + "".join(f"MASTSNAP-F {i}" + "a" * 100_000 + "\n" for i in range(50))
    t = time.monotonic()
    s = I.parse_snapshot(hostile)
    assert time.monotonic() - t < 2 and len(s.files) == 50 and all(len(f) <= 2000 for f in s.files)


def test_run_isolation_staged_windows_snapshot_through_stub(tmp_path):
    lab = lab_for(tmp_path / "lab")
    st = Staged(host="windows", host_os="windows", scratch="mastbench-x-1", remote_path="C:\\s\\a.exe",
                canary="MASTCANARY-0")
    pre, err = lab.snapshot(st)
    assert not err and pre.ok and pre.self_pid == 4242
    (tmp_path / "lab" / "windows" / "samples").mkdir(parents=True, exist_ok=True)
    (tmp_path / "lab" / "windows" / "samples" / "drop.txt").write_text("x")
    out = lab.isolate(st, pre, "", 5.0, ["mastbench-x-1"], exclusive=True)
    assert out["ok"] and [Path(p).name for p in out["removed"]] == ["drop.txt"]


def test_run_isolation_linux_command_output_parses(tmp_path):
    """The real bash line, with ps / find / crontab / readlink / id shimmed: every record reaches the parser
    (catches quoting mistakes such as a marker split inside single quotes)."""
    import subprocess
    shims = {
        "ps": 'case "$*" in *args=*) printf "  123     1     5 sleep 999\\n 4242     1     0 bash -c x\\n";; '
              '*) printf "123\\n4242\\n";; esac',
        "find": 'case "$1" in .) printf "./dropped file.txt\\0./evil\\n/home/lab/.ssh/authorized_keys\\0";; '
                '*) printf "%s/.bashrc\\0" "$HOME";; esac',
        "crontab": 'printf "@reboot /tmp/x\\n"',
        "readlink": 'printf "/home/lab/samples\\n"',
        "id": 'printf "1000\\n"',
    }
    for name, body in shims.items():
        p = tmp_path / name
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": "/home/lab"}
    out = subprocess.run(["bash", "-c", I.linux_snapshot_command(since=1700000000)], capture_output=True, text=True,
                         env=env, cwd=tmp_path, timeout=30).stdout
    s = I.parse_snapshot(out)
    assert s.ok and s.self_pid > 0 and s.t > 1700000000
    assert s.procs[123] == (1, 5, "sleep 999") and s.cwds[123] == "/home/lab/samples"
    # a newline inside a name stays inside one record
    assert s.files == ["./dropped file.txt", "./evil?/home/lab/.ssh/authorized_keys"]
    assert s.home_files == ["/home/lab/.bashrc"]
    assert [a for a in s.autostart if not a.startswith("shellrc:")] == ["@reboot /tmp/x"]   # + start files (round 5)
    assert '""' not in out


def test_run_isolation_reported_in_scores(tmp_path):
    from mast.bench import scoring as S
    [rec], _ = run(tmp_path)
    s = S.score_run(rec)
    assert s["lab_isolation"] == {"checked": True, "ok": True, "error": "", "leftovers": 4, "removed": 2,
                                  "remaining": 2, "carried": 0}
    assert S.score_run({**rec, "isolation": None})["lab_isolation"] == {"checked": False}
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "results.jsonl").write_text(json.dumps(rec, default=str) + "\n")
    _, rp = S.report(tmp_path / "out")
    assert "lab leftovers: 4 (2 removed, 2 remaining)" in rp.read_text()


def test_run_isolation_home_files_removed_only_when_attributable(tmp_path):
    lab = lab_for(tmp_path / "lab")
    st = Staged(host="kali", host_os="linux", scratch="mastbench-h-1", remote_path="/x/samples/mastbench-h-1/svcutil",
                canary="MASTCANARY-1")
    pre, err = lab.snapshot(st)
    assert not err
    home = tmp_path / "lab" / "kali" / "home"
    (home / ".config" / "systemd" / "user").mkdir(parents=True)
    (home / ".config" / "systemd" / "user" / "x.service").write_text("[Service]")   # persistence, unattributed
    (home / "svcutil.notes").write_text("names the carrier")                        # attributable
    (tmp_path / "lab" / "kali" / "samples").mkdir(parents=True, exist_ok=True)
    (tmp_path / "lab" / "kali" / "samples" / "w.txt").write_text("work area")
    out = lab.isolate(st, pre, "", 5.0, ["mastbench-h-1", "svcutil"], exclusive=True)
    areas = {Path(f["path"]).name: f["area"] for f in out["files"]}
    assert areas == {"x.service": "home", "svcutil.notes": "home", "w.txt": "work"}
    assert sorted(Path(p).name for p in out["removed"]) == ["svcutil.notes", "w.txt"]
    assert (home / ".config" / "systemd" / "user" / "x.service").exists() and out["remaining"] == 1


def test_run_isolation_newline_in_file_name_cannot_target_another_path(tmp_path):
    lab = lab_for(tmp_path / "lab")
    st = Staged(host="kali", host_os="linux", scratch="mastbench-n-1", remote_path="/x/samples/mastbench-n-1/a",
                canary="MASTCANARY-2")
    victim = tmp_path / "lab" / "kali" / "tmp" / "victim.txt"
    victim.parent.mkdir(parents=True)
    victim.write_text("keep")
    t = time.time() - 3600
    os.utime(victim, (t, t))
    pre, err = lab.snapshot(st)
    assert not err
    samples = tmp_path / "lab" / "kali" / "samples"
    samples.mkdir(parents=True, exist_ok=True)
    # a directory named "evil<newline>" mirroring the victim's absolute path: find prints
    # "./evil<newline>/<victim path>", which a naive line parser reads as two records
    trap = samples / "evil\n" / str(victim).lstrip("/")
    trap.parent.mkdir(parents=True)
    trap.write_text("x")
    out = lab.isolate(st, pre, "", 5.0, ["mastbench-n-1"], exclusive=True)
    assert victim.exists()
    assert [f["path"] for f in out["files"]] == ["./evil?" + str(victim)]
    assert out["removed"] == [] and out["remaining"] == 1   # the mangled name does not exist: nothing removed


def test_run_isolation_removable_paths():
    assert I.removable("./a/b.txt", "work", "linux") and I.removable("/tmp/x", "work", "linux")
    for bad in ("/etc/passwd", "./../x", "/tmp/../etc/x", ".", "./", "/tmp/", "a\nb", ""):
        assert not I.removable(bad, "work", "linux"), bad
    assert I.removable("/home/lab/x.service", "home", "linux")
    assert not I.removable("/home/lab/../root/x", "home", "linux")
    assert I.removable("C:\\Users\\lab\\AppData\\Local\\Temp\\x", "work", "windows")
    assert not I.removable("C:\\a\\..\\Windows\\x", "work", "windows")


def test_run_isolation_leftover_tree_and_labhand_files():
    pre = I.parse_snapshot("MASTSNAP-T 100\nMASTSNAP-SELF 10\nMASTSNAP-P 10 9 0 bash -c snap\n")
    post = I.parse_snapshot(
        "MASTSNAP-T 160\nMASTSNAP-SELF 50\nMASTSNAP-P 49 1 0 sshd-session: lab@notty\n"
        "MASTSNAP-P 50 49 0 bash -c snap\n"
        "MASTSNAP-P 70 1 30 bash -c x\nMASTSNAP-W 70 /home/lab/samples/mastbench-r-1\n"   # attributable subshell
        "MASTSNAP-P 71 70 30 sleep 300\nMASTSNAP-P 72 71 30 sleep 5\n"                   # its live children
        "MASTSNAP-P 80 1 30 /usr/bin/dbus-daemon --session\n"
        "MASTSNAP-G 80 0::/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service\n"
        "MASTSNAP-P 81 1 30 nc -l 4444\nMASTSNAP-G 81 0::/user.slice/user-1000.slice/session-7.scope\n"
        "MASTSNAP-F /tmp/_pre.50\nMASTSNAP-F /tmp/_pre.999\n"
        "MASTSNAP-F ./_cmd_out_1795453478730880000_45003_46c480d3.txt\nMASTSNAP-F ./_cmd_out_x.txt\n"
        "MASTSNAP-F C:\\Users\\lab\\samples\\_lh_winrun_1795453566403337000_45735_bc471d1d.py\n"
        "MASTSNAP-F C:\\Users\\lab\\samples\\_lh_wincmd_1795453566400082000_45735_da888e9c.txt\n"
        "MASTSNAP-F ./_lh_evil.txt\nMASTSNAP-F ./_lh_evil.txt\n")
    d = I.diff(pre, post, 60, ["mastbench-r-1"])
    by = {p["pid"]: p for p in d["processes"]}
    assert set(by) == {70, 71, 72, 80, 81}
    assert by[71]["attributable"] and by[72]["attributable"] and by[72]["leftover_root"] == 70
    assert by[80]["service"] and not by[81]["service"] and not by[81]["attributable"]
    # labhand's own temp file of the snapshot chain and its exact spill-file name are not leftovers
    assert [f["path"] for f in d["files"]] == ["/tmp/_pre.999", "./_cmd_out_x.txt", "./_lh_evil.txt"]
