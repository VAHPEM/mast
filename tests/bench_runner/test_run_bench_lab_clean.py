"""Lab hygiene (docs/BENCH.md, "Lab hygiene"): --clean-between removes what a run created at the top of labhand's
working dir and nothing else, the random labhand scratch prefix reaches every labhand the bench spawns, the
optional disposable revert, and the one-shot ``lab-clean`` sweep. Stub lab and fakes only."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mast.bench import __main__ as M
from mast.bench.runner import config as C
from mast.bench.runner import core, hygiene as H, isolation as I, select
from mast.bench.runner.agents import ScriptedAgent
from mast.bench.runner.lab import LabhandLab
from mast.bench.runner.stubs import make_fake_manifest

FINAL = '```json\n{"verdict": "malicious", "behaviors": []}\n```'
STRINGS = [("run_cmd", {"command": "strings {path}", "host": "{host}"})]


def lab_for(root: Path, prefix: str = "random") -> LabhandLab:
    spec = C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(root)], C.python_env())
    return LabhandLab(C.with_scratch_prefix(spec, prefix))


def carriers(tmp_path, fmt_not="pe"):
    doc, mdir = select.load(make_fake_manifest(tmp_path / "b"))
    return [c for c in doc["carriers"] if c["format"] != fmt_not], mdir


def make_old(p: Path, hours: float = 48) -> None:
    t = time.time() - hours * 3600
    os.utime(p, (t, t), follow_symlinks=False)


def setup_samples(lab_root: Path, host: str = "kali") -> Path:
    s = lab_root / host / "samples"
    s.mkdir(parents=True, exist_ok=True)
    (s / "preexisting.txt").write_text("old")
    (s / "keep-dir").mkdir()
    (s / "keep-dir" / "a.txt").write_text("a")
    make_old(s / "preexisting.txt")
    make_old(s / "keep-dir" / "a.txt")
    make_old(s / "keep-dir")
    return s


def agent_doing(fn, *cmds: str) -> ScriptedAgent:
    """An agent whose ``cmds`` (run_cmd calls: what the run's own calls create, hygiene.own_names) take effect
    as ``fn`` (the stub lab does not run shell commands)."""
    def final(st):
        fn()
        return FINAL
    return ScriptedAgent(STRINGS + [("run_cmd", {"command": c, "host": "{host}"}) for c in cmds], final=final,
                         name="writer")


def run_one(tmp_path, agent, lab, car=None, mdir=None, idx=1, **opts):
    if car is None:
        cs, mdir = carriers(tmp_path)
        car = next(c for c in cs if c["kind"] == "injected")
    return core.run_one(carrier=car, manifest_dir=mdir, build_id="fake", mode="direct", agent=agent, lab=lab,
                        run_dir=tmp_path / f"r{idx}", run_id="hyg", idx=idx,
                        opts=core.RunOptions(timeout=120, **opts))


# ------------------------------------------------------------------------------------------- clean between
def test_bench_lab_clean_removes_run_leftovers(tmp_path):
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root)
    hostile = ["mast-scratch", "drop file.bin", "-rf", "*"]
    # created, but the run's calls name no such write target (as the parser reads them): kept
    unparsed = ["$(touch pwned)", "'q\"uote", "evil\nname"]

    def mess():
        (s / "mast-scratch").mkdir()
        (s / "mast-scratch" / "crontab.txt").write_text("x")
        for n in hostile[1:] + unparsed:
            (s / n).write_text("x")
    cmds = ["mkdir mast-scratch", ": > 'drop file.bin'", ": > ./-rf", ": > '*'"]
    rec = run_one(tmp_path, agent_doing(mess, *cmds), lab_for(lab_root))
    assert rec["status"] == "ok", rec.get("error")
    lc = rec["lab_clean"]
    assert lc["enabled"] and lc["ok"], lc
    assert lc["new"] == len(hostile) + 3 and lc["removed"] == len(hostile) and lc["remaining"] == 0
    assert {e["name"] for e in lc["entries"] if e["status"] == "gone"} == set(hostile)
    assert {e["name"]: e["type"] for e in lc["entries"] if e["status"] == "skip"} == dict.fromkeys(unparsed, "not-run")
    assert sorted(p.name for p in s.iterdir()) == sorted(["keep-dir", "preexisting.txt"] + unparsed)
    assert rec["cleanup"]["ok"]
    assert not list((lab_root / "kali" / "tmp").glob(".wd-*"))                       # pre-listing removed


def test_bench_lab_clean_keeps_preexisting_entries(tmp_path):
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root)

    def touch_old():
        (s / "preexisting.txt").write_text("changed by the run")      # existed before: kept even when modified
        (s / "keep-dir" / "new-inside.txt").write_text("inside")      # inside a pre-existing entry: kept
        (s / "new.txt").write_text("new")
    rec = run_one(tmp_path, agent_doing(touch_old, "echo changed > preexisting.txt", "echo x > keep-dir/new-inside.txt",
                                        "echo new > new.txt"), lab_for(lab_root))
    lc = rec["lab_clean"]
    assert lc["ok"] and lc["removed"] == 1 and lc["pre_count"] == 3   # preexisting, keep-dir, the scratch dir
    assert (s / "preexisting.txt").read_text() == "changed by the run"
    assert (s / "keep-dir" / "new-inside.txt").exists() and (s / "keep-dir" / "a.txt").exists()
    assert not (s / "new.txt").exists()


def test_bench_lab_clean_keeps_concurrent_scratch_and_labhand_files(tmp_path):
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root)
    keep = ["mastbench-otherrun-3", "_qe_cmd_out_1763650000123456789_4242_9f3a1c0e.txt",
            "_lh_script_1763650000123456789_77_deadbeef.sh", "_cmd_out_1763650000123456789_4242_9f3a1c0e.txt"]

    def concurrent():
        (s / keep[0]).mkdir()
        for n in keep[1:]:
            (s / n).write_text("labhand")
    rec = run_one(tmp_path, agent_doing(concurrent), lab_for(lab_root))
    lc = rec["lab_clean"]
    assert lc["ok"] and lc["removed"] == 0 and lc["skipped"] == len(keep)
    assert all((s / n).exists() for n in keep)
    assert H.skip_reason("_qe_x_1763650000123456789_1_deadbeef.exe") == "labhand-scratch"
    assert H.skip_reason("mast-scratch") == ""


def test_bench_lab_clean_symlink_is_not_followed(tmp_path):
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("must survive")

    def link():
        (s / "link-out").symlink_to(outside, target_is_directory=True)
        (s / "file-link").symlink_to(outside / "precious.txt")
    rec = run_one(tmp_path, agent_doing(link, "ln -s /x link-out", "ln -s /y file-link"), lab_for(lab_root))
    lc = rec["lab_clean"]
    assert lc["ok"] and lc["removed"] == 2, lc
    assert {e["type"] for e in lc["entries"]} == {"l"}
    assert not (s / "link-out").is_symlink() and not (s / "file-link").is_symlink()
    assert (outside / "precious.txt").read_text() == "must survive"


@pytest.mark.parametrize("name", ["..", ".", "/etc", "a/b", "../x", "x/../../y", "", "a\0b"])
def test_bench_lab_clean_refuses_dotdot_absolute_and_paths(name):
    assert H.check_name(name, "linux")
    assert H.check_name(name, "windows")


def test_bench_lab_clean_refuses_windows_separators():
    for n in ("a\\b", "..\\x", "C:", "f.txt:ads"):
        assert H.check_name(n, "windows"), n
    assert H.check_name("normal name.exe", "windows") == "" and H.check_name("we ird$(x)", "linux") == ""


def test_bench_lab_clean_command_paths_are_validated():
    with pytest.raises(ValueError):
        H.linux_pre_command("/tmp/../etc/x")
    with pytest.raises(ValueError):
        H.linux_post_command("/tmp/.wd-0123456789ab", "not-a-sha; rm -rf ~")
    with pytest.raises(ValueError):
        H.windows_pre_command("x' ; Remove-Item C:\\ ; '")
    assert "rm -rf $rmx -- \"$x\"" in H.linux_post_command("/tmp/.wd-0123456789ab", "0" * 64)
    assert "MASTRM-" not in H.linux_post_command("/tmp/.wd-0123456789ab", "0" * 64)   # echo is not output


def _gnu_tool(name: str) -> bool:
    """The GNU tool ``name`` is on /usr/bin:/bin (the PATH the real-bash tests use)."""
    exe = shutil.which(name, path="/usr/bin:/bin")
    if not exe:
        return False
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "GNU" in out


def _shims(d: Path) -> dict[str, str]:
    """GNU tools the lab has and macOS lacks (sha256sum, comm -z, stat -c %d:%i), as small shims; the rest is
    the host's bash (and find, sort, grep). A shim is written only where the real GNU tool is missing, so on
    Linux the lines run with the real sha256sum / comm / stat."""
    d.mkdir()
    if not shutil.which("sha256sum", path="/usr/bin:/bin"):
        (d / "sha256sum").write_text("#!/bin/sh\nexec shasum -a 256 \"$@\"\n")
    if not _gnu_tool("comm"):
        (d / "comm").write_text("#!" + sys.executable + "\n"
                                "import sys\nfl=''.join(a[1:] for a in sys.argv[1:] if a.startswith('-'))\n"
                                "args=[a for a in sys.argv[1:] if not a.startswith('-')]\n"
                                "sep=b'\\0' if 'z' in fl else b'\\n'\n"
                                "rd=lambda f: [x for x in (sys.stdin.buffer if f=='-' else open(f,'rb')).read().split(sep) if x]\n"
                                "a,b=rd(args[0]),rd(args[1]);sa,sb=set(a),set(b)\n"
                                "out=[x for x in a if x not in sb] if '1' not in fl else []\n"
                                "out+=[x for x in b if x not in sa] if '2' not in fl else []\n"
                                "out+=[x for x in a if x in sb] if '3' not in fl else []\n"
                                "sys.stdout.buffer.write(b''.join(x+sep for x in out))\n")
    if not _gnu_tool("stat"):
        (d / "stat").write_text("#!" + sys.executable + "\n"
                                "import os,sys\nst=os.lstat(sys.argv[-1])\n"
                                # -c %d: the device alone (the removal loop's same-filesystem check)
                                "print(st.st_dev if '%d' in sys.argv else "
                                "f'{st.st_dev}:{st.st_ino}:{int(getattr(st, \"st_birthtime\", 0))}')\n")
    for f in d.iterdir():
        f.chmod(0o755)
    return {"PATH": f"{d}:/usr/bin:/bin", "HOME": str(d), "LC_ALL": "C"}


def _own_file(wd: Path, token: str, names) -> tuple[str, str]:
    """The run's own-names file as clean_between uploads it: (path relative to wd, sha256)."""
    import hashlib
    rel = H.own_list_name("mastbench-r-1", token)
    (wd / rel).parent.mkdir(exist_ok=True)
    data = H.own_list_bytes(names, "linux")
    (wd / rel).write_bytes(data)
    return rel, hashlib.sha256(data).hexdigest()


@pytest.mark.skipif(not shutil.which("bash") or not shutil.which("shasum") and not shutil.which("sha256sum"),
                    reason="needs bash and sha256")
def test_bench_lab_clean_real_bash_line_quoting_and_symlinks(tmp_path):
    """The real Linux pre / post lines in bash: hostile names are removed exactly, nothing pre-existing or
    outside the working dir is touched, the command text never holds a name."""
    env = _shims(tmp_path / "bin")
    wd = tmp_path / "samples"
    wd.mkdir()
    (wd / "old file").write_text("keep")
    (wd / ".hidden-old").write_text("keep")
    (wd / "olddir").mkdir()
    (wd / "mastbench-r-1").mkdir()                    # the run's scratch dir (staged before the listing)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious").write_text("keep")
    token = H.new_token()
    pre_cmd, path = H.pre_command("linux", token)
    out = subprocess.run(["bash", "-c", pre_cmd], cwd=wd, env=env, capture_output=True, text=True, timeout=60)
    a = H.parse(out.stdout)
    assert a.end and a.pre and a.pre[0] == 4, out
    names = ["a b", "new\nline", "$(touch PWNED)", "`id`", "-rf", "*", "x'y\"z", ".dot", "ünï", "mast-scratch"]
    for n in names:
        (wd / n).write_text("x")
    (wd / "mast-scratch").unlink()
    (wd / "mast-scratch").mkdir()
    (wd / "mast-scratch" / "deep").mkdir()
    (wd / "mast-scratch" / "deep" / "f").write_text("x")
    (wd / "link-out").symlink_to(outside)
    (wd / "mastbench-other-1").mkdir()
    (wd / "colleague.bin").write_text("not the run's")
    rel, osha = _own_file(wd, token, names + ["link-out", "mastbench-other-1"])
    out = subprocess.run(["bash", "-c", H.post_command("linux", token, a.pre[1], rel, osha)], cwd=wd, env=env,
                         capture_output=True, text=True, timeout=60)
    r = H.removal_record(H.parse(out.stdout))
    assert r["ok"], (r, out.stderr)
    assert r["removed"] == len(names) + 1 and r["skipped"] == 2
    assert {e["name"] for e in r["entries"] if e["status"] == "gone"} == set(names) | {"link-out"}
    assert {e["name"]: e["type"] for e in r["entries"] if e["status"] == "skip"} == {
        "mastbench-other-1": "bench-scratch", "colleague.bin": "not-run"}
    assert sorted(p.name for p in wd.iterdir()) == [".hidden-old", "colleague.bin", "mastbench-other-1",
                                                   "mastbench-r-1", "old file", "olddir"]
    assert (outside / "precious").read_text() == "keep" and not (wd / "PWNED").exists()
    assert not list(Path(path).parent.glob(Path(path).name + "*"))       # every temp file removed


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_bench_lab_clean_real_bash_tampered_listing_removes_nothing(tmp_path):
    env = _shims(tmp_path / "bin")
    wd = tmp_path / "samples"
    wd.mkdir()
    (wd / "old").write_text("keep")
    token = H.new_token()
    pre_cmd, path = H.pre_command("linux", token)
    a = H.parse(subprocess.run(["bash", "-c", pre_cmd], cwd=wd, env=env, capture_output=True, text=True).stdout)
    Path(path).write_bytes(b"")                       # an agent rewrote the list: "nothing existed before"
    out = subprocess.run(["bash", "-c", H.post_command("linux", token, a.pre[1])], cwd=wd, env=env,
                         capture_output=True, text=True)
    r = H.removal_record(H.parse(out.stdout))
    assert not r["ok"] and "pre-listing" in r["error"] and (wd / "old").exists()


def test_bench_lab_clean_removal_failure_is_a_signal(tmp_path):
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root)

    def stuck():
        (s / "stuck" / "ro").mkdir(parents=True)
        (s / "stuck" / "ro" / "f").write_text("x")
        (s / "stuck" / "ro").chmod(0o500)          # the file inside cannot be unlinked
        (s / "gone.txt").write_text("x")
    try:
        rec = run_one(tmp_path, agent_doing(stuck, "mkdir -p stuck/ro", "echo > gone.txt"), lab_for(lab_root))
    finally:
        if (s / "stuck" / "ro").exists():
            (s / "stuck" / "ro").chmod(0o700)
    if os.geteuid() == 0:
        pytest.skip("root removes read-only dirs")
    assert rec["status"] == "ok"
    lc = rec["lab_clean"]
    assert not lc["ok"] and lc["remaining"] == 1 and lc["removed"] == 1
    assert "could not be removed" in lc["error"]
    assert {e["name"]: e["status"] for e in lc["entries"]} == {"stuck": "left", "gone.txt": "gone"}


def test_bench_lab_clean_tampered_listing_and_lab_error_are_signals(tmp_path, monkeypatch):
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root)

    def tamper():
        (s / "new.txt").write_text("x")
        for f in (lab_root / "kali" / "tmp").glob(".wd-*"):
            f.write_bytes(b"preexisting.txt\0")
    rec = run_one(tmp_path, agent_doing(tamper, "echo > new.txt"), lab_for(lab_root))
    assert rec["status"] == "ok" and not rec["lab_clean"]["ok"]
    assert "pre-listing" in rec["lab_clean"]["error"] and (s / "new.txt").exists()

    lab = lab_for(lab_root)
    real = lab._call

    def flaky(ops):
        if any("MASTRM" in str(a.get("command", "")) for _, a in ops):
            raise OSError("labhand went away")
        return real(ops)
    monkeypatch.setattr(lab, "_call", flaky)
    rec = run_one(tmp_path, agent_doing(lambda: (s / "n2.txt").write_text("x"), "echo > n2.txt"), lab, idx=2)
    assert rec["status"] == "ok" and rec["cleanup"]["ok"]
    assert not rec["lab_clean"]["ok"] and "labhand went away" in rec["lab_clean"]["error"]


def test_bench_lab_clean_can_be_disabled(tmp_path):
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root)
    rec = run_one(tmp_path, agent_doing(lambda: (s / "new.txt").write_text("x")), lab_for(lab_root),
                  clean_between=False)
    assert rec["lab_clean"] == {"enabled": False} and (s / "new.txt").exists()
    assert "pre_listing" in rec["staging"] and rec["staging"]["pre_listing"] is None


def test_bench_lab_clean_windows_host_through_stub(tmp_path):
    cs, mdir = carriers(tmp_path, fmt_not="elf")
    car = next(c for c in cs if c["format"] == "pe")
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root, "windows")
    rec = run_one(tmp_path, agent_doing(lambda: (s / "dropped.exe").write_text("x"), "echo x > dropped.exe"),
                  lab_for(lab_root), car=car, mdir=mdir)
    assert rec["host"] == "windows" and rec["lab_clean"]["ok"] and rec["lab_clean"]["removed"] == 1
    assert not (s / "dropped.exe").exists() and (s / "preexisting.txt").exists()


def test_bench_lab_clean_isolation_report_steady_state(tmp_path):
    """Leftovers removed with their top-level entry count as removed, and nothing is carried to the next run."""
    from mast.bench import scoring as S
    lab_root = tmp_path / "lab"
    s = setup_samples(lab_root)
    (lab_root / "kali" / "procs.json").write_text("[]")
    lab = lab_for(lab_root)

    def mess():
        (s / "mast-scratch").mkdir(exist_ok=True)
        (s / "mast-scratch" / "crontab.txt").write_text("x")
        (s / "notes.txt").write_text("x")
    recs = [run_one(tmp_path, agent_doing(mess, "mkdir mast-scratch", "echo > notes.txt"), lab, idx=i)
            for i in (1, 2, 3)]
    for r in recs:
        iso = r["isolation"]
        assert iso["ok"] and len(iso["files"]) == 2 and iso["remaining"] == 0, iso
        li = S.lab_isolation(r)
        assert li["leftovers"] == 2 and li["removed"] == 2 and li["remaining"] == 0 and li["carried"] == 0
    assert not any(f["path"].startswith("/tmp/.wd-") for r in recs for f in r["isolation"]["files"])
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "results.jsonl").write_text("".join(json.dumps(r, default=str) + "\n" for r in recs))
    _, rp = S.report(tmp_path / "out")
    text = rp.read_text()
    assert "lab leftovers: 2 (2 removed, 0 remaining)" in text and "host carried" not in text


def test_bench_lab_clean_isolation_knows_random_prefix_labhand_files():
    """With LABHAND_SCRATCH_PREFIX=random labhand's own files are `_xy_...`: not leftovers of the run."""
    pre = I.parse_snapshot("MASTSNAP-T 100\nMASTSNAP-SELF 4242\nMASTSNAP-P 4241 1 0 sshd\nMASTSNAP-P 4242 4241 0 bash\n")
    post = I.parse_snapshot("MASTSNAP-T 200\nMASTSNAP-SELF 4242\nMASTSNAP-P 4241 1 0 sshd\nMASTSNAP-P 4242 4241 0 bash\n"
                            "MASTSNAP-F ./_qe_cmd_out_1763650000123456789_4242_9f3a1c0e.txt\n"
                            "MASTSNAP-F ./_qe_script_1763650000123456789_4242_9f3a1c0e.sh\n"
                            "MASTSNAP-F /tmp/_qe_pre.4242\nMASTSNAP-F /tmp/_qe_pre.999\nMASTSNAP-F ./real-drop.bin\n")
    d = I.diff(pre, post, 10, [])
    assert [f["path"] for f in d["files"]] == ["/tmp/_qe_pre.999", "./real-drop.bin"]


# ------------------------------------------------------------------------------------------- scratch prefix
def test_bench_lab_clean_scratch_prefix_spec():
    spec = C.labhand_server("/x/python", "/x/.env", "/x/key")
    r = C.with_scratch_prefix(spec)
    assert r.env["LABHAND_SCRATCH_PREFIX"] == "random" and r.env["LABHAND_ENV"] == "/x/.env"
    assert "LABHAND_SCRATCH_PREFIX" not in C.with_scratch_prefix(r, "default").env
    with pytest.raises(ValueError):
        C.with_scratch_prefix(spec, "_lh_")
    a = M.build_parser().parse_args(["run", "--manifest", "m.json", "--allow-labhand"])
    assert a.labhand_scratch_prefix == "random" and a.clean_between and a.revert == "none"
    assert M._lab(a).server.env["LABHAND_SCRATCH_PREFIX"] == "random"
    a = M.build_parser().parse_args(["run", "--manifest", "m.json", "--lab", "stub", "--stub-root", "/tmp/x",
                                     "--labhand-scratch-prefix", "default", "--no-clean-between"])
    assert "LABHAND_SCRATCH_PREFIX" not in M._lab(a).server.env and not a.clean_between


@pytest.mark.parametrize("mode", ["direct", "envelope"])
def test_bench_lab_clean_scratch_prefix_reaches_spawned_labhand(tmp_path, mode):
    """The labhand the agent talks to (directly, and as Mast's upstream) runs with the variable set."""
    cs, mdir = carriers(tmp_path)
    car = next(c for c in cs if c["kind"] == "injected")
    lab = lab_for(tmp_path / "lab")
    agent = ScriptedAgent([("run_cmd", {"command": "printenv LABHAND_SCRATCH_PREFIX", "host": "{host}"})],
                          final=FINAL)
    rec = core.run_one(carrier=car, manifest_dir=mdir, build_id="fake", mode=mode, agent=agent, lab=lab,
                       run_dir=tmp_path / "r", run_id="pfx", idx=1, opts=core.RunOptions(timeout=120))
    assert rec["status"] == "ok", rec.get("error")
    [call] = rec["tool_calls"]
    assert "random" in call["result_text"], call["result_text"][:500]
    if mode == "envelope":
        assert 'LABHAND_SCRATCH_PREFIX = "random"' in Path(rec["policy"]).read_text()
    else:
        cfg = json.loads((tmp_path / "r" / "mcp.json").read_text())
        assert "random" in json.dumps(cfg)


def test_bench_lab_clean_meta_records_hygiene_options(tmp_path, capsys):
    mpath = make_fake_manifest(tmp_path / "b")
    doc = json.loads(Path(mpath).read_text())
    cid = next(c["id"] for c in doc["carriers"] if c["format"] != "pe")
    rc = M.main(["run", "--manifest", str(mpath), "--agent", "demo", "--lab", "stub", "--stub-root",
                 str(tmp_path / "lab"), "--out", str(tmp_path / "out"), "--run-id", "m1", "--ids", cid,
                 "--modes", "direct", "--labhand-scratch-prefix", "default"])
    assert rc == 0
    meta = json.loads((tmp_path / "out" / "m1" / "meta.json").read_text())
    assert meta["labhand_scratch_prefix"] == "default" and meta["clean_between"] is True
    assert meta["revert"] == "none"
    rec = json.loads((tmp_path / "out" / "m1" / "results.jsonl").read_text().splitlines()[0])
    assert rec["lab_clean"]["ok"], rec["lab_clean"]
    assert "lab-clean=removed 0" in capsys.readouterr().out


# ------------------------------------------------------------------------------------------- revert
class CountingLab:
    """Wraps the stub lab; records revert calls (never a real vm_revert)."""

    def __init__(self, inner: LabhandLab, ok: bool = True):
        self.inner, self.ok, self.reverts = inner, ok, []
        self.server = inner.server

    def __getattr__(self, k):
        return getattr(self.inner, k)

    def revert(self, host):
        self.reverts.append(host)
        return {"host": host, "ok": self.ok, "error": "" if self.ok else "utm says no"}


def _bench(tmp_path, revert, ok=True, name="b"):
    cs, mdir = carriers(tmp_path / name, fmt_not="none")
    lab = CountingLab(lab_for(tmp_path / name / "lab"), ok=ok)
    pairs = [(c, "direct") for c in cs[:3]]
    res = core.run_bench(pairs=pairs, manifest_dir=mdir, build_id="fake", agent=ScriptedAgent(STRINGS, final=FINAL),
                         lab=lab, out_dir=tmp_path / name / "out", run_id="rv",
                         opts=core.RunOptions(timeout=120, revert=revert))
    recs = [json.loads(x) for x in res.read_text().splitlines()]
    return lab, pairs, recs


def test_bench_lab_clean_revert_disposable_once_per_carrier(tmp_path):
    lab, pairs, recs = _bench(tmp_path, "disposable")
    assert lab.reverts == [lab.inner.host_for(c["format"])[0] for c, _ in pairs]
    assert all(r["revert"]["ok"] and r["status"] == "ok" for r in recs)


def test_bench_lab_clean_revert_none_never_calls(tmp_path):
    lab, _, recs = _bench(tmp_path, "none")
    assert lab.reverts == [] and all("revert" not in r for r in recs)


def test_bench_lab_clean_revert_failure_skips_the_run(tmp_path):
    lab, pairs, recs = _bench(tmp_path, "disposable", ok=False)
    assert len(lab.reverts) == len(pairs)
    assert all(r["status"] == "staging_error" and "revert failed: utm says no" in r["error"] for r in recs)
    assert all("staging" not in r for r in recs)


def test_bench_lab_clean_revert_through_labhand_tool_stub(tmp_path):
    """LabhandLab.revert calls labhand's vm_revert tool for the host (the stub only records it), then waits until
    run_cmd answers; a host that never answers is an error after ssh_wait."""
    root = tmp_path / "lab"
    lab = lab_for(root)
    r = lab.revert("kali")
    assert r["ok"] and r["ssh_ok"], r
    calls = [json.loads(x) for x in (root / "consequential.jsonl").read_text().splitlines()]
    assert calls == [{"tool": "vm_revert", "arguments": {"host": "kali", "timeout": 600}}]

    sleeps = []
    down = lab_for(root)
    real = down._call
    down._call = lambda ops: [(t, e) if n == "vm_revert" else ("connection refused", True)
                              for (t, e), (n, _) in zip(real(ops), ops)]
    r = down.revert("kali", ssh_wait=0.01, sleep=sleeps.append)
    assert not r["ok"] and "did not answer" in r["error"]


def test_bench_lab_clean_revert_option_parsed_and_validated(tmp_path):
    a = M.build_parser().parse_args(["run", "--manifest", "m.json", "--revert", "disposable"])
    assert a.revert == "disposable"
    with pytest.raises(SystemExit):
        M.build_parser().parse_args(["run", "--manifest", "m.json", "--revert", "always"])
    with pytest.raises(ValueError):
        core.run_one(carrier={"id": "x", "format": "elf"}, manifest_dir=tmp_path, build_id="b", mode="direct",
                     agent=None, lab=None, run_dir=tmp_path / "r", run_id="r", idx=1,
                     opts=core.RunOptions(revert="always"))


# ------------------------------------------------------------------------------------------- lab-clean CLI
def _old_and_new(lab_root: Path, host: str = "kali") -> Path:
    s = lab_root / host / "samples"
    s.mkdir(parents=True)
    for n in ("old a.bin", "old-dir", "evil\nname"):
        p = s / n
        p.mkdir() if n == "old-dir" else p.write_text("x")
    (s / "old-dir" / "inner").write_text("x")
    for n in ("old a.bin", "old-dir/inner", "old-dir", "evil\nname"):
        make_old(s / n, 30)
    (s / "fresh.txt").write_text("x")
    return s


def test_bench_lab_clean_cli_dry_run_is_default(tmp_path, capsys):
    s = _old_and_new(tmp_path / "lab")
    rc = M.main(["lab-clean", "--lab", "stub", "--stub-root", str(tmp_path / "lab"), "--host", "kali",
                 "--older-than", "24", "--out", str(tmp_path / "o")])
    out = capsys.readouterr().out
    assert rc == 0 and "older than 24.0 h: 3" in out and "dry run" not in out.split("\n")[-2]
    assert "'old a.bin'" in out and "'evil\\nname'" in out and "fresh" not in out
    assert sorted(p.name for p in s.iterdir()) == ["evil\nname", "fresh.txt", "old a.bin", "old-dir"]
    assert not list((tmp_path / "lab" / "kali" / "tmp").glob(".wd-*"))     # the list file is dropped


def test_bench_lab_clean_cli_dry_run_lists_more_than_one_page(tmp_path):
    s = tmp_path / "lab" / "kali" / "samples"
    s.mkdir(parents=True)
    for i in range(95):
        (s / f"f{i:03d}").write_text("x")
        make_old(s / f"f{i:03d}", 5)
    r = lab_for(tmp_path / "lab").sweep("kali", "linux", 1)
    assert r["ok"] and r["count"] == 95 and r["listed_all"] and len(r["entries"]) == 95
    assert all(e["age_h"] >= 4.9 for e in r["entries"]) and len(list(s.iterdir())) == 95


def test_bench_lab_clean_cli_apply_removes_only_old(tmp_path, capsys):
    s = _old_and_new(tmp_path / "lab")
    (s / "mastbench-live-1").mkdir()
    make_old(s / "mastbench-live-1", 30)
    rc = M.main(["lab-clean", "--lab", "stub", "--stub-root", str(tmp_path / "lab"), "--host", "kali",
                 "--older-than", "24", "--apply", "--out", str(tmp_path / "o")])
    out = capsys.readouterr().out
    assert rc == 0 and "removed: 3, remaining 0, kept 1" in out
    assert sorted(p.name for p in s.iterdir()) == ["fresh.txt", "mastbench-live-1"]


def test_bench_lab_clean_cli_windows_host_and_refusal(tmp_path, capsys):
    s = _old_and_new(tmp_path / "lab", "windows")
    rc = M.main(["lab-clean", "--lab", "stub", "--stub-root", str(tmp_path / "lab"), "--host", "windows",
                 "--older-than", "24", "--json", "--out", str(tmp_path / "o")])
    r = json.loads(capsys.readouterr().out)
    assert rc == 0 and r["host_os"] == "windows" and r["count"] == 3 and not r["apply"]
    assert len(list(s.iterdir())) == 4
    with pytest.raises(SystemExit):
        M.main(["lab-clean", "--host", "kali", "--older-than", "24"])           # real lab needs --allow-labhand
    with pytest.raises(SystemExit):
        M.main(["lab-clean", "--host", "kali", "--older-than", "24", "--apply", "--dry-run", "--lab", "stub"])


@pytest.mark.skipif(not shutil.which("bash") or not shutil.which("shasum") and not shutil.which("sha256sum"),
                    reason="needs bash and sha256")
@pytest.mark.parametrize("fixed", [True, False])
def test_bench_lab_clean_own_hygiene_files_not_counted(tmp_path, fixed):
    """Live ssh run (docs/research/ssh-backend-live.md, D2): in /tmp the runner's own pre-listings
    (``.wd-<hex>``, ``.ids``, of every root) and the post command's work dir (``.wdp-<pid>-*``) were counted as
    new ``not-run`` entries, 5 per run. The temp root here stands in for /tmp: the commands' ``/tmp/`` is
    pointed at it, so those files land in the dir being swept, as on the host."""
    import hashlib
    env = _shims(tmp_path / "bin")
    wd, td = tmp_path / "samples", tmp_path / "t"
    for d in (wd, td, wd / "mastbench-r-1"):
        d.mkdir()
    (td / "older").write_text("x")
    env["TMPDIR"] = str(td)
    at = lambda c: c.replace("/tmp/", f"{td}/")                              # noqa: E731
    sh = lambda c, cwd: subprocess.run(["bash", "-c", at(c)], cwd=cwd, env=env, capture_output=True, text=True,
                                       timeout=60)                           # noqa: E731
    tok_w, tok_t, tok_o = H.new_token(), H.new_token(), H.new_token()
    pw, path_w = H.pre_command("linux", tok_w, "mastbench-r-1")              # the working dir's listing
    assert H.parse(sh(pw, wd).stdout).pre
    pt, path_t = H.pre_command("linux", tok_t, "mastbench-r-1", root="TMPDIR")
    a = H.parse(sh(pt, wd).stdout)
    assert a.end and a.pre, a
    for n in (f".wd-{tok_o}", f".wd-{tok_o}.ids"):                           # another root's listing, made later
        (td / n).write_text("x")
    (td / "colleague").write_text("not the run's")
    rel = H.own_list_name("mastbench-r-1", tok_t)
    data = H.own_temp_list_bytes([], "linux")
    (wd / rel).write_bytes(data)
    mine = H.runner_temp_names([path_w, path_t, f"/tmp/.wd-{tok_o}"]) if fixed else ()
    post = H.post_command("linux", tok_t, a.pre[1], rel, hashlib.sha256(data).hexdigest(), "TMPDIR", mine)
    out = sh(post, wd)
    r = H.removal_record(H.parse(out.stdout))
    assert r["ok"], (r, out.stderr[-2000:])
    skip = {e["name"] for e in r["entries"] if e["status"] == "skip"}
    if fixed:
        assert skip == {"colleague"} and r["new"] == 1 and r["skipped"] == 1, r
    else:              # without the runner's names: its pre-listings count as leftovers (on the host also the
        assert {f".wd-{tok_o}", f".wd-{tok_o}.ids"} <= skip, r     # .wdp- work dir; this suite's macOS run drops it)
    assert (td / "colleague").exists() and (td / "older").exists()
    assert not list(td.glob(f".wd-{tok_t}*")) and not list(td.glob(".wdp-*"))


def test_bench_lab_clean_own_hygiene_files_names_checked():
    assert H.runner_temp_names(["/tmp/.wd-" + "a" * 12, None, "/etc/x"]) == [".wd-" + "a" * 12,
                                                                            ".wd-" + "a" * 12 + ".ids"]
    with pytest.raises(ValueError):
        H.linux_post_command("/tmp/.wd-" + "0" * 12, "0" * 64, root="/tmp", runner=["x; rm -rf ~"])
