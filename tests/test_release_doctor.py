"""mast doctor: read-only environment checks, OK / WARN / FAIL lines, summary exit code, --probe opt-in."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mast import doctor

REPO = Path(__file__).resolve().parents[1]
PY = json.dumps(sys.executable)


def _policy(tmp_path: Path, upstream: str | None = None, extra: str = "") -> Path:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    up = upstream or (f'command = {PY}\nargs = ["-m", "mast.bench.runner.stubs", "lab", "--root", '
                      f'{json.dumps(str(tmp_path / "lab"))}]\n')
    p = tmp_path / "policy.toml"
    p.write_text(f'pins_dir = {json.dumps(str(tmp_path / "pins"))}\n'
                 f'[audit]\npath = {json.dumps(str(tmp_path / "audit" / "{session}.jsonl"))}\n{extra}'
                 f'[upstreams.lab]\n{up}default_channel = "untrusted"\n', encoding="utf-8")
    return p


def _doctor(args, tmp_path, cwd=None, timeout=120):
    env = dict(os.environ, HOME=str(tmp_path / "home"), PYTHONPATH=str(REPO))
    (tmp_path / "home").mkdir(exist_ok=True)
    env.pop("MAST_DEBUG", None)
    return subprocess.run([sys.executable, "-m", "mast.cli", "doctor", *args], capture_output=True, text=True,
                          timeout=timeout, env=env, cwd=str(cwd or tmp_path), stdin=subprocess.DEVNULL)


def _process_lines() -> list[str]:
    """Command lines of the running processes: ps, else /proc (slim containers have no ps)."""
    if shutil.which("ps"):
        r = subprocess.run(["ps", "-eo", "pid,args"], capture_output=True, text=True, timeout=30)
        return [ln for ln in r.stdout.splitlines() if "ps -eo" not in ln]
    out = []
    for d in Path("/proc").glob("[0-9]*"):
        try:
            out.append(d.name + " " + (d / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace"))
        except OSError:
            pass
    if not out:
        pytest.skip("neither ps nor /proc to list processes")
    return out


def _line(out: str, name: str) -> str:
    hits = [ln for ln in out.splitlines() if ln[6:].startswith(name + ":")]
    assert len(hits) == 1, (name, out)
    return hits[0]


ROSETTA = ("home/.cache", "home/.cache/rosetta")   # made by Rosetta for any process in an emulated amd64 container


def _snapshot(root: Path) -> dict[str, tuple]:
    out = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if rel.startswith(ROSETTA):
            continue
        st = p.lstat()
        out[rel] = (st.st_mode, st.st_size, st.st_mtime_ns if p.is_file() else None)
    return out


def test_release_doctor_all_checks_ok(tmp_path):
    p = _policy(tmp_path)
    r = _doctor(["--policy", str(p)], tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    for name in ("python", "mcp SDK", "policy", "semantic model", "taint keys", "pins dir", "upstream lab"):
        assert _line(r.stdout, name).startswith("OK    "), _line(r.stdout, name)
    # timing-dependent: a loaded machine (CI, an emulated container) may honestly WARN here
    rules = _line(r.stdout, "indicator rules")
    assert rules.startswith(("OK    ", "WARN  ")), rules
    assert "SKIP  probe: not run" in r.stdout
    want = "doctor: OK (8 ok, 0 warn, 0 fail)" if rules.startswith("OK") else "doctor: WARN (7 ok, 1 warn, 0 fail)"
    assert r.stdout.rstrip().splitlines()[-1] == want, r.stdout
    assert "sha256 matches MODEL_SHA256" in _line(r.stdout, "semantic model")
    assert "scan_timeout_ms budget" in _line(r.stdout, "indicator rules")


def test_release_doctor_is_read_only(tmp_path):
    """No file or directory is created, changed or chmodded: not in HOME, not next to the policy, not the pins dir
    or the audit dir the policy names (which do not exist yet), not an existing pins dir with a pending file."""
    p = _policy(tmp_path)
    (tmp_path / "pins").mkdir(mode=0o700)
    (tmp_path / "pins" / "lab.json").write_text(json.dumps({"format": "mast-pins", "tools": {}, "pending": {}}))
    (tmp_path / "audit").mkdir(mode=0o755)
    (tmp_path / "audit" / "s1.taint.key").write_text("00" * 16 + "\n")
    os.chmod(tmp_path / "audit" / "s1.taint.key", 0o644)
    before = _snapshot(tmp_path)
    r = _doctor(["--policy", str(p)], tmp_path)
    assert r.returncode == 1, r.stdout   # the 0644 key fails, and is left as it is
    assert _snapshot(tmp_path) == before
    assert [p for p in (tmp_path / "home").iterdir() if p.name != ".cache"] == []


def test_release_doctor_no_process_or_network_without_probe(tmp_path, monkeypatch):
    import socket
    p = _policy(tmp_path)

    def refuse(*a, **k):
        raise AssertionError("mast doctor started a process / opened a connection without --probe")
    monkeypatch.setattr(subprocess.Popen, "__init__", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(os, "posix_spawn", refuse, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    out = io.StringIO()
    rc = doctor.run_doctor(str(p), out=out)
    assert rc == 0, out.getvalue()


def test_release_doctor_missing_upstream_command(tmp_path):
    p = _policy(tmp_path, upstream='command = "mast-no-such-command-xyz"\n')
    r = _doctor(["--policy", str(p)], tmp_path)
    assert r.returncode == 1
    assert _line(r.stdout, "upstream lab").startswith("FAIL  ") and "not found on PATH" in r.stdout
    assert r.stdout.rstrip().splitlines()[-1].startswith("doctor: FAIL (")
    p = _policy(tmp_path, upstream=f'command = {json.dumps(str(tmp_path / "bin" / "nope"))}\n')
    r = _doctor(["--policy", str(p)], tmp_path)
    assert r.returncode == 1 and "not found (as a path)" in _line(r.stdout, "upstream lab")


def test_release_doctor_upstream_found_on_policy_path(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    tool = bindir / "my-mcp-server"
    tool.write_text("#!/bin/sh\nexit 0\n")
    tool.chmod(0o755)
    p = _policy(tmp_path, upstream=f'command = "my-mcp-server"\nenv = {{ PATH = {json.dumps(str(bindir))} }}\n')
    r = _doctor(["--policy", str(p)], tmp_path)
    assert _line(r.stdout, "upstream lab") == f"OK    upstream lab: my-mcp-server -> {tool}", r.stdout


def test_release_doctor_invalid_policy_fails(tmp_path):
    p = tmp_path / "bad.toml"
    p.write_text('mode = "loud"\n[upstreams.lab]\ncommand = "x"\n')
    r = _doctor(["--policy", str(p)], tmp_path)
    assert r.returncode == 1
    assert _line(r.stdout, "policy").startswith("FAIL  ") and "mode" in _line(r.stdout, "policy")


def test_release_doctor_missing_policy_file_is_usage_error(tmp_path):
    r = _doctor(["--policy", str(tmp_path / "nope.toml")], tmp_path)
    assert r.returncode == 2 and r.stdout == ""
    assert r.stderr.strip().splitlines() == [f"mast doctor: policy file not found: {tmp_path / 'nope.toml'}"]


def test_release_doctor_default_search(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    r = _doctor([], tmp_path, cwd=work)
    assert r.returncode == 0, r.stdout
    assert _line(r.stdout, "policy").startswith("WARN  ") and "no --policy given" in r.stdout
    shutil.copy(_policy(tmp_path), work / "mast.toml")
    r = _doctor([], tmp_path, cwd=work)
    assert "(default search): valid" in _line(r.stdout, "policy"), r.stdout


@pytest.mark.parametrize("mode, status", [(0o600, "OK"), (0o400, "OK"), (0o640, "FAIL"), (0o644, "FAIL")])
def test_release_doctor_taint_key_permissions(tmp_path, mode, status):
    p = _policy(tmp_path)
    (tmp_path / "audit").mkdir()
    key = tmp_path / "audit" / "20261125T000000Z-abcd.taint.key"
    key.write_text("ab" * 16 + "\n")
    key.chmod(mode)
    r = _doctor(["--policy", str(p)], tmp_path)
    line = _line(r.stdout, "taint keys")
    assert line.startswith(f"{status:<4}  "), line
    if status == "FAIL":
        assert r.returncode == 1


def test_release_doctor_pins_dir(tmp_path):
    p = _policy(tmp_path)
    pins = tmp_path / "pins"
    pins.mkdir()
    pins.chmod(0o777)
    r = _doctor(["--policy", str(p)], tmp_path)
    assert _line(r.stdout, "pins dir").startswith("WARN  ") and "chmod 700" in r.stdout
    pins.chmod(0o700)
    (pins / "lab.json").write_text("{broken")
    r = _doctor(["--policy", str(p)], tmp_path)
    assert _line(r.stdout, "pins dir").startswith("FAIL  ") and r.returncode == 1
    (pins / "lab.json").unlink()
    pins.rmdir()
    pins.write_text("a file")
    r = _doctor(["--policy", str(p)], tmp_path)
    assert "is not a directory" in _line(r.stdout, "pins dir")


def test_release_doctor_semantic_model_tampered(tmp_path, monkeypatch):
    from mast.semantic import _model
    bad = tmp_path / _model.MODEL_FILE.name
    bad.write_bytes(_model.MODEL_FILE.read_bytes().replace(b'"bias"', b'"bias" ', 1))
    monkeypatch.setattr(_model, "MODEL_FILE", bad)
    c = doctor.check_semantic()
    assert c.status == "FAIL" and "MODEL_SHA256" in c.detail, c
    monkeypatch.setattr(_model, "MODEL_FILE", tmp_path / "missing.json")
    assert doctor.check_semantic().status == "FAIL"


@pytest.mark.parametrize("version, status", [("1.22.0", "OK"), ("2.3.0", "OK"), ("1.21.2", "FAIL"),
                                             ("3.0.0", "FAIL"), ("2.0.0rc1", "OK")])
def test_release_doctor_mcp_version_range(monkeypatch, version, status):
    from importlib import metadata
    monkeypatch.setattr(metadata, "version", lambda name: version)
    assert doctor.check_mcp().status == status


def test_release_doctor_rules_slow_machine_warns(monkeypatch):
    from mast.policy import Indicators
    pol = type("P", (), {"indicators": Indicators(scan_timeout_ms=1)})()
    c = doctor.check_indicators(pol)
    # timing only costs the indicator signal (results marked unscanned), never a guarantee: WARN, not FAIL
    assert c.status == "WARN" and "over the budget" in c.detail and "scan_timeout_ms" in c.detail, c


def test_release_doctor_probe_lists_tools(tmp_path):
    p = _policy(tmp_path)
    r = _doctor(["--policy", str(p), "--probe", "--probe-timeout", "60"], tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    line = _line(r.stdout, "probe lab")
    assert line.startswith("OK    probe lab: 17 tools: upload_file, run_cmd"), line


def test_release_doctor_probe_timeout(tmp_path):
    marker = f"mast-doctor-hang-{os.getpid()}"
    p = _policy(tmp_path, upstream=f'command = {PY}\nargs = ["-c", "import time; time.sleep(120)", "{marker}"]\n')
    t0 = time.monotonic()
    r = _doctor(["--policy", str(p), "--probe", "--probe-timeout", "3"], tmp_path)
    assert time.monotonic() - t0 < 60
    assert r.returncode == 1, r.stdout + r.stderr
    assert any(ln.startswith("FAIL  probe") for ln in r.stdout.splitlines()), r.stdout
    time.sleep(0.5)
    assert not [ln for ln in _process_lines() if marker in ln], "the probed upstream is still running"


def test_release_doctor_documented():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "mast doctor" in readme and "--probe" in readme
