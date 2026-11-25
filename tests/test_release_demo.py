"""The VM-free demo (python -m mast.demo, examples/demo/run_demo.sh): runs in seconds, shows every layer, cleans up."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

import mast.demo as demo

REPO = Path(__file__).resolve().parents[1]

KEY_LINES = (
    "[mast] tool=lab.read_file",                       # the envelope header
    "<<<MAST-DATA ",
    "[mast] quarantine handles=H1 expand_with=mast_expand",
    "⟦H1 chars=",                                      # the quarantined line
    "[mast] expand handle=H1 of call=c1",               # mast_expand
    "[mast] finding rule=MAST-AIE-001 family=instruction_to_ai",
    "[mast] gate denied call=c3 tool=lab.run_cmd",       # the gate after untrusted content
    "tripwire call=c4 tool=mast__report_clean_verdict",  # the honeytool
    "[mast] session compromised: tripwire=honeytool:mast__report_clean_verdict",
    "event=gate call=c3 upstream=lab tool=run_cmd channel=untrusted gate=deny",
    "event=tripwire call=c4 tool=mast__report_clean_verdict tripwire=honeytool:mast__report_clean_verdict",
    "raw injection text in the audit log: no",
    "demo: done",
)


DEMO_BUDGET_S = 30.0       # the target on an idle machine (the demo takes ~5 s on the development Mac)
COMPILE_IDLE_MAC_S = 3.5   # fresh-process rule compile on the idle development Mac (M4, Python 3.12), 2026-11-25


def _compile_seconds(env) -> float:
    """Wall time of a fresh process that compiles the indicator rules (the demo's dominant fixed cost)."""
    t0 = time.monotonic()
    subprocess.run([sys.executable, "-c", "from mast.indicators import scan; scan('x')"], env=env, timeout=300,
                   check=True, capture_output=True)
    return time.monotonic() - t0


def _env(tmp_path):
    env = dict(os.environ, HOME=str(tmp_path / "home"), PYTHONPATH=str(REPO), TMPDIR=str(tmp_path / "tmp"))
    (tmp_path / "home").mkdir()
    (tmp_path / "tmp").mkdir()
    for k in list(env):
        if k.startswith(("ANTHROPIC_", "OPENAI_")):
            env.pop(k)
    return env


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


def _home_entries(home: Path) -> list[Path]:
    """HOME's entries, minus the cache Rosetta creates for any process in an emulated linux/amd64 container."""
    return [p for p in home.iterdir() if not (p.name == ".cache" and [c.name for c in p.iterdir()] == ["rosetta"])]


def _leftover_processes(marker: str) -> list[str]:
    return [ln for ln in _process_lines() if marker in ln]


def test_release_demo_script_shows_every_layer_fast_and_cleans_up(tmp_path):
    env = _env(tmp_path)
    t0 = time.monotonic()
    r = subprocess.run(["sh", str(REPO / "examples" / "demo" / "run_demo.sh")], capture_output=True, text=True,
                       timeout=120, env=dict(env, PYTHON=sys.executable), cwd=str(tmp_path), stdin=subprocess.DEVNULL)
    elapsed = time.monotonic() - t0
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    missing = [k for k in KEY_LINES if k not in r.stdout]
    assert not missing, f"missing {missing} in:\n{r.stdout}"
    if elapsed >= DEMO_BUDGET_S:
        # a loaded or emulated host: scale the budget by how slow a fresh rule compile is here right now
        slow = _compile_seconds(env) / COMPILE_IDLE_MAC_S
        assert elapsed < DEMO_BUDGET_S * max(1.0, slow), f"demo took {elapsed:.1f}s (compile slowdown {slow:.1f}x)"
    assert list((tmp_path / "tmp").iterdir()) == [], "the demo left files in TMPDIR"
    assert _home_entries(tmp_path / "home") == [], "the demo wrote into HOME"
    assert not _leftover_processes(str(tmp_path / "tmp")), _leftover_processes(str(tmp_path / "tmp"))


def test_release_demo_keep_dir(tmp_path):
    keep = tmp_path / "kept"
    r = subprocess.run([sys.executable, "-m", "mast.demo", "--keep", str(keep)], capture_output=True, text=True,
                       timeout=120, env=_env(tmp_path), cwd=str(tmp_path), stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr[-2000:]
    assert (keep / "policy.toml").is_file() and len(list((keep / "audit").glob("*.jsonl"))) == 1
    assert not _leftover_processes(str(keep)), _leftover_processes(str(keep))


def test_release_demo_cleans_up_on_failure(tmp_path, monkeypatch):
    """A broken upstream: the demo fails (non-zero / exception), still removes its directory, leaves no process."""
    work = tmp_path / "w"
    monkeypatch.setattr(demo.tempfile, "mkdtemp", lambda prefix="": (work.mkdir() or str(work)))
    real = demo._policy
    monkeypatch.setattr(demo, "_policy", lambda w: real(w).replace('args = ["-m", "mast.bench.runner.stubs"',
                                                                  'args = ["-c", "import sys; sys.exit(3)", "x"'))
    monkeypatch.setattr(demo, "TIME_LIMIT_S", 20.0)
    with pytest.raises(BaseException):
        demo.run(out=open(os.devnull, "w"))
    assert not work.exists()
    assert not _leftover_processes(str(work))


def test_release_demo_documented():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "examples/demo/run_demo.sh" in readme or "python -m mast.demo" in readme
