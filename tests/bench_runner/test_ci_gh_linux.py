"""The bench hygiene / isolation tests on a host like GitHub's Linux runner (first public CI run).

Two things on the runner differ from a developer machine, and neither is a product fault:

* it has a user systemd manager (``/run/user/<uid>/systemd`` exists) that ``systemctl --user`` cannot reach
  from the tests' stripped environment ("Failed to connect to bus"). The snapshot reports such a manager as
  ``units err`` (its state is there but unreadable: fail closed), so the snapshot tests shim ``systemctl``;
* its work dir sits on a filesystem without inode birth time (``stat %W`` = 0), so a new entry that reuses a
  deleted entry's inode has the same identity ``dev:inode:0`` and is kept as moved-preexisting (the safe side).
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from mast.bench.runner import isolation as I

sys.path.insert(0, str(Path(__file__).parent))
from test_run_bench_lab_clean import _shims  # noqa: E402
from test_run_bench_r3 import REV9_MARK, _shim_snapshot  # noqa: E402
from test_run_bench_rev6 import _no_birth_stat, f4_identity_snapshot  # noqa: E402

needs_bash = pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")


def _runner_like_host(tmp_path: Path) -> tuple[Path, Path]:
    """A ``systemctl`` that cannot reach the user bus, and a runtime dir whose ``systemd/`` exists."""
    hb, rt = tmp_path / "hostbin", tmp_path / "runtime"
    hb.mkdir()
    (rt / "systemd").mkdir(parents=True)
    (hb / "systemctl").write_text("#!/bin/sh\necho 'Failed to connect to bus: No medium found' >&2\nexit 1\n")
    (hb / "systemctl").chmod(0o755)
    return hb, rt


def _sources(env: dict[str, str], cwd: Path) -> dict[str, str]:
    out = subprocess.run(["bash", "-c", I.linux_snapshot_command()], capture_output=True, text=True, env=env,
                         cwd=cwd, timeout=60).stdout
    return I.parse_snapshot(out).sources


@needs_bash
def test_ci_gh_linux_snapshot_helper_ignores_the_hosts_user_manager(tmp_path):
    """The rev9 cut-marker test's snapshot is complete on a runner-like host (it read ``units err`` there)."""
    hb, rt = _runner_like_host(tmp_path)
    (tmp_path / "s").mkdir()
    s = I.parse_snapshot(_shim_snapshot(tmp_path / "s", "/tmp/x\n" + REV9_MARK, host_path=str(hb),
                                        host_env={"XDG_RUNTIME_DIR": str(rt)}))
    assert s.sources.get("units") == "ok", s.sources
    assert s.complete and not s.cut and s.cwds[4242] == "/tmp/x?" + REV9_MARK


@needs_bash
def test_ci_gh_linux_unreachable_user_manager_is_err_absent_one_is_absent(tmp_path):
    """The product side, unchanged: a user manager whose runtime dir exists but which systemctl cannot reach is
    ``err`` (incomplete snapshot, fail closed); no runtime dir and a failing systemctl is ``absent``."""
    hb, rt = _runner_like_host(tmp_path)
    env = {"PATH": f"{hb}:/usr/bin:/bin", "HOME": str(tmp_path), "XDG_RUNTIME_DIR": str(rt)}
    assert _sources(env, tmp_path)["units"] == "err"
    env["XDG_RUNTIME_DIR"] = str(tmp_path / "no-runtime")
    assert _sources(env, tmp_path)["units"] == "absent"


@pytest.mark.skipif(not shutil.which("bash") or not shutil.which("find"), reason="needs bash and find")
def test_ci_gh_linux_identity_snapshot_without_birth_time(tmp_path):
    """The rev6 F4 scenario where ``stat %W`` is 0 (the runner's filesystem): the run's new dir still goes,
    the renamed and moved pre-existing entries stay (it removed 0 entries there)."""
    env = _shims(tmp_path / "bin")
    _no_birth_stat(tmp_path / "bin")
    r, wd = f4_identity_snapshot(tmp_path, env)
    assert r["ok"] and r["removed"] == 1, r
    assert {e["name"]: e["type"] for e in r["entries"] if e["status"] == "skip"} == {
        "x y.txt": "moved-preexisting", "d": "holds-preexisting"}
    assert (wd / "x y.txt").read_text() == "evidence" and not (wd / "fresh").exists()
