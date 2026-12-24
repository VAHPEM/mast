"""The CI tests job finishes with a clear margin on GitHub's runners (first public CI run, 45962074900).

That run gave the whole suite (timing tests excluded) one job per OS x Python with ``timeout-minutes: 60``:
44 min (ubuntu, py3.13) and 49 min (macos, py3.12) of pytest, and two jobs cancelled at 96 % after 60 min,
i.e. about 62 min for the whole suite on a slow runner. Setup (checkout, Python, install, Rust toolchain,
collection) took 1-2 min. The job now runs the suite in shards (tests/shard.py): whole test files by a hash
of their path, the shards together the whole suite, every shard on both OSes and every Python."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests import shard

REPO = Path(__file__).resolve().parents[1]
WF = REPO / ".github" / "workflows" / "ci.yml"

SLOWEST_WHOLE_SUITE_MIN = 62.0  # run 45962074900: cancelled at 96 % after 60 min (ubuntu py3.12, macos py3.13)
SETUP_MIN = 4.0                 # 1-2 min measured, + rustup toolchain install 1.91.1, rounded up
# The largest shard's share of the suite's time: the hash split is uneven, so it is measured, not 1/n. Per-file
# times from run 45962074900's logs (progress-line timestamps mapped onto the collection order): shard 1 of 3
# held 0.398 (ubuntu py3.13), 0.400 (macos py3.12), 0.376 / 0.390 (the two cancelled jobs, first 96 %).
LARGEST_SHARD_SHARE = {3: 0.41}
MARGIN = 0.70                   # worst job <= 70 % of its timeout


def _job() -> dict:
    return yaml.safe_load(WF.read_text(encoding="utf-8"))["jobs"]["tests"]


def _n() -> int:
    m = re.fullmatch(r"\$\{\{ matrix\.shard \}\}/(\d+)", _job()["env"]["MAST_TEST_SHARD"])
    assert m, _job()["env"]
    return int(m.group(1))


def test_ci_gh_workflow_every_os_and_python_runs_every_shard():
    job, n = _job(), _n()
    m = job["strategy"]["matrix"]
    assert m["shard"] == list(range(1, n + 1))
    assert "include" not in m and "exclude" not in m      # the full OS x Python x shard product
    assert {"ubuntu-latest", "macos-15"} == set(m["os"]) and m["python"] == ["3.11", "3.12", "3.13", "3.14"]
    assert "matrix.shard" in job["name"]
    run = "\n".join(s.get("run", "") for s in job["steps"])
    assert "python -m pytest" in run and " tests -k " in run      # the whole tests/ tree, shard picked by env


def test_ci_gh_workflow_worst_job_within_70_percent_of_the_timeout():
    n, timeout = _n(), _job()["timeout-minutes"]
    worst = SLOWEST_WHOLE_SUITE_MIN * LARGEST_SHARD_SHARE[n] + SETUP_MIN
    assert 0 < LARGEST_SHARD_SHARE[n] < 1
    assert worst <= MARGIN * timeout, (worst, timeout)


def test_ci_gh_workflow_shard_spec_is_strict():
    assert shard.parse(None) is None and shard.parse("") is None
    assert shard.parse("2/3") == (2, 3)
    for bad in ("0/3", "4/3", "3", "a/b", "1/0", "-1/3", "1/3/5"):
        with pytest.raises(ValueError):
            shard.parse(bad)
    assert shard.unit("tests/gateway/test_gw_x.py::test_a[1]") == "gateway/test_gw_x.py"
    assert shard.shard_of("tests/a.py::t1", 3) == shard.shard_of("tests/a.py::t2[x]", 3)   # a file stays whole


def _collect(spec: str | None) -> list[str]:
    env = {k: v for k, v in os.environ.items() if k != shard.ENV}
    if spec:
        env[shard.ENV] = spec
    r = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "tests"],
                       capture_output=True, text=True, timeout=600, cwd=str(REPO), env=env)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    return [ln for ln in r.stdout.splitlines() if "::" in ln]


def test_ci_gh_workflow_shards_partition_the_suite():
    """Every collected test is in exactly one shard: none lost, none run twice."""
    n = _n()
    whole = _collect(None)
    parts = [_collect(f"{i}/{n}") for i in range(1, n + 1)]
    assert all(parts), [len(p) for p in parts]
    assert sorted(t for p in parts for t in p) == sorted(whole)
    assert all(shard.shard_of(t, n) == i for i, p in enumerate(parts, 1) for t in p)


def test_ci_gh_workflow_shard_env_does_not_reach_a_child_pytest():
    """A test that starts its own pytest sees the whole suite inside a shard (the Mac run of shard 3/3 failed
    test_ci_workflow_timing_split_selects_exactly_the_timing_tests: its child collected one shard only)."""
    n = _n()
    target = "tests/test_ci_workflow.py::test_ci_workflow_timing_split_selects_exactly_the_timing_tests"
    env = {k: v for k, v in os.environ.items() if k != shard.ENV}
    env[shard.ENV] = f"{shard.shard_of(target, n)}/{n}"
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", target],
                       capture_output=True, text=True, timeout=600, cwd=str(REPO), env=env)
    assert r.returncode == 0 and "1 passed" in r.stdout, r.stdout[-2000:]


# ---- Node 24 actions (run 46003324072 warned in every job: "Node.js 20 is deprecated ... actions/checkout@v4,
# actions/setup-python@v5"). The first major of each action whose action.yml has ``runs.using: node24``
# (read from github.com/actions/<name>/blob/<tag>/action.yml): checkout v5, setup-python v6, upload-artifact
# v6 (v5 still defaulted to node20). An action not listed here fails the test until its Node 24 major is added.
NODE24_SINCE = {"actions/checkout": 5, "actions/setup-python": 6, "actions/upload-artifact": 6}


def _uses() -> list[str]:
    jobs = yaml.safe_load(WF.read_text(encoding="utf-8"))["jobs"]
    return [s["uses"] for j in jobs.values() for s in j["steps"] if "uses" in s]


def test_ci_gh_actions_run_on_node24():
    uses = _uses()
    assert uses, "no actions in the workflow"
    old = []
    for u in uses:
        m = re.fullmatch(r"([\w.-]+/[\w.-]+)@v(\d+)", u)
        assert m, u
        name, major = m.group(1), int(m.group(2))
        assert name in NODE24_SINCE, f"{u}: add its first Node 24 major to NODE24_SINCE"
        if major < NODE24_SINCE[name]:
            old.append(u)
    assert old == [], f"actions still on Node 20: {old}"


def test_ci_gh_actions_one_version_per_action():
    seen: dict[str, set[str]] = {}
    for u in _uses():
        name, _, ver = u.partition("@")
        seen.setdefault(name, set()).add(ver)
    assert {n: v for n, v in seen.items() if len(v) > 1} == {}
