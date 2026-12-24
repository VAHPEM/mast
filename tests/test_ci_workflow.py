"""The CI workflow (.github/workflows/ci.yml) parses and matches the repo: jobs, matrix, the timing-test split,
and every path and ``mast`` command it uses exists. (It cannot run until the repo is pushed; actionlint is
used too when installed.)"""
from __future__ import annotations

import ast
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WF = REPO / ".github" / "workflows" / "ci.yml"


def _wf() -> dict:
    return yaml.safe_load(WF.read_text(encoding="utf-8"))


def _runs(job: dict) -> str:
    return "\n".join(s.get("run", "") for s in job["steps"])


def test_ci_workflow_parses_and_has_the_jobs():
    wf = _wf()
    on = wf.get("on", wf.get(True))  # YAML 1.1 reads a bare `on` key as True
    assert {"push", "pull_request"} <= set(on)
    assert wf["permissions"] == {"contents": "read"}
    assert set(wf["jobs"]) == {"tests", "lowest-mcp", "redos", "packaging"}
    for name, job in wf["jobs"].items():
        assert isinstance(job.get("timeout-minutes"), int), name
        assert job["steps"][0]["uses"].startswith("actions/checkout@"), name


def test_ci_workflow_matrix_covers_supported_pythons_and_oses():
    tests = _wf()["jobs"]["tests"]
    m = tests["strategy"]["matrix"]
    # macos-15: the image with the recorded Apple clang (tests/bench_carriers/test_ci_gh_rust.py)
    assert set(m["os"]) == {"ubuntu-latest", "macos-15"}
    assert m["python"] == ["3.11", "3.12", "3.13", "3.14"]
    assert tests["strategy"]["fail-fast"] is False
    # the matrix is the set of Python versions pyproject declares
    proj = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    declared = sorted(c.rsplit(" ", 1)[1] for c in proj["classifiers"]
                      if re.fullmatch(r"Programming Language :: Python :: 3\.\d+", c))
    assert declared == m["python"]
    assert proj["requires-python"] == ">=" + m["python"][0]
    assert set(_wf()["jobs"]["redos"]["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "macos-latest"}


def test_ci_workflow_actions_are_pinned_and_no_secrets():
    text = WF.read_text(encoding="utf-8")
    for job in _wf()["jobs"].values():
        for step in job["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"[\w.-]+/[\w.-]+@v\d+", step["uses"]), step["uses"]
    assert "secrets." not in text  # tests need no API keys
    assert "bypassPermissions" not in text


def _timing_tests_in_repo() -> set[str]:
    """Test functions that measure CPU budgets: every test calling within_budget, and every test in
    test_ind_redos.py (node ids)."""
    out = set()
    for f in sorted((REPO / "tests").rglob("test_*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        rel = f.relative_to(REPO).as_posix()
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                calls = {n.func.id for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
                if "within_budget" in calls or f.name == "test_ind_redos.py":
                    out.add(f"{rel}::{node.name}")
    return out


def _collect(k: str) -> set[str]:
    r = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
                        "tests", "-k", k], capture_output=True, text=True, timeout=300, cwd=str(REPO))
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    return {ln.split("[", 1)[0] for ln in r.stdout.splitlines() if "::" in ln}


def test_ci_workflow_timing_split_selects_exactly_the_timing_tests():
    wf = _wf()
    k = wf["env"]["TIMING_TESTS"]
    assert '-k "not ($TIMING_TESTS)"' in _runs(wf["jobs"]["tests"])
    assert '-k "$TIMING_TESTS"' in _runs(wf["jobs"]["redos"])
    # Linux: pytest's default temp dir is under /tmp/, which the bench stub lab reads as its fake host's /tmp
    assert '--basetemp="$RUNNER_TEMP/pytest"' in _runs(wf["jobs"]["tests"])
    want = _timing_tests_in_repo()
    assert want, "no timing tests found"
    selected = _collect(k)
    assert want <= selected, sorted(want - selected)
    # nothing else: the split must not move ordinary tests out of the OS x Python matrix
    assert selected <= want, sorted(selected - want)
    assert all(s.startswith("tests/indicators/") for s in selected)


def test_ci_workflow_paths_exist():
    wf = _wf()
    text = "\n".join(_runs(j) for j in wf["jobs"].values())
    paths = set(re.findall(r"(?:\$GITHUB_WORKSPACE/)?((?:tests|examples|docs|mast)/[\w./-]*\w)", text))
    assert {"tests/test_packaging.py", "tests/test_ci_workflow.py", "examples/policy-labhand.toml",
            "tests/indicators"} <= paths
    for p in paths:
        assert (REPO / p).exists(), p
    assert '".[dev]"' in text
    proj = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert "dev" in proj["optional-dependencies"]
    assert any(d.startswith("pyyaml") for d in proj["optional-dependencies"]["dev"])


def test_ci_workflow_mast_commands_exist(tmp_path):
    """Every ``mast ...`` command line in the workflow parses with the real CLI parser."""
    from mast.cli import build_parser
    text = "\n".join(_runs(j) for j in _wf()["jobs"].values())
    cmds = []
    for line in text.splitlines():
        m = re.search(r"/bin/mast (.*?)(?: 2>&1|\)|$)", line)
        if m:
            cmds.append(shlex.split(m.group(1).replace('"$GITHUB_WORKSPACE/', '"' + str(REPO) + "/")))
    assert ["--version"] in cmds
    assert any(c[:2] == ["rules", "export"] for c in cmds) and any(c[:2] == ["config", "check"] for c in cmds)
    ap = build_parser()
    for argv in cmds:
        if argv == ["--version"]:
            continue
        ns = ap.parse_args(argv)
        assert getattr(ns, "fn", None), argv
        for a in argv:
            if a.startswith(str(REPO)):
                assert Path(a).exists(), a


def test_ci_workflow_actionlint_if_installed():
    exe = shutil.which("actionlint")
    if exe is None:
        pytest.skip("actionlint not installed (the YAML and consistency checks above still run)")
    r = subprocess.run([exe, "-color=never", str(WF)], capture_output=True, text=True, timeout=120, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
