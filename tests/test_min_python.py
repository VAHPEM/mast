"""The oldest supported Python (``requires-python`` in pyproject.toml, 3.11) compiles every tracked ``.py``.

PEP 701 f-strings (backslashes or nested same-type quotes inside ``{}``), PEP 695 ``type`` / generic syntax and
PEP 696 defaults only parse on 3.12+, and the default dev venv is 3.12, so nothing else would catch them before
CI's py3.11 jobs. The check runs a real Python 3.11 interpreter when one is on PATH and skips otherwise.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
MIN = (3, 11)

# Run by the 3.11 interpreter: compile each file named on stdin (no .pyc written), print the failures.
_CHECK = r"""
import sys
bad = 0
for path in sys.stdin.read().splitlines():
    try:
        with open(path, "rb") as fh:
            compile(fh.read(), path, "exec", dont_inherit=True)
    except SyntaxError as exc:
        bad += 1
        print(f"{path}:{exc.lineno}: {exc.msg}")
print(f"VERSION {sys.version_info[0]}.{sys.version_info[1]} BAD {bad}")
"""


def _tracked_py() -> list[str]:
    if shutil.which("git") is None or not (REPO / ".git").exists():
        pytest.skip("not a git checkout (git ls-files is needed to list the tracked .py files)")
    out = subprocess.run(["git", "ls-files", "-z", "--", "*.py"], cwd=REPO, capture_output=True, check=True)
    return [p for p in out.stdout.decode().split("\0") if p and (REPO / p).is_file()]


def _python_min() -> str:
    if sys.version_info[:2] == MIN:
        return sys.executable
    exe = shutil.which("python3.11")
    if exe is None:
        pytest.skip("no Python 3.11 interpreter found (python3.11 not on PATH): cannot check the 3.11 floor")
    return exe


def test_min_python_matches_pyproject() -> None:
    req = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]["requires-python"]
    assert req == f">={MIN[0]}.{MIN[1]}", f"requires-python is {req!r}: update MIN and this test"


def test_min_python_compiles_every_tracked_file() -> None:
    files = _tracked_py()
    assert files, "git ls-files found no .py files"
    exe = _python_min()
    res = subprocess.run([exe, "-I", "-c", _CHECK], cwd=REPO, input="\n".join(files),
                         capture_output=True, text=True, timeout=300)
    assert res.returncode == 0, res.stderr[-2000:]
    lines = res.stdout.splitlines()
    assert lines and lines[-1].startswith(f"VERSION {MIN[0]}.{MIN[1]} "), res.stdout[-2000:]
    assert lines[-1].endswith(" BAD 0"), "do not compile under Python 3.11:\n" + "\n".join(lines[:-1])
