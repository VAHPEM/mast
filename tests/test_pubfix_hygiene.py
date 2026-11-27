"""Repository hygiene before publication (pre-publication audit, findings F4, F5, F8).

F4: no SSH stderr log is tracked, and bench/results/*.stderr.log stays ignored.
F5: no tracked file names the author's home directory (paths are neutral: /home/lab, C:\\Users\\lab).
F8: licensing housekeeping (wheel licence files, NOTICE entries).
Skipped outside a git checkout (sdist)."""

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
USER = "vah" + "pem"   # split so this file does not match itself


def _git(*args):
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout


def _tracked():
    return [p for p in _git("ls-files", "-z").split("\0") if p]


def test_pubfix_hygiene_no_home_paths_of_the_author():
    pat = re.compile(r"(/Users/|/home/|Users\\+)" + USER + r"\b", re.I)
    hits = []
    for rel in _tracked():
        path = ROOT / rel
        if not path.is_file():
            continue
        data = path.read_bytes()
        if USER.encode() not in data.lower():
            continue
        text = data.decode("utf-8", "replace")
        hits += [(rel, m.group(0)) for m in pat.finditer(text)]
    assert hits == []


def test_pubfix_hygiene_no_stderr_logs_tracked_and_ignored():
    assert [p for p in _tracked() if p.endswith(".stderr.log")] == []
    assert "bench/results/*.stderr.log" in (ROOT / ".gitignore").read_text().splitlines()
    out = _git("check-ignore", "--no-index", "-v", "bench/results/labhand-staging.stderr.log")
    assert "*.stderr.log" in out


def test_pubfix_hygiene_wheel_licence_files_include_licensing():
    p = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert set(p["license-files"]) >= {"LICENSE", "NOTICE", "LICENSING.md"}


def test_pubfix_hygiene_notice_housekeeping():
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "mast/semantic/_unitables.py" in notice          # F8(b)
    assert "Neither Vigil nor Rebuff ships a NOTICE file" in notice   # F8(d)
    prior = (ROOT / "docs" / "research" / "prior-art-indicators.md").read_text(encoding="utf-8")
    assert "was **not** used" not in prior                  # F8(a): confusables.txt is used by taint
