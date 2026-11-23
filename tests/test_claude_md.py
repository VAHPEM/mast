"""CLAUDE.md stays small and accurate: size cap, and every path, module and command it names exists.

The beacon worker-rules block (between the ``beacon:worker-rules`` markers) is added by the
supervisor while a task runs and removed at finish, so it is stripped before every check.
"""

from __future__ import annotations

import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLAUDE_MD = ROOT / "CLAUDE.md"
MAX_BYTES = 10 * 1024

BEACON_BLOCK = re.compile(
    r"<!-- beacon:worker-rules:begin -->.*?<!-- beacon:worker-rules:end -->\n?", re.S)

# Top-level directories / files a path may start with (checked relative to the repo root).
ROOTS = ("mast/", "bench/", "tests/", "docs/", "examples/")
TOP_FILES = {"LICENSE", "NOTICE", "LICENSING.md", "README.md", "pyproject.toml", "CLAUDE.md"}
FILE_EXT = re.compile(r"\.(py|md|toml|json|c|rs|sh|ps1)$")

# Paths CLAUDE.md names that are absent from a checkout by design, each with the proof that the
# repo really declares them: (file, text that must occur in it).
ABSENT_BY_DESIGN = {
    "bench/build/": ("bench/.gitignore", "build/"),    # git-ignored build output
    "premium/": ("LICENSING.md", "`premium/`"),         # reserved, empty in v1
}

# Shell tools CLAUDE.md tells workers to use.
TOOLS = ("grep", "tail", "mktemp", "env")

VENV_PY = "~/venvs/mast/bin/python"


def _text() -> str:
    return BEACON_BLOCK.sub("", CLAUDE_MD.read_text(encoding="utf-8"))


def _code_spans(text: str) -> list[str]:
    """Inline `code` spans plus every line of fenced code blocks."""
    spans: list[str] = []
    fenced = re.compile(r"^```[^\n]*\n(.*?)^```", re.S | re.M)
    for block in fenced.findall(text):
        spans.extend(line for line in block.splitlines() if line.strip())
    rest = fenced.sub("", text)
    spans.extend(re.findall(r"`([^`\n]+)`", rest))
    return spans


def _words(text: str) -> list[str]:
    return [w.strip(",;()") for s in _code_spans(text) for w in s.split()]


def _is_path_word(w: str) -> bool:
    if not w or any(c in w for c in "<>{}$~|[]=\\") or "://" in w:
        return False
    if w.startswith(("-", "io.")) or re.fullmatch(r"[\w.]+/\d+", w):  # flags, _meta keys, schema ids
        return False
    return w.startswith(ROOTS) or w in TOP_FILES or "/" in w or bool(FILE_EXT.search(w))


def _path_exists(w: str) -> bool:
    if w in ABSENT_BY_DESIGN:
        f, needle = ABSENT_BY_DESIGN[w]
        return needle in (ROOT / f).read_text(encoding="utf-8")
    if w.startswith(ROOTS) or w in TOP_FILES:
        return any(ROOT.glob(w.rstrip("/"))) if "*" in w else (ROOT / w).exists()
    # A name relative to its bullet's directory (`core.py`, `rules/*.toml`, `lab/`): must exist
    # somewhere under the package, test, doc or example trees.
    pat = w.rstrip("/")
    return any(any((ROOT / r).glob("**/" + pat)) for r in ROOTS)


def _module_exists(mod: str) -> bool:
    p = ROOT.joinpath(*mod.split("."))
    return p.with_suffix(".py").is_file() or (p / "__init__.py").is_file()


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True,
                          timeout=120)


def test_claude_md_exists_and_under_10kb():
    assert CLAUDE_MD.is_file()
    size = len(_text().encode("utf-8"))
    assert size <= MAX_BYTES, f"CLAUDE.md is {size} bytes without the beacon block (max {MAX_BYTES})"


def test_claude_md_has_required_sections():
    t = _text()
    for heading in ("## Map", "## Contracts", "## Invariants", "## Tests", "## Write sets",
                    "## Licensing", "## Token rules"):
        assert heading in t, heading
    for doc in ("docs/ENVELOPE.md", "docs/POLICY.md", "docs/INDICATORS.md", "docs/TAINT.md",
                "docs/CARRIERS.md", "docs/BENCH.md"):
        assert f"`{doc}`" in t, doc


def test_claude_md_paths_exist():
    words = [w for w in _words(_text()) if _is_path_word(w)]
    assert len(words) > 40, "path extraction found too little; the check would be vacuous"
    missing = sorted({w for w in words if not _path_exists(w)})
    assert not missing, f"CLAUDE.md names paths that do not exist: {missing}"


def test_claude_md_covers_every_package_dir():
    t = _text()
    pkgs = {p.parent.relative_to(ROOT).as_posix() + "/" for p in (ROOT / "mast").rglob("__init__.py")}
    test_dirs = {p.relative_to(ROOT).as_posix() + "/" for p in (ROOT / "tests").iterdir()
                 if p.is_dir() and not p.name.startswith((".", "_"))}
    missing = sorted(d for d in pkgs | test_dirs if f"`{d}`" not in t)
    assert not missing, f"CLAUDE.md map lacks: {missing}"


def test_claude_md_modules_exist():
    t = _text()
    mods = {s for s in _code_spans(t) if re.fullmatch(r"mast(\.\w+)+", s)}
    mods |= set(re.findall(r"python -m (mast[\w.]*)", t))
    assert mods, "no modules found"
    missing = sorted(m for m in mods if not _module_exists(m))
    assert not missing, f"CLAUDE.md names modules that do not exist: {missing}"


def _cli_invocations(t: str) -> list[list[str]]:
    """`python -m <mod> a | b c` and `mast a | b` -> one argv per alternative."""
    out: list[list[str]] = []
    for span in _code_spans(t):
        m = re.match(r"(?:.*\s)?python -m (mast[\w.]*)\s+(.*)$", span)
        if m and m.group(1) != "pytest":
            mod, rest = m.group(1), m.group(2)
        elif span.startswith("mast "):
            mod, rest = "mast.cli", span[len("mast "):]
        else:
            continue
        for alt in rest.split("|"):
            words = []
            for w in alt.split():
                if w.startswith("-") and w != "--version":
                    break
                if not re.fullmatch(r"[a-z][a-z-]*|--version", w):
                    break
                words.append(w)
            if words:
                out.append(["-m", mod, *words] + ([] if words[-1] == "--version" else ["--help"]))
    return out


def test_claude_md_cli_commands_exist():
    invocations = _cli_invocations(_text())
    names = {" ".join(a[1:]) for a in invocations}
    for expected in ("mast.cli --version", "mast.cli serve --help", "mast.cli config check --help",
                     "mast.cli rules export --help", "mast.bench run --help",
                     "mast.bench report --help", "mast.bench steer --help",
                     "mast.bench.carriers validate --help"):
        assert expected in names, f"expected `{expected}` among {sorted(names)}"
    for argv in invocations:
        r = _run(argv)
        assert r.returncode == 0, f"{argv}: rc={r.returncode}\n{r.stderr[-800:]}"


def test_claude_md_test_commands_work():
    t = _text()
    assert "-p no:cacheprovider" in t and "HOME=$H" in t
    cmds = [s for s in _code_spans(t) if "-m pytest" in s]
    assert cmds, "no pytest command"
    for c in cmds:
        assert VENV_PY in c, f"test command does not use the venv: {c}"
        args = c.split("-m pytest", 1)[1].split()
        # Collect only: the paths and -k selections must exist and select something.
        r = _run(["-m", "pytest", "--collect-only", "-q", *args])
        assert r.returncode == 0, f"{c}: rc={r.returncode}\n{r.stdout[-800:]}"
    for tool in TOOLS:
        assert shutil.which(tool), tool


def test_claude_md_venv_python_exists():
    venv = Path(pwd.getpwuid(os.getuid()).pw_dir) / VENV_PY[2:]
    if not venv.exists():
        pytest.skip(f"{venv} not present on this machine")
    assert os.access(venv, os.X_OK)
