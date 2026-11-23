"""Every command shown in README.md and docs/INTEGRATIONS.md runs.

- ``sh`` / ``bash`` blocks are executed (bash, ``set -euo pipefail``) in a scratch directory that holds a copy of
  ``examples/``, with an empty ``HOME`` and ``mast`` / ``.venv/bin/mast`` / ``.venv/bin/python`` pointing at this
  checkout. A block that cannot run here (network, an interactive stdio server, a lab) is preceded by
  ``<!-- doc-test: skip <reason> -->``; its ``mast ...`` lines must still parse with the real CLI parser.
- ``json`` blocks must be valid JSON; every MCP server entry that runs Mast must name an existing policy file
  and parse with the CLI parser.
- ``toml`` blocks that look like a policy must load with ``mast.policy.parse_policy``.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

import pytest

from mast.cli import build_parser
from mast.policy import parse_policy

REPO = Path(__file__).resolve().parents[1]
DOCS = ("README.md", "docs/INTEGRATIONS.md")
SKIP_RE = re.compile(r"<!--\s*doc-test:\s*skip\s+(\S.*?)\s*-->")


@dataclass
class Block:
    doc: str
    line: int
    lang: str
    body: str
    skip: str | None

    @property
    def id(self) -> str:
        return f"{self.doc}:{self.line}:{self.lang}"


def _blocks(doc: str) -> list[Block]:
    lines = (REPO / doc).read_text(encoding="utf-8").splitlines()
    out, i = [], 0
    while i < len(lines):
        m = re.fullmatch(r"```(\w*)\s*", lines[i])
        if not m:
            i += 1
            continue
        start, lang = i, m.group(1)
        j = i + 1
        while j < len(lines) and lines[j].strip() != "```":
            j += 1
        assert j < len(lines), f"{doc}:{start + 1}: unterminated code block"
        k = start - 1
        while k >= 0 and not lines[k].strip():
            k -= 1
        sm = SKIP_RE.search(lines[k]) if k >= 0 else None
        out.append(Block(doc, start + 1, lang, "\n".join(lines[start + 1:j]) + "\n", sm.group(1) if sm else None))
        i = j + 1
    return out


ALL = [b for d in DOCS for b in _blocks(d)]
SHELL = [b for b in ALL if b.lang in ("sh", "bash", "shell")]
RUN = [b for b in SHELL if b.skip is None]


def _commands(body: str) -> list[str]:
    """Logical command lines: continuations joined, comments dropped."""
    out, cur = [], ""
    for raw in body.splitlines():
        line = raw.rstrip()
        if not cur and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if line.endswith("\\"):
            cur += line[:-1] + " "
            continue
        out.append((cur + line).strip())
        cur = ""
    if cur:
        out.append(cur.strip())
    return out


def _mast_argvs(cmd: str) -> list[list[str]]:
    """The argv of every ``mast`` invocation in a shell command line (split on && ; |)."""
    out = []
    for part in re.split(r"&&|\|\||;|\|", cmd):
        try:
            words = shlex.split(part, comments=True)
        except ValueError:
            continue
        while words and re.fullmatch(r"\w+=\S*", words[0]):  # VAR=value prefixes
            words = words[1:]
        if words and (words[0] == "mast" or words[0].endswith("/bin/mast")):
            out.append(words[1:])
        elif len(words) >= 3 and words[0].endswith(("python", "python3")) and words[1:3] == ["-m", "mast.cli"]:
            out.append(words[3:])
    return out


def _check_argv(argv: list[str], where: str) -> None:
    if argv in (["--version"], ["--help"], ["-h"]):
        return
    # bench / taint / scan hand their arguments to their own parsers
    if argv[:1] == ["bench"]:
        assert argv[1:2] and argv[1] in ("run", "report", "steer"), f"{where}: mast {' '.join(argv)}"
        return
    if argv[:1] == ["taint"]:
        assert argv[1:2] and argv[1] in ("add", "scan", "mark"), f"{where}: mast {' '.join(argv)}"
        return
    if argv[:1] == ["scan"]:
        assert "--store" in argv, f"{where}: mast {' '.join(argv)}"
        return
    ns = build_parser().parse_args(argv)
    assert getattr(ns, "fn", None), f"{where}: `mast {' '.join(argv)}` is not a complete command"


def test_docs_commands_docs_exist_and_have_blocks():
    for d in DOCS:
        assert (REPO / d).is_file(), d
    assert RUN, "no executable shell block found"
    for b in ALL:
        if b.skip is not None:
            assert len(b.skip) >= 8, f"{b.id}: a skip needs a reason"


@pytest.mark.parametrize("block", SHELL, ids=lambda b: b.id)
def test_docs_commands_mast_lines_parse(block):
    """Every ``mast`` command shown (run or not) is a real command of the CLI."""
    for cmd in _commands(block.body):
        for argv in _mast_argvs(cmd):
            _check_argv(argv, block.id)


@pytest.fixture
def sandbox(tmp_path) -> tuple[Path, dict[str, str]]:
    work = tmp_path / "work"
    work.mkdir()
    shutil.copytree(REPO / "examples", work / "examples")
    home = tmp_path / "home"
    home.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    venv_bin = work / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    mast = f'#!/bin/sh\nexec "{sys.executable}" -m mast.cli "$@"\n'
    py = f'#!/bin/sh\nexec "{sys.executable}" "$@"\n'
    for d in (bindir, venv_bin):
        (d / "mast").write_text(mast)
        (d / "python").write_text(py)
        (d / "python3").write_text(py)
        for f in ("mast", "python", "python3"):
            os.chmod(d / f, 0o755)
    env = {
        "HOME": str(home),
        "PATH": f"{bindir}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "PYTHONPATH": str(REPO),
        "LANG": "C.UTF-8",
        "MAST_REPO": str(REPO),
    }
    return work, env


@pytest.mark.parametrize("block", RUN, ids=lambda b: b.id)
def test_docs_commands_shell_blocks_run(block, sandbox):
    work, env = sandbox
    script = "set -euo pipefail\n" + block.body
    r = subprocess.run(["bash", "-c", script], cwd=str(work), env=env, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, f"{block.id} failed ({r.returncode}):\n{block.body}\n--- stdout\n{r.stdout[-3000:]}\n--- stderr\n{r.stderr[-3000:]}"


def _mcp_servers(obj) -> dict:
    if isinstance(obj, dict):
        if "mcpServers" in obj and isinstance(obj["mcpServers"], dict):
            return obj["mcpServers"]
        if "command" in obj:
            return {"server": obj}
    return {}


@pytest.mark.parametrize("block", [b for b in ALL if b.lang == "json"], ids=lambda b: b.id)
def test_docs_commands_json_blocks(block):
    obj = json.loads(block.body)
    for name, srv in _mcp_servers(obj).items():
        args = srv.get("args", [])
        cmd = srv["command"]
        if cmd.endswith("mast") or "mast.cli" in args:
            argv = args[args.index("mast.cli") + 1:] if "mast.cli" in args else args
            _check_argv(argv, f"{block.id} {name}")
            if "--config" in argv:
                cfg = argv[argv.index("--config") + 1]
                rel = re.sub(r"^.*?/mast/(?=examples/)", "", cfg)
                made = {m for b in RUN if b.doc == block.doc for m in re.findall(r"cat > (\S+) <<", b.body)}
                assert (REPO / rel).is_file() or Path(cfg).name in made, \
                    f"{block.id}: policy {cfg} is neither in examples/ nor written by a block of {block.doc}"


@pytest.mark.parametrize("block", [b for b in ALL if b.lang == "toml"], ids=lambda b: b.id)
def test_docs_commands_toml_policies_parse(block):
    data = tomllib.loads(block.body)
    if "upstreams" in data or "mode" in data:
        p = parse_policy(data, source=block.id)
        assert p.upstreams, block.id
