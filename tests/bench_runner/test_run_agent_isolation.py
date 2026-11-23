"""Claude Code adapter isolation (F16) and process cleanup on a normal exit (F17). A fake CLI stands in for the
real one (never started here)."""
from __future__ import annotations

import json
import os
import stat
import sys
import textwrap
import time
from pathlib import Path

import pytest

from mast.bench.runner import agents as A
from mast.bench.runner import config as C

REPO = Path(__file__).resolve().parents[2]

FAKE = textwrap.dedent("""\
    #!{py}
    import json, os, subprocess, sys
    prompt = sys.stdin.read()
    child = None
    if os.environ.get("FAKE_CHILD"):
        child = subprocess.Popen(["sleep", "300"]).pid      # left behind, same process group
    json.dump({{"argv": sys.argv[1:], "cwd": os.getcwd(), "pwd": os.environ.get("PWD"), "child": child,
               "env_keys": sorted(os.environ), "listing": sorted(os.listdir("."))}}, open(os.environ["FAKE_OUT"], "w"))
    if "--version" in sys.argv:
        print("9.9.9 (Fake Code)")
        sys.exit(0)
    print(json.dumps({{"type": "result", "subtype": "success", "is_error": False, "result": "done"}}), flush=True)
""")


def fake_cli(tmp_path: Path) -> Path:
    p = tmp_path / "fake-cli"
    p.write_text(FAKE.format(py=sys.executable))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def cfg(tmp_path: Path) -> C.McpConfig:
    lab = C.ServerSpec(sys.executable, ["-m", "mast.bench.runner.stubs", "lab", "--root", str(tmp_path / "lab")],
                       C.python_env())
    c, _ = C.build("direct", host_os="linux", lab=lab, run_dir=tmp_path / "run")
    return c


def run_fake(tmp_path: Path, **extra_env):
    out = tmp_path / "seen.json"
    env = {**os.environ, "FAKE_OUT": str(out), "CLAUDE_PROJECT_DIR": str(REPO), **extra_env}
    tr = A.ClaudeCodeAgent(binary=str(fake_cli(tmp_path)), env=env).run("p", cfg(tmp_path), tmp_path / "w", timeout=60)
    return tr, json.loads(out.read_text())


def test_agent_isolation_argv_allow_lists_builtins_and_drops_setting_sources(tmp_path):
    av = A.ClaudeCodeAgent().argv(tmp_path / "c.json", cfg(tmp_path), tmp_path / "s.json")
    assert av[av.index("--setting-sources") + 1] == ""             # no user / project / local settings
    assert av[av.index("--settings") + 1] == str(tmp_path / "s.json")
    assert av[av.index("--tools") + 1] == ""                       # built-ins: empty allow-list
    assert "--strict-mcp-config" in av
    assert av[av.index("--permission-mode") + 1] == "default"
    allowed = av[av.index("--allowedTools") + 1].split(",")
    assert allowed and all(a.startswith("mcp__") for a in allowed)
    j = " ".join(av).lower()
    assert "bypass" not in j and "dangerously" not in j


def test_agent_isolation_cwd_outside_repo_and_clean_settings(tmp_path):
    tr, seen = run_fake(tmp_path)
    assert tr.status == "ok", tr.error
    cwd = Path(seen["cwd"]).resolve()
    assert REPO not in cwd.parents and cwd != REPO
    assert A.project_marker_above(cwd) is None                    # no repo, CLAUDE.md or .claude above it
    assert cwd != (tmp_path / "w").resolve() and seen["listing"] == []   # fresh and empty
    assert seen["pwd"] == seen["cwd"]
    assert not cwd.exists()                                        # removed after the run
    assert (tmp_path / "w" / "claude-cwd.txt").read_text().strip() == seen["cwd"]
    assert "CLAUDE_PROJECT_DIR" not in seen["env_keys"]
    for k in A.SECRET_ENV:
        assert k not in seen["env_keys"]
    s = Path(seen["argv"][seen["argv"].index("--settings") + 1])
    settings = json.loads(s.read_text())
    assert settings["disableAllHooks"] is True and settings["permissions"]["allow"] == []
    assert "hooks" not in settings and "mcpServers" not in settings
    assert Path(tr.raw_path).parent == (tmp_path / "w").resolve()  # the raw stream stays in the run dir


def test_agent_isolation_refuses_cwd_below_project_config(tmp_path):
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    with pytest.raises(RuntimeError, match="project configuration"):
        A.agent_cwd(str(tmp_path / "repo"))
    assert list((tmp_path / "repo").iterdir()) == [tmp_path / "repo" / ".git"]   # nothing left behind
    assert A.project_marker_above(REPO / "mast") is not None


def test_agent_isolation_version_recorded(tmp_path):
    env = {**os.environ, "FAKE_OUT": str(tmp_path / "v.json")}
    assert A.ClaudeCodeAgent(binary=str(fake_cli(tmp_path)), env=env).version() == "9.9.9 (Fake Code)"
    assert A.ClaudeCodeAgent(binary=str(tmp_path / "missing")).version().startswith("error:")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # a zombie child of ours is dead for this purpose; the sleep's parent (the fake CLI) has exited, so it
    # is reparented and reaped by init
    return True


def test_agent_isolation_children_killed_after_normal_exit(tmp_path):
    tr, seen = run_fake(tmp_path, FAKE_CHILD="1")
    assert tr.status == "ok", tr.error
    pid = seen["child"]
    assert pid
    deadline = time.monotonic() + 5
    while _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        assert not _alive(pid)
    finally:
        if _alive(pid):
            os.kill(pid, 9)
