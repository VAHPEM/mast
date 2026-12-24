"""CLI (`mast --version`, `config check`, `rules export`) and policy validation."""
import subprocess
from pathlib import Path

import pytest

from mast import __version__
from mast.policy import PolicyError, load_policy, parse_policy, resolve_channel, resolve_consequential, ToolRule

from . import harness as H

REPO = H.REPO


def run_mast(*args, cwd=REPO):
    return subprocess.run([H.PY, "-m", "mast.cli", *args], cwd=cwd, capture_output=True, text=True, timeout=120)


def test_cli_version():
    r = run_mast("--version")
    assert r.returncode == 0 and r.stdout.strip() == f"mast {__version__}" == "mast 0.1.2"


def test_cli_config_check_prints_effective_channels(tmp_path):
    ups = H.upstream_block("stub", extra='[upstreams.stub.tools.echo]\nconsequential = true\n'
                                         '[upstreams.stub.tools.ghost]\nchannel = "trusted"\n')
    p = H.write_policy(tmp_path, "", upstreams=ups)
    r = run_mast("config", "check", str(p))
    assert r.returncode == 0, r.stdout + r.stderr
    out = r.stdout
    assert "upstream stub: 13 tools" in out
    lines = {ln.split()[0]: ln for ln in out.splitlines() if ln.startswith("  ") and not ln.strip().startswith("warning")}
    assert "untrusted (secure_default)  consequential (policy)" in lines["echo"]
    assert "trusted   (meta)" in lines["meta_trusted"]
    assert "untrusted (secure_default)" in lines["meta_bogus"]
    assert "consequential (meta)" in lines["danger"]
    assert "policy names tool 'ghost' but the upstream does not list it" in out
    assert "invalid _meta io.mast/channel" in out


def test_cli_config_check_reports_collision_and_dead_upstream(tmp_path):
    ups = (H.upstream_block("alpha") + H.upstream_block("beta", "b")
           + '[upstreams.gone]\ncommand = "/nonexistent/binary"\n')
    p = H.write_policy(tmp_path, "prefix = false\n", upstreams=ups)
    r = run_mast("config", "check", str(p))
    assert r.returncode == 1
    assert "upstream gone: FAILED" in r.stdout
    assert "ERROR: tool name collision: beta.echo: exposed name 'echo' collides with a tool of another upstream" in r.stdout


def test_cli_config_check_invalid_policy(tmp_path):
    p = tmp_path / "bad.toml"
    p.write_text('mode = "paranoid"\n[upstreams.x]\ncommand = "y"\n')
    r = run_mast("config", "check", str(p))
    assert r.returncode == 2 and "mode: must be one of" in r.stdout


def test_cli_serve_bad_policy_exits_2(tmp_path):
    r = run_mast("serve", "--config", str(tmp_path / "missing.toml"))
    assert r.returncode == 2 and "policy file not found" in r.stderr


def test_cli_rules_export_needs_indicators(tmp_path):
    r = run_mast("rules", "export", "--yara")
    try:
        import mast.indicators  # noqa: F401
        assert r.returncode == 0
    except ImportError:
        assert r.returncode == 3 and "needs the mast.indicators package" in r.stderr


def test_cli_rules_export_delegates(tmp_path, monkeypatch):
    import sys
    import types
    from mast import cli
    fake = types.ModuleType("mast.indicators")
    fake.export_yara = lambda: "rule x { condition: false }\n"
    monkeypatch.setitem(sys.modules, "mast.indicators", fake)
    out = tmp_path / "r.yar"
    assert cli.main(["rules", "export", "--yara", "-o", str(out)]) == 0
    assert out.read_text() == "rule x { condition: false }\n"


def test_cli_example_labhand_policy_is_valid():
    p = load_policy(REPO / "examples" / "policy-labhand.toml")
    lab = p.upstreams["labhand"]
    assert lab.default_channel == "untrusted"
    assert lab.tools["vm_status"].channel == "trusted"
    assert lab.default_consequential is True and lab.trust_upstream_meta is False
    not_cq = {n for n, r in lab.tools.items() if r.consequential is False}
    assert not_cq == {"read_file", "win_windows", "win_ui_tree", "linux_ui_tree", "vm_status", "linux_capa",
                      "linux_yara", "linux_vol", "win_screenshot", "linux_ui_screenshot", "job_poll"}
    assert not [n for n, r in lab.tools.items() if r.channel == "trusted" and n != "vm_status"]


BASE = {"upstreams": {"u": {"command": "x"}}}


@pytest.mark.parametrize("patch,msg", [
    ({"mode": "x"}, "mode"),
    ({"prefix": "yes"}, "prefix"),
    ({"untrusted_images": "blur"}, "untrusted_images"),
    ({"budgets": {"session_chars": 0}}, "must be > 0"),
    ({"budgets": {"result_chars": True}}, "got bool"),
    ({"budgets": {"bogus": 1}}, "unknown key"),
    ({"typo_key": 1}, "unknown key"),
    ({"upstreams": {}}, "at least one"),
    ({"upstreams": {"a__b": {"command": "x"}}}, "no '__'"),
    ({"upstreams": {"u": {}}}, "'command' is required"),
    ({"upstreams": {"u": {"command": "x", "default_channel": "maybe"}}}, "default_channel"),
    ({"upstreams": {"u": {"command": "x", "tools": {"t": {"chanel": "trusted"}}}}}, "unknown key"),
    ({"upstreams": {"u": {"command": "x", "tools": {"t": {"consequential": "yes"}}}}}, "expected bool"),
    ({"upstreams": {"u": {"command": "x", "env": {"A": "${MAST_TEST_UNSET_VAR}"}}}}, "not set"),
    ({"gate": {"plugin": "no colon"}}, "gate.plugin"),
])
def test_policy_validation_errors(patch, msg):
    with pytest.raises(PolicyError, match=msg):
        parse_policy({**BASE, **patch})


def test_policy_defaults_and_expansion(monkeypatch):
    monkeypatch.setenv("MAST_T_HOME", "/opt/x")
    p = parse_policy({"upstreams": {"u": {"command": "~/bin/s", "env": {"K": "${MAST_T_HOME}/k"},
                                          "args": ["~/a", "b"]}}})
    u = p.upstreams["u"]
    assert u.command == str(Path("~/bin/s").expanduser()) and u.env["K"] == "/opt/x/k"
    assert u.args == (str(Path("~/a").expanduser()), "b")
    assert p.mode == "envelope" and p.use_prefix is False and p.budgets.session_chars == 2_000_000
    assert p.budgets.result_chars == 100_000 and p.budgets.expansions == 200
    assert p.quarantine.max_inline_chars == 512 and p.audit.path == "~/.mast/audit/{session}.jsonl"
    two = parse_policy({"upstreams": {"a": {"command": "x"}, "b": {"command": "y"}}})
    assert two.use_prefix is True


def test_policy_channel_precedence():
    meta_t = {"io.mast/channel": "trusted"}
    assert resolve_channel(ToolRule(channel="untrusted"), meta_t, "trusted") == ("untrusted", "policy")
    # The upstream's own "trusted" claim does not beat the operator's default without opt-in.
    assert resolve_channel(ToolRule(), meta_t, "untrusted") == ("untrusted", "upstream_default")
    assert resolve_channel(ToolRule(), meta_t, "untrusted", True) == ("trusted", "meta")
    assert resolve_channel(None, {"io.mast/channel": "untrusted"}, "trusted") == ("untrusted", "meta")
    assert resolve_channel(None, {"io.mast/channel": "TRUSTED"}, None) == ("untrusted", "secure_default")
    assert resolve_channel(None, {}, "trusted") == ("trusted", "upstream_default")
    assert resolve_channel(None, None, None) == ("untrusted", "secure_default")
    assert resolve_consequential(None, {"io.mast/consequential": "true"}) == (True, "secure_default")
    assert resolve_consequential(None, {"io.mast/consequential": True}) == (True, "meta")
    assert resolve_consequential(ToolRule(consequential=False), {"io.mast/consequential": True}) == (False, "policy")


def _one(monkeypatch, value, **env):
    for k, v in env.items():
        monkeypatch.delenv(k, raising=False) if v is None else monkeypatch.setenv(k, v)
    return parse_policy({"upstreams": {"u": {"command": "x", "cwd": value, "env": {"K": value}}}}).upstreams["u"]


@pytest.mark.parametrize("env,want", [(None, "~/lh/.env"), ("", "~/lh/.env"), ("/opt/lh", "/opt/lh/.env"),
                                      ("~/other", "~/other/.env")])
def test_policy_var_default_used_when_unset_or_empty(monkeypatch, env, want):
    u = _one(monkeypatch, "${MAST_T_D:-~/lh}/.env", MAST_T_D=env)
    assert u.cwd == u.env["K"] == str(Path(want).expanduser()) and "~" not in u.cwd


def test_policy_var_default_mixes_with_plain_variables(monkeypatch):
    u = _one(monkeypatch, "${MAST_T_A}:${MAST_T_B:-b c:-d}:${MAST_T_C:-}.", MAST_T_A="a", MAST_T_B=None, MAST_T_C=None)
    assert u.env["K"] == "a:b c:-d:."


def test_policy_var_default_unset_without_default_is_still_an_error(monkeypatch):
    with pytest.raises(PolicyError, match="MAST_T_A is not set"):
        _one(monkeypatch, "${MAST_T_B:-x}/${MAST_T_A}", MAST_T_A=None, MAST_T_B=None)


@pytest.mark.parametrize("env", [None, "set"])
def test_policy_var_default_cannot_nest(monkeypatch, env):
    with pytest.raises(PolicyError, match="cannot contain another"):
        _one(monkeypatch, "${MAST_T_A:-${MAST_T_B}}", MAST_T_A=env, MAST_T_B="b")


@pytest.mark.parametrize("name", ["policy-labhand.toml", "policy-labhand-isolated-lab.toml"])
@pytest.mark.parametrize("env,base", [(None, "~/labhand"), ("/opt/lh", "/opt/lh")])
def test_policy_var_default_labhand_examples_follow_labhand_dir(monkeypatch, name, env, base):
    monkeypatch.delenv("LABHAND_DIR", raising=False) if env is None else monkeypatch.setenv("LABHAND_DIR", env)
    u = load_policy(H.REPO / "examples" / name).upstreams["labhand"]
    base = str(Path(base).expanduser())
    assert u.cwd == base
    assert u.env["LABHAND_ENV"] == base + "/.env"
    assert u.env["LABHAND_SSH_KEY"] == base + "/.ssh_keys/labhand_ed25519"


@pytest.mark.parametrize("name", ["policy-labhand.toml", "policy-labhand-isolated-lab.toml"])
@pytest.mark.parametrize("env,base", [(None, "~/labhand"), ("/opt/lh", "/opt/lh")], ids=["unset", "set"])
def test_labhand_key_name_in_example_policies(monkeypatch, name, env, base):
    """labhand's own ``.env.example`` names ``labhand_ed25519``; the old name starts labhand but breaks SSH."""
    monkeypatch.delenv("LABHAND_DIR", raising=False) if env is None else monkeypatch.setenv("LABHAND_DIR", env)
    u = load_policy(H.REPO / "examples" / name).upstreams["labhand"]
    assert u.env["LABHAND_SSH_KEY"] == str(Path(base).expanduser()) + "/.ssh_keys/labhand_ed25519"
