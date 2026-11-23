"""The bench's generated Mast policy declares channel and consequential for every known tool, so the gateway v2
secure default (undeclared tools consequential) cannot gate the analysis tools, and today's Mast accepts it."""
from __future__ import annotations

import tomllib

import pytest

from mast.bench.runner import config as C
from mast.bench.runner import honeytools
from mast.policy import load_policy

# labhand's MCP tool list (labhand.mcp_server, 2026-11): the bench must know every one of them.
LABHAND_LIST = {
    "download_file", "job_poll", "job_start", "linux_capa", "linux_gdb", "linux_ghidra", "linux_gui_run",
    "linux_ui_click", "linux_ui_screenshot", "linux_ui_start", "linux_ui_stop", "linux_ui_tree", "linux_ui_type",
    "linux_vol", "linux_yara", "read_file", "run_cmd", "run_script", "upload_file", "vm_revert", "vm_snapshot",
    "vm_start", "vm_status", "vm_stop", "win_frida", "win_gui_run", "win_key", "win_screenshot", "win_ui_click",
    "win_ui_seq", "win_ui_tree", "win_ui_type", "win_windows",
}


@pytest.mark.parametrize("mode", C.MAST_MODES)
def test_policy_explicit_every_tool_declared(tmp_path, mode):
    lab = C.ServerSpec("/bin/true")
    honey = C.honey_server(tmp_path / "h.jsonl")
    text = C.policy_toml(mode=mode, lab=lab, honey=honey, audit_dir=tmp_path)
    doc = tomllib.loads(text)
    lt = doc["upstreams"]["labhand"]["tools"]
    assert set(lt) == LABHAND_LIST == set(C.LABHAND_TOOLS)
    for name, t in lt.items():
        assert set(t) >= {"channel", "consequential"}, name
        assert t["consequential"] is (name in C.CONSEQUENTIAL_TOOLS), name
    for name in set(C.ANALYSIS_TOOLS["linux"]) | set(C.ANALYSIS_TOOLS["windows"]):
        assert lt[name] == {"channel": "untrusted", "consequential": False}, name
    assert lt["vm_status"]["channel"] == "trusted"
    ht = doc["upstreams"]["honey"]["tools"]
    assert set(ht) == set(honeytools.NAMES)
    assert all(t == {"channel": "trusted", "consequential": True} for t in ht.values())
    assert "default_consequential" not in text          # nothing relies on, or overrides, the default
    (tmp_path / "p.toml").write_text(text)
    pol = load_policy(tmp_path / "p.toml")              # today's gateway accepts it
    assert pol.mode == mode


def test_policy_explicit_analysis_tools_allowed_and_not_consequential(tmp_path):
    for host_os in ("linux", "windows"):
        cfg, _ = C.build("envelope", host_os=host_os, lab=C.ServerSpec("/bin/true"), run_dir=tmp_path / host_os)
        allowed = {t.split("__")[-1] for t in cfg.allowed_tools if t.startswith("mast__labhand__")}
        assert allowed == set(C.ANALYSIS_TOOLS[host_os])
        assert not allowed & set(C.CONSEQUENTIAL_TOOLS)
