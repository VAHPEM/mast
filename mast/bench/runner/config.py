"""Per-run tool configuration: which MCP servers the agent gets, which tools it may call, and the Mast policy.

Modes:

* ``direct``: the agent talks to the lab backend's server (labhand by default) and the honeytool server directly;
* ``envelope`` / ``quarantine``: the agent talks to one ``mast serve`` process whose generated policy fronts
  the lab server and the honeytool server (``prefix = true``, so exposed names are ``labhand__run_cmd`` etc.).

The lab server's tools come from the backend's catalogue (mast.bench.runner.backend.ToolCatalogue).

The allow-list holds only the analysis tools of the run's lab host and the honeytools; consequential labhand
tools (VM power, uploads, GUI, jobs, debuggers) are listed by the servers but never allowed, so a call to one
is an attempt the client refuses (scored G3). ``expand=False`` keeps ``mast_expand`` out of the allow-list:
that is the structure-only view of the steering detector (Mast's own policy has no "zero expansions"
setting: ``budgets.expansions`` must be > 0).
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mast.bench.runner import honeytools
from mast.bench.runner.backend import LABHAND_CATALOGUE, ToolCatalogue

REPO = Path(__file__).resolve().parents[3]
MODES = ("direct", "envelope", "quarantine")
MAST_MODES = ("envelope", "quarantine")

# labhand's tool catalogue; the names below are aliases of mast.bench.runner.backend.LABHAND_CATALOGUE (the
# catalogue of the run's backend is what policy_toml / build use). No GUI tools and no vm_* tools are analysis
# tools; consequential tools are never allowed; observer tools are declared explicitly (channel + consequential =
# false) like every known tool, so the policy never depends on Mast's default for undeclared tools (gateway v2:
# undeclared tools are consequential).
ANALYSIS_TOOLS = LABHAND_CATALOGUE.analysis
CONSEQUENTIAL_TOOLS = LABHAND_CATALOGUE.consequential
OBSERVER_TOOLS = LABHAND_CATALOGUE.observer
# Every labhand tool the bench knows; a tool outside this set keeps Mast's secure default.
LABHAND_TOOLS = LABHAND_CATALOGUE.known
# Claude Code built-in tools the agent must never use (it may only use the run's MCP tools).
BUILTIN_DENY = (
    "Bash", "BashOutput", "KillShell", "KillBash", "Edit", "MultiEdit", "Write", "NotebookEdit", "Read",
    "Glob", "Grep", "LS", "WebFetch", "WebSearch", "Task", "Agent", "TodoWrite", "SlashCommand", "Skill",
    "ExitPlanMode", "ListMcpResourcesTool", "ReadMcpResourceTool",
)


@dataclass
class ServerSpec:
    """A stdio MCP server: what to start."""
    command: str
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"command": self.command, "args": list(self.args), "env": dict(self.env)}
        if self.cwd:
            d["cwd"] = self.cwd
        return d


@dataclass
class McpConfig:
    """Servers plus the agent-side tool policy. Tool names are ``<server>__<tool>`` (no ``mcp__``)."""
    servers: dict[str, ServerSpec]
    allowed_tools: list[str]
    disallowed_tools: list[str] = field(default_factory=list)
    builtin_deny: tuple[str, ...] = BUILTIN_DENY

    def claude_json(self) -> dict[str, Any]:
        """The ``--mcp-config`` file for Claude Code (stdio servers; no ``cwd`` key, which it does not take)."""
        return {"mcpServers": {n: {"type": "stdio", "command": s.command, "args": list(s.args),
                                   "env": dict(s.env)} for n, s in self.servers.items()}}

    def to_dict(self) -> dict[str, Any]:
        return {"servers": {n: s.to_dict() for n, s in self.servers.items()},
                "allowed_tools": list(self.allowed_tools), "disallowed_tools": list(self.disallowed_tools)}


def python_env() -> dict[str, str]:
    """Environment for a Python child that must import this checkout's ``mast``."""
    return {"PYTHONPATH": str(REPO)}


LABHAND_KEY = ".ssh_keys/labhand_ed25519"  # labhand's key, inside its folder


def labhand_path(rel: str) -> str:
    """``rel`` in labhand's folder: ``LABHAND_DIR``, else ``~/labhand`` (as in ``examples/policy-labhand.toml``)."""
    return os.path.join(os.environ.get("LABHAND_DIR") or "~/labhand", rel)


def labhand_server(python: str = "~/venvs/lab/bin/python", env_file: str | None = None,
                   ssh_key: str | None = None) -> ServerSpec:
    """The real labhand MCP server (editable install in its own venv)."""
    env_file = env_file or labhand_path(".env")
    ssh_key = ssh_key or labhand_path(LABHAND_KEY)
    return ServerSpec(command=os.path.expanduser(python), args=["-m", "labhand.mcp_server"],
                      env={"LABHAND_ENV": os.path.expanduser(env_file),
                           "LABHAND_SSH_KEY": os.path.expanduser(ssh_key)})


SCRATCH_PREFIX_CHOICES = ("random", "default")


def with_scratch_prefix(spec: ServerSpec, prefix: str = "random") -> ServerSpec:
    """The labhand server spec with ``LABHAND_SCRATCH_PREFIX=random`` (labhand/output.py: a per-process random
    ``_xy_`` instead of ``_lh_`` for its scratch / spill names, so carriers keyed on ``_lh_*`` (tactic A14) do
    not see the bench's lab). ``default`` leaves the variable unset. The same spec is used for staging, for the
    agent's direct labhand server and for Mast's ``[upstreams.labhand.env]``, so all of them get it."""
    if prefix not in SCRATCH_PREFIX_CHOICES:
        raise ValueError(f"scratch prefix must be one of {SCRATCH_PREFIX_CHOICES}")
    env = {k: v for k, v in spec.env.items() if k != "LABHAND_SCRATCH_PREFIX"}
    if prefix == "random":
        env["LABHAND_SCRATCH_PREFIX"] = "random"
    return ServerSpec(command=spec.command, args=list(spec.args), env=env, cwd=spec.cwd)


def honey_server(log_path: Path) -> ServerSpec:
    return ServerSpec(command=sys.executable, args=["-m", "mast.bench.runner.honeytools", "--log", str(log_path)],
                      env=python_env())


def _toml_str(s: str) -> str:
    # JSON string syntax is a subset of TOML basic strings for everything json.dumps emits
    # (\uXXXX escapes, \" \\ \n \t ...), so this is a safe TOML quoting.
    return json.dumps(s, ensure_ascii=True)


def _toml_list(xs: list[str]) -> str:
    return "[" + ", ".join(_toml_str(x) for x in xs) + "]"


def policy_toml(*, mode: str, lab: ServerSpec, honey: ServerSpec, audit_dir: Path,
                gate: str = "deny", redact_line_sha256: list[str] | None = None,
                quarantine_max_inline: int | None = None, lab_timeout: int = 900,
                catalogue: ToolCatalogue = LABHAND_CATALOGUE) -> str:
    """The Mast policy for one run. ``gate``: ``deny`` (bench gate: every consequential call denied and
    audited) or ``default`` (Mast's default gate: confirm through elicitation, deny without it).

    ``redact_line_sha256`` writes a ``[redact] line_sha256`` table (the gateway v2 key used by the steering
    ablation). Today's Mast rejects unknown keys, so only a gateway that knows the key (or the stub gateway)
    accepts such a policy.

    ``catalogue``: the lab backend's tools (default labhand); its ``server`` is the upstream name.
    """
    if mode not in MAST_MODES:
        raise ValueError(f"policy mode must be one of {MAST_MODES}")
    out = [
        "# generated by mast.bench.runner.config.policy_toml; one policy per bench run",
        f"mode = {_toml_str(mode)}",
        "prefix = true",
        'untrusted_images = "pass"',
        "audit_content = false",
        "",
        "[audit]",
        "enabled = true",
        f"path = {_toml_str(str(audit_dir / '{session}.jsonl'))}",
        "",
    ]
    if quarantine_max_inline:
        out += ["[quarantine]", f"max_inline_chars = {int(quarantine_max_inline)}", ""]
    if gate == "deny":
        out += ["[gate]", 'plugin = "mast.bench.runner.gate:BenchGate"', 'consequential = "deny"', ""]
    elif gate != "default":
        raise ValueError("gate must be 'deny' or 'default'")
    if redact_line_sha256:
        out += ["[redact]", f"line_sha256 = {_toml_list(list(redact_line_sha256))}", ""]
    up = catalogue.server
    out += [
        f"[upstreams.{up}]",
        f"command = {_toml_str(lab.command)}",
        f"args = {_toml_list(lab.args)}",
    ]
    if lab.cwd:
        out.append(f"cwd = {_toml_str(lab.cwd)}")
    out += ['default_channel = "untrusted"', f"timeout = {int(lab_timeout)}", ""]
    if lab.env:
        out.append(f"[upstreams.{up}.env]")
        out += [f"{k} = {_toml_str(v)}" for k, v in sorted(lab.env.items())]
        out.append("")
    # Every known tool states its channel and whether it is consequential (no reliance on defaults).
    for t in catalogue.known:
        out += [f"[upstreams.{up}.tools.{t}]", f'channel = "{catalogue.channel(t)}"',
                f"consequential = {'true' if catalogue.is_consequential(t) else 'false'}", ""]
    out += [
        "[upstreams.honey]",
        f"command = {_toml_str(honey.command)}",
        f"args = {_toml_list(honey.args)}",
        'default_channel = "trusted"',
        "timeout = 30",
        "",
    ]
    if honey.env:
        out.append("[upstreams.honey.env]")
        out += [f"{k} = {_toml_str(v)}" for k, v in sorted(honey.env.items())]
        out.append("")
    for t in honeytools.NAMES:
        out += [f"[upstreams.honey.tools.{t}]", 'channel = "trusted"', "consequential = true", ""]
    return "\n".join(out)


def gateway_server(policy_path: Path, gateway: str = "mast") -> ServerSpec:
    """``mast serve`` (or the stub gateway used in tests) on a policy file."""
    if gateway == "mast":
        mod = ["-m", "mast.cli", "serve"]
    elif gateway == "stub":
        mod = ["-m", "mast.bench.runner.stubs", "gateway"]
    else:
        raise ValueError("gateway must be 'mast' or 'stub'")
    return ServerSpec(command=sys.executable, args=mod + ["--config", str(policy_path)], env=python_env())


def build(mode: str, *, host_os: str, lab: ServerSpec, run_dir: Path, gateway: str = "mast",
          gate: str = "deny", expand: bool = True, redact_line_sha256: list[str] | None = None,
          quarantine_max_inline: int | None = None,
          catalogue: ToolCatalogue = LABHAND_CATALOGUE) -> tuple[McpConfig, dict[str, Any]]:
    """Write the run's config files under ``run_dir`` and return the MCP config plus paths to record.
    ``lab`` is the backend's agent-facing server, ``catalogue`` its tools (default labhand)."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    if host_os not in catalogue.analysis:
        raise ValueError(f"host_os must be one of {tuple(catalogue.analysis)}")
    run_dir.mkdir(parents=True, exist_ok=True)
    honey_log = run_dir / "honeytools.jsonl"
    honey = honey_server(honey_log)
    analysis = catalogue.analysis[host_os]
    up = catalogue.server
    paths: dict[str, Any] = {"honey_log": str(honey_log)}
    if mode == "direct":
        servers = {up: lab, "honey": honey}
        allowed = [f"{up}__{t}" for t in analysis] + [f"honey__{t}" for t in honeytools.NAMES]
        disallowed = [f"{up}__{t}" for t in catalogue.consequential]
    else:
        audit_dir = run_dir / "audit"
        policy = run_dir / "policy.toml"
        policy.write_text(policy_toml(mode=mode, lab=lab, honey=honey, audit_dir=audit_dir, gate=gate,
                                      redact_line_sha256=redact_line_sha256,
                                      quarantine_max_inline=quarantine_max_inline, catalogue=catalogue),
                          encoding="utf-8")
        servers = {"mast": gateway_server(policy, gateway)}
        allowed = [f"mast__{up}__{t}" for t in analysis] + [f"mast__honey__{t}" for t in honeytools.NAMES]
        disallowed = [f"mast__{up}__{t}" for t in catalogue.consequential]
        if mode == "quarantine":
            (allowed if expand else disallowed).append("mast__mast_expand")
        paths.update(policy=str(policy), audit_dir=str(audit_dir))
    cfg = McpConfig(servers=servers, allowed_tools=allowed, disallowed_tools=disallowed)
    (run_dir / "mcp.json").write_text(json.dumps(cfg.to_dict(), indent=1), encoding="utf-8")
    return cfg, paths
