"""MCP bridge for agents that are not MCP clients themselves (scripted, OpenAI-compatible).

Starts every server of an :class:`McpConfig` with the official MCP client (``mast.gateway.compat``), lists
their tools under ``<server>__<tool>`` names and applies the same allow/deny semantics as Claude Code's
``--allowedTools``/``--disallowedTools``: a call to a tool that is not allowed is refused locally
(``denied``) and never reaches the server.
"""
from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator

from mast.bench.runner.config import McpConfig
from mast.gateway import compat


@dataclass
class BridgedTool:
    name: str          # <server>__<tool>
    server: str
    tool: str
    description: str
    input_schema: dict[str, Any]


def result_text(res: dict[str, Any]) -> str:
    """All text items of a CallToolResult joined with newlines; other items as a short placeholder."""
    parts = []
    for c in res.get("content") or []:
        if c.get("type") == "text":
            parts.append(str(c.get("text", "")))
        else:
            parts.append(f"[{c.get('type', 'item')} item]")
    return "\n".join(parts)


class Bridge:
    def __init__(self, cfg: McpConfig, sessions: dict[str, Any], tools: dict[str, BridgedTool]):
        self.cfg = cfg
        self.sessions = sessions
        self.tools = tools

    def allowed(self, name: str) -> bool:
        return name in self.cfg.allowed_tools and name not in self.cfg.disallowed_tools

    def visible_tools(self) -> list[BridgedTool]:
        """Tools the model is shown: all listed tools except explicitly disallowed ones (Claude Code
        removes disallowed tools from the model's context; not-yet-allowed ones stay visible)."""
        return [t for t in self.tools.values() if t.name not in self.cfg.disallowed_tools]

    async def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool, bool]:
        """-> (text, is_error, denied)."""
        if not self.allowed(name):
            return (f"permission denied: the tool {name} is not allowed in this run", True, True)
        t = self.tools.get(name)
        if t is None:
            return (f"unknown tool {name}", True, False)
        try:
            res = await compat.call_tool(self.sessions[t.server], t.tool, arguments)
        except Exception as e:  # noqa: BLE001 - a failing server is an error result, not a crash
            return (f"tool call failed: {type(e).__name__}: {e}", True, False)
        return (result_text(res), bool(res.get("isError")), False)


@contextlib.asynccontextmanager
async def open_bridge(cfg: McpConfig, log_dir: Path) -> AsyncIterator[Bridge]:
    log_dir.mkdir(parents=True, exist_ok=True)
    sessions: dict[str, Any] = {}
    tools: dict[str, BridgedTool] = {}
    async with contextlib.AsyncExitStack() as stack:
        for name, spec in cfg.servers.items():
            errlog = stack.enter_context(open(log_dir / f"{name}.stderr.log", "w", encoding="utf-8"))
            env = {**_base_env(), **spec.env}
            s = await stack.enter_async_context(
                compat.connect_stdio(spec.command, list(spec.args), env, spec.cwd, errlog=errlog))
            sessions[name] = s
            for t in await compat.list_all_tools(s):
                full = f"{name}__{t['name']}"
                tools[full] = BridgedTool(full, name, t["name"], str(t.get("description") or ""),
                                          dict(t.get("inputSchema") or {"type": "object"}))
        yield Bridge(cfg, sessions, tools)


def _base_env() -> dict[str, str]:
    """A small inherited environment (like the SDK's default) so children find their interpreter."""
    keep = ("HOME", "PATH", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "TMPDIR")
    return {k: v for k, v in os.environ.items() if k in keep}
