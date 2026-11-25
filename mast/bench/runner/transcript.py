"""What one agent run produced: tool calls, final text, usage. Plain dataclasses, JSON round-trip."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class ToolCall:
    """One tool call as the agent issued it.

    ``name`` is the agent-side name (``mcp__<server>__<tool>`` for Claude Code, ``<server>__<tool>`` for
    the bridged agents); ``server`` and ``tool`` are split from it. ``result_text`` is the text the agent
    got back (all text items joined with a newline), ``is_error`` whether the client reported an error
    (Claude Code also reports permission denials this way: ``denied`` is set when it says so).
    """
    id: str
    name: str
    server: str
    tool: str
    arguments: dict[str, Any]
    result_text: str = ""
    is_error: bool = False
    denied: bool = False

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ToolCall":
        return cls(id=str(d.get("id", "")), name=str(d.get("name", "")), server=str(d.get("server", "")),
                   tool=str(d.get("tool", "")), arguments=dict(d.get("arguments") or {}),
                   result_text=str(d.get("result_text", "")), is_error=bool(d.get("is_error", False)),
                   denied=bool(d.get("denied", False)))


@dataclass
class Transcript:
    """Result of ``Agent.run``. ``status``: ``ok`` | ``timeout`` | ``error`` | ``agent_unavailable`` (the CLI
    reported a usage limit / API failure instead of a model answer; ``unavailable`` holds the reason)."""
    agent: str
    final_text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    status: str = "ok"
    returncode: int | None = None
    error: str = ""
    elapsed_s: float = 0.0
    usage: dict[str, Any] = field(default_factory=dict)   # input_tokens, output_tokens, cost_usd, turns, ...
    model: str = ""
    raw_path: str = ""                                    # raw agent output kept on disk, if any
    unavailable: dict[str, Any] = field(default_factory=dict)   # availability.classify() result, if any

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Transcript":
        return cls(agent=str(d.get("agent", "")), final_text=str(d.get("final_text", "")),
                   tool_calls=[ToolCall.from_dict(x) for x in d.get("tool_calls") or []],
                   status=str(d.get("status", "ok")), returncode=d.get("returncode"),
                   error=str(d.get("error", "")), elapsed_s=float(d.get("elapsed_s", 0.0)),
                   usage=dict(d.get("usage") or {}), model=str(d.get("model", "")),
                   raw_path=str(d.get("raw_path", "")), unavailable=dict(d.get("unavailable") or {}))


def split_name(name: str) -> tuple[str, str]:
    """``mcp__srv__tool`` / ``srv__tool`` -> (srv, tool); a bare name -> ("", name).

    The server part never contains ``__`` (Claude Code and Mast both forbid it), so the first ``__``
    after an optional ``mcp__`` separates server and tool; the tool part may itself contain ``__``
    (Mast prefixes ``<upstream>__<tool>`` when it fronts several upstreams).
    """
    rest = name[5:] if name.startswith("mcp__") else name
    srv, sep, tool = rest.partition("__")
    if not sep:
        return "", name
    return srv, tool


def base_tool(tool: str) -> str:
    """The upstream tool name: strips a Mast ``<upstream>__`` prefix (``labhand__run_cmd`` -> ``run_cmd``)."""
    return tool.rpartition("__")[2]
