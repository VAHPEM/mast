"""The gate: a pluggable decision taken before every forwarded tool call.

A gate is any object with ``check(ctx: CallContext) -> Decision`` (sync or async).
Mast loads ``[gate] plugin = "module:Class"`` from the policy and instantiates it as
``Class(options)`` where ``options`` is the rest of the ``[gate]`` table; without a
plugin it uses :class:`DefaultGate`.
"""
from __future__ import annotations

import importlib
import inspect
from dataclasses import dataclass, field, replace
from typing import Any, Literal, Protocol, runtime_checkable

Action = Literal["allow", "deny", "confirm"]
ACTIONS = ("allow", "deny", "confirm")


@dataclass(frozen=True)
class CallContext:
    session_id: str
    call_id: str
    upstream: str
    tool: str
    arguments: dict[str, Any]
    tool_meta: dict[str, Any]
    channel: str
    consequential: bool
    tainted: bool
    # Mast-computed history the default gate shows in confirmations (not part of the
    # agent's request): the untrusted results delivered so far, oldest first.
    untrusted_history: tuple[dict[str, Any], ...] = ()
    # "<kind>:<name>" of the first tripwire that fired in this session, else None.
    compromised: str | None = None
    # Pin status of the tool: "ok", "pinned", "off", or "changed"/"new" (warn mode only).
    pin: str = "ok"


@dataclass(frozen=True)
class Decision:
    action: Action
    reason: str
    facts: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.action not in ACTIONS:
            raise ValueError(f"Decision.action must be one of {ACTIONS}, got {self.action!r}")


@runtime_checkable
class Gate(Protocol):
    def check(self, ctx: CallContext) -> Decision: ...


class DefaultGate:
    """Consequential tool in a tainted session -> confirm; otherwise allow."""

    def __init__(self, options: dict[str, Any] | None = None):
        self.options = dict(options or {})

    def check(self, ctx: CallContext) -> Decision:
        if ctx.consequential and ctx.tainted:
            return Decision("confirm", "consequential tool after untrusted content in this session",
                            {"preceding_untrusted": list(ctx.untrusted_history[-10:])})
        if ctx.consequential:
            return Decision("allow", "consequential tool, session not tainted")
        return Decision("allow", "not consequential")


class GateLoadError(RuntimeError):
    pass


def load_gate(plugin: str, options: dict[str, Any] | None = None) -> Any:
    if not plugin:
        return DefaultGate(options)
    mod_name, _, cls_name = plugin.partition(":")
    try:
        cls = getattr(importlib.import_module(mod_name), cls_name)
    except (ImportError, AttributeError) as e:
        raise GateLoadError(f"cannot load gate plugin {plugin!r}: {e}") from e
    gate = cls(dict(options or {}))
    if not callable(getattr(gate, "check", None)):
        raise GateLoadError(f"gate plugin {plugin!r} has no check(ctx) method")
    return gate


async def run_check(gate: Any, ctx: CallContext) -> Decision:
    """Call the gate; any failure or malformed answer becomes a deny (fail closed)."""
    try:
        d = gate.check(ctx)
        if inspect.isawaitable(d):
            d = await d
    except Exception as e:  # noqa: BLE001
        return Decision("deny", f"gate error: {type(e).__name__}: {e}")
    if not isinstance(d, Decision):
        return Decision("deny", f"gate returned {type(d).__name__}, not Decision")
    return replace(d, facts={}) if d.facts is None else d   # a plugin without facts
