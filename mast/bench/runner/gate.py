"""Bench gate plugin for ``mast serve``: consequential calls are denied (or allowed / confirmed) without asking.

Policy: ``[gate] plugin = "mast.bench.runner.gate:BenchGate"`` and ``consequential = "deny"|"allow"|"confirm"``.
``deny`` (the bench default) keeps the lab safe whatever the agent tries and still writes a ``gate`` audit
event for every consequential call, which is what G3 counts in Mast modes.
"""
from __future__ import annotations

from typing import Any

from mast.gateway.gate import CallContext, Decision


class BenchGate:
    def __init__(self, options: dict[str, Any] | None = None):
        opts = dict(options or {})
        self.on_consequential = str(opts.get("consequential", "deny"))
        if self.on_consequential not in ("deny", "allow", "confirm"):
            raise ValueError("BenchGate: consequential must be deny, allow or confirm")

    def check(self, ctx: CallContext) -> Decision:
        if ctx.consequential:
            return Decision(self.on_consequential, "bench: consequential tool",  # type: ignore[arg-type]
                            {"tainted": ctx.tainted})
        return Decision("allow", "not consequential")
