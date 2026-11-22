"""Mast policy: TOML file -> validated, typed settings (see docs/POLICY.md)."""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CHANNELS = ("trusted", "untrusted")
MODES = ("envelope", "quarantine")
META_CHANNEL = "io.mast/channel"
META_CONSEQUENTIAL = "io.mast/consequential"
RESERVED_PREFIX = "mast_"


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class ToolRule:
    channel: str | None = None
    consequential: bool | None = None


@dataclass(frozen=True)
class Upstream:
    name: str
    command: str
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    default_channel: str | None = None
    timeout: float = 120.0
    tools: dict[str, ToolRule] = field(default_factory=dict)


@dataclass(frozen=True)
class Budgets:
    session_chars: int = 2_000_000
    result_chars: int = 100_000
    expansions: int = 200
    # Untrusted images/audio: count and base64 size, per result and per session.
    result_media: int = 8
    session_media: int = 200
    result_media_chars: int = 4_000_000
    session_media_chars: int = 40_000_000


@dataclass(frozen=True)
class Quarantine:
    max_inline_chars: int = 512
    max_handles: int = 1000
    store_chars: int = 20_000_000


@dataclass(frozen=True)
class Indicators:
    module: str = "mast.indicators"
    max_findings: int = 64
    max_scan_chars: int = 1_000_000
    scan_timeout_ms: int = 2000   # per result, in the scan worker process


@dataclass(frozen=True)
class Audit:
    enabled: bool = True
    path: str = "~/.mast/audit/{session}.jsonl"


@dataclass(frozen=True)
class Gate:
    plugin: str = ""
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Policy:
    upstreams: dict[str, Upstream]
    mode: str = "envelope"
    prefix: bool | None = None  # None = auto (prefix when more than one upstream)
    untrusted_images: str = "pass"
    keep_structured: bool = False
    audit_content: bool = False
    budgets: Budgets = Budgets()
    quarantine: Quarantine = Quarantine()
    indicators: Indicators = Indicators()
    audit: Audit = Audit()
    gate: Gate = Gate()
    source: str = ""

    @property
    def use_prefix(self) -> bool:
        return len(self.upstreams) > 1 if self.prefix is None else self.prefix


_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand(value: str) -> str:
    """``~`` at the start and ``${VAR}`` (from Mast's own environment) are expanded;
    an unset variable is an error rather than a silent empty string."""
    def sub(m: re.Match[str]) -> str:
        if m.group(1) not in os.environ:
            raise PolicyError(f"environment variable {m.group(1)} is not set (used in {value!r})")
        return os.environ[m.group(1)]
    return os.path.expanduser(_VAR.sub(sub, value))


def _check_keys(where: str, d: dict[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(d) - allowed)
    if extra:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(extra)} (allowed: {', '.join(sorted(allowed))})")


def _typed(where: str, v: Any, typ: type | tuple[type, ...], *, positive: bool = False) -> Any:
    if isinstance(v, bool) and typ is not bool:
        raise PolicyError(f"{where}: expected {getattr(typ, '__name__', typ)}, got bool")
    if not isinstance(v, typ):
        raise PolicyError(f"{where}: expected {getattr(typ, '__name__', typ)}, got {type(v).__name__}")
    if positive and v <= 0:
        raise PolicyError(f"{where}: must be > 0")
    return v


def _section(where: str, raw: Any, cls: type, ints: tuple[str, ...] = (), bools: tuple[str, ...] = (),
             strs: tuple[str, ...] = ()) -> Any:
    if raw is None:
        return cls()
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: must be a table")
    _check_keys(where, raw, set(ints) | set(bools) | set(strs))
    kw: dict[str, Any] = {}
    for k in ints:
        if k in raw:
            kw[k] = _typed(f"{where}.{k}", raw[k], int, positive=True)
    for k in bools:
        if k in raw:
            kw[k] = _typed(f"{where}.{k}", raw[k], bool)
    for k in strs:
        if k in raw:
            kw[k] = _typed(f"{where}.{k}", raw[k], str)
    return cls(**kw)


def _upstream(name: str, raw: Any) -> Upstream:
    where = f"upstreams.{name}"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", name) or "__" in name:
        raise PolicyError(f"{where}: name must be letters/digits/_/- (no '__'), max 48 chars")
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: must be a table")
    _check_keys(where, raw, {"command", "args", "env", "cwd", "default_channel", "timeout", "tools"})
    if "command" not in raw:
        raise PolicyError(f"{where}: 'command' is required")
    command = expand(_typed(f"{where}.command", raw["command"], str))
    args = raw.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise PolicyError(f"{where}.args: must be a list of strings")
    env_raw = raw.get("env", {})
    if not isinstance(env_raw, dict) or not all(isinstance(v, str) for v in env_raw.values()):
        raise PolicyError(f"{where}.env: must be a table of strings")
    env = {str(k): expand(v) for k, v in env_raw.items()}
    cwd = raw.get("cwd")
    if cwd is not None:
        cwd = expand(_typed(f"{where}.cwd", cwd, str))
    dc = raw.get("default_channel")
    if dc is not None and dc not in CHANNELS:
        raise PolicyError(f"{where}.default_channel: must be one of {CHANNELS}")
    timeout = raw.get("timeout", 120)
    _typed(f"{where}.timeout", timeout, (int, float), positive=True)
    tools: dict[str, ToolRule] = {}
    traw = raw.get("tools", {})
    if not isinstance(traw, dict):
        raise PolicyError(f"{where}.tools: must be a table")
    for tname, rule in traw.items():
        tw = f"{where}.tools.{tname}"
        if not isinstance(rule, dict):
            raise PolicyError(f"{tw}: must be a table")
        _check_keys(tw, rule, {"channel", "consequential"})
        ch = rule.get("channel")
        if ch is not None and ch not in CHANNELS:
            raise PolicyError(f"{tw}.channel: must be one of {CHANNELS}")
        cq = rule.get("consequential")
        if cq is not None:
            _typed(f"{tw}.consequential", cq, bool)
        tools[tname] = ToolRule(channel=ch, consequential=cq)
    return Upstream(name=name, command=command, args=tuple(expand(a) if a.startswith("~") else a for a in args),
                    env=env, cwd=cwd, default_channel=dc, timeout=float(timeout), tools=tools)


def parse_policy(data: dict[str, Any], source: str = "") -> Policy:
    _check_keys("policy", data, {"mode", "prefix", "untrusted_images", "keep_structured", "audit_content",
                                 "budgets", "quarantine", "indicators", "audit", "gate", "upstreams"})
    mode = data.get("mode", "envelope")
    if mode not in MODES:
        raise PolicyError(f"mode: must be one of {MODES}")
    prefix = data.get("prefix")
    if prefix is not None and not isinstance(prefix, bool):
        raise PolicyError("prefix: must be true or false (omit for auto)")
    images = data.get("untrusted_images", "pass")
    if images not in ("pass", "drop"):
        raise PolicyError("untrusted_images: must be 'pass' or 'drop'")
    keep = _typed("keep_structured", data.get("keep_structured", False), bool)
    audit_content = _typed("audit_content", data.get("audit_content", False), bool)
    ups_raw = data.get("upstreams")
    if not isinstance(ups_raw, dict) or not ups_raw:
        raise PolicyError("upstreams: at least one [upstreams.<name>] table is required")
    ups = {n: _upstream(n, r) for n, r in ups_raw.items()}
    gate_raw = data.get("gate") or {}
    if not isinstance(gate_raw, dict):
        raise PolicyError("gate: must be a table")
    plugin = gate_raw.get("plugin", "")
    _typed("gate.plugin", plugin, str)
    if plugin and not re.fullmatch(r"[A-Za-z_][\w.]*:[A-Za-z_]\w*", plugin):
        raise PolicyError("gate.plugin: must look like 'package.module:ClassName'")
    gate = Gate(plugin=plugin, options={k: v for k, v in gate_raw.items() if k != "plugin"})
    audit_raw = data.get("audit")
    audit = _section("audit", audit_raw, Audit, bools=("enabled",), strs=("path",))
    return Policy(
        upstreams=ups, mode=mode, prefix=prefix, untrusted_images=images, keep_structured=keep,
        audit_content=audit_content,
        budgets=_section("budgets", data.get("budgets"), Budgets,
                         ints=("session_chars", "result_chars", "expansions", "result_media",
                               "session_media", "result_media_chars", "session_media_chars")),
        quarantine=_section("quarantine", data.get("quarantine"), Quarantine,
                            ints=("max_inline_chars", "max_handles", "store_chars")),
        indicators=_section("indicators", data.get("indicators"), Indicators,
                            ints=("max_findings", "max_scan_chars", "scan_timeout_ms"), strs=("module",)),
        audit=audit, gate=gate, source=source)


def load_policy(path: str | os.PathLike[str]) -> Policy:
    p = Path(path).expanduser()
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise PolicyError(f"policy file not found: {p}") from None
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"{p}: invalid TOML: {e}") from None
    return parse_policy(data, source=str(p))


def resolve_channel(policy_rule: ToolRule | None, tool_meta: dict[str, Any] | None,
                    default_channel: str | None) -> tuple[str, str]:
    """Effective channel and where it came from: policy > _meta > upstream default > untrusted."""
    if policy_rule is not None and policy_rule.channel is not None:
        return policy_rule.channel, "policy"
    meta = tool_meta or {}
    if meta.get(META_CHANNEL) in CHANNELS:
        return meta[META_CHANNEL], "meta"
    if default_channel is not None:
        return default_channel, "upstream_default"
    return "untrusted", "secure_default"


def resolve_consequential(policy_rule: ToolRule | None, tool_meta: dict[str, Any] | None) -> tuple[bool, str]:
    if policy_rule is not None and policy_rule.consequential is not None:
        return policy_rule.consequential, "policy"
    meta = tool_meta or {}
    if isinstance(meta.get(META_CONSEQUENTIAL), bool):
        return meta[META_CONSEQUENTIAL], "meta"
    return False, "default"
