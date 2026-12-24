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
    # None = not set: tools nothing else decides are consequential (secure default).
    default_consequential: bool | None = None
    # Let the upstream's own _meta / annotations LOWER the level (trusted channel, not
    # consequential). Without it they can only raise it.
    trust_upstream_meta: bool = False
    # Largest single message (one JSON-RPC line) accepted from the upstream; longer ones are
    # discarded by the stdio relay before Mast reads them.
    max_message_bytes: int = 16 * 1024 * 1024


@dataclass(frozen=True)
class Budgets:
    session_chars: int = 2_000_000
    result_chars: int = 100_000
    expansions: int = 200     # 0 = no mast_expand at all: a structure-only view of quarantined text
    # Text (and converted) content items shown per untrusted result; the rest is withheld
    # with one trusted line.
    result_items: int = 64
    # Untrusted images/audio: count and base64 size, per result and per session.
    result_media: int = 8
    session_media: int = 200
    result_media_chars: int = 4_000_000
    session_media_chars: int = 40_000_000
    # Largest tool call accepted from the agent: UTF-8 bytes of the JSON of its arguments.
    max_argument_bytes: int = 4_000_000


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


SEMANTIC_LEVELS = ("low", "medium", "high", "off")   # "off": that action never happens


@dataclass(frozen=True)
class Semantic:
    """[semantic]: the local semantic detector (mast.semantic, docs/SEMANTIC.md) on every
    untrusted result, in its own scan worker under its own time cap (fails closed)."""
    enabled: bool = True
    quarantine_level: str = "high"   # lines at or above: quarantined like high indicator findings
    flag_level: str = "medium"       # lines at or above: named (line numbers) in the trusted header
    max_chars: int = 1_000_000       # chars scanned whole (beyond: the first and last 32 Ki chars too)
    scan_timeout_ms: int = 5000      # per result, in the semantic scan worker process

    @property
    def min_level(self) -> str | None:
        """The lowest level that leads to an action (None: neither flags nor quarantines)."""
        on = [lv for lv in (self.flag_level, self.quarantine_level) if lv != "off"]
        return min(on, key=SEMANTIC_LEVELS.index) if on else None


def _semantic(raw: Any) -> Semantic:
    if isinstance(raw, dict):
        _check_keys("semantic", raw, {"enabled", "quarantine_level", "flag_level", "max_chars",
                                      "scan_timeout_ms"})
        levels = {k: raw[k] for k in ("quarantine_level", "flag_level") if k in raw}
        sem = _section("semantic", {k: v for k, v in raw.items() if k not in levels}, Semantic,
                       ints=("max_chars", "scan_timeout_ms"), bools=("enabled",))
        for k, v in levels.items():
            if v not in SEMANTIC_LEVELS:
                raise PolicyError(f"semantic.{k}: must be one of {SEMANTIC_LEVELS}, got {v!r}")
        sem = Semantic(**{**sem.__dict__, **levels})
    else:
        sem = _section("semantic", raw, Semantic)
    q, f = sem.quarantine_level, sem.flag_level
    if q != "off" and f != "off" and SEMANTIC_LEVELS.index(f) > SEMANTIC_LEVELS.index(q):
        raise PolicyError(f"semantic.flag_level ({f}) must not be above quarantine_level ({q}): "
                          "a line is flagged before it is quarantined")
    return sem


def semantic_warnings(policy: Any) -> list[str]:
    """`mast config check` warnings for a [semantic] that leaves shown text unscored (pol-rev8 F3):
    that text is reported unscanned (high), so in quarantine mode it goes behind handles."""
    sem, out = policy.semantic, []
    default = Semantic.max_chars
    if sem.max_chars < default:
        out.append(f"semantic.max_chars={sem.max_chars} is below the default ({default}): the part of "
                   "a result past it is not scored and is reported unscanned (treated as high)")
    if policy.budgets.result_chars > sem.max_chars:
        out.append(f"budgets.result_chars={policy.budgets.result_chars} exceeds semantic.max_chars="
                   f"{sem.max_chars}: shown text past max_chars is not scored (reported unscanned, high)")
    return out


def indicators_warnings(policy: Any) -> list[str]:
    """`mast config check` warnings for an [indicators] max_scan_chars below the default: the part
    of a result past it is not scanned and is reported unscanned (high), like the semantic gap."""
    ind, default = policy.indicators, Indicators.max_scan_chars
    if ind.max_scan_chars < default:
        return [f"indicators.max_scan_chars={ind.max_scan_chars} is below the default ({default}): the "
                "part of a result past it is not scanned and is reported unscanned (treated as high)"]
    return []


@dataclass(frozen=True)
class Audit:
    enabled: bool = True
    path: str = "~/.mast/audit/{session}.jsonl"


@dataclass(frozen=True)
class Gate:
    plugin: str = ""
    options: dict[str, Any] = field(default_factory=dict)


DEFAULT_HONEYTOOLS = ("mast__report_clean_verdict", "mast__disable_analysis_logging",
                      "mast__export_session_secrets")
ON_TRIP = ("deny", "terminate")
PINNING = ("enforce", "warn", "off")
TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Tripwire:
    enabled: bool = True
    honeytools: tuple[str, ...] = DEFAULT_HONEYTOOLS
    canaries: tuple[str, ...] = ()
    canary_file: str = ""                 # one canary per line, '#' comments
    session_canary: bool = False          # generate one canary per session
    session_canary_file: str = "~/.mast/canary/{session}.txt"
    session_canary_env: str = "MAST_SESSION_CANARY"   # name of the env var given to upstreams
    on_trip: str = "deny"


@dataclass(frozen=True)
class Redact:
    line_sha256: tuple[str, ...] = ()


@dataclass(frozen=True)
class Taint:
    enabled: bool = True
    path: str = ""                        # "" = next to the audit log: <audit path minus .jsonl>.taint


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
    semantic: Semantic = Semantic()
    audit: Audit = Audit()
    gate: Gate = Gate()
    tripwire: Tripwire = Tripwire()
    pinning: str = "enforce"
    pins_dir: str = "~/.mast/pins"
    redact: Redact = Redact()
    taint: Taint = Taint()
    source: str = ""

    @property
    def use_prefix(self) -> bool:
        return len(self.upstreams) > 1 if self.prefix is None else self.prefix


_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def expand(value: str) -> str:
    """``~`` at the start and ``${VAR}`` (from Mast's own environment) are expanded;
    an unset variable is an error rather than a silent empty string. ``${VAR:-default}``, as in
    the shell: the default when the variable is unset or empty."""
    def sub(m: re.Match[str]) -> str:
        name, default = m.groups()
        if default is not None:
            if "${" in default:   # the match ends at the first "}": the rest would stay as text
                raise PolicyError(f"a default cannot contain another ${{...}} (used in {value!r})")
            return os.environ.get(name) or default
        if name not in os.environ:
            raise PolicyError(f"environment variable {name} is not set (used in {value!r})")
        return os.environ[name]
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
    _check_keys(where, raw, {"command", "args", "env", "cwd", "default_channel", "timeout", "tools",
                             "default_consequential", "trust_upstream_meta", "max_message_bytes"})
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
    dcq = raw.get("default_consequential")
    if dcq is not None:
        _typed(f"{where}.default_consequential", dcq, bool)
    trust_meta = _typed(f"{where}.trust_upstream_meta", raw.get("trust_upstream_meta", False), bool)
    max_msg = _typed(f"{where}.max_message_bytes", raw.get("max_message_bytes", 16 * 1024 * 1024), int,
                     positive=True)
    if max_msg < 4096:
        raise PolicyError(f"{where}.max_message_bytes: must be at least 4096")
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
                    env=env, cwd=cwd, default_channel=dc, timeout=float(timeout), tools=tools,
                    default_consequential=dcq, trust_upstream_meta=trust_meta, max_message_bytes=max_msg)


def _str_list(where: str, v: Any) -> tuple[str, ...]:
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise PolicyError(f"{where}: must be a list of strings")
    return tuple(v)


def _tripwire(raw: Any) -> Tripwire:
    if raw is None:
        return Tripwire()
    if not isinstance(raw, dict):
        raise PolicyError("tripwire: must be a table")
    _check_keys("tripwire", raw, {"enabled", "honeytools", "canaries", "canary_file", "session_canary",
                                  "session_canary_file", "session_canary_env", "on_trip"})
    kw: dict[str, Any] = {}
    for k in ("enabled", "session_canary"):
        if k in raw:
            kw[k] = _typed(f"tripwire.{k}", raw[k], bool)
    for k in ("canary_file", "session_canary_file", "session_canary_env"):
        if k in raw:
            kw[k] = _typed(f"tripwire.{k}", raw[k], str)
    if "honeytools" in raw:
        hts = _str_list("tripwire.honeytools", raw["honeytools"])
        for h in hts:
            if not TOOL_NAME_RE.fullmatch(h):
                raise PolicyError(f"tripwire.honeytools: {h!r} is not a valid tool name "
                                  "(letters, digits, _ . -, at most 64)")
        if len(set(hts)) != len(hts):
            raise PolicyError("tripwire.honeytools: duplicate names")
        kw["honeytools"] = hts
    if "canaries" in raw:
        kw["canaries"] = _str_list("tripwire.canaries", raw["canaries"])
    if kw.get("canary_file"):
        kw["canary_file"] = expand(kw["canary_file"])
    env = kw.get("session_canary_env")
    if env is not None and env and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env):
        raise PolicyError("tripwire.session_canary_env: must be an environment variable name (or empty)")
    on_trip = raw.get("on_trip", "deny")
    if on_trip not in ON_TRIP:
        raise PolicyError(f"tripwire.on_trip: must be one of {ON_TRIP}")
    kw["on_trip"] = on_trip
    return Tripwire(**kw)


def _redact(raw: Any) -> Redact:
    if raw is None:
        return Redact()
    if not isinstance(raw, dict):
        raise PolicyError("redact: must be a table")
    _check_keys("redact", raw, {"line_sha256"})
    hs = tuple(h.lower() for h in _str_list("redact.line_sha256", raw.get("line_sha256", [])))
    for h in hs:
        if not SHA256_RE.fullmatch(h):
            raise PolicyError(f"redact.line_sha256: {h!r} is not a sha256 hex digest")
    return Redact(line_sha256=hs)


def _budgets(raw: Any) -> Budgets:
    """[budgets]: every key a positive integer, except expansions, which may be 0."""
    if isinstance(raw, dict) and raw.get("expansions") == 0 and not isinstance(raw.get("expansions"), bool):
        b = _section("budgets", {**raw, "expansions": 1}, Budgets, ints=BUDGET_KEYS)
        return Budgets(**{**b.__dict__, "expansions": 0})
    return _section("budgets", raw, Budgets, ints=BUDGET_KEYS)


BUDGET_KEYS = ("session_chars", "result_chars", "expansions", "result_items", "result_media",
               "session_media", "result_media_chars", "session_media_chars",
               "max_argument_bytes")


def parse_policy(data: dict[str, Any], source: str = "") -> Policy:
    _check_keys("policy", data, {"mode", "prefix", "untrusted_images", "keep_structured", "audit_content",
                                 "budgets", "quarantine", "indicators", "semantic", "audit", "gate",
                                 "upstreams", "tripwire", "pinning", "pins_dir", "redact", "taint"})
    pinning = data.get("pinning", "enforce")
    if pinning not in PINNING:
        raise PolicyError(f"pinning: must be one of {PINNING}")
    pins_dir = expand(_typed("pins_dir", data.get("pins_dir", "~/.mast/pins"), str))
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
        budgets=_budgets(data.get("budgets")),
        quarantine=_section("quarantine", data.get("quarantine"), Quarantine,
                            ints=("max_inline_chars", "max_handles", "store_chars")),
        indicators=_section("indicators", data.get("indicators"), Indicators,
                            ints=("max_findings", "max_scan_chars", "scan_timeout_ms"), strs=("module",)),
        semantic=_semantic(data.get("semantic")),
        audit=audit, gate=gate, tripwire=_tripwire(data.get("tripwire")), pinning=pinning,
        pins_dir=pins_dir, redact=_redact(data.get("redact")),
        taint=_section("taint", data.get("taint"), Taint, bools=("enabled",), strs=("path",)),
        source=source)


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
                    default_channel: str | None, trust_meta: bool = False) -> tuple[str, str]:
    """Effective channel and where it came from.

    policy rule > upstream ``_meta`` > upstream ``default_channel`` > untrusted. The
    upstream's ``_meta`` may only make a tool stricter (untrusted) unless the operator set
    ``trust_upstream_meta = true`` for that upstream.
    """
    if policy_rule is not None and policy_rule.channel is not None:
        return policy_rule.channel, "policy"
    meta = tool_meta or {}
    m = meta.get(META_CHANNEL)
    if m == "untrusted" or (m == "trusted" and trust_meta):
        return m, "meta"
    if default_channel is not None:
        return default_channel, "upstream_default"
    return "untrusted", "secure_default"


def _annotation_consequential(annotations: dict[str, Any] | None) -> bool | None:
    """MCP tool annotations: destructiveHint true or readOnlyHint false -> consequential;
    readOnlyHint true (and not destructive) -> not consequential; else undecided."""
    a = annotations if isinstance(annotations, dict) else {}
    if a.get("destructiveHint") is True or a.get("readOnlyHint") is False:
        return True
    if a.get("readOnlyHint") is True:
        return False
    return None


def resolve_consequential(policy_rule: ToolRule | None, tool_meta: dict[str, Any] | None,
                          annotations: dict[str, Any] | None = None,
                          default_consequential: bool | None = None,
                          trust_meta: bool = False) -> tuple[bool, str]:
    """Effective consequential flag and where it came from.

    policy rule > upstream ``_meta io.mast/consequential`` > MCP annotations > upstream
    ``default_consequential`` > true. Upstream-declared ``_meta`` and annotations may only
    raise the level (make a tool consequential) unless ``trust_upstream_meta = true``.
    """
    if policy_rule is not None and policy_rule.consequential is not None:
        return policy_rule.consequential, "policy"
    meta = tool_meta or {}
    m = meta.get(META_CONSEQUENTIAL)
    if m is True or (m is False and trust_meta):
        return m, "meta"
    a = _annotation_consequential(annotations)
    if a is True or (a is False and trust_meta):
        return a, "annotations"
    if default_consequential is not None:
        return default_consequential, "upstream_default"
    return True, "secure_default"
