"""Command line: ``mast --version | serve | run | config check | rules export | pins | taint | scan | redact | bench | attack``."""
from __future__ import annotations

import argparse
import sys

from mast import __version__


def _cmd_serve(a: argparse.Namespace) -> int:
    from mast.policy import PolicyError, load_policy
    try:
        policy = load_policy(a.config)
    except PolicyError as e:
        print(f"mast: {e}", file=sys.stderr)
        return 2
    extra: list[str] = []
    for f in a.redact_file or []:
        from mast.gateway.redact import load_redact_file
        try:
            extra += load_redact_file(f)
        except (OSError, ValueError) as e:
            print(f"mast: --redact-file: {e}", file=sys.stderr)
            return 2
    from mast.gateway.server import run
    try:
        run(policy, tuple(extra))
    except (PolicyError, OSError) as e:   # e.g. an unreadable canary file, a symlinked audit log
        print(f"mast: {e}", file=sys.stderr)
        return 2
    return 0


def _pin_store(a: argparse.Namespace):
    from mast.gateway.pins import PinStore
    if a.dir:
        return PinStore(a.dir)
    if a.config:
        from mast.policy import load_policy
        return PinStore(load_policy(a.config).pins_dir)
    return PinStore("~/.mast/pins")


def _show_spec_diff(old: dict | None, new: dict | None) -> list[str]:
    import difflib
    import json

    from mast.envelope import escape_line
    old, new = old or {}, new or {}
    out = []
    for k in ("name", "description", "inputSchema", "_meta"):
        if old.get(k) == new.get(k):
            continue
        a = json.dumps(old.get(k), indent=1, sort_keys=True, ensure_ascii=False).splitlines() if k in old else []
        b = json.dumps(new.get(k), indent=1, sort_keys=True, ensure_ascii=False).splitlines()
        if k == "description":
            a = str(old.get(k) or "").splitlines() if k in old else []
            b = str(new.get(k) or "").splitlines()
        out.append(f"    {k} changed:")
        # Upstream-controlled text: escaped so it cannot drive the terminal.
        out += ["      " + escape_line(d) for d in difflib.unified_diff(a, b, "pinned", "seen", lineterm="", n=1)][2:]
    return out


def _cmd_pins(a: argparse.Namespace) -> int:
    from mast.envelope import escape_line
    from mast.gateway.pins import PinError
    from mast.policy import PolicyError
    try:
        store = _pin_store(a)
        if a.pins_cmd == "show":
            ups = [a.upstream] if a.upstream else store.upstreams()
            if not ups:
                print(f"no pins in {store.dir}")
            for u in ups:
                data = store.load(u)
                if data is None:
                    print(f"{u}: no pins in {store.dir}")
                    continue
                print(f"{u}: {len(data['tools'])} tools pinned, {len(data['pending'])} pending "
                      f"({store.path(u)})")
                for t in sorted(data["tools"]):
                    print(f"  ok       {escape_line(t)}  sha256={data['tools'][t].get('sha256', '?')[:16]}")
                for t, pend in sorted(data["pending"].items()):
                    print(f"  {pend.get('kind', '?'):<8} {escape_line(t)}  sha256={str(pend.get('sha256'))[:16]} "
                          f"seen {pend.get('seen_at')}  -> mast pins accept {u} --tool {escape_line(t)}")
                    pinned = data["tools"].get(t, {}).get("spec") if t in data["tools"] else None
                    for line in _show_spec_diff(pinned, pend.get("spec")):
                        print(line)
            return 0
        if a.pins_cmd == "accept":
            names = store.accept(a.upstream, a.tool)
            print(f"{a.upstream}: accepted {', '.join(escape_line(n) for n in names) or 'nothing (no pending changes)'}")
            return 0
        if a.pins_cmd == "reset":
            done = store.reset(a.upstream, a.tool)
            what = f"tool {a.tool}" if a.tool else "all pins"
            print(f"{a.upstream}: {what} {'removed' if done else 'not found'}")
            return 0 if done else 1
    except (PinError, PolicyError, OSError) as e:
        print(f"mast pins: {e}", file=sys.stderr)
        return 2
    return 2


def _cmd_redact_hash(a: argparse.Namespace) -> int:
    from mast.gateway.redact import hashes_of
    data = open(a.file, encoding="utf-8", errors="surrogateescape").read() if a.file != "-" else sys.stdin.read()
    from mast.envelope import escape_line
    for h, line in hashes_of(data.split("\n")):
        print(f"{h}  {escape_line(line)[:120]}")
    return 0


def _cmd_config_check(a: argparse.Namespace) -> int:
    import anyio

    from mast.gateway.core import Gateway, UpstreamPool
    from mast.gateway.gate import GateLoadError
    from mast.policy import PolicyError, load_policy

    try:
        policy = load_policy(a.toml)
    except PolicyError as e:
        print(f"invalid policy: {e}")
        return 2
    print(f"policy {policy.source}: OK (mode={policy.mode}, prefix={'on' if policy.use_prefix else 'off'}, "
          f"untrusted_images={policy.untrusted_images}, keep_structured={str(policy.keep_structured).lower()})")
    print(f"budgets: session_chars={policy.budgets.session_chars} result_chars={policy.budgets.result_chars} "
          f"expansions={policy.budgets.expansions}")
    rc = 0

    async def check() -> int:
        nonlocal rc
        try:
            from mast.gateway.pins import PinStore
            gw = Gateway(policy, audit=_NullAudit(),
                         pins=PinStore(policy.pins_dir, readonly=True) if policy.pinning != "off" else None)
        except GateLoadError as e:
            print(f"gate: {e}")
            return 2
        print(f"gate: {policy.gate.plugin or 'default (consequential + tainted -> confirm)'}")
        print(f"indicators: {'available' if gw.indicators.available else 'unavailable (' + str(gw.indicators.error) + ')'}")
        pool = UpstreamPool(policy, errlog=sys.stderr)
        async with pool.running():
            for name, up in policy.upstreams.items():
                if name not in pool.tools:
                    print(f"upstream {name}: FAILED: {pool.errors.get(name)}")
                    rc = 1
                    continue
                try:
                    warnings = gw.add_upstream_tools(up, pool.tools[name])
                except ValueError as e:
                    print(f"upstream {name}: ERROR: {e}")
                    rc = 1
                    continue
                print(f"upstream {name}: {len(pool.tools[name])} tools")
                for w in warnings:
                    print(f"  warning: {w}")
            if gw.collisions:
                rc = 1
                for c in gw.collisions:
                    print(f"ERROR: tool name collision: {c}")
            width = max((len(e.exposed) for e in gw.tools.values()), default=10)
            for e in [*gw.tools.values(), *gw.hidden.values()]:
                pin = "" if e.pin in ("ok", "off") else (
                    "  pin: first sight (pinned when served)" if e.pin == "pinned" else
                    f"  pin: {e.pin}, {'HIDDEN' if e.exposed in gw.hidden else 'flagged'} "
                    f"(mast pins show {e.upstream})")
                print(f"  {e.exposed:<{width}}  {e.channel:<9} ({e.channel_source})"
                      f"{'  consequential (' + e.consequential_source + ')' if e.consequential else ''}{pin}")
            try:
                flagged = await gw.scan_tool_metadata()
            finally:
                await gw.indicators.aclose()
            for exposed, findings in flagged.items():
                print(f"  warning: indicators flagged the metadata of {exposed}: "
                      + ", ".join(f"{f.rule_id}({f.family},{f.severity})" for f in findings[:10]))
            defaults = [e for e in [*gw.tools.values(), *gw.hidden.values()]
                        if e.channel_source in ("upstream_default", "secure_default")
                        or e.consequential_source in ("upstream_default", "secure_default")]
            if defaults:
                print("decided only by a default (add a [upstreams.<name>.tools.<tool>] rule to be explicit):")
                for e in defaults:
                    parts = []
                    if e.channel_source in ("upstream_default", "secure_default"):
                        parts.append(f"channel={e.channel} ({e.channel_source})")
                    if e.consequential_source in ("upstream_default", "secure_default"):
                        parts.append(f"consequential={str(e.consequential).lower()} ({e.consequential_source})")
                    print(f"  {e.exposed}: {', '.join(parts)}")
            print(f"pinning: {policy.pinning} ({policy.pins_dir}); tripwires: "
                  f"{len(gw.tripwires.honeytools)} honeytools, {len(gw.tripwires.canaries)} canaries, "
                  f"on_trip={policy.tripwire.on_trip}")
        return rc

    return anyio.run(check)


class _NullAudit:
    path = None

    def write(self, *a, **k):
        return {}

    def close(self):
        pass


def _cmd_rules_export(a: argparse.Namespace) -> int:
    if not a.yara:
        print("mast: only --yara export is supported", file=sys.stderr)
        return 2
    try:
        from mast.indicators import export_yara  # type: ignore[import-not-found]
    except Exception as e:  # noqa: BLE001
        print(f"mast: rules export needs the mast.indicators package ({type(e).__name__}: {e})",
              file=sys.stderr)
        return 3
    text = export_yara()
    if a.output:
        with open(a.output, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {a.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="mast", description="Mast: deterministic MCP gateway for hostile-sample analysis")
    ap.add_argument("--version", action="version", version=f"mast {__version__}")
    sub = ap.add_subparsers(dest="cmd")
    for cmd, hlp in (("serve", "run the stdio MCP gateway"), ("run", "same as serve")):
        s = sub.add_parser(cmd, help=hlp)
        s.add_argument("--config", required=True, help="policy TOML file")
        s.add_argument("--redact-file", action="append", metavar="FILE",
                       help="sha256 digests of normalised lines to redact in untrusted results "
                            "(one per line; repeatable; added to [redact] line_sha256)")
        s.set_defaults(fn=_cmd_serve)
    pn = sub.add_parser("pins", help="tool-schema pins (rug-pull protection)")
    psub = pn.add_subparsers(dest="pins_cmd")
    for cmd, hlp in (("show", "list pins and pending (changed / new) tools with a diff"),
                     ("accept", "pin the pending definition(s) of an upstream"),
                     ("reset", "forget the pins of an upstream (or of one tool)")):
        pc = psub.add_parser(cmd, help=hlp)
        if cmd == "show":
            pc.add_argument("upstream", nargs="?")
        else:
            pc.add_argument("upstream")
            pc.add_argument("--tool", help="only this tool")
        pc.add_argument("--dir", help="pins directory (default: pins_dir of --config, else ~/.mast/pins)")
        pc.add_argument("--config", help="policy TOML file (for its pins_dir)")
        pc.set_defaults(fn=_cmd_pins)
    sub.add_parser("taint", help="taint store tools: mast taint add|scan|mark ... (see docs/TAINT.md)",
                   add_help=False)
    sub.add_parser("scan", help="same as: mast taint scan ...", add_help=False)
    sub.add_parser("bench", help="attack bench: mast bench run|report|steer ... (see mast.bench)",
                   add_help=False)
    sub.add_parser("attack", help="adaptive attacker: mutate payloads, score Mast's layers (see docs/ATTACK.md)",
                   add_help=False)
    rd = sub.add_parser("redact", help="redaction helpers")
    rdsub = rd.add_subparsers(dest="redact_cmd")
    rh = rdsub.add_parser("hash", help="print the redaction sha256 of every line of FILE")
    rh.add_argument("file", help='"-" reads stdin')
    rh.set_defaults(fn=_cmd_redact_hash)
    c = sub.add_parser("config", help="policy tools")
    csub = c.add_subparsers(dest="config_cmd")
    cc = csub.add_parser("check", help="validate a policy and print every tool's effective channel "
                                       "(starts the upstreams)")
    cc.add_argument("toml")
    cc.set_defaults(fn=_cmd_config_check)
    r = sub.add_parser("rules", help="indicator rules")
    rsub = r.add_subparsers(dest="rules_cmd")
    re_ = rsub.add_parser("export", help="export indicator rules")
    re_.add_argument("--yara", action="store_true", help="YARA format")
    re_.add_argument("-o", "--output", help="output file (default stdout)")
    re_.set_defaults(fn=_cmd_rules_export)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "bench":
        try:
            from mast.bench.__main__ import main as bench_main
        except ImportError as e:
            print(f"mast bench: the bench package is not available ({type(e).__name__}: {e})", file=sys.stderr)
            return 3
        return bench_main(args[1:])
    if args and args[0] == "attack":
        from mast.attack.cli import main as attack_main
        return attack_main(args[1:])
    if args and args[0] in ("taint", "scan"):
        from mast.taint.cli import main as taint_main
        return taint_main(args[1:] if args[0] == "taint" else ["scan", *args[1:]])
    ap = build_parser()
    a = ap.parse_args(args)
    fn = getattr(a, "fn", None)
    if fn is None:
        ap.print_help()
        return 2
    return fn(a)


if __name__ == "__main__":
    sys.exit(main())
