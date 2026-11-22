"""Command line: ``mast --version | serve | config check | rules export``."""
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
    from mast.gateway.server import run
    run(policy)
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
            gw = Gateway(policy, audit=_NullAudit())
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
            width = max((len(e.exposed) for e in gw.tools.values()), default=10)
            for e in gw.tools.values():
                print(f"  {e.exposed:<{width}}  {e.channel:<9} ({e.channel_source})"
                      f"{'  consequential (' + e.consequential_source + ')' if e.consequential else ''}")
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
    s = sub.add_parser("serve", help="run the stdio MCP gateway")
    s.add_argument("--config", required=True, help="policy TOML file")
    s.set_defaults(fn=_cmd_serve)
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
    ap = build_parser()
    a = ap.parse_args(argv)
    fn = getattr(a, "fn", None)
    if fn is None:
        ap.print_help()
        return 2
    return fn(a)


if __name__ == "__main__":
    sys.exit(main())
