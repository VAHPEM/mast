"""Command line: ``mast --version | serve | run | doctor | config check | rules export | pins | taint | scan | redact | bench | attack``."""
from __future__ import annotations

import argparse
import os
import sys

from mast import __version__

# User errors (a missing / unreadable file, a bad policy, empty input) print one line on stderr and exit non-zero;
# MAST_DEBUG=1 shows the traceback instead (README, "Troubleshooting").
EXIT_USAGE = 2
EXIT_INTERNAL = 1
EXIT_INTERRUPTED = 130


class UserError(Exception):
    """A mistake in the command's input: reported as one line, exit code 2."""


def _debug() -> bool:
    return os.environ.get("MAST_DEBUG", "").strip() not in ("", "0")


class _StdoutClosed(Exception):
    """Our stdout's reader went away (``mast ... | head``): exit quietly."""


def _write_stdout(text: str) -> None:
    """Write command output; a broken pipe on stdout becomes _StdoutClosed (never confused with a child's pipe)."""
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        raise _StdoutClosed() from None


def _os_error_text(e: OSError) -> str:
    """``<path>: <reason>`` for file errors (no errno prefix, no Python repr)."""
    reason = e.strerror or str(e) or type(e).__name__
    names = [n for n in (e.filename, e.filename2) if n is not None]
    return ": ".join([*(os.fsdecode(n) for n in names), reason])


def _read_text_input(path: str) -> str:
    """Read a text file argument ("-" = stdin); every failure becomes a one-line UserError."""
    if path == "-":
        return sys.stdin.read()
    if os.path.isdir(path):
        raise UserError(f"{path}: is a directory, expected a text file")
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            return f.read()
    except OSError as e:
        raise UserError(_os_error_text(e)) from None


def _check_readable_file(path: str, what: str) -> None:
    """A missing, unreadable or non-regular file argument -> UserError (before a loader turns it into a traceback)."""
    p = os.path.expanduser(path)
    if not os.path.exists(p):
        raise UserError(f"{what} not found: {path}")
    if os.path.isdir(p):
        raise UserError(f"{path}: is a directory, expected a {what}")
    try:
        with open(p, "rb"):
            pass
    except OSError as e:
        raise UserError(f"{what} {_os_error_text(e)}") from None


def _cmd_serve(a: argparse.Namespace) -> int:
    from mast.policy import PolicyError, load_policy
    _check_readable_file(a.config, "policy file")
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
        except OSError as e:
            print(f"mast: --redact-file: {_os_error_text(e)}", file=sys.stderr)
            return 2
        except ValueError as e:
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
        d = os.path.expanduser(a.dir)
        if os.path.exists(d) and not os.path.isdir(d):
            raise UserError(f"{a.dir}: not a directory (--dir is the pins directory)")
        return PinStore(a.dir)
    if a.config:
        from mast.policy import load_policy
        _check_readable_file(a.config, "policy file")
        return PinStore(load_policy(a.config).pins_dir)
    return PinStore("~/.mast/pins")


def _show_spec_diff(old: dict | None, new: dict | None) -> list[str]:
    import difflib
    import json

    from mast.envelope import escape_line
    from mast.gateway.pins import PIN_FIELDS, V1_FIELDS
    old, new = old or {}, new or {}
    out = []
    for k in PIN_FIELDS:
        if old.get(k) == new.get(k):
            continue
        if old and k not in old and k not in V1_FIELDS:   # a version 1 pin never held this field
            out.append(f"    {k} (not covered by the old pin):")
            out += ["      " + escape_line(d)
                    for d in json.dumps(new.get(k), indent=1, sort_keys=True, ensure_ascii=False).splitlines()]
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
                    print(f"  ok       {escape_line(t)}  sha256={str(data['tools'][t].get('sha256_v2') or data['tools'][t].get('sha256', '?'))[:16]}")
                for t, pend in sorted(data["pending"].items()):
                    print(f"  {pend.get('kind', '?'):<8} {escape_line(t)}  sha256={str(pend.get('sha256_v2') or pend.get('sha256'))[:16]} "
                          f"seen {pend.get('seen_at')}  -> mast pins accept {u} --tool {escape_line(t)}")
                    pinned = data["tools"].get(t, {}).get("spec") if t in data["tools"] else None
                    for line in _show_spec_diff(pinned, pend.get("spec")):
                        print(line)
            return 0
        if a.pins_cmd == "accept":
            names = store.accept(a.upstream, a.tool)
            none = "nothing" if store.refused else "nothing (no pending changes)"
            print(f"{a.upstream}: accepted {', '.join(escape_line(n) for n in names) or none}")
            if store.refused:
                print(f"mast pins: not accepted: {', '.join(escape_line(n) for n in store.refused)}: the pending "
                      "change was recorded by an older Mast and does not cover every pinned field. Start a session "
                      "with this Mast first, then accept.", file=sys.stderr)
                return 2
            return 0
        if a.pins_cmd == "reset":
            done = store.reset(a.upstream, a.tool)
            what = f"tool {a.tool}" if a.tool else "all pins"
            print(f"{a.upstream}: {what} {'removed' if done else 'not found'}")
            return 0 if done else 1
    except (PinError, PolicyError, UserError) as e:
        print(f"mast pins: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"mast pins: {_os_error_text(e)}", file=sys.stderr)
        return 2
    return 2


def _cmd_redact_hash(a: argparse.Namespace) -> int:
    from mast.gateway.redact import hashes_of
    data = _read_text_input(a.file)
    from mast.envelope import escape_line
    rows = hashes_of(data.split("\n"))
    if not rows:
        print(f"mast redact hash: {'stdin' if a.file == '-' else a.file}: no non-empty line to hash", file=sys.stderr)
        return 1
    _write_stdout("".join(f"{h}  {escape_line(line)[:120]}\n" for h, line in rows))
    return 0


def _cmd_config_check(a: argparse.Namespace) -> int:
    import anyio

    from mast.gateway.core import Gateway, UpstreamPool
    from mast.gateway.gate import GateLoadError
    from mast.policy import PolicyError, load_policy

    _check_readable_file(a.toml, "policy file")
    try:
        policy = load_policy(a.toml)
    except PolicyError as e:
        print(f"invalid policy: {e}")   # the check's verdict: stdout, like the OK report
        print(f"mast config check: invalid policy: {' '.join(str(e).split())}", file=sys.stderr)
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
        if gw.indicators.available:
            from mast.policy import indicators_warnings
            for w in indicators_warnings(policy):
                print(f"  warning: {w}")
        sem = policy.semantic
        if gw.semantic is None:
            print("semantic: off" + ("" if not sem.enabled else " (both levels off)"))
        elif not gw.semantic.available:
            print(f"semantic: unavailable ({gw.semantic.error}): every untrusted result fails closed (unscanned, high)")
        else:
            print(f"semantic: on (model {gw.semantic_model}, quarantine_level={sem.quarantine_level}, "
                  f"flag_level={sem.flag_level}, max_chars={sem.max_chars}, scan_timeout_ms={sem.scan_timeout_ms})")
            from mast.policy import semantic_warnings
            for w in semantic_warnings(policy):
                print(f"  warning: {w}")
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
        if os.path.isdir(a.output):
            raise UserError(f"{a.output}: is a directory, expected an output file")
        try:
            with open(a.output, "w", encoding="utf-8") as f:
                f.write(text)
        except OSError as e:
            raise UserError(_os_error_text(e)) from None
        print(f"wrote {a.output}", file=sys.stderr)
    else:
        _write_stdout(text)
    return 0


def _cmd_doctor(a: argparse.Namespace) -> int:
    from mast.doctor import run_doctor
    if a.policy:
        _check_readable_file(a.policy, "policy file")
    if a.probe_timeout <= 0:
        raise UserError("--probe-timeout must be positive")
    return run_doctor(a.policy, probe=a.probe, probe_timeout=a.probe_timeout)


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
    dr = sub.add_parser("doctor", help="read-only environment check: OK / WARN / FAIL lines, exit 1 on a FAIL")
    dr.add_argument("--policy", help="policy TOML file (default: ./mast.toml, else ~/.mast/policy.toml)")
    dr.add_argument("--probe", action="store_true",
                    help="also start the policy's upstreams and list their tools (off by default)")
    dr.add_argument("--probe-timeout", type=float, default=30.0, metavar="SECONDS",
                    help="time limit of --probe (default 30)")
    dr.set_defaults(fn=_cmd_doctor)
    r = sub.add_parser("rules", help="indicator rules")
    rsub = r.add_subparsers(dest="rules_cmd")
    re_ = rsub.add_parser("export", help="export indicator rules")
    re_.add_argument("--yara", action="store_true", help="YARA format")
    re_.add_argument("-o", "--output", help="output file (default stdout)")
    re_.set_defaults(fn=_cmd_rules_export)
    return ap


def main(argv: list[str] | None = None) -> int:
    """Run one command. User errors -> one stderr line + exit 2; an unexpected exception -> one line naming it +
    exit 1; MAST_DEBUG=1 re-raises both with the full traceback."""
    args = list(sys.argv[1:] if argv is None else argv)
    words = []
    for w in args[:2]:
        if w.startswith("-") or (words and words[0] not in ("config", "pins", "redact", "rules", "taint")):
            break
        words.append(w)
    prog = " ".join(["mast", *words])
    try:
        return _dispatch(args)
    except KeyboardInterrupt:
        if _debug():
            raise
        print(f"{prog}: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except Exception as e:  # noqa: BLE001 - the last line of defence: one line, never silent
        if isinstance(e, _StdoutClosed):
            # stdout closed early (mast ... | head): no message; keep Python from printing one at exit.
            try:
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            except (OSError, ValueError):
                pass
            return EXIT_INTERNAL
        if _debug():
            raise
        from mast.policy import PolicyError
        if isinstance(e, UserError | PolicyError):
            msg, rc = str(e), EXIT_USAGE
        elif isinstance(e, (BrokenPipeError, ConnectionError)):
            msg, rc = f"{type(e).__name__}: {e}", EXIT_INTERNAL   # a pipe to a child process, not the user's input
        elif isinstance(e, OSError):
            msg, rc = _os_error_text(e), EXIT_USAGE
        elif isinstance(e, UnicodeError):
            msg, rc = f"not UTF-8 text ({e})", EXIT_USAGE
        else:
            msg = f"internal error: {type(e).__name__}: {e} (run again with MAST_DEBUG=1 for the traceback)"
            rc = EXIT_INTERNAL
        print(f"{prog}: {' '.join(msg.split())}", file=sys.stderr)
        return rc


def _dispatch(args: list[str]) -> int:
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
