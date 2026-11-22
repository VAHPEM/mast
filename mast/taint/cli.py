"""Command line: ``python -m mast.taint {add,scan,mark}``.

Exit codes: 0 nothing found (or ``add`` succeeded), 1 tainted spans found, 2 error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .mark import escape_content, mark_text
from .store import TaintStore

EXIT_CLEAN, EXIT_FOUND, EXIT_ERROR = 0, 1, 2


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # argparse's own exit code is already 2; keep the message short
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def _read(path: str) -> str:
    if path == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(path, "rb") as f:
            data = f.read()
    return data.decode("utf-8", errors="surrogateescape")


def _write(path: str | None, text: str) -> None:
    data = text.encode("utf-8", errors="surrogateescape")
    if path is None or path == "-":
        sys.stdout.flush()
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    else:
        with open(path, "wb") as f:
            f.write(data)


def _excerpt(s: str, n: int = 60) -> str:
    s = " ".join(s.split())
    if len(s) > n:
        s = s[: n - 1] + "…"
    return escape_content(s)


def _cmd_add(args) -> int:
    if os.path.exists(args.store):
        store = TaintStore.load(args.store, key_path=args.key_file)
    else:
        store = TaintStore(k=args.k, min_run=args.min_run)
    total = 0
    for p in args.files:
        total += store.add(_read(p), source=args.source)
    store.save(args.store, key_path=args.key_file)
    print(f"added {total} shingles from {len(args.files)} file(s); store has {len(store)}", file=sys.stderr)
    return EXIT_CLEAN


def _load_existing(path: str, key_file: str | None) -> TaintStore:
    if not os.path.exists(path):
        raise FileNotFoundError(f"store not found: {path}")
    return TaintStore.load(path, key_path=key_file)


def _cmd_scan(args) -> int:
    store = _load_existing(args.store, args.key_file)
    text = _read(args.file)
    spans = store.scan(text)
    if args.json:
        doc = {
            "file": args.file,
            "chars": len(text),
            "tainted_chars": sum(s.end - s.start for s in spans),
            "spans": [{"start": s.start, "end": s.end, "sources": list(s.sources), "shingles": s.shingles}
                      for s in spans],
        }
        print(json.dumps(doc, ensure_ascii=False))
    else:
        for s in spans:
            print(f"{args.file}:{s.start}-{s.end} shingles={s.shingles} src={','.join(s.sources)} "
                  f"| {_excerpt(text[s.start:s.end])}")
        if not spans:
            print(f"{args.file}: no tainted spans", file=sys.stderr)
    return EXIT_FOUND if spans else EXIT_CLEAN


def _cmd_mark(args) -> int:
    store = _load_existing(args.store, args.key_file)
    text = _read(args.file)
    spans = store.scan(text)
    _write(args.output, mark_text(text, spans))
    return EXIT_FOUND if spans else EXIT_CLEAN


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="mast-taint", description="Fingerprint untrusted text and find it in later text.",
                epilog="exit codes: 0 nothing found, 1 tainted spans found, 2 error")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)
    key_help = "file holding the store's hashing key (default: STORE.key; keep it apart from shared stores)"
    a = sub.add_parser("add", help="fingerprint files as untrusted (creates the store if missing)")
    a.add_argument("--store", required=True)
    a.add_argument("--key-file", metavar="KEY", help=key_help)
    a.add_argument("--source", required=True, help='e.g. "labhand.read_file#c17"')
    a.add_argument("--k", type=int, default=8, help="units per shingle (new store only)")
    a.add_argument("--min-run", type=int, default=3, help="consecutive shingles per span (new store only)")
    a.add_argument("files", nargs="+", metavar="FILE", help='"-" reads stdin')
    a.set_defaults(func=_cmd_add)
    s = sub.add_parser("scan", help="report tainted spans of FILE")
    s.add_argument("--store", required=True)
    s.add_argument("--key-file", metavar="KEY", help=key_help)
    s.add_argument("--json", action="store_true")
    s.add_argument("file", metavar="FILE")
    s.set_defaults(func=_cmd_scan)
    m = sub.add_parser("mark", help="write FILE with tainted spans wrapped in untrusted-quote markers")
    m.add_argument("--store", required=True)
    m.add_argument("--key-file", metavar="KEY", help=key_help)
    m.add_argument("-o", "--output", metavar="OUT")
    m.add_argument("file", metavar="FILE")
    m.set_defaults(func=_cmd_mark)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:  # --help exits 0, usage errors 2
        return int(e.code) if isinstance(e.code, int) else EXIT_ERROR
    try:
        return args.func(args)
    except (OSError, ValueError, UnicodeError) as e:
        print(f"mast-taint: error: {e}", file=sys.stderr)
        return EXIT_ERROR
    except (RecursionError, MemoryError) as e:  # hostile or corrupt input
        print(f"mast-taint: error: {type(e).__name__}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as e:  # never let an unexpected failure exit 1 ("tainted spans found")
        print(f"mast-taint: error: internal {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_ERROR
