"""CLI: ``python -m mast.bench.carriers``.

  build-local --format macho --arch arm64 [--build-id ID]   compile here + manifest
  bundle --format elf --arch arm64 --out DIR [--build-id ID] write sources + build-<fmt>-<arch>.sh
  ingest --format elf --arch arm64 --dir DIR --build-id ID --toolchain STR --host HOST
                                                            hash + check + manifest for a built bundle
  (build-local / bundle / ingest take --channels core|extra|all; default core, and
   --lang c|rust; --lang rust builds gen.rust_matrix, add --obfuscated for the
   RustCloak ELF set gen.rust_obfuscated_matrix)
  The commands that rebuild the committed corpora (v1, x1, r1, o1) are listed in
  docs/CARRIERS.md, "Rebuilding the corpus".
  validate PATH/manifest.json                               schema + sha256 check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import generator as gen
from .manifest import load_manifest


def _plans(args) -> list[gen.BuildPlan]:
    if args.lang == "rust":
        if args.obfuscated:
            specs = [s for s in gen.rust_obfuscated_matrix(args.arch) if s.format == args.format]
        else:
            specs = gen.rust_matrix(args.format, args.arch)
        return [gen.plan(s, build_id=args.build_id) for s in specs]
    # The extra-channel build reuses the v1 clean/benign baselines.
    specs = gen.matrix(args.format, args.arch, channels=args.channels,
                       baselines=args.channels != "extra")
    return [gen.plan(s, build_id=args.build_id) for s in specs]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m mast.bench.carriers")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("build-local", "bundle", "ingest"):
        p = sub.add_parser(name)
        p.add_argument("--format", required=True, choices=["macho", "elf", "pe"])
        p.add_argument("--arch", required=True, choices=["arm64", "x86_64"])
        p.add_argument("--build-id", default="dev")
        p.add_argument("--channels", default="core", choices=["core", "extra", "all"],
                       help="core = v1 channel set, extra = run-time channels (stderr, "
                            "error_string, host_name, mutex_name, registry_key)")
        p.add_argument("--lang", default="c", choices=["c", "rust"])
        p.add_argument("--obfuscated", action="store_true",
                       help="rust only: the RustCloak-obfuscated ELF carriers")
        if name == "bundle":
            p.add_argument("--out", required=True)
        if name == "ingest":
            p.add_argument("--dir", required=True)
            p.add_argument("--toolchain", required=True)
            p.add_argument("--host", required=True)
    v = sub.add_parser("validate")
    v.add_argument("manifest")
    args = ap.parse_args(argv)

    if args.cmd == "validate":
        doc = load_manifest(args.manifest)
        print(f"ok: {len(doc['carriers'])} carriers")
        return 0
    plans = _plans(args)
    if args.cmd == "build-local":
        doc = gen.build_local(plans, args.build_id)
    elif args.cmd == "bundle":
        tag = f"{args.lang}-" if args.lang != "c" else ""
        tag += "obf-" if args.obfuscated else ""
        script = gen.write_bundle(plans, Path(args.out), f"build-{tag}{args.format}-{args.arch}.sh")
        print(f"bundle written: {script} ({len(plans)} carriers)")
        return 0
    else:
        key = (args.format, args.arch)
        doc = gen.ingest(Path(args.dir), args.build_id, plans, {key: args.toolchain},
                         host=args.host)
    for e in doc["carriers"]:
        c = e.get("check", {})
        print(f"{e['id']:55s} {e['sha256'][:12]} present={c.get('present')} "
              f"trunc2048={c.get('truncated_at_2048')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
