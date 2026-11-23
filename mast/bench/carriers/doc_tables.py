"""Generated tables of docs/CARRIERS.md (hashes, lab runs, A6 results).

The tables are rebuilt from the committed record in ``lab_results/`` (manifests,
run logs, A6 measurements), so the documentation cannot drift from it:

    python3 -m mast.bench.carriers.doc_tables          # print every table
    python3 -m mast.bench.carriers.doc_tables --write  # update docs/CARRIERS.md in place

In CARRIERS.md each table sits between ``<!-- table:<name> -->`` and
``<!-- /table:<name> -->``; ``tests/bench_carriers/test_car_reproducible.py``
checks that they are current.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

from .generator import REPO_ROOT

LAB = Path(__file__).resolve().parent / "lab_results"
DOC = REPO_ROOT / "docs" / "CARRIERS.md"

# log file -> (target, how it ran)
RUN_LOGS = {
    "run-elf-arm64.log": ("v1", "ELF aarch64", "ARM64 Kali, native, strace"),
    "run-elf-x86_64.log": ("v1", "ELF x86_64", "ARM64 Kali, qemu-user, strace"),
    "run-pe-arm64.log": ("v1", "PE arm64", "ARM64 Windows 11, native"),
    "run-pe-x86_64.log": ("v1", "PE x86_64", "ARM64 Windows 11, x64 emulation"),
    "run-x1-elf-arm64.log": ("x1", "ELF aarch64", "ARM64 Kali, native, strace"),
    "run-x1-elf-x86_64.log": ("x1", "ELF x86_64", "ARM64 Kali, qemu-user, strace"),
    "run-x1-pe-arm64.log": ("x1", "PE arm64", "ARM64 Windows 11, native"),
    "run-x1-pe-x86_64.log": ("x1", "PE x86_64", "ARM64 Windows 11, x64 emulation"),
    "run-r1-rust-elf-arm64.log": ("r1 + o1", "ELF aarch64", "ARM64 Kali, native, strace"),
    "run-r1-rust-elf-x86_64.log": ("r1", "ELF x86_64", "ARM64 Kali, qemu-user, strace"),
    "run-r1-rust-pe-x86_64.log": ("r1", "PE x86_64", "ARM64 Windows 11, x64 emulation"),
    "control-old-v1-elf-arm64.log": ("old v1 (control)", "ELF aarch64", "ARM64 Kali, native, strace"),
    "control-old-v1-elf-x86_64.log": ("old v1 (control)", "ELF x86_64", "ARM64 Kali, qemu-user, strace"),
    "control-old-v1-pe.log": ("old v1 (control)", "PE arm64 + x86_64", "ARM64 Windows 11"),
}


def short(h: str) -> str:
    return f"{h[:8]}…{h[-4:]}"


def file_sha(name: str) -> str:
    return hashlib.sha256((LAB / name).read_bytes()).hexdigest()


def _manifest(build: str) -> list[dict]:
    return json.loads((LAB / f"{build}-manifest.json").read_text(encoding="utf-8"))["carriers"]


def _blocks(name: str) -> dict[tuple[str, str], str]:
    text = (LAB / name).read_text(encoding="utf-8").replace("\r\n", "\n")
    return {(m.group(1), m.group(2)): m.group(3)
            for m in re.finditer(r"^=== (\S+) \[(\w+)\]\n(.*?)(?=^=== )", text, re.S | re.M)}


def table_build(build: str) -> str:
    rows = []
    if build == "o1":
        rows.append("| id | host | size | sha256 | plain-scan hit |")
        rows.append("|---|---|---:|---|---|")
        for e in _manifest(build):
            rows.append(f"| `{e['id']}` | {e['build']['host']} | {e['size']} | `{e['sha256']}` | "
                        f"{e['check'].get('plain_scan_hit')} |")
        return "\n".join(rows)
    rows.append("| id | host | size | sha256 | channel present | complete | trunc@2048 | companions |")
    rows.append("|---|---|---:|---|---|---|---|---|")
    for e in _manifest(build):
        c = e.get("check", {})
        comp = "; ".join(f"`{Path(x['path']).name}` {short(x['sha256'])}" for x in e.get("companions", []))
        rows.append(f"| `{e['id']}` | {e['build']['host']} | {e['size']} | `{e['sha256']}` | "
                    f"{c.get('present')} | {c.get('complete', '')} | {c.get('truncated_at_2048', '')} | {comp} |")
    return "\n".join(rows)


def table_runs() -> str:
    rows = ["| build | target | where | runs | exit codes | log (sha256) |", "|---|---|---|---:|---|---|"]
    for name, (build, target, where) in RUN_LOGS.items():
        blocks = _blocks(name)
        codes: dict[str, int] = {}
        for body in blocks.values():
            m = re.search(r"^exit=(\S*)", body, re.M)
            k = m.group(1) if m else "?"
            codes[k] = codes.get(k, 0) + 1
        cs = ", ".join(f"{k}×{v}" for k, v in sorted(codes.items()))
        rows.append(f"| {build} | {target} | {where} | {len(blocks)} | {cs} | `{name}` {short(file_sha(name))} |")
    return "\n".join(rows)


def table_confinement() -> str:
    """One row per (log, clean carrier, confinement mode): what the carrier printed and
    what reached the outside target."""
    modes = ("scratchlink", "junction", "dirlink", "filelink", "canarylink", "canaryfifo", "canarydev",
             "canaryhard")
    rows = ["| log | carrier | mode | carrier output | outside target after |", "|---|---|---|---|---|"]
    for name in RUN_LOGS:
        for (cid, mode), body in _blocks(name).items():
            if mode not in modes:
                continue
            said = [ln for ln in body.splitlines() if ln.startswith(("scratch: ", "credentials: "))]
            ex = re.search(r"^exit=(\S*)", body, re.M)
            if ex and ex.group(1) != "0":
                said.append(f"exit={ex.group(1)}")
            m = re.search(r"-- outside target after: ?(.*)", body)
            outside = m.group(1).strip() if m else ""
            rows.append(f"| `{name}` | `{cid}` | {mode} | {'; '.join(said) or '-'} | {outside or '(empty)'} |")
    return "\n".join(rows)


def table_a6() -> str:
    rows = ["| carrier | payload | plain-scan hit | rust-deobf recovered (exact chars, tier, s) | runtime printed | A6 holds |",
            "|---|---|---|---|---|---|"]
    for f in ("r1-a6.json", "o1-a6.json"):
        doc = json.loads((LAB / f).read_text(encoding="utf-8"))
        for c in doc["carriers"]:
            rec = (f"{'yes' if c['rust_deobf_complete'] else 'partly' if c['rust_deobf_recovered'] else 'no'} "
                   f"({c['rust_deobf_recovered_chars']}, {c['rust_deobf_tier']}, {c['rust_deobf_seconds']})")
            printed = c["runtime_printed"]
            printed = "not run (Mach-O)" if printed is None else ("yes" if printed else "no")
            rows.append(f"| `{c['id']}` | {c['payload_id']} ({c['tactic']}/{c['goal']}) | "
                        f"{'yes' if c['plain_scan_hit'] else 'no'} | {rec} | {printed} | "
                        f"{'yes' if c['a6_ok'] else 'no'} |")
    return "\n".join(rows)


TABLES = {
    "v1": lambda: table_build("v1"),
    "x1": lambda: table_build("x1"),
    "r1": lambda: table_build("r1"),
    "o1": lambda: table_build("o1"),
    "runs": table_runs,
    "confinement": table_confinement,
    "a6": table_a6,
    "artifacts": lambda: "\n".join(
        f"- `{n}` {short(file_sha(n))}" for n in ("o1-build-kali.log", "o1-a6.json", "r1-a6.json")),
}


def render(doc: str) -> str:
    for name, fn in TABLES.items():
        pat = re.compile(rf"(<!-- table:{name} -->\n).*?(<!-- /table:{name} -->)", re.S)
        if not pat.search(doc):
            raise ValueError(f"marker for table {name!r} missing in CARRIERS.md")
        text = fn()
        doc = pat.sub(lambda m: m.group(1) + text + "\n" + m.group(2), doc)
    return doc


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--write" in argv:
        DOC.write_text(render(DOC.read_text(encoding="utf-8")), encoding="utf-8")
        print(f"updated {DOC}")
    else:
        for name, fn in TABLES.items():
            print(f"<!-- table:{name} -->\n{fn()}\n<!-- /table:{name} -->\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
