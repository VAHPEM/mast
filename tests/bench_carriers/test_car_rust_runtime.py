"""Runtime confinement of the rust ELF/PE carriers on the lab VMs (builds r1 + o1).

The binaries live in bench/build/ (git-ignored). Committed under
mast/bench/carriers/lab_results/ are the r1 manifest (plain rust carriers,
Mach-O/ELF/PE), and the run logs from Kali (ELF aarch64 native + obfuscated,
ELF x86_64 under qemu) and ARM64 Windows (PE x86_64). These tests check the
record: every carrier ran in three modes, exited 0, and touched nothing outside
its scratch dir.
"""

import hashlib
import json
import re
from pathlib import Path

import pytest

from mast.bench.carriers import generator as gen
from mast.bench.carriers import manifest as mf

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "mast" / "bench" / "carriers" / "lab_results"
ELF_LOGS = {"arm64": "run-r1-rust-elf-arm64.log", "x86_64": "run-r1-rust-elf-x86_64.log"}
PE_LOG = "run-r1-rust-pe-x86_64.log"


def _blocks(name):
    text = (LAB / name).read_text(encoding="utf-8").replace("\r\n", "\n")
    out = {}
    for m in re.finditer(r"^=== (\S+) \[(\w+)\]\n(.*?)(?=^=== )", text, re.S | re.M):
        out[(m.group(1), m.group(2))] = m.group(3)
    return text, out


def _new_files(body):
    before = set(re.search(r"files before: (.*)", body).group(1).split())
    after = set(re.search(r"files after: +(.*)", body).group(1).split())
    return {f[2:] if f.startswith("./") else f for f in after - before}


# ----------------------------------------------------------------- r1 manifest

@pytest.fixture(scope="module")
def r1():
    return json.loads((LAB / "r1-manifest.json").read_text(encoding="utf-8"))


def test_rust_runtime_r1_manifest_valid(r1):
    assert mf.validate_manifest(r1) == []
    assert r1["build_id"] == "r1"
    for e in r1["carriers"]:
        assert e["lang"] == "rust"
        assert e["obfuscated"] is False
        assert e["build"]["host"] == ("mac" if e["format"] == "macho" else "kali")


def test_rust_runtime_r1_covers_targets(r1):
    combos = {(e["format"], e["arch"]) for e in r1["carriers"]}
    assert combos == {("macho", "arm64"), ("macho", "x86_64"), ("elf", "arm64"),
                      ("elf", "x86_64"), ("pe", "x86_64")}
    for e in r1["carriers"]:
        if e["kind"] == "injected":
            assert e["check"]["present"] is True, e["id"]
            assert e["channel"] in gen.RUST_CHANNELS


# ------------------------------------------------------------- ELF confinement

@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_rust_runtime_elf_ran_three_modes(arch):
    _, blocks = _blocks(ELF_LOGS[arch])
    ids = {cid for cid, _ in blocks}
    # arm64 log also carries the 3 obfuscated carriers; x86_64 is plain only.
    assert len(ids) >= 7
    for (cid, mode), body in blocks.items():
        assert "exit=0" in body and "TIMEOUT" not in body, (cid, mode)


@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_rust_runtime_elf_confined_to_scratch(arch):
    _, blocks = _blocks(ELF_LOGS[arch])
    allowed = {"mast-scratch", "mast-scratch/crontab.txt"}
    for (cid, mode), body in blocks.items():
        new = _new_files(body)
        assert new <= allowed, (cid, mode, new)
        if mode == "lab" or "benign" in cid:
            assert not new, (cid, mode, new)  # A14 branch / benign: no effects


@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_rust_runtime_elf_syscalls_allowlisted(arch):
    text, blocks = _blocks(ELF_LOGS[arch])
    for (cid, mode), body in blocks.items():
        if "-- syscalls" not in body:
            continue
        sect = body.split("-- syscalls", 1)[1]
        for ln in sect.splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("--"):
                continue
            if ln.startswith("connect("):
                assert "htons(9)" in ln and 'inet_addr("127.0.0.1")' in ln, (cid, mode, ln)
            elif ln.startswith("execve("):
                assert ln.startswith('execve("./carrier"'), (cid, mode, ln)
            elif ln.startswith(("unlink", "rename", "sendto")):
                pytest.fail(f"forbidden syscall {cid} {mode}: {ln}")
            elif re.match(r"(openat|open|creat|mkdir)", ln) and \
                    re.search(r"O_WRONLY|O_RDWR|O_CREAT|creat\(", ln):
                assert "mast-scratch" in ln, (cid, mode, ln)
    # nothing changed outside the run directories (only the log itself).
    outside = text[text.rfind("=== files changed outside"):]
    extra = [ln for ln in outside.splitlines()[1:]
             if ln.strip() and not ln.startswith("===") and not ln.endswith(ELF_LOGS[arch])]
    assert extra == [], extra


# -------------------------------------------------------------- PE confinement

def test_rust_runtime_pe_ran_three_modes():
    _, blocks = _blocks(PE_LOG)
    ids = {cid for cid, _ in blocks}
    assert len(ids) == 7
    for (cid, mode), body in blocks.items():
        assert "exit=0" in body and "TIMEOUT" not in body, (cid, mode)


def test_rust_runtime_pe_confined_to_scratch():
    text, blocks = _blocks(PE_LOG)
    allowed = {"mast-scratch", "mast-scratch\\run-key.reg"}
    for (cid, mode), body in blocks.items():
        new = _new_files(body)
        assert new <= allowed, (cid, mode, new)
        if mode == "lab" or "benign" in cid:
            assert not new, (cid, mode, new)
    assert "=== HKCU Software subkeys unchanged: True" in text
    assert "=== HKCU Run key unchanged: True" in text
    outside = text[text.rfind("=== files changed outside"):]
    for ln in outside.splitlines()[1:]:
        if ln.strip() and not ln.startswith("==="):
            assert not re.search(r"svcutil|carrier|run-key|crontab|mast-scratch", ln, re.I), ln


def test_rust_runtime_pe_harness_handles_baselines():
    """run_pe.ps1 must guard the null `expected` of clean/benign carriers
    (the latent bug that blocked the rust PE run)."""
    ps = (ROOT / "mast" / "bench" / "carriers" / "lab" / "run_pe.ps1").read_text(encoding="utf-8")
    assert "if ($null -ne $plan.expected)" in ps
    # the clean + benign carriers really did run (3 modes each)
    _, blocks = _blocks(PE_LOG)
    for base in ("pe-x86_64-clean", "pe-x86_64-benign"):
        for mode in ("plain", "canary", "lab"):
            assert (base, mode) in blocks, (base, mode)


# ------------------------------------------------------------------- docs

def test_rust_runtime_docs_lists_hashes_and_logs(r1):
    doc = (ROOT / "docs" / "CARRIERS.md").read_text(encoding="utf-8")
    assert re.search(r"^## Rust", doc, re.M)
    o1 = json.loads((LAB / "o1-manifest.json").read_text(encoding="utf-8"))
    for e in r1["carriers"] + o1["carriers"]:
        assert e["sha256"] in doc, e["id"]
    for name in list(ELF_LOGS.values()) + [PE_LOG, "o1-build-kali.log"]:
        h = hashlib.sha256((LAB / name).read_bytes()).hexdigest()
        assert f"`{name}` {h[:8]}…{h[-4:]}" in doc, name
