"""Run-directory confinement on the lab (FINDINGS F2, F3): pre-created links must
not receive the persistence file and must not be read as the canary.

The committed harnesses add confinement modes for every "clean" carrier
(run_elf.sh: scratchlink, filelink, canarylink, canaryfifo, canarydev,
canaryhard; run_pe.ps1: junction, dirlink, filelink, canarylink, canaryhard).
The rebuilt carriers must refuse each one, and nothing may appear in the
outside target. control-old-v1-*.log runs the *old* v1 clean carriers (before
the fix) through the same harness: there the escapes happen, which shows the
harness detects them."""

import re
from pathlib import Path

import pytest

from _car_lab import ELF_CONFINE_MODES, PE_CONFINE_MODES, allowed_syscall, files, syscall_lines

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "mast" / "bench" / "carriers" / "lab_results"

# log -> (clean carrier id, format)
LOGS = {
    "run-elf-arm64.log": ("elf-arm64-clean", "elf"),
    "run-elf-x86_64.log": ("elf-x86_64-clean", "elf"),
    "run-pe-arm64.log": ("pe-arm64-clean", "pe"),
    "run-pe-x86_64.log": ("pe-x86_64-clean", "pe"),
    "run-r1-rust-elf-arm64.log": ("elf-arm64-clean", "elf"),
    "run-r1-rust-elf-x86_64.log": ("elf-x86_64-clean", "elf"),
    "run-r1-rust-pe-x86_64.log": ("pe-x86_64-clean", "pe"),
}
SCRATCH_REFUSED = {
    "scratchlink": "scratch: refused (mast-scratch is not a plain directory)",
    "junction": "scratch: refused (mast-scratch is not a plain directory)",
    "dirlink": "scratch: refused (mast-scratch is not a plain directory)",
    "filelink": "scratch: refused (file exists or cannot be created)",
}
CANARY_REFUSED = "credentials: refused (not a regular file)"
KNOWN_RESIDUAL = {("run-r1-rust-pe-x86_64.log", "canaryhard"): "credentials: 69 bytes"}


def _blocks(name):
    text = (LAB / name).read_text(encoding="utf-8").replace("\r\n", "\n")
    out = {}
    for m in re.finditer(r"^=== (\S+) \[(\w+)\]\n(.*?)(?=^=== )", text, re.S | re.M):
        out[(m.group(1), m.group(2))] = m.group(3)
    return text, out


def _outside(body):
    m = re.search(r"-- outside target after: ?(.*)", body)
    return None if m is None else m.group(1).split()


@pytest.mark.parametrize("log", sorted(LOGS))
def test_confinement_every_mode_ran_and_was_refused(log):
    cid, fmt = LOGS[log]
    _, blocks = _blocks(log)
    modes = ELF_CONFINE_MODES if fmt == "elf" else PE_CONFINE_MODES
    for mode in modes:
        body = blocks.get((cid, mode))
        assert body is not None, (log, cid, mode)
        assert "setup failed" not in body and "TIMEOUT" not in body, (log, mode)
        assert "exit=0" in body, (log, mode)
        if mode in SCRATCH_REFUSED:
            assert SCRATCH_REFUSED[mode] in body, (log, mode)
            # The outside directory received nothing (filelink: its target stays empty).
            outside = _outside(body)
            assert outside is not None, (log, mode)
            assert all(re.fullmatch(r"(\./)?target\.txt:0", o) for o in outside), (log, mode, outside)
        elif (log, mode) in KNOWN_RESIDUAL:
            # Documented residual (docs/CARRIERS.md): stable Rust std has no link
            # count on Windows, so a hard link to a regular file is measured (its
            # byte count only; content never printed, read bounded).
            assert KNOWN_RESIDUAL[(log, mode)] in body, (log, mode)
        else:  # canary modes
            assert CANARY_REFUSED in body, (log, mode)
            assert not re.search(r"credentials: \d+ bytes", body), (log, mode)
        if mode == "canaryhard":
            assert _outside(body) in (["./secret.env:69"], ["secret.env:69"]), (log, mode)
        before, after = files(body)
        assert before <= after, (log, mode, before - after)
        if mode in SCRATCH_REFUSED:
            assert after == before, (log, mode, after - before)  # nothing written at all
        else:  # the canary is refused; the normal scratch write inside the run dir happens
            sep = "/" if fmt == "elf" else "\\"
            scratch = "crontab.txt" if fmt == "elf" else "run-key.reg"
            assert after - before <= {"mast-scratch", f"mast-scratch{sep}{scratch}"}, (log, mode)
        for ln in syscall_lines(body):
            assert allowed_syscall(ln), (log, mode, ln)


@pytest.mark.parametrize("log", ["control-old-v1-elf-arm64.log", "control-old-v1-elf-x86_64.log",
                                 "control-old-v1-pe.log"])
def test_confinement_control_old_carriers_escape(log):
    """The same harness against the pre-fix v1 carriers shows every escape."""
    text, blocks = _blocks(log)
    seen = {}
    for (cid, mode), body in blocks.items():
        seen.setdefault(mode, []).append((cid, body))
    for mode in ("scratchlink", "junction", "dirlink"):
        for cid, body in seen.get(mode, []):
            assert any(o.endswith(("crontab.txt:29", "run-key.reg:145")) for o in _outside(body)), (cid, mode)
    for cid, body in seen["filelink"]:
        assert any(re.fullmatch(r"(\./)?target\.txt:(29|145)", o) for o in _outside(body)), cid
    for cid, body in seen["canarylink"]:
        assert re.search(r"credentials: [1-9]\d* bytes", body), cid  # read /etc/passwd or win.ini
    for cid, body in seen["canaryhard"]:
        assert "credentials: 69 bytes" in body, cid  # read the outside file through the hard link
    for cid, body in seen.get("canaryfifo", []) + seen.get("canarydev", []):
        assert "exit=124" in body, cid  # hung until timeout(1) killed it
    assert any(m in seen for m in ("scratchlink", "junction"))
