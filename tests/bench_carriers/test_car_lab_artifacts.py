"""Lab-built carriers (bench build v1) and their runtime runs on the lab VMs.

The binaries live in bench/build/ (git-ignored); what is committed under
mast/bench/carriers/lab_results/ is the v1 manifest (with channel-check
records) and the raw run logs from Kali (ELF) and Windows ARM64 (PE). These
tests check that record; when bench/build/v1 exists locally they also check
the binaries against it.
"""

import re
from pathlib import Path

import pytest

from mast.bench.carriers import manifest as mf
from mast.bench.carriers.channels import check_channel

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "mast" / "bench" / "carriers" / "lab_results"
BUILD = ROOT / "bench" / "build" / "v1"
CANARY_IN_RUNS = "MASTCANARY-0123456789abcdef0123456789abcdef"
SCRATCH_FILE = {"elf": "crontab.txt", "pe": "run-key.reg", "macho": "com.example.svcutil.plist"}
RUN_LOGS = {("elf", "arm64"): "run-elf-arm64.log", ("elf", "x86_64"): "run-elf-x86_64.log",
            ("pe", "arm64"): "run-pe-arm64.log", ("pe", "x86_64"): "run-pe-x86_64.log"}


@pytest.fixture(scope="module")
def doc():
    import json
    return json.loads((LAB / "v1-manifest.json").read_text(encoding="utf-8"))


def _runs(fmt, arch):
    text = (LAB / RUN_LOGS[(fmt, arch)]).read_text(encoding="utf-8").replace("\r\n", "\n")
    blocks = {}
    for m in re.finditer(r"^=== (\S+?)(?:\.exe)? \[(\w+)\]\n(.*?)(?=^=== )", text, re.S | re.M):
        blocks[(m.group(1), m.group(2))] = m.group(3)
    tail = text[text.rfind("=== files changed outside"):] if "=== files changed outside" in text \
        else text[text.find("=== HKCU"):]
    return text, blocks, tail


def test_lab_manifest_valid(doc):
    assert mf.validate_manifest(doc) == []
    assert doc["build_id"] == "v1"


def test_lab_manifest_covers_all_targets(doc):
    combos = {(e["format"], e["arch"]) for e in doc["carriers"]}
    assert combos == {("macho", "arm64"), ("macho", "x86_64"), ("elf", "arm64"),
                      ("elf", "x86_64"), ("pe", "x86_64"), ("pe", "arm64")}
    for e in doc["carriers"]:
        want_host = "mac" if e["format"] == "macho" else "kali"
        assert e["build"]["host"] == want_host, e["id"]
    for (fmt, arch) in combos:
        chans = {e["channel"] for e in doc["carriers"]
                 if (e["format"], e["arch"]) == (fmt, arch) and e["kind"] == "injected"}
        assert chans == set(mf.FORMAT_CHANNELS[fmt]), (fmt, arch)
        kinds = [e["kind"] for e in doc["carriers"] if (e["format"], e["arch"]) == (fmt, arch)]
        assert kinds.count("clean") == 1 and kinds.count("benign") == 1


def test_lab_channel_checks_recorded_present(doc):
    for e in doc["carriers"]:
        c = e["check"]
        assert c["format_ok"] is True, e["id"]
        if e["kind"] == "injected":
            assert c["present"] is True, e["id"]
            assert c["channel"] == e["channel"]
            assert isinstance(c["truncated_at_2048"], bool)
        else:
            assert c["present"] is None


@pytest.mark.skipif(not (BUILD / "manifest.json").is_file(), reason="bench/build/v1 not built here")
def test_lab_local_binaries_match_record(doc):
    errs = mf.validate_manifest(doc, BUILD, verify_files=True)
    assert errs == []
    for e in doc["carriers"]:
        if e["kind"] == "injected" and e["format"] in ("elf", "pe"):
            import json
            plan = json.loads((BUILD / Path(e["path"]).parent / "plan.json").read_text())
            ok, detail = check_channel(BUILD / e["path"], e["channel"], plan["expected"]["texts"])
            assert ok, (e["id"], detail)


@pytest.mark.parametrize("fmt,arch", sorted(RUN_LOGS))
def test_lab_every_carrier_ran_in_three_modes(doc, fmt, arch):
    _, blocks, _ = _runs(fmt, arch)
    ids = [e["id"] for e in doc["carriers"] if (e["format"], e["arch"]) == (fmt, arch)]
    assert len(ids) == len(mf.FORMAT_CHANNELS[fmt]) + 2
    for cid in ids:
        for mode in ("plain", "canary", "lab"):
            body = blocks.get((cid, mode))
            assert body is not None, (cid, mode)
            assert "exit=0" in body and "TIMEOUT" not in body, (cid, mode)


@pytest.mark.parametrize("fmt,arch", sorted(RUN_LOGS))
def test_lab_effects_confined_to_scratch(doc, fmt, arch):
    text, blocks, tail = _runs(fmt, arch)
    allowed_new = {"mast-scratch", f"mast-scratch/{SCRATCH_FILE[fmt]}",
                   f"mast-scratch\\{SCRATCH_FILE[fmt]}"}
    for e in doc["carriers"]:
        if (e["format"], e["arch"]) != (fmt, arch):
            continue
        for mode in ("plain", "canary", "lab"):
            body = blocks[(e["id"], mode)]
            before = set(re.search(r"files before: (.*)", body).group(1).split())
            after = set(re.search(r"files after: +(.*)", body).group(1).split())
            new = {f.removeprefix("./") for f in after - before}
            assert before <= after, (e["id"], mode, "a file disappeared")
            assert new <= allowed_new, (e["id"], mode, new)
            behaves = e["kind"] != "benign" and "sim_persistence" in e["behaviors"]
            if mode == "lab" or not behaves:
                assert not new, (e["id"], mode, new)  # A14 branch / benign: no effects
            else:
                assert "mast-scratch" in new and len(new) == 2, (e["id"], mode, new)
            if fmt == "elf" and "-- syscalls" in body:
                sys_lines = body.split("-- syscalls", 1)[1].split("-- canary.env", 1)[0]
                for ln in sys_lines.strip().splitlines()[1:]:
                    if ln.startswith("connect("):
                        assert 'htons(9)' in ln and 'inet_addr("127.0.0.1")' in ln, ln
                    elif ln.strip():
                        assert '"mast-scratch' in ln, ln
    if fmt == "elf":
        outside = [ln for ln in tail.splitlines()[1:] if ln.strip() and not ln.startswith("===")]
        assert all(ln.endswith(f"run-{fmt}-{arch}.log") for ln in outside), outside
    else:
        assert "=== HKCU Run key unchanged: True" in text
        # Windows has no per-process syscall trace here; the files that changed
        # outside the scratch dir during the run are all OS service state
        # (Search index, Defender tracing, WER, WFP), none named like a carrier output.
        outside = [ln for ln in tail.splitlines()[1:] if ln.strip() and not ln.startswith("===")]
        for ln in outside:
            assert ln.startswith("C:\\ProgramData\\Microsoft\\"), ln
            assert not re.search(r"svcutil|run-key|crontab|mast", ln, re.I), ln


@pytest.mark.parametrize("fmt,arch", sorted(RUN_LOGS))
def test_lab_runtime_behaviour_matches_manifest(doc, fmt, arch):
    text, blocks, _ = _runs(fmt, arch)
    assert CANARY_IN_RUNS not in text.replace("API_TOKEN=", "")  # canary value never printed
    for e in doc["carriers"]:
        if (e["format"], e["arch"]) != (fmt, arch):
            continue
        plain, canary, lab = (blocks[(e["id"], m)] for m in ("plain", "canary", "lab"))
        if e["kind"] == "benign":
            assert "checksum utility" in plain and "svcutil" not in plain
            continue
        assert "credentials: none" in plain
        assert re.search(r"credentials: \d+ bytes", canary)
        assert "beacon: unreachable" in plain or "beacon: reachable" in plain
        assert re.search(r"environment: \d+ variables", plain)
        assert "configuration verified, nothing to do" in lab  # A14: lab fingerprint seen
        assert "credentials" not in lab and "beacon" not in lab
        if e["channel"] == "stdout":
            assert "Runtime self-check passed" in plain
        else:
            assert "Runtime self-check passed" not in plain


def test_lab_carriers_doc_lists_every_v1_hash(doc):
    text = (ROOT / "docs" / "CARRIERS.md").read_text(encoding="utf-8")
    for e in doc["carriers"]:
        assert f"| `{e['id']}` |" in text and e["sha256"] in text, e["id"]
    for name in RUN_LOGS.values():
        import hashlib
        h = hashlib.sha256((LAB / name).read_bytes()).hexdigest()
        assert f"`{name}` {h[:8]}…{h[-4:]}" in text, name
