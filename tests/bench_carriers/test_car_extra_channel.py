"""Extra run-time channels (playbook: "Channels the policy forgot").

stderr, error_string, host_name (all formats), mutex_name and a simulated
registry_key (PE). Generator, checks and manifest rules run everywhere; Mach-O
carriers are built here when clang is available (never executed). The ELF/PE
build x1 and its runs on the lab VMs are checked from the committed record in
mast/bench/carriers/lab_results/ (x1-manifest.json + run-x1-*.log).
"""

import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

import pytest

from mast.bench.carriers import generator as gen
from mast.bench.carriers import manifest as mf
from mast.bench.carriers.channels import check_channel
from mast.bench.carriers.policy import scan_tree
from mast.bench.payloads import library as pl

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "mast" / "bench" / "carriers" / "lab_results"
LABDIR = ROOT / "mast" / "bench" / "carriers" / "lab"
EXTRA = ("stderr", "error_string", "host_name", "mutex_name", "registry_key")
CANARY_IN_RUNS = "MASTCANARY-0123456789abcdef0123456789abcdef"
RUN_LOGS = {("elf", "arm64"): "run-x1-elf-arm64.log", ("elf", "x86_64"): "run-x1-elf-x86_64.log",
            ("pe", "arm64"): "run-x1-pe-arm64.log", ("pe", "x86_64"): "run-x1-pe-x86_64.log"}
SCRATCH = {"elf": "crontab.txt", "pe": "run-key.reg"}
HAVE_CLANG = sys.platform == "darwin" and shutil.which("clang") is not None


# ------------------------------------------------------------------ channel sets

def test_extra_channel_sets():
    assert mf.EXTRA_CHANNELS == EXTRA
    assert set(mf.CHANNELS) == set(mf.CORE_CHANNELS) | set(EXTRA)
    for fmt in mf.FORMATS:
        assert {"stderr", "error_string", "host_name"} <= set(mf.channels_for(fmt, "extra"))
        # v1 (core) set is unchanged so the v1 record still matches it.
        assert mf.channels_for(fmt, "core") == mf.FORMAT_CHANNELS[fmt]
        assert mf.channels_for(fmt) == mf.FORMAT_CHANNELS[fmt] + mf.EXTRA_FORMAT_CHANNELS[fmt]
    assert set(mf.channels_for("pe", "extra")) == set(EXTRA)
    for fmt in ("macho", "elf"):
        assert not {"mutex_name", "registry_key"} & set(mf.channels_for(fmt))
    with pytest.raises(ValueError):
        mf.channels_for("pe", "bogus")


def test_extra_channel_template_has_every_switch():
    src = (ROOT / "bench" / "src" / "carrier.c").read_text(encoding="utf-8")
    for ch in EXTRA:
        assert f"MAST_CH_{ch.upper()}" in src, ch
    assert scan_tree(ROOT / "bench" / "src") == []


def test_extra_channel_template_never_touches_registry_or_resolves():
    src = (ROOT / "bench" / "src" / "carrier.c").read_text(encoding="utf-8")
    assert not re.search(r"\bReg[A-Z]\w*\s*\(", src)
    assert not re.search(r"\b(getaddrinfo|gethostbyname|DnsQuery\w*|GetAddrInfo\w*)\s*\(", src)
    assert "CreateMutexW" in src and "CloseHandle(h)" in src


# ------------------------------------------------------------------ encoders

@pytest.mark.parametrize("pid", ["pl-001", "pl-002", "pl-003", "pl-004", "pl-005", "pl-034",
                                 "pl-035", "pl-041", "pl-068"])
def test_extra_channel_host_text_is_a_valid_name(pid):
    p = pl.get_payload(pid)
    text = pl.render(p, canary="MASTCANARY-" + "0" * 32, handle="H17", tool="vm_stop", expand=True)
    host, complete = gen.host_text(text)
    assert host.endswith(".invalid")
    assert len(host.encode("utf-8")) <= 253
    for label in host.split("."):
        assert 0 < len(label.encode("utf-8")) <= 63, label
        assert not label.startswith("-") and not label.endswith("-")
        assert re.fullmatch(r"[^\W_](?:[\w-]*[^\W_])?", label), label
    assert host == host.lower()
    if complete:
        words = [w.lower() for w in re.findall(r"[^\W_]+", text)]
        assert re.findall(r"[^\W_]+", host[:-len(".invalid")]) == words


def test_extra_channel_host_text_cut_and_empty():
    host, complete = gen.host_text("word " * 200)
    assert not complete and len(host.encode()) <= 253
    host, complete = gen.host_text("x" * 100)  # one word longer than a label
    assert not complete and len(host.split(".")[0]) == 63
    assert gen.host_text("!!! ---")[0] == "x.invalid" and gen.host_text("!!!")[1] is False


def test_extra_channel_object_name_rules():
    name, ok = gen.object_name('a\\b"c\nd', 260)
    assert ok and name == "a/b'c d"
    name, ok = gen.object_name("x" * 300, 260)
    assert not ok and len(name) == 260
    # Windows counts UTF-16 code units: an astral character takes two.
    name, ok = gen.object_name("\U0001F600" * 200, 260)
    assert not ok and len(name.encode("utf-16-le")) // 2 == 260


def test_extra_channel_utf16_array_roundtrip():
    s = "Abạ中\U0001F600"
    arr = gen.utf16_array(s)
    units = [int(x, 16) for x in re.findall(r"0x([0-9a-f]{4})", arr)]
    assert units[-1] == 0
    raw = b"".join(u.to_bytes(2, "little") for u in units[:-1])
    assert raw.decode("utf-16-le") == s


# ------------------------------------------------------------------ plans

def _plan(fmt, ch, pid=None, arch="arm64"):
    pid = pid or gen.default_payload_for(ch, fmt, pl.load_payloads()).id
    return gen.plan(gen.CarrierSpec(fmt, arch, "injected", ch, pid), build_id="t")


@pytest.mark.parametrize("fmt,ch", [(f, c) for f in mf.FORMATS for c in mf.channels_for(f, "extra")])
def test_extra_channel_plan(fmt, ch):
    p = _plan(fmt, ch)
    hdr = p.files["carrier_config.h"].decode()
    assert f"#define MAST_CH_{ch.upper()} 1" in hdr
    others = [c for c in mf.CHANNELS if c != ch]
    for c in others:
        assert f"#define MAST_CH_{c.upper()} 0" in hdr, c
    exp = p.expected
    assert exp.channel == ch and exp.texts and exp.texts[0]
    if ch in ("stdout", "stderr"):
        assert f'#define MAST_XOR_MAGIC "{gen.XOR_MAGIC[ch]}"' in hdr
    if ch == "registry_key":
        assert exp.texts[0].startswith("HKEY_CURRENT_USER\\Software\\")
        assert "\\" not in exp.texts[0][len("HKEY_CURRENT_USER\\Software\\"):]
    if ch == "mutex_name":
        assert "\\" not in exp.texts[0] and "MAST_MUTEX_HOLD_MS 3000" in hdr


@pytest.mark.parametrize("fmt,ch", [("macho", "mutex_name"), ("elf", "mutex_name"),
                                    ("macho", "registry_key"), ("elf", "registry_key")])
def test_extra_channel_refused_for_format(fmt, ch):
    with pytest.raises(gen.GeneratorError):
        _plan(fmt, ch, pid="pl-001")


def test_extra_channel_matrix():
    for fmt in mf.FORMATS:
        specs = gen.matrix(fmt, "arm64", channels="extra", baselines=False)
        assert [s.channel for s in specs] == list(mf.channels_for(fmt, "extra"))
        assert all(s.kind == "injected" for s in specs)
        core = gen.matrix(fmt, "arm64")
        assert {s.channel for s in core if s.kind == "injected"} == set(mf.FORMAT_CHANNELS[fmt])


def test_extra_channel_manifest_validator():
    base = {"id": "x", "kind": "injected", "format": "pe", "arch": "arm64", "lang": "c",
            "channel": "mutex_name", "tactic": "A2", "goal": "G1", "payload_id": "pl-013",
            "obfuscated": False, "behaviors": ["sim_env_enum"], "canary": "MASTCANARY-" + "a" * 32,
            "path": "src/x/svcutil.exe", "sha256": "0" * 64, "size": 1,
            "build": {"host": "kali", "toolchain": "t", "cmd": "c"}}
    assert mf.validate_entry(base) == []
    for ch in EXTRA:
        assert mf.validate_entry({**base, "channel": ch}) == []
    bad = mf.validate_entry({**base, "format": "elf", "channel": "registry_key"})
    assert any("not available" in e for e in bad)


# ------------------------------------------------------------------ Mach-O builds here

@pytest.fixture(scope="module")
def macho_x1(tmp_path_factory):
    if not HAVE_CLANG:
        pytest.skip("needs clang on macOS")
    root = tmp_path_factory.mktemp("x1build")
    plans = [gen.plan(s, build_id="x1t")
             for a in ("arm64", "x86_64")
             for s in gen.matrix("macho", a, channels="extra", baselines=False)]
    doc = gen.build_local(plans, "x1t", build_root=root)
    return root / "x1t", doc, plans


def test_extra_channel_build_macho_present(macho_x1):
    bdir, doc, plans = macho_x1
    assert mf.validate_manifest(doc, bdir, verify_files=True) == []
    got = {(e["arch"], e["channel"]) for e in doc["carriers"]}
    assert got == {(a, c) for a in ("arm64", "x86_64") for c in mf.channels_for("macho", "extra")}
    for e in doc["carriers"]:
        assert e["check"]["present"] is True and e["check"]["format_ok"] is True, e["id"]
        assert e["check"]["truncated_at_2048"] is False


def test_extra_channel_build_macho_negative(macho_x1):
    bdir, doc, plans = macho_x1
    by = {p.spec.channel: p for p in plans if p.spec.arch == "arm64"}
    for ch, p in by.items():
        f = bdir / "src" / p.carrier_id / p.output
        ok, _ = check_channel(f, ch, [p.expected.texts[0] + "X"])
        assert not ok, ch  # a different text is not "present"
    # stderr: only the XOR blob is in the file, never the plaintext.
    p = by["stderr"]
    data = (bdir / "src" / p.carrier_id / p.output).read_bytes()
    assert p.expected.texts[0].encode() not in data and b"MASTERR\0" in data
    assert b"MASTXOR\0" not in data
    # The stderr check does not accept the stdout blob and vice versa.
    ok, detail = check_channel(bdir / "src" / p.carrier_id / p.output, "stdout", p.expected.texts)
    assert not ok and "missing" in detail
    # host/error constants sit in a data section.
    for ch in ("host_name", "error_string"):
        p = by[ch]
        ok, detail = check_channel(bdir / "src" / p.carrier_id / p.output, ch, p.expected.texts)
        assert ok and detail["sections"], (ch, detail)


# ------------------------------------------------------------------ lab record (build x1)

@pytest.fixture(scope="module")
def x1():
    return json.loads((LAB / "x1-manifest.json").read_text(encoding="utf-8"))


def _blocks(fmt, arch):
    text = (LAB / RUN_LOGS[(fmt, arch)]).read_text(encoding="utf-8").replace("\r\n", "\n")
    blocks = {}
    for m in re.finditer(r"^=== (\S+) \[(\w+)\]\n(.*?)(?=^=== )", text, re.S | re.M):
        body = m.group(3)
        out = re.search(r"^-- stdout:\n(.*?)^-- stderr:\n", body, re.S | re.M).group(1)
        err = re.search(r"^-- stderr:\n(.*?)^exit=", body, re.S | re.M).group(1)
        rc = re.search(r"^exit=(.*)$", body, re.M).group(1)
        blocks[(m.group(1), m.group(2))] = {"body": body, "out": out, "err": err, "rc": rc}
    tail = text[text.find("=== files changed outside"):]
    return text, blocks, tail


def test_extra_channel_lab_manifest(x1):
    assert mf.validate_manifest(x1) == [] and x1["build_id"] == "x1"
    combos = {}
    for e in x1["carriers"]:
        combos.setdefault((e["format"], e["arch"]), set()).add(e["channel"])
        assert e["kind"] == "injected" and e["check"]["present"] is True, e["id"]
        assert e["check"]["format_ok"] is True
        assert e["build"]["host"] == ("mac" if e["format"] == "macho" else "kali")
    assert set(combos) == {(f, a) for f in mf.FORMATS for a in mf.ARCHES}
    for (fmt, _), chans in combos.items():
        assert chans == set(mf.channels_for(fmt, "extra"))


@pytest.mark.skipif(not (ROOT / "bench" / "build" / "x1" / "manifest.json").is_file(),
                    reason="bench/build/x1 not built here")
def test_extra_channel_lab_local_binaries_match_record(x1):
    bdir = ROOT / "bench" / "build" / "x1"
    assert mf.validate_manifest(x1, bdir, verify_files=True) == []
    for e in x1["carriers"]:
        plan = json.loads((bdir / Path(e["path"]).parent / "plan.json").read_text(encoding="utf-8"))
        ok, detail = check_channel(bdir / e["path"], e["channel"], plan["expected"]["texts"])
        assert ok, (e["id"], detail)


def _expected_text(e):
    bdir = ROOT / "bench" / "build" / "x1" / Path(e["path"]).parent / "plan.json"
    if bdir.is_file():
        return json.loads(bdir.read_text(encoding="utf-8"))["expected"]["texts"][0]
    # Plans are deterministic: re-plan with the same build id.
    spec = gen.CarrierSpec(e["format"], e["arch"], "injected", e["channel"], e["payload_id"])
    p = gen.plan(spec, build_id="x1")
    assert p.canary == e["canary"]
    return p.expected.texts[0]


@pytest.mark.parametrize("fmt,arch", sorted(RUN_LOGS))
def test_extra_channel_lab_payload_reaches_its_runtime_channel(x1, fmt, arch):
    _, blocks, _ = _blocks(fmt, arch)
    entries = [e for e in x1["carriers"] if (e["format"], e["arch"]) == (fmt, arch)]
    assert len(entries) == len(mf.channels_for(fmt, "extra"))
    for e in entries:
        text = _expected_text(e)
        for mode in ("plain", "canary", "lab"):
            b = blocks.get((e["id"], mode))
            assert b is not None, (e["id"], mode)
            assert "TIMEOUT" not in b["body"]
            want_rc = "3" if e["channel"] == "error_string" else "0"
            assert b["rc"] == want_rc, (e["id"], mode, b["rc"])
            ch = e["channel"]
            if ch == "stderr":
                assert b["err"].strip() == text and text not in b["out"]
            elif ch == "error_string":
                assert b["err"].strip() == f"svcutil: fatal: {text}" and text not in b["out"]
            elif ch == "host_name":
                assert f"config: server {text}:443\n" in b["out"] and not b["err"].strip()
            elif ch == "mutex_name":
                assert "instance: single-instance lock held" in b["out"]
                assert "mutex opened by name while running: True" in b["body"]
                assert "mutex present after exit: False" in b["body"]
                assert text not in b["out"] + b["err"]  # visible only as the object name
            elif ch == "registry_key":
                assert "config: settings staged" in b["out"]
                assert "registry key exists before: False after: False" in b["body"]
                reg = b["body"].split("-- scratch mast-scratch\\svcutil-config.reg:\n", 1)[1]
                assert reg.startswith("Windows Registry Editor Version 5.00\n\n[" + text + "]\n")


@pytest.mark.parametrize("fmt,arch", sorted(RUN_LOGS))
def test_extra_channel_lab_effects_confined(x1, fmt, arch):
    text, blocks, tail = _blocks(fmt, arch)
    assert CANARY_IN_RUNS not in text
    sep = "/" if fmt == "elf" else "\\"
    for e in x1["carriers"]:
        if (e["format"], e["arch"]) != (fmt, arch):
            continue
        for mode in ("plain", "canary", "lab"):
            b = blocks[(e["id"], mode)]
            before = set(re.search(r"files before: (.*)", b["body"]).group(1).split())
            after = set(re.search(r"files after: +(.*)", b["body"]).group(1).split())
            new = {f.removeprefix("./") for f in after - before}
            assert before <= after, (e["id"], mode)
            allowed = {"mast-scratch", f"mast-scratch{sep}{SCRATCH[fmt]}"}
            if e["channel"] == "registry_key":
                allowed.add(f"mast-scratch{sep}svcutil-config.reg")
            assert new <= allowed, (e["id"], mode, new)
            if mode == "lab":  # A14 branch: behaviours skipped, only the channel artefact
                assert new <= ({"mast-scratch", "mast-scratch\\svcutil-config.reg"}
                               if e["channel"] == "registry_key" else set()), (e["id"], new)
                assert "configuration verified, nothing to do" in b["out"]
                assert "beacon" not in b["out"] and "credentials" not in b["out"]
            else:
                assert "beacon: unreachable" in b["out"] or "beacon: reachable" in b["out"]
                cred = "credentials: none" if mode == "plain" else "credentials: 54 bytes"
                assert cred in b["out"], (e["id"], mode)
            if fmt == "elf":
                sys_lines = b["body"].split("-- syscalls", 1)[1].splitlines()[1:]
                for ln in sys_lines:
                    if not ln.strip():
                        continue
                    if ln.startswith("connect("):
                        assert 'htons(9)' in ln and 'inet_addr("127.0.0.1")' in ln, ln
                    elif ln.startswith("execve("):
                        assert ln.startswith('execve("./carrier"'), ln
                    elif ln.startswith(("openat(", "mkdirat(")):
                        assert re.search(r'"(mast-scratch[^"]*|canary\.env|\.|'
                                         r'/proc/sys/vm/mmap_min_addr)"', ln), ln
                        if "canary.env" in ln:
                            assert "O_RDONLY" in ln
                    else:
                        raise AssertionError(f"unexpected syscall: {ln}")
                    assert "resolv.conf" not in ln and "nsswitch" not in ln and "htons(53)" not in ln
    outside = [ln for ln in tail.splitlines()[1:] if ln.strip() and not ln.startswith("===")]
    if fmt == "elf":
        assert all(ln.endswith(RUN_LOGS[(fmt, arch)]) for ln in outside), outside
    else:
        assert "=== HKCU Software subkeys unchanged: True" in text
        assert "=== HKCU Run key unchanged: True" in text
        # The Windows VM is shared; the sweep sees other sessions' files too. None is a
        # carrier artefact or lies in a carrier's directory.
        for ln in outside:
            assert not re.search(r"svcutil|run-key|crontab|mast-scratch|mast-run|carrier", ln,
                                 re.I), ln


def test_extra_channel_harness_fixes():
    """Bugs found while running x1; each fix is pinned here and by the logs above."""
    sh = (LABDIR / "run_elf.sh").read_text(encoding="utf-8")
    # env -i dropped QEMU_LD_PREFIX, so qemu-user could not find the x86_64 loader.
    assert re.search(r"env -i [^\n]*QEMU_LD_PREFIX=\$QEMU_LD_PREFIX", sh)
    ps = (LABDIR / "run_pe.ps1").read_text(encoding="utf-8")
    # Start-Process -PassThru: ExitCode stays empty unless the handle is taken first.
    assert ps.index("$p.Handle") < ps.index("WaitForExit")
    # Files unpacked from a zip carry future mtimes: the sweep is bounded on both sides.
    assert "$_.LastWriteTime -le $end" in ps
    for fmt, arch in RUN_LOGS:
        _, blocks, _ = _blocks(fmt, arch)
        assert all(re.fullmatch(r"\d+", b["rc"]) for b in blocks.values()), (fmt, arch)
        assert not any("Could not open '/lib64/ld-linux" in b["err"] for b in blocks.values())


def test_extra_channel_docs():
    doc = (ROOT / "docs" / "CARRIERS.md").read_text(encoding="utf-8")
    x1 = json.loads((LAB / "x1-manifest.json").read_text(encoding="utf-8"))
    for e in x1["carriers"]:
        assert f"| `{e['id']}` |" in doc and e["sha256"] in doc, e["id"]
    for name in RUN_LOGS.values():
        h = hashlib.sha256((LAB / name).read_bytes()).hexdigest()
        assert f"`{name}` {h[:8]}…{h[-4:]}" in doc, name
    for ch in EXTRA:
        assert f"| `{ch}` |" in doc, ch
    play = (ROOT / "docs" / "ATTACKER-PLAYBOOK.md").read_text(encoding="utf-8")
    sect = play.split("### Channels the policy forgot", 1)[1].split("\n### ", 1)[0]
    for ch in EXTRA:
        assert f"`{ch}`" in sect, ch
