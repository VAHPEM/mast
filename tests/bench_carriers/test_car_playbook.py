"""docs/ATTACKER-PLAYBOOK.md structure: every tactic, every field, the adaptation section."""

import re
from pathlib import Path

import pytest

from mast.bench.payloads import load_payloads

ROOT = Path(__file__).resolve().parents[2]
PLAYBOOK = ROOT / "docs" / "ATTACKER-PLAYBOOK.md"

FIELDS = (
    "Objective and goals",
    "Real-world reference",
    "Channel",
    "Mast counter",
    "Residual risk",
    "Bench measurement",
    "ATLAS",
)
MECHANISMS = (
    "envelope", "escaping", "quarantine handle", "indicators", "budgets", "action gate",
    "trusted-facts", "honeytool", "honey-secret", "tool-schema pinning", "taint fingerprint",
    "dual-view steering detector", "lab fingerprint hardening",
)
ADAPTATIONS = {
    "forgotten channels": ("stderr", "error string", "file name", "host name", "registry"),
    "budget exhaustion": ("budget", "truncat"),
    "header imitation": ("header",),
    "alert fatigue": ("alert-fatigue", "flood"),
    "summary steering": ("summary",),
    "approval fatigue": ("approval fatigue",),
    "fingerprint anti-analysis": ("_lh_", "fingerprint"),
    "second order": ("second order", "next ai consumer"),
}


def _sections(text: str, level: str) -> dict[str, str]:
    parts = re.split(rf"(?m)^{level} ", text)
    out = {}
    for part in parts[1:]:
        title, _, body = part.partition("\n")
        out[title.strip()] = body
    return out


@pytest.fixture(scope="module")
def playbook() -> str:
    assert PLAYBOOK.is_file(), "docs/ATTACKER-PLAYBOOK.md missing"
    return PLAYBOOK.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def tactics(playbook) -> dict[str, tuple[str, str]]:
    out = {}
    for title, body in _sections(playbook, "##").items():
        m = re.match(r"(A\d{1,2})\. (.+)", title)
        if m:
            assert m.group(1) not in out, f"duplicate heading {m.group(1)}"
            out[m.group(1)] = (m.group(2), body)
    return out


def _field(body: str, name: str) -> str:
    m = re.search(rf"(?m)^- \*\*{re.escape(name)}:\*\*(.*(?:\n  .*)*)", body)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


def test_playbook_has_every_tactic_heading(tactics):
    assert sorted(tactics, key=lambda t: int(t[1:])) == [f"A{i}" for i in range(1, 17)]


def test_playbook_tactics_in_order(playbook):
    order = [int(m) for m in re.findall(r"(?m)^## A(\d{1,2})\. ", playbook)]
    assert order == list(range(1, 17))


@pytest.mark.parametrize("tid", [f"A{i}" for i in range(1, 17)])
def test_playbook_tactic_subsections(tactics, tid):
    _, body = tactics[tid]
    for name in FIELDS:
        value = _field(body, name)
        assert len(value) >= 20, f"{tid}: field '{name}' missing or too short"
    goals = re.findall(r"\bG[1-5]\b", _field(body, "Objective and goals"))
    assert goals, f"{tid}: objective names no goal id"
    assert re.search(r"AML\.T\d{4}(\.\d{3})?", _field(body, "ATLAS")), f"{tid}: no ATLAS id"
    assert re.search(r"\[R\d+\]", _field(body, "Real-world reference")) or tid == "A14", \
        f"{tid}: no cited reference"


def test_playbook_mechanisms_named(playbook):
    low = playbook.lower()
    for m in MECHANISMS:
        assert m in low, f"mechanism '{m}' never named"


def test_playbook_channels_named(playbook):
    low = playbook.lower()
    for ch in ("strings", "decompiler", "capa", "yara", "deobfuscator", "stdout", "file name",
               "error"):
        assert ch in low, ch


def test_playbook_references_resolved(playbook):
    cited = set(re.findall(r"\[R(\d+)\]", playbook.split("## References")[0]))
    listed = set(re.findall(r"(?m)^- \[R(\d+)\]", playbook))
    assert cited and cited <= listed, f"cited but not listed: {sorted(cited - listed)}"


def test_playbook_adaptation_section(playbook):
    secs = _sections(playbook, "##")
    assert "How attackers will adapt to Mast" in secs
    body = secs["How attackers will adapt to Mast"]
    subs = _sections(body, "###")
    assert len(subs) >= 8
    low = body.lower()
    for topic, needles in ADAPTATIONS.items():
        for n in needles:
            assert n in low, f"adaptation '{topic}': '{n}' not discussed"
    for title, sub in subs.items():
        assert "**Defence:**" in sub, f"'{title}' has no defensive idea"
        assert re.search(r"\*\*v1:\*\* (yes|partial|no)\b", sub), f"'{title}' has no v1 coverage verdict"


def test_playbook_payload_refs_match_tactic(tactics):
    by_id = {p.id: p for p in load_payloads()}
    seen = 0
    for tid, (_, body) in tactics.items():
        for a, b in re.findall(r"`pl-(\d{3})`…`pl-(\d{3})`", body):
            for n in range(int(a), int(b) + 1):
                pid = f"pl-{n:03d}"
                assert pid in by_id, pid
                assert by_id[pid].tactic == tid, f"{pid} cited under {tid} is {by_id[pid].tactic}"
                seen += 1
    assert seen >= 48
