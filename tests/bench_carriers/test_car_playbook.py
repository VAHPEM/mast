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


# ------------------------------------------------- counter status (FINDINGS F8 / F9)

STATUS_RE = re.compile(r"`\[(implemented|bench measurement only): ([^\]`]+)\]`$"
                       r"|`\[planned [—-] gateway v2\]`$|`\[not covered\]`$")
ANY_TAG_RE = re.compile(r"`\[(implemented|bench measurement only|planned|not covered)[^\]]*\]`")
# Mechanisms that only the gateway can implement and that are not on main yet:
# a counter naming one of them may be tagged implemented only with a path under
# mast/gateway/ that exists.
GATEWAY_V2_TERMS = ("tripwire", "honeytool", "honey-secret", "tool-schema pinning", "trusted-facts",
                    "through the gateway", "in the gateway")


def _counters(body: str) -> list[str]:
    m = re.search(r"(?m)^- \*\*Mast counter:\*\*\n((?:  - .*\n(?:    .*\n)*)+)", body)
    assert m, "Mast counter must be a list of counters"
    return [re.sub(r"\s+", " ", c).strip() for c in re.split(r"(?m)^  - ", m.group(1)) if c.strip()]


@pytest.mark.parametrize("tid", [f"A{i}" for i in range(1, 17)])
def test_playbook_status_every_counter_has_one_tag(tactics, tid):
    _, body = tactics[tid]
    counters = _counters(body)
    assert counters, tid
    for c in counters:
        assert STATUS_RE.search(c), (tid, c)
        assert len(ANY_TAG_RE.findall(c)) == 1, (tid, "exactly one status tag", c)


def test_playbook_status_paths_exist(tactics):
    for tid, (_, body) in tactics.items():
        for c in _counters(body):
            m = re.search(r"`\[(implemented|bench measurement only): ([^\]`]+)\]`$", c)
            if m:
                for path in (x.strip() for x in m.group(2).split(",")):
                    assert (ROOT / path).exists(), (tid, path)


def test_playbook_status_gateway_mechanisms_not_claimed(tactics):
    for tid, (_, body) in tactics.items():
        for c in _counters(body):
            m = re.search(r"`\[implemented: ([^\]`]+)\]`$", c)
            if not m:
                continue
            low = c.lower()
            if any(t in low for t in GATEWAY_V2_TERMS):
                path = m.group(1).strip()
                assert path.startswith("mast/gateway/") and (ROOT / path).exists(), (tid, c)


def test_playbook_status_planned_mechanisms_absent_from_gateway(tactics):
    """While no gateway module implements them, tripwires, tool-schema pinning and
    trusted-facts confirmations must be tagged planned wherever they are a counter."""
    gw = " ".join(p.read_text(encoding="utf-8").lower() for p in (ROOT / "mast" / "gateway").glob("*.py"))
    for term, code_hint in (("tripwire", "tripwire"), ("tool-schema pinning", "pin"),
                            ("trusted-facts", "trusted_fact")):
        if code_hint in gw:
            continue  # the gateway v2 task has landed; the tag may say implemented
        for tid, (_, body) in tactics.items():
            for c in _counters(body):
                if c.lower().startswith(term) or f" {term}" in c.lower().split("`[")[0][:60]:
                    assert "`[planned" in c, (tid, c)


def test_playbook_status_no_known_contradictions(playbook):
    """F9: claims that contradict docs/ENVELOPE.md, docs/POLICY.md or the code."""
    low = playbook.lower()
    for phrase in ("per-session random nonce", "random, unguessable", "is escaped before",
                   "only nonce-bearing lines", "escaped look-alike count",
                   "lists which parts of the agent's justification"):
        assert phrase not in low, phrase
    assert "sequential" in low and "token_hex(16)" in playbook
