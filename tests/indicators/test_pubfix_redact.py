"""The indicator sweep records carry no vendor system strings, only a short prefix and a hash.

The sweeps (fixtures/results/*sweep*.txt) scanned macOS dyld_shared_cache files and Windows
System32. Each string they found is cut to <= 32 characters (of its repr) plus the SHA-256 of the
whole string (fixtures/results/README.md); counts, rule ids and file names stay as the run
printed them. The regression strings in test_ind_precision_sweeps.py are look-alikes written
for Mast, not the strings found."""

import ast
import hashlib
import re
import subprocess
from pathlib import Path

from tests.indicators.test_ind_precision_sweeps import BENIGN_SWEEP_CASES, BENIGN_SWEEP_STRINGS

ROOT = Path(__file__).resolve().parents[2]
RES = Path(__file__).parent / "fixtures" / "results"
SWEEPS = sorted(RES.glob("*sweep*.txt"))
QUOTED = re.compile(r"^\s+['\"]")
REDACTED = re.compile(r"^ {5}(?P<p>'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")(?P<cut>\.\.\.)?"
                      r" sha256=(?P<h>[0-9a-f]{64}) chars=(?P<n>\d+)$")

# per file: number of quoted strings, and sha256[:16] of every other line, as the run wrote them
RECORDS = {
    "dyld_arm64e01_sweep_attack_hardening.txt": (2, "ed60fc165dd3d510"),
    "dyld_arm64e01_sweep_attack_hardening2.txt": (2, "a246af84ef5fd0ce"),
    "dyld_arm64e01_sweep_precision.txt": (2, "6f84a148fc531a5e"),
    "dyld_arm64e01_sweep_review_round2.txt": (28, "de8ef6f6f8d963b9"),
    "dyld_x86_64_01_sweep_attack_hardening.txt": (0, "d8ea59e81d13a7f5"),
    "dyld_x86_64_01_sweep_attack_hardening2.txt": (0, "794ce81835bf9104"),
    "dyld_x86_64_01_sweep_precision.txt": (0, "873b10ff355acf38"),
    "win_system32_sweep_attack_hardening.txt": (12, "604c89aecd577b37"),
    "win_system32_sweep_attack_hardening2.txt": (12, "e465c25b901f5720"),
    "win_system32_sweep_precision.txt": (12, "a9988eed271fa4f1"),
}

# sha256[:16] of the 28 vendor strings the regression test used before the look-alikes
REPLACED = {
    "a8f93aa8d5f5eb7b", "707c510162787a4a", "34962aa8a6f4620c", "37a23ab3e26b9fc9",
    "114ccf92d7fbc460", "efc21fc58ba345d4", "0c5f293715b69bb2", "a24b5f40f09f1fac",
    "10cc7aeee3215e15", "aa0447998967c353", "28b2b01022be3a6c", "521ae89650b4a2eb",
    "706ac95ed933e6db", "497f9f6711d7aa0b", "d5f5c7ebedb9fc43", "139dcab6835088be",
    "9249470f90858496", "87548695caea2973", "f9191b674494ddfc", "acb5618cf2fcfaba",
    "2ce98f7fa4fa1400", "cbcf927a124bd73a", "87e37269aaf65e93", "3021fed0e7c9d000",
    "75281f30ef24cc60", "e8edd6aac2a29a7e", "dddf322fe2901575", "44b6e4a7e0f6c2db",
}

# words that occur only past the 32-character prefix of the vendor strings found by the sweeps
MARKERS = [
    "bypassing abuse control", "allowing suggestion", "Bypassing filtering for debug",
    "specialToken.chat.component", "conversationControlsViewController", "controlsView recipe",
    "has already been finalized", "MessagesFlowDelegatePlugin out-of-context",
    "may be impersonating", "git lfs assets", "homeKitDispatcher", "homeManagerDid",
    "didRemoveHome", "authorize multiple times from the same account",
    "activity attempted to be subscribed", "No further action is required.\\nWindows",
    "LazyAtta", "SetSDKVersion is only available", "StablePowerState is only available",
    "WindowsPowershell\\\\Modules", "<OSNAME>", "stop retrying", "unless the user has allowed through",
    "Create the message\\nSkip existing", "setPrototypeOf", "automatic unlock, BitLocker",
    "will check if should bypass restrictions when saving", "develop menu sandbox extension",
    "neighbor tiles strokes", "Chkdsk was successfully checked", "GPGKC=47987",
]


def _tracked_text_files():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "docs", "tests", "bench",
                          "LICENSING.md", "NOTICE"], cwd=ROOT, capture_output=True, text=True,
                         check=True).stdout.split("\n")
    for name in filter(None, out):
        p = ROOT / name
        if p.is_file() and p.suffix in {".txt", ".md", ".py", ".json", ".jsonl", ".log", ""}:
            yield p


def test_pubfix_redact_sweep_records_hold_prefix_and_hash_only():
    assert {p.name for p in SWEEPS} == set(RECORDS)
    for p in SWEEPS:
        lines = p.read_text(encoding="utf-8").split("\n")
        assert lines[0].startswith("# redacted: "), p.name
        assert "README.md" in lines[0] and len(lines[0]) <= 200, p.name
        quoted = [ln for ln in lines[1:] if QUOTED.match(ln)]
        assert len(quoted) == RECORDS[p.name][0], p.name
        for ln in quoted:
            m = REDACTED.match(ln)
            assert m, (p.name, ln)
            prefix = ast.literal_eval(m["p"])
            assert len(repr(prefix)) - 2 <= 32, (p.name, ln)
            assert (int(m["n"]) > len(prefix)) == bool(m["cut"]), (p.name, ln)
            assert int(m["n"]) >= len(prefix), (p.name, ln)


def test_pubfix_redact_counts_rule_ids_and_names_unchanged():
    for p in SWEEPS:
        lines = p.read_text(encoding="utf-8").split("\n")[1:]
        rest = "\n".join(ln for ln in lines if not QUOTED.match(ln))
        assert hashlib.sha256(rest.encode()).hexdigest()[:16] == RECORDS[p.name][1], p.name


def test_pubfix_redact_no_vendor_string_left_in_docs_tests_bench():
    me = Path(__file__).resolve()
    hits = []
    for p in _tracked_text_files():
        if p.resolve() == me:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        hits += [(str(p.relative_to(ROOT)), m) for m in MARKERS if m in text]
    assert not hits, hits


def test_pubfix_redact_regression_strings_are_look_alikes():
    assert len(BENIGN_SWEEP_CASES) == len(REPLACED) == 28
    digests = {hashlib.sha256(t.encode()).hexdigest()[:16] for t in BENIGN_SWEEP_STRINGS}
    assert not digests & REPLACED
    rules = {r for _t, old, now in BENIGN_SWEEP_CASES for r in (old, now) if r}
    assert {"MAST-AIE-001", "MAST-AIE-002", "MAST-AIE-301", "MAST-AIE-401", "MAST-AIE-609",
            "MAST-AIE-801"} <= rules
