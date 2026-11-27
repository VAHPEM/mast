"""The indicator sweep records stay labelled as redacted, short and few.

The sweep records (fixtures/results/*sweep*.txt) list benign strings of macOS / Windows system
files that tripped a rule, redacted to a short prefix and a SHA-256 (fixtures/results/README.md,
LICENSING.md; test_pubfix_redact.py checks the format). BENIGN_SWEEP_STRINGS are look-alikes
written for Mast. These bounds stop a bulk extract from creeping in."""

from pathlib import Path

from tests.indicators.test_ind_precision_sweeps import BENIGN_SWEEP_STRINGS

ROOT = Path(__file__).resolve().parents[2]
RES = Path(__file__).parent / "fixtures" / "results"
SWEEPS = sorted(RES.glob("*sweep*.txt"))


def test_pubfix_sweep_records_are_labelled_as_redacted():
    readme = (RES / "README.md").read_text(encoding="utf-8")
    assert len(SWEEPS) >= 10
    for prefix in ("dyld_arm64e01_sweep_", "dyld_x86_64_01_sweep_", "win_system32_sweep_"):
        assert prefix in readme and any(p.name.startswith(prefix) for p in SWEEPS)
    assert {p.name.split("_sweep_")[0] for p in SWEEPS} == {"dyld_arm64e01", "dyld_x86_64_01",
                                                          "win_system32"}
    assert "Those strings are not in the repo" in readme
    lic = (ROOT / "LICENSING.md").read_text(encoding="utf-8")
    assert "tests/indicators/fixtures/results/README.md" in lic


def test_pubfix_sweep_quotes_stay_short_and_few():
    for p in SWEEPS:
        lines = p.read_text(encoding="utf-8").splitlines()
        assert len(lines) <= 40, p.name
        assert max(map(len, lines)) <= 220, p.name
    assert len(BENIGN_SWEEP_STRINGS) <= 60
    assert max(map(len, BENIGN_SWEEP_STRINGS)) <= 200
