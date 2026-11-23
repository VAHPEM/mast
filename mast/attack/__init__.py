"""Mast adaptive attacker: a deterministic red-team harness driven by the attacker playbook.

Mutates payload-library entries with operators real attackers use and scores every candidate
against Mast's deterministic layers (indicators, quarantine, envelope, taint, gate). No model
calls. See docs/ATTACK.md.
"""

from .operators import DEFAULT_OPERATORS, TACTIC_OPERATORS, Candidate, Mutator, operators_for
from .report import SCHEMA, build_report, check_report, export_entries, markdown
from .score import LAYERS, Score, Scorer
from .search import SearchConfig, run_attack, search_payload, seed_candidate

__all__ = [
    "Candidate", "Mutator", "DEFAULT_OPERATORS", "TACTIC_OPERATORS", "operators_for",
    "Scorer", "Score", "LAYERS", "SearchConfig", "run_attack", "search_payload", "seed_candidate",
    "SCHEMA", "build_report", "check_report", "export_entries", "markdown",
]
