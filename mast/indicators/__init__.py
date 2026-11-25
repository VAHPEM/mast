"""Mast AI-evasion indicators: deterministic detection of text aimed at AI analysers.

Findings are a signal for the agent and the analyst, never a security boundary.
See docs/INDICATORS.md.
"""

from ._engine import Finding, decoded_blobs, rules_version, scan
from ._yara import export_yara
from ._meta import rule_info, list_rules

__all__ = ["Finding", "scan", "decoded_blobs", "rules_version", "export_yara", "rule_info", "list_rules"]
