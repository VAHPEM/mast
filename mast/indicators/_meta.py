"""Read-only rule metadata for display (analyst UI, gateway annotations)."""

from __future__ import annotations

from ._engine import ruleset


def _as_dict(r) -> dict:
    return {
        "rule_id": r.id, "family": r.family, "severity": r.severity, "lang": r.lang,
        "tactics": list(r.tactics), "title": r.title, "kind": r.kind,
    }


def rule_info(rule_id: str) -> dict | None:
    """Metadata of one rule (title, tactics, ...) or None for an unknown id."""
    r = ruleset().by_id.get(rule_id)
    return None if r is None else _as_dict(r)


def list_rules() -> list[dict]:
    """Metadata of every rule, sorted by rule id."""
    return [_as_dict(r) for r in ruleset().rules]
