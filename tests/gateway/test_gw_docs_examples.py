"""The policy examples in the docs and examples/ parse (a key after a [table] header belongs to
that table in TOML; a misplaced example would silently configure the wrong thing)."""
import re
import tomllib
from pathlib import Path

import pytest

from mast.policy import load_policy, parse_policy

REPO = Path(__file__).resolve().parents[2]


def test_docs_policy_md_main_example_parses():
    s = (REPO / "docs/POLICY.md").read_text(encoding="utf-8")
    blk = re.search(r"```toml\n(.*?)```", s, re.S).group(1)
    p = parse_policy(tomllib.loads(blk))
    assert p.pinning == "enforce" and p.gate.options == {} and p.tripwire.on_trip == "deny"


@pytest.mark.parametrize("path", sorted((REPO / "examples").glob("*.toml")), ids=lambda p: p.name)
def test_docs_examples_parse(path, monkeypatch):
    p = load_policy(path)
    assert p.upstreams
