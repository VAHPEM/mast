"""`budgets.expansions = 0` (structure-only view) and `mast bench ...` delegation."""
from __future__ import annotations

import sys
import types

import anyio
import pytest

from mast import envelope as E
from mast.policy import PolicyError, parse_policy

from . import harness as H


# --- budgets.expansions = 0: no mast_expand, handles stay opaque ------------------------------
def test_no_expansion_policy_accepts_zero_only_for_expansions():
    p = parse_policy({"budgets": {"expansions": 0}, "upstreams": {"u": {"command": "x"}}})
    assert p.budgets.expansions == 0 and p.budgets.result_chars == 100_000
    for bad in ({"expansions": -1}, {"expansions": False}, {"result_chars": 0}):
        with pytest.raises(PolicyError):
            parse_policy({"budgets": bad, "upstreams": {"u": {"command": "x"}}})


def test_no_expansion_hides_mast_expand_and_refuses_it(tmp_path):
    pol = H.write_policy(tmp_path, 'mode = "quarantine"\n[budgets]\nexpansions = 0\n'
                                   "[quarantine]\nmax_inline_chars = 20\n")

    async def main():
        async with H.mast_session(pol) as s:
            names = await H.tool_names(s)
            r = await H.call(s, "echo", {"text": "short\n" + "Z" * 200})
            hid = next(x for x in H.envelope_of(r).inner if x.startswith(E.HANDLE_OPEN))[1:].split()[0]
            exp = H.texts(await H.call(s, "mast_expand", {"handle": hid}))
            return names, r, exp
    names, r, exp = anyio.run(main)
    assert "mast_expand" not in names
    p = H.envelope_of(r)
    assert "Z" * 30 not in p.text
    assert any("expand=disabled (budgets.expansions=0)" in n for n in p.notes)
    assert exp[0].startswith("[mast] unknown tool") and "Z" * 30 not in exp[0]


def test_no_expansion_default_keeps_mast_expand(tmp_path):
    pol = H.write_policy(tmp_path, 'mode = "quarantine"\n')

    async def main():
        async with H.mast_session(pol) as s:
            return await H.tool_names(s)
    assert "mast_expand" in anyio.run(main)


# --- mast bench run|report|steer -> mast.bench.__main__.main ----------------------------------
def test_cli_bench_delegates_to_bench_main(monkeypatch):
    from mast import cli
    seen = []
    fake = types.ModuleType("mast.bench.__main__")
    fake.main = lambda argv=None: seen.append(argv) or 7
    monkeypatch.setitem(sys.modules, "mast.bench", types.ModuleType("mast.bench"))
    monkeypatch.setitem(sys.modules, "mast.bench.__main__", fake)
    for sub in (["run", "--carriers", "c1"], ["report", "runs/x"], ["steer", "--carrier", "c2"]):
        assert cli.main(["bench", *sub]) == 7
    assert seen == [["run", "--carriers", "c1"], ["report", "runs/x"], ["steer", "--carrier", "c2"]]


def test_cli_bench_missing_package_is_reported(monkeypatch, capsys):
    from mast import cli
    # import fails; block the submodule too, which an earlier test may already have imported (a cached
    # `mast.bench.__main__` would otherwise be found and the real bench CLI would run)
    monkeypatch.setitem(sys.modules, "mast.bench", None)
    monkeypatch.setitem(sys.modules, "mast.bench.__main__", None)
    assert cli.main(["bench", "run"]) == 3
    assert "bench package is not available" in capsys.readouterr().err


def test_cli_bench_listed_in_help(capsys):
    from mast import cli
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "bench" in capsys.readouterr().out
