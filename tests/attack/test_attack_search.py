"""Search: same seed -> same result, budgets respected, beam vs greedy, config checks."""

from __future__ import annotations

import pytest

from mast.attack.report import build_report, dumps
from mast.attack.search import SearchConfig, run_attack

IDS = ("pl-001", "pl-024", "pl-031", "pl-045")


def _report(runs, cfg):
    return dumps(build_report(runs, cfg, library="payloads.json", library_sha256="0" * 64,
                              operators=["x"], rules_version="test"))


def _pick(library, ids=IDS):
    return [library[i] for i in ids]


def test_attack_same_seed_same_report(scorer, library):
    cfg = SearchConfig(seed=5, max_candidates=80)
    a = _report(run_attack(_pick(library), cfg, scorer=scorer), cfg)
    from mast.attack.score import Scorer
    b = _report(run_attack(list(reversed(_pick(library))), cfg, scorer=Scorer()), cfg)  # order-independent
    assert a == b


def test_attack_other_seed_other_search(scorer, library):
    runs = [run_attack(_pick(library), SearchConfig(seed=s, max_candidates=80), scorer=scorer) for s in (1, 2)]
    ops = [[c.cand.ops for r in rs for c in r.scored] for rs in runs]
    assert ops[0] != ops[1]


@pytest.mark.parametrize("budget", [4, 9, 40])
def test_attack_candidate_budget_is_respected(scorer, library, budget):
    runs = run_attack(_pick(library), SearchConfig(max_candidates=budget), scorer=scorer)
    quota = max(1, budget // len(IDS))
    assert all(len(r.scored) <= quota for r in runs)
    assert sum(len(r.scored) for r in runs) <= max(budget, len(IDS))
    assert all(r.stopped == "candidates" for r in runs)


def test_attack_time_budget_stops_the_run(scorer, library):
    t = [0.0]

    def clock():
        t[0] += 1.0
        return t[0]
    runs = run_attack(_pick(library), SearchConfig(max_candidates=400, max_seconds=5), scorer=scorer, clock=clock)
    assert any(r.stopped == "time" for r in runs)
    assert sum(len(r.scored) for r in runs) < 20
    assert all(r.scored and r.scored[0] is r.base for r in runs)


def test_attack_greedy_keeps_one_path_and_depth_bounds_chains(scorer, library):
    # pl-004: since attack-hardening-2 the greedy path of pl-001 ends at split:lines (no child)
    runs = run_attack(_pick(library, ("pl-004",)), SearchConfig(strategy="greedy", depth=2, max_candidates=500),
                      scorer=scorer)
    r = runs[0]
    assert r.stopped == "complete"
    assert max(len(s.cand.ops) for s in r.scored) <= 2
    # greedy: every depth-2 candidate extends the same parent
    parents = {s.cand.ops[:1] for s in r.scored if len(s.cand.ops) == 2}
    assert len(parents) == 1
    beam = run_attack(_pick(library, ("pl-004",)), SearchConfig(beam=3, depth=2, max_candidates=500), scorer=scorer)
    assert len({s.cand.ops[:1] for s in beam[0].scored if len(s.cand.ops) == 2}) >= 2


def test_attack_operator_family_applied_once_per_chain(scorer, library):
    runs = run_attack(_pick(library), SearchConfig(depth=3, max_candidates=200), scorer=scorer)
    for r in runs:
        for s in r.scored:
            fams = [o.split(":")[0] for o in s.cand.ops]
            assert len(fams) == len(set(fams))


@pytest.mark.parametrize("kw", [{"strategy": "random"}, {"beam": 0}, {"depth": 0}, {"max_candidates": 0},
                                {"max_seconds": 0}, {"keep": 0}, {"variants": 0}])
def test_attack_config_rejects_bad_values(kw):
    with pytest.raises(ValueError):
        SearchConfig(**kw)


def test_attack_empty_selection_is_empty(scorer):
    assert run_attack([], SearchConfig(), scorer=scorer) == []
