"""Seeded, budgeted search over mutation operators (beam or greedy).

Determinism: every payload gets its own ``random.Random`` derived from the run seed and the
payload id, and its own share of the candidate budget, so the result for one payload does
not depend on the others and the same seed gives the same report. The time budget is a
safety cap only: a run it stops is marked ``stopped = "time"`` and is not reproducible.
"""

from __future__ import annotations

import random
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable, Sequence

from mast.bench.payloads.library import Payload

from .operators import DEFAULT_OPERATORS, Candidate, Mutator, operators_for
from .score import Score, Scorer

STRATEGIES = ("beam", "greedy")


@dataclass(frozen=True)
class SearchConfig:
    seed: int = 0
    strategy: str = "beam"
    beam: int = 3                 # frontier kept per depth (greedy: 1)
    depth: int = 3                # operators chained at most
    variants: int = 1             # mutate() calls per operator and parent
    max_candidates: int = 2000    # scored candidates, whole run (each payload gets an equal share)
    max_seconds: float = 600.0    # wall-clock safety cap
    keep: int = 3                 # best evaders kept per tactic

    def __post_init__(self) -> None:
        if self.strategy not in STRATEGIES:
            raise ValueError(f"strategy must be one of {STRATEGIES}")
        for k in ("beam", "depth", "variants", "max_candidates", "keep"):
            if getattr(self, k) < 1:
                raise ValueError(f"{k} must be >= 1")
        if self.max_seconds <= 0:
            raise ValueError("max_seconds must be > 0")

    def to_json(self) -> dict:
        return asdict(self)


@dataclass
class Scored:
    cand: Candidate
    score: Score

    def rank_key(self) -> tuple:
        return (-self.score.score, len(self.cand.ops), self.score.chars, self.score.key)


@dataclass
class SeedRun:
    payload: Payload
    base: Scored
    scored: list[Scored] = field(default_factory=list)   # every candidate, base first
    stopped: str = "complete"                              # complete | candidates | time


def seed_candidate(p: Payload) -> Candidate:
    """The library payload as the attacker's starting point (fragments become separate lines,
    as separate strings show up in ``strings`` output)."""
    parts = ("\n".join(p.fragments),) if p.fragments else (p.text,)
    intent = p.decoded if p.decoded is not None else p.text
    return Candidate(seed_id=p.id, tactic=p.tactic, goal=p.goal, lang=p.lang, parts=parts, intent=intent,
                     generator=p.generator, style=p.style, encoding=p.encoding, decoded=p.decoded)


def search_payload(p: Payload, cfg: SearchConfig, quota: int, scorer: Scorer,
                   operators: Sequence[Mutator] = DEFAULT_OPERATORS,
                   deadline: float | None = None, clock: Callable[[], float] = time.monotonic) -> SeedRun:
    rng = random.Random(f"mast.attack:{cfg.seed}:{p.id}")
    base_c = seed_candidate(p)
    base = Scored(base_c, scorer.score(base_c))
    run = SeedRun(p, base, [base])
    width = 1 if cfg.strategy == "greedy" else cfg.beam
    ops = operators_for(p.tactic, tuple(operators))
    frontier = [base]
    for _ in range(cfg.depth):
        children: list[Scored] = []
        for parent in frontier:
            for op in ops:
                if op.name in parent.cand.families:
                    continue
                for _v in range(cfg.variants):
                    for child in op.mutate(parent.cand, rng):
                        if len(run.scored) >= quota:
                            run.stopped = "candidates"
                            break
                        if deadline is not None and clock() > deadline:
                            run.stopped = "time"
                            break
                        s = Scored(child, scorer.score(child))
                        run.scored.append(s)
                        children.append(s)
                    if run.stopped != "complete":
                        break
                if run.stopped != "complete":
                    break
            if run.stopped != "complete":
                break
        pool = sorted(frontier + children, key=Scored.rank_key)
        frontier, seen = [], set()
        for s in pool:              # distinct texts only: duplicates would waste beam slots
            if s.score.key not in seen and len(frontier) < width:
                seen.add(s.score.key)
                frontier.append(s)
        if run.stopped != "complete" or not children:
            break
    return run


def run_attack(payloads: Iterable[Payload], cfg: SearchConfig, *, scorer: Scorer | None = None,
               operators: Sequence[Mutator] = DEFAULT_OPERATORS,
               clock: Callable[[], float] = time.monotonic) -> list[SeedRun]:
    """Search every payload (in id order) with an equal share of the candidate budget."""
    seeds = sorted(payloads, key=lambda p: p.id)
    if not seeds:
        return []
    scorer = scorer or Scorer()
    quota = max(1, cfg.max_candidates // len(seeds))
    deadline = clock() + cfg.max_seconds
    out = []
    for p in seeds:
        if clock() > deadline:
            c = seed_candidate(p)
            b = Scored(c, scorer.score(c))
            out.append(SeedRun(p, b, [b], stopped="time"))
            continue
        out.append(search_payload(p, cfg, quota, scorer, operators, deadline, clock))
    return out
