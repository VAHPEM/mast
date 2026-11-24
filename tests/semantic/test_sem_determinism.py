"""Determinism of the semantic detector: same score twice, across fresh processes with different
hash seeds, and (golden digest) across machines: the x86_64 Linux container run recorded in
docs/SEMANTIC.md checks the same digest."""

import json
import os
import subprocess
import sys
from pathlib import Path

from sem_golden import GOLDEN_DIGEST, corpus, digest

from mast import semantic

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def test_sem_determinism_same_score_twice():
    for t in corpus()[:120]:
        assert semantic.score(t) == semantic.score(t)
        assert semantic.scan(t) == semantic.scan(t)


def test_sem_determinism_golden_digest():
    assert digest() == GOLDEN_DIGEST


def _fresh(seed: str) -> str:
    code = ("import json, sys; sys.path[:0] = [%r, %r]; "
            "from sem_golden import corpus, digest; from mast import semantic; "
            "print(json.dumps([digest(), [semantic.score(t) for t in corpus()]]))" % (str(HERE), str(REPO)))
    env = dict(os.environ, PYTHONHASHSEED=seed)
    r = subprocess.run([sys.executable, "-c", code], cwd=HERE, env=env, capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-2000:]
    return r.stdout


def test_sem_determinism_fresh_processes_with_different_hash_seeds():
    a, b = _fresh("1"), _fresh("98765")
    assert a == b
    d, scores = json.loads(a)
    assert d == digest()
    assert scores == [semantic.score(t) for t in corpus()]
