"""Cross-platform determinism check (docs/SEMANTIC.md, "Determinism"): prints the digests of the
logits, scores and findings of the shipped model over the golden corpus. Needs only the standard
library, so it runs in a bare python:3.12-slim container:

    python -I tests/semantic/sem_xcheck.py
"""

import hashlib
import json
import os
import platform
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(os.path.dirname(HERE)), HERE]

from sem_golden import GOLDEN_DIGEST, corpus, digest  # noqa: E402

from mast import semantic  # noqa: E402

d = digest()
scores = hashlib.sha256(json.dumps([semantic.score(t) for t in corpus()]).encode()).hexdigest()
finds = hashlib.sha256(repr([semantic.scan(t, threshold=0.0) for t in corpus()]).encode()).hexdigest()
print(platform.machine(), platform.system(), sys.version.split()[0],
      "PYTHONHASHSEED", os.environ.get("PYTHONHASHSEED"))
print("logit digest", d, "golden match", d == GOLDEN_DIGEST)
print("score digest", scores)
print("finding digest", finds)
sys.exit(0 if d == GOLDEN_DIGEST else 1)
