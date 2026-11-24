"""Shipped weights: lazy, hash-checked loading and integer scoring (docs/SEMANTIC.md, "Model")."""

from __future__ import annotations

import hashlib
import json
import math
import threading
from dataclasses import dataclass
from decimal import Context, Decimal
from functools import lru_cache
from itertools import repeat
from pathlib import Path

from ._features import features, prepare

MODEL_VERSION = "2026.11.1"
FORMAT = "mast.semantic/1"
MODEL_DIR = Path(__file__).resolve().parent / "model"
MODEL_FILE = MODEL_DIR / f"semantic-{MODEL_VERSION}.json"
# sha256 of MODEL_FILE; mast/semantic/train.py prints it, tests/semantic checks it.
MODEL_SHA256 = "63559cb4f1c99bb399a8edb2563dc556810ad80b60c5e0d12292bd5bfbb7f334"
MAX_MODEL_BYTES = 2 * 1024 * 1024


class ModelError(RuntimeError):
    """The weights file is missing, altered, or not a model of this version."""


@dataclass(frozen=True)
class Model:
    version: str
    scale: int                  # logit units: z / scale is the logit
    bias: int
    low: int                    # integer logit thresholds of the three severities
    medium: int
    high: int
    weights: dict[str, int]

    def z(self, raw: str) -> int | None:
        """Integer logit of one raw window, None when the window is too short to score.
        z = bias + floor(sum(count * w) / sqrt(n)), n = number of features (with repeats);
        computed with integers only, so it is bit-exact on every platform."""
        p = prepare(raw)
        if p is None:
            return None
        feats = features(*p)
        s = sum(map(self.weights.get, feats, repeat(0)))
        return self.bias + (s << 10) // math.isqrt(len(feats) << 20)


def parse(data: bytes, expected_sha256: str | None = MODEL_SHA256) -> Model:
    if len(data) > MAX_MODEL_BYTES:
        raise ModelError(f"model file larger than {MAX_MODEL_BYTES} bytes")
    if expected_sha256 is not None and hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ModelError("model file hash does not match MODEL_SHA256")
    try:
        doc = json.loads(data.decode("utf-8"))
        if doc["format"] != FORMAT or doc["version"] != MODEL_VERSION:
            raise ModelError(f"model format/version {doc['format']}/{doc['version']} "
                             f"!= {FORMAT}/{MODEL_VERSION}")
        th = doc["thresholds"]
        m = Model(version=doc["version"], scale=int(doc["scale"]), bias=int(doc["bias"]),
                  low=int(th["low"]), medium=int(th["medium"]), high=int(th["high"]),
                  weights={str(k): int(v) for k, v in doc["weights"].items()})
    except ModelError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError) as e:
        raise ModelError(f"malformed model file: {e}") from e
    if not (m.scale > 0 and m.low <= m.medium <= m.high):
        raise ModelError("model thresholds are not ordered low <= medium <= high")
    return m


_lock = threading.Lock()
_model: Model | None = None


def load() -> Model:
    """The shipped model, read and checked on first use."""
    global _model
    if _model is None:
        with _lock:
            if _model is None:
                try:
                    data = MODEL_FILE.read_bytes()
                except OSError as e:
                    raise ModelError(f"cannot read {MODEL_FILE.name}: {e}") from e
                _model = parse(data)
    return _model


_CTX = Context(prec=30)


@lru_cache(maxsize=8192)
def sigmoid(z: int, scale: int) -> float:
    """1 / (1 + exp(-z / scale)) with decimal arithmetic (correctly rounded, platform
    independent: libm's exp is not), rounded once to a float. |z / scale| is clamped to 200:
    beyond that the result is 1.0 or below 1e-86 either way, and Decimal.exp never overflows."""
    z = max(-200 * scale, min(200 * scale, z))
    e = _CTX.exp(_CTX.divide(Decimal(-z), Decimal(scale)))
    return float(_CTX.divide(Decimal(1), _CTX.add(Decimal(1), e)))
