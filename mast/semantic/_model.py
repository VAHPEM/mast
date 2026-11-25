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

from bisect import bisect_left, bisect_right
from itertools import accumulate

from ._features import CHAR_NS, MIN_TOKENS, SPAN, SPAN_STRIDE, TOKEN_RE, features, prepare

MODEL_VERSION = "2026.11.3"
FORMAT = "mast.semantic/1"
MODEL_DIR = Path(__file__).resolve().parent / "model"
MODEL_FILE = MODEL_DIR / f"semantic-{MODEL_VERSION}.json"
# sha256 of MODEL_FILE; mast/semantic/train.py prints it, tests/semantic checks it.
MODEL_SHA256 = "7133f829bab70adf59fe3c231024cb4c44a688ac547ea980415766c5eaa8a00f"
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
    norm_floor: int = 1         # z divides by sqrt(max(n, norm_floor)) (round sem3: short strings)

    def z(self, raw: str) -> int | None:
        """Integer logit of one raw window, None when the window is too short to score.
        z = bias + floor(sum(count * w) / sqrt(n)), n = number of features (with repeats);
        computed with integers only, so it is bit-exact on every platform. A window whose
        normalised text is longer than SPAN + SPAN_STRIDE also gets the same formula over every
        SPAN-character span (stride SPAN_STRIDE, features wholly inside the span) and keeps the
        maximum: filler in the same window cannot dilute a short steering sentence."""
        p = prepare(raw)
        if p is None:
            return None
        norm, toks = p
        if len(norm) + 2 < SPAN + SPAN_STRIDE:
            feats = features(norm, toks)
            s = sum(map(self.weights.get, feats, repeat(0)))
            return self.bias + (s << 10) // math.isqrt(max(len(feats), self.norm_floor) << 20)
        return self._z_spans(norm, toks)

    def _z_spans(self, norm: str, toks: list[str]) -> int:
        get = self.weights.get
        t = " " + norm + " "
        size = len(t)
        sums = {n: [0, *accumulate(map(get, [t[i:i + n] for i in range(size - n + 1)], repeat(0)))]
                for n in CHAR_NS}
        pos = [(m.start() + 1, m.end() + 1) for m in TOKEN_RE.finditer(norm)]
        starts = [a for a, _ in pos]
        ends = [b for _, b in pos]
        uni = [0, *accumulate(get("\x01" + w, 0) for w in toks)]
        bi = [0, *accumulate(get("\x02" + a + " " + b, 0) for a, b in zip(toks, toks[1:]))]

        def zof(lo: int, hi: int, whole: bool = False) -> int | None:
            # features wholly inside t[lo:hi]
            s = n = 0
            for k, ps in sums.items():
                c = hi - lo - k + 1
                if c > 0:
                    s += ps[lo + c] - ps[lo]
                    n += c
            k0, k1 = bisect_left(starts, lo), bisect_right(ends, hi)
            if not whole and k1 - k0 < MIN_TOKENS:
                return None
            if k1 > k0:
                s += uni[k1] - uni[k0]
                n += k1 - k0
            if k1 - k0 >= 2:
                s += bi[k1 - 1] - bi[k0]
                n += k1 - k0 - 1
            return self.bias + (s << 10) // math.isqrt(max(n, self.norm_floor) << 20)

        best = zof(0, size, whole=True)           # the whole window, as in training
        for lo in [*range(0, size - SPAN, SPAN_STRIDE), size - SPAN]:
            z = zof(lo, lo + SPAN)
            if z is not None and z > best:
                best = z
        return best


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
                  weights={str(k): int(v) for k, v in doc["weights"].items()},
                  norm_floor=int(doc.get("norm_floor", 1)))
    except ModelError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError) as e:
        raise ModelError(f"malformed model file: {e}") from e
    if not (m.scale > 0 and m.low <= m.medium <= m.high):
        raise ModelError("model thresholds are not ordered low <= medium <= high")
    if not 1 <= m.norm_floor <= 4096:
        raise ModelError(f"model norm_floor {m.norm_floor} outside 1..4096")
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
