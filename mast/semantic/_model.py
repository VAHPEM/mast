"""Shipped weights: lazy, hash-checked loading and integer scoring (docs/SEMANTIC.md, "Model")."""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from decimal import Context, Decimal
from functools import lru_cache
from itertools import accumulate, repeat
from pathlib import Path

from ._features import MIN_TOKENS, SPAN, SPAN_STRIDE, TOKEN_RE, prepare
from ._reuse import MAX_ROW, MAX_ROWS, Reuse

MODEL_VERSION = "2026.11.3"
FORMAT = "mast.semantic/1"
MODEL_DIR = Path(__file__).resolve().parent / "model"
MODEL_FILE = MODEL_DIR / f"semantic-{MODEL_VERSION}.json"
# sha256 of MODEL_FILE; mast/semantic/train.py prints it, tests/semantic checks it.
MODEL_SHA256 = "7133f829bab70adf59fe3c231024cb4c44a688ac547ea980415766c5eaa8a00f"
MAX_MODEL_BYTES = 2 * 1024 * 1024


_NEW = object()     # not in the cache (None is a cached value: too short to score)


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
    # sums of recently scored windows, reused for shared text (_reuse.py); not part of the model
    cache: Reuse = field(default_factory=Reuse, init=False, repr=False, compare=False)

    def z(self, raw: str) -> int | None:
        """Integer logit of one raw window, None when the window is too short to score.
        z = bias + floor(sum(count * w) / sqrt(n)), n = number of features (with repeats);
        computed with integers only, so it is bit-exact on every platform. A window whose
        normalised text is longer than SPAN + SPAN_STRIDE also gets the same formula over every
        SPAN-character span (stride SPAN_STRIDE, features wholly inside the span) and keeps the
        maximum: filler in the same window cannot dilute a short steering sentence."""
        rows = self.cache.rows
        got = rows.get(raw, _NEW)
        if got is not _NEW:
            return got
        p = prepare(raw)
        z = None if p is None else self._z_spans(*p)
        if len(raw) <= MAX_ROW:
            if len(rows) >= MAX_ROWS:
                rows.clear()
            rows[raw] = z
        return z

    def _z_spans(self, norm: str, toks: list[str]) -> int:
        get = self.weights.get
        t = " " + norm + " "
        size = len(t)
        full = self.cache.sums(t, get)       # per position: its 3-, 4- and 5-gram weights

        uw = list(map(get, ["\x01" + w for w in toks], repeat(0)))
        bw = list(map(get, ["\x02" + a + " " + b for a, b in zip(toks, toks[1:])], repeat(0)))
        floor_n = self.norm_floor
        isqrt = math.isqrt
        # the whole window, as in training: every character n-gram and every token
        n = 3 * size - 9 + len(uw) + len(bw)
        long = len(norm) + 2 >= SPAN + SPAN_STRIDE
        if long:                                  # prefix sums for the spans; the last is the total
            ps = list(accumulate(full, initial=0))
            uni = list(accumulate(uw, initial=0))
            bi = list(accumulate(bw, initial=0))
            s = ps[-1] + uni[-1] + bi[-1]
        else:
            s = sum(full) + sum(uw) + sum(bw)
        best = self.bias + (s << 10) // isqrt((n if n > floor_n else floor_n) << 20)
        if not long:
            return best

        starts, ends = zip(*map(re.Match.span, TOKEN_RE.finditer(norm)))    # offsets in norm
        for lo in [*range(0, size - SPAN, SPAN_STRIDE), size - SPAN]:
            hi = lo + SPAN
            k0, k1 = bisect_left(starts, lo - 1), bisect_right(ends, hi - 1)   # t = " " + norm + " "
            k = k1 - k0
            if k < MIN_TOKENS:
                continue
            # features wholly inside t[lo:hi]: all three n-gram lengths start at lo .. hi - 5,
            # the 3- and 4-gram at hi - 4, the 3-gram at hi - 3
            s = ps[hi - 4] - ps[lo] + uni[k1] - uni[k0] + (get(t[hi - 4:hi - 1], 0) + get(t[hi - 4:hi], 0)
                                                           + get(t[hi - 3:hi], 0))
            n = 3 * SPAN - 9 + k
            if k >= 2:
                s += bi[k1 - 1] - bi[k0]
                n += k - 1
            z = self.bias + (s << 10) // isqrt((n if n > floor_n else floor_n) << 20)
            if z > best:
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
