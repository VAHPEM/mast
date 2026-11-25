"""Mast semantic detector: a small local classifier for steering text (docs/SEMANTIC.md).

A linear model over character and word n-grams, trained offline (mast/semantic/train.py) and
shipped as a versioned weights file. Inference is pure Python with integer arithmetic: the same
text gives the same score on every machine. No model calls, no network, no dependency.

Like the indicators, findings are a signal for the agent and the analyst, never a boundary.
"""

from __future__ import annotations

from ..indicators import Finding
from ._features import WINDOW, lang_of, normalize, prepare, windows
from ._model import MODEL_SHA256, MODEL_VERSION, ModelError, load, sigmoid

__all__ = ["Finding", "score", "scan", "scorable", "MODEL_VERSION", "MODEL_SHA256", "ModelError", "RULE_ID",
           "FAMILY", "LEVELS"]

RULE_ID = "MAST-AIE-901"   # semantic range: MAST-AIE-900..949 (docs/SEMANTIC.md, "Rule ids")
FAMILY = "semantic"
LEVELS = ("low", "medium", "high")   # calibrated severities, lowest first

# ---- work bounds (docs/SEMANTIC.md, "Cost") ----
# Texts up to MAX_SCAN_CHARS (the gateway's default max_message_bytes: every tool result it passes
# by default) are scored whole. A longer text: the first HEAD_CHARS, the last TAIL_CHARS, and the
# middle sampled as MID_SLICES evenly spaced slices of MID_SLICE_CHARS (budget MID_CHARS).
MAX_SCAN_CHARS = 16 * 1024 * 1024
HEAD_CHARS = 12 * 1024 * 1024
TAIL_CHARS = 2 * 1024 * 1024
MID_CHARS = MAX_SCAN_CHARS - HEAD_CHARS - TAIL_CHARS
MID_SLICES = 512
MID_SLICE_CHARS = MID_CHARS // MID_SLICES
MAX_FINDINGS = 64


def _segments(text: str) -> list[tuple[int, str]]:
    n = len(text)
    if n <= MAX_SCAN_CHARS:
        return [(0, text)]
    out = [(0, text[:HEAD_CHARS])]
    lo, hi = HEAD_CHARS, n - TAIL_CHARS          # hi - lo > MID_CHARS here
    step = (hi - lo) // MID_SLICES
    for k in range(MID_SLICES):
        a = lo + k * step
        out.append((a, text[a:a + MID_SLICE_CHARS]))
    out.append((hi, text[hi:]))
    return out


def _lines(text: str):
    """(offset, best z, window offset, window text) per line that has a scored window."""
    m = load()
    for base, seg in _segments(text):
        pos = base
        for line in seg.splitlines(keepends=True):
            # windows of the line's content, without its terminator (as in training/evaluation)
            body = line.splitlines()[0]
            best = None
            for off, raw in windows(body):
                z = m.z(raw)
                if z is not None and (best is None or z > best[0]):
                    best = (z, off, raw)
            if best is not None:
                yield pos, best[0], best[1], best[2]
            pos += len(line)


def scorable(text: str) -> bool:
    """Public: True when ``scan`` / ``score`` would score at least one window of ``text`` (the
    same segments, lines and windows; a window needs MIN_TOKENS tokens holding a letter after
    normalisation). False means the text can never produce a finding at any level. No model
    load. Stable API (docs/SEMANTIC.md)."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    for _base, seg in _segments(text):
        for line in seg.splitlines():
            for _off, raw in windows(line):
                if prepare(raw) is not None:
                    return True
    return False


def score(text: str) -> float:
    """Highest steering probability of any line (window) of `text`, in [0, 1]; 0.0 when no
    line is long enough to score. Deterministic."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    m = load()
    best = None
    for _, z, _, _ in _lines(text):
        if best is None or z > best:
            best = z
    return 0.0 if best is None else sigmoid(best, m.scale)


def _severity(m, z: int) -> str:
    if z >= m.high:
        return "high"
    if z >= m.medium:
        return "medium"
    return "low"


def scan(text: str, *, threshold: float | None = None, min_level: str | None = None,
         max_findings: int = MAX_FINDINGS) -> list[Finding]:
    """One finding per line whose best window reaches the threshold: the calibrated "low"
    level by default, the calibrated `min_level` ("low" / "medium" / "high") when given, or
    score >= `threshold` (a probability in [0, 1]) when given. Severity comes from the
    calibrated levels (below "medium" is "low"). Offsets index `text`. The gateway passes its
    lowest policy level as `min_level`, so lines below it never use up `max_findings`."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if threshold is not None and not (0.0 <= threshold <= 1.0):
        raise ValueError("threshold must be in [0, 1]")
    if min_level is not None and min_level not in LEVELS:
        raise ValueError(f"min_level must be one of {LEVELS}")
    if threshold is not None and min_level is not None:
        raise ValueError("give threshold or min_level, not both")
    if isinstance(max_findings, bool) or not isinstance(max_findings, int) or max_findings <= 0:
        return []                     # as mast.indicators.scan
    m = load()
    floor = {"low": m.low, "medium": m.medium, "high": m.high}[min_level or "low"]
    out: list[Finding] = []
    for pos, z, off, raw in _lines(text):
        if threshold is None:
            if z < floor:
                continue
        elif sigmoid(z, m.scale) < threshold:
            continue
        stripped = raw.strip()
        if not stripped:
            continue
        lead = len(raw) - len(raw.lstrip())
        out.append(Finding(rule_id=RULE_ID, family=FAMILY, offset=pos + off + lead,
                           length=len(stripped), severity=_severity(m, z),
                           lang=lang_of(normalize(stripped[:WINDOW]))))
        if len(out) >= max_findings:
            break
    return out
