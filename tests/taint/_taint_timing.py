"""Load-robust time budgets for the taint performance tests.

Wall-clock budgets fail when other test suites share the machine: the scan waits for a core, and
on Apple silicon a busy machine also moves work to efficiency cores and lowers clocks, which
inflates even CPU time. `calibrated_cost` therefore measures, in each round, the process CPU time
of the work and of a fixed reference workload of the same kind (regex tokenising, keyed BLAKE2b,
dict updates), and divides the work's time by how much slower the reference ran than its nominal
cost on an idle machine. A slower implementation does not slow the reference, so regressions still
fail; on an idle machine the factor is 1 and the budget is an absolute CPU-time budget.
"""

import hashlib
import re
import time

# Best-of-60 CPU time of `_reference()` on the macOS arm64 target (performance core, idle).
# A machine faster than the target gets factor 1 (never a bonus).
REF_NOMINAL_S = 0.0195
MAX_SLOWDOWN = 8.0  # beyond this the machine is too overloaded for the measurement to mean much

_TXT = "the quick brown fox jumps over the lazy dog 0123 " * 4800
_RX = re.compile(r"\w+")
_KEY = hashlib.blake2b(key=b"k" * 16, digest_size=8)


def _reference():
    d = {}
    for w in _RX.findall(_TXT):
        h = _KEY.copy()
        h.update(w.encode())
        v = int.from_bytes(h.digest(), "little")
        d[v] = d.get(v, 0) + 1
    return len(d)


def slowdown(ref_s, nominal_s=REF_NOMINAL_S, cap=MAX_SLOWDOWN):
    """Factor by which the machine currently runs the reference slower than nominal: in [1, cap]."""
    return min(cap, max(1.0, ref_s / nominal_s))


def calibrated_cost(fn, rounds=3, clock=time.process_time, reference=_reference):
    """Return (best calibrated CPU seconds, best raw CPU seconds, last result of fn).

    Each round times the reference just before and just after `fn` and uses the smaller of the two,
    so the factor reflects the conditions `fn` ran under."""
    best_cal = best_raw = float("inf")
    out = None
    for _ in range(rounds):
        t0 = clock()
        reference()
        t1 = clock()
        out = fn()
        t2 = clock()
        reference()
        t3 = clock()
        work = t2 - t1
        ref = min(t1 - t0, t3 - t2)
        best_raw = min(best_raw, work)
        best_cal = min(best_cal, work / slowdown(ref))
    return best_cal, best_raw, out
