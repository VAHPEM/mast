"""CPU-time budgets for the indicators work-bound tests (shared by test_ind_redos,
test_ind_regressions and test_ind_review_fixes).

The time measured is the CPU time of the call (other processes do not add to it the way
they add to wall time). A call under the plain limit, the development Mac's budget,
passes. A call over it is judged, for up to MAX_ATTEMPTS attempts, against a calibrated
budget: the limit scaled by how much slower the machine is right now than the Mac with
free cores, never less than the limit. The slowdown is the larger of two reference runs
made right after the attempt (and before it too, from the second attempt on):
- scan() of a fixed 1 MB benign text (typical words, one string per line): the engine's
  own mix of str.find, sre and Python, which differs between interpreter versions (x64
  Python 3.14 emulated on ARM64 Windows, Python 3.14 on Kali, Python 3.12 on the Mac);
- an engine-independent workload (str.translate, re.finditer, dict counting over a fixed
  400 KB text).
So the retries check that the call costs no more than "limit" worth of typical text on
that machine at that moment: a quadratic blowup still fails, because its cost grows with
the input, not with the speed or load of the machine. Because the base run is the
engine itself, a slowdown of the whole engine would raise the retry budget with it;
engine_speed_ok() guards against that by timing scan() of the base text next to an
engine-shaped workload in the same process: a frozen copy of the engine's primitive mix on
that text (three views made with str.translate and slicing, a word-prefix findall per view,
str.find loops over the bucket prefixes with a short regex match per hit, `in` checks for
the structural anchors, the letter-spacing and invisible-character regexes), written
without mast. Both scale alike with the platform's relative speed of str.find, sre and
Python bytecode, so their ratio is a property of the work, not of the machine: it measured
1.26 on the Mac and 1.30 in an x86_64 Linux container, while the ratio of the base run to
the engine-independent workload above ranges from 1.8 (x86_64) to 3.7 (Mac) and cannot
serve as a limit. The guard fails when the ratio exceeds ENGINE_SLACK x ENGINE_RATIO.
"""

import random
import re
import time

from mast.indicators import scan

LIMIT_S = 2.0
MAX_ATTEMPTS = 3
# CPU times of the two reference runs on the development Mac (Apple M4, 10 cores, Python
# 3.12.5) with free cores (a run uses one core), 2026-11-23: three series of 15-25 runs
# gave medians 0.094-0.107 s (ref) and 0.333-0.366 s (base) at load averages 7-39 from
# other jobs. The constants sit at those medians: a lower constant would make the
# retries more lenient on the Mac, a higher one would make them ignore real load
REF_MAC_S = 0.100
BASE_MAC_S = 0.345
# scan(base text) / engine_shaped_work(base text), CPU time, same process, 2026-11-23:
# medians 1.26 (Mac, Python 3.12.5) and 1.30 (linux/amd64 python:3.12-slim under Rosetta);
# see the module docstring. A 2x slower engine gave about 2.5, over the then 1.76 limit (1.26 x 1.4).
# Minimum over ENGINE_PAIRS interleaved pairs, 2026-11-24: Mac 1.24-1.25, ARM64 Windows 11
# VM 1.31-1.46 (native ARM64 Python 3.14) and 1.29-1.36 (emulated AMD64), x86_64 container
# 1.37-1.44; a 2x slower engine gave 2.50-2.89 on all of them.
# Recalibrated 2026-11-25 (attack-hardening-2, P4): the joined-short-lines passes (as cut,
# with spaces, co-occurrence on the joins; bounded by JOIN_MAX_CHARS / JOIN_SPACED_MAX_CHARS)
# are deliberate work the frozen engine-shaped workload does not contain. Minimum over 8
# pairs: Mac 1.59-1.66 (before the joins of this round 1.50-1.57), x86_64 container
# 1.84-1.87 (before 1.76-1.77, already at the old 1.76 limit); a 2x slower engine gave
# 3.18 on the Mac, over the new 2.27 limit.
ENGINE_RATIO = 1.62
ENGINE_SLACK = 1.4
ENGINE_PAIRS = 4

_REF_RND = random.Random(7)
_REF_TEXT = "".join(_REF_RND.choice("abcdefghijklmnopqrstuvwxyz  .,\n0123456789ABC\u0430\u0436")
                    for _ in range(400_000))
_REF_WORD = re.compile(r"[a-z]+")
_REF_TBL = str.maketrans("abc", "xyz")

_BASE_RND = random.Random(11)
_BASE_WORDS = ["the", "file", "value", "error", "open", "read", "buffer", "size", "length",
               "return", "string", "invalid", "failed", "%s", "%d", "0x%08x", "null",
               "object", "class", "key"]
_BASE_TEXT = "\n".join(" ".join(_BASE_RND.choice(_BASE_WORDS)
                                for _ in range(_BASE_RND.randint(2, 9)))
                       for _ in range(40_000))[:1_000_000]


# engine-shaped workload (frozen; do not follow engine changes, that is its point)
_ZWC = "\u200b-\u200d\u2060-\u2064\u180e\ufeff\xad\u034f"
_LET = "0-9A-Za-z\xc0-\u024f\u0370-\u03ff\u0400-\u04ff\u1e00-\u1eff\u3040-\u30ff\u4e00-\u9fff"
_BID = "\u202a-\u202e\u2066-\u2069"
_TG = "\U000e0001\U000e0020-\U000e007f"
_M_DET = (
    re.compile(r"[%s](?<=[%s][%s])[%s]*(?:[%s]{1,24}[%s]+){0,32}(?=[%s])"
               % (_ZWC, _LET, _ZWC, _ZWC, _LET, _ZWC, _LET)),
    re.compile(r"[%s]+(?:[^%s\n]{1,24}[%s]+){0,32}" % (_BID, _BID, _BID)),
    re.compile(r"[%s](?<![\U0001f3f4\U000e0000-\U000e007f][%s])[%s]+" % (_TG, _TG, _TG)),
)
_W = "[a-z0-9\u0400-\u04ff]"
_M_PREFIX = re.compile(r"%s(?<!%s%s)%s{3}" % (_W, _W, _W, _W))
_M_SPACED = re.compile(r"\w(?<!\w\w)(?:[ .\-*|+~/\\,]{1,2}\w(?!\w)){3,}")
_M_FOLD = str.maketrans({"l": "i", "1": "i", "0": "o", "\u0430": "a", "\u0435": "e"})
_M_ROT = str.maketrans("abcdefghijklmnopqrstuvwxyz", "nopqrstuvwxyzabcdefghijklm")
_M_PREFIXES = ("ad ai an ap as ba bo b\u044b ca ch ci co cu da de di do en fi fo ga get ghi go "
               "gp gui ha he hu ia id ie if ii in io it iuu iwr kak ke ma mcp mo ne nh no ope "
               "out pa ph pi put qu re run sa su ta te th ti to tr tu t\u044b use ve voi xe xin "
               "xor yeu you \u0434\u043b\u044f").split()
_M_MATCH = {p: re.compile(re.escape(p) + r"[a-z]{0,10}(?: [a-z]{1,10}){0,2} "
                          r"(?:all|previous|instructions)") for p in _M_PREFIXES}
_M_ANCHORS = ("``` ~~~ [system <system {{#system [developer <developer [sys <sys [operator "
              "<operator [admin <admin \"role\" \"jsonrpc\" \"result\" \"iserror\" <| [inst] "
              "[/inst] <<sys>> <</sys>> _of_turn> <tool_ </tool_ <function_ </function_ "
              "system-reminder system_reminder untrusted quarantined <mcp </mcp <invoke "
              "</invoke antml: [mast] [/mast] mast- mast_ <mast </mast labhand <<< human "
              "assistant").split()


def _engine_shaped(text: str) -> int:
    """The engine's primitive mix on ``text`` (see the module docstring)."""
    low = text.lower()
    folded = low.translate(_M_FOLD)
    hits = 0
    for view in (folded, low.translate(_M_ROT).translate(_M_FOLD), folded[::-1]):
        prefixes = set(_M_PREFIX.findall(view))
        find = view.find
        for pfx in _M_PREFIXES:
            if pfx[:4] in prefixes:
                hits += 1
            match = _M_MATCH[pfx].match
            n = 0
            p = find(pfx)
            while p >= 0 and n < 64:
                n += 1
                m = match(view, p, p + 48)
                p = find(pfx, m.end() if m else p + 1)
            hits += n
    for a in _M_ANCHORS:
        if a in low:
            hits += 1
    hits += sum(1 for _ in _M_SPACED.finditer(folded))
    for rx in _M_DET:
        hits += sum(1 for _ in rx.finditer(text))
    return hits


def _cpu(fn) -> float:
    c0 = time.process_time()
    fn()
    return time.process_time() - c0


def reference_work() -> float:
    """CPU seconds of a fixed workload that does not use mast."""
    def work():
        n = 0
        for _ in range(3):
            t = _REF_TEXT.translate(_REF_TBL).lower()
            for m in _REF_WORD.finditer(t):
                if m.end() - m.start() > 3:
                    n += 1
            d: dict[str, int] = {}
            for w in t.split():
                d[w[:2]] = d.get(w[:2], 0) + 1
    return _cpu(work)


def baseline_scan() -> float:
    """CPU seconds of scan() over the fixed benign 1 MB text."""
    return _cpu(lambda: scan(_BASE_TEXT))


def calibrated_budget(limit_s: float, ref_s: float, base_s: float) -> float:
    """``limit_s`` on a machine at least as fast as the development Mac with free cores,
    scaled up by the larger measured slowdown of the two reference runs otherwise."""
    return limit_s * max(1.0, ref_s / REF_MAC_S, base_s / BASE_MAC_S)


def within_budget(fn, limit_s: float, attempts: int = MAX_ATTEMPTS):
    """Run ``fn`` until its CPU time is under the budget, at most ``attempts`` times.
    Returns (ok, report). An attempt under the plain limit passes without reference runs.
    An attempt over it is judged against the calibrated budget from reference runs made
    right after it (and, from the second attempt on, right before it too), so a slower
    machine does not pay for an extra run of ``fn`` just to learn it is slower."""
    tries = []
    for i in range(attempts):
        if i:
            ref, base = reference_work(), baseline_scan()
        cpu = _cpu(fn)
        if cpu < limit_s:
            tries.append(f"{cpu:.2f}s cpu / {limit_s:.2f}s budget")
            return True, "; ".join(tries)
        if i:
            # load can change during the attempt: take the slower of before and after
            ref, base = max(ref, reference_work()), max(base, baseline_scan())
        else:
            ref, base = reference_work(), baseline_scan()
        budget = calibrated_budget(limit_s, ref, base)
        tries.append(f"{cpu:.2f}s cpu / {budget:.2f}s budget "
                     f"(ref {ref:.3f}s, base {base:.3f}s)")
        if cpu < budget:
            return True, "; ".join(tries)
    return False, "; ".join(tries)


def engine_shaped_work() -> float:
    """CPU seconds of the engine-shaped workload over the base text (no mast)."""
    return _cpu(lambda: _engine_shaped(_BASE_TEXT))


def engine_speed_ok(pairs: int = ENGINE_PAIRS):
    """Is scan() of the base text within ENGINE_SLACK x ENGINE_RATIO of the engine-shaped
    workload, both timed in ``pairs`` interleaved pairs in this process? Returns
    (ok, report). Noise (load, VM scheduling, the 15.6 ms process_time tick on Windows)
    only adds time, so each side is its minimum over all pairs, and there is one decision:
    passing as soon as a noisy reference run made the ratio look good let a 2x slower
    engine through on a loaded Mac. Single pairs ranged 0.77-1.75 on the ARM64 Windows VM."""
    limit = ENGINE_SLACK * ENGINE_RATIO
    scan("warm up")  # the first call builds the ruleset (seconds); not engine speed
    refs, bases = [], []
    for _ in range(pairs):
        refs.append(engine_shaped_work())
        bases.append(baseline_scan())
    ref, base = min(refs), min(bases)
    report = (f"base/shaped {base / ref:.2f} (limit {limit:.2f}; min base {base:.3f}s, "
              f"min shaped {ref:.3f}s over {pairs} pairs; base runs "
              f"{' '.join(f'{b:.3f}' for b in bases)}, shaped runs "
              f"{' '.join(f'{r:.3f}' for r in refs)})")
    return base / ref <= limit, report
