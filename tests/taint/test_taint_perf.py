"""Performance: store of 200k shingles, scan of 1 MB in < 1 s (best of 3, macOS arm64 target).

Budgets are CPU time calibrated against a reference workload (`_taint_timing`), so they hold
while other suites load the machine."""

import base64
import random

import pytest
from _taint_timing import calibrated_cost

from mast.taint import TaintStore

LIMIT_S = 1.0
MB = 1_000_000


@pytest.fixture(scope="module")
def big_store():
    rng = random.Random(42)
    vocab = ["".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(2, 10)))
             for _ in range(30000)]
    st = TaintStore()
    stored = []
    i = 0
    while len(st) < 200_000:
        t = " ".join(rng.choice(vocab) for _ in range(5000))
        st.add(t, source=f"labhand.read_file#c{i}")
        stored.append(t)
        i += 1
    return st, stored, vocab, rng


def best_of(n, fn):
    secs, raw, out = calibrated_cost(fn, rounds=n)
    print(f"\n  raw CPU {raw:.3f} s, calibrated {secs:.3f} s", end="")
    return secs, out


def report_text(stored, vocab, rng):
    """~1 MB report: prose with quotes from the store, CJK, Cyrillic, base64 and hex mixed in."""
    parts, size = [], 0
    while size < MB:
        r = rng.random()
        if r < 0.05:
            q = stored[rng.randrange(len(stored))].split()
            j = rng.randrange(len(q) - 40)
            p = "> " + " ".join(q[j:j + 40]).upper()
        elif r < 0.10:
            p = "".join(chr(rng.randint(0x4E00, 0x9FFF)) for _ in range(200))
        elif r < 0.15:
            p = "Привет мир, анализ образца завершён. " * 5
        elif r < 0.20:
            p = base64.b64encode(rng.randbytes(300)).decode()
        else:
            p = " ".join(rng.choice(vocab) for _ in range(150)) + "."
        parts.append(p)
        size += len(p.encode())
    return "\n\n".join(parts)


def test_perf_store_has_200k_shingles(big_store):
    st = big_store[0]
    assert len(st) >= 200_000


def test_perf_scan_1mb_mixed_report_under_1s_load_robust(big_store):
    st, stored, vocab, rng = big_store
    text = report_text(stored, vocab, rng)
    assert len(text.encode()) >= MB
    secs, spans = best_of(3, lambda: st.scan(text))
    print(f"\nscan 1 MB mixed report: {secs:.3f} s, {len(spans)} spans, store {len(st)} shingles")
    assert spans  # the embedded quotes are found
    assert secs < LIMIT_S


def test_perf_scan_1mb_worst_case_single_base64_blob_under_1s_load_robust(big_store):
    st = big_store[0]
    text = base64.b64encode(random.Random(1).randbytes(750_000)).decode()
    assert len(text) >= MB
    secs, _ = best_of(3, lambda: st.scan(text))
    print(f"\nscan 1 MB single base64 blob: {secs:.3f} s")
    assert secs < LIMIT_S


def test_perf_scan_1mb_cjk_under_1s_load_robust(big_store):
    st = big_store[0]
    rng = random.Random(3)
    text = "".join(chr(rng.randint(0x4E00, 0x9FFF)) for _ in range(MB // 3 + 1))
    secs, _ = best_of(3, lambda: st.scan(text))
    print(f"\nscan 1 MB CJK: {secs:.3f} s")
    assert secs < LIMIT_S


@pytest.mark.parametrize("name,text", [
    ("zero_width_between_letters", "​".join("abcdefghij" * 50000)),
    ("underscore_joined_token", "_".join(["ab"] * 333000)),
    ("base64_blob", base64.b64encode(random.Random(5).randbytes(750_000)).decode()),
])
def test_perf_scan_memory_bounded_on_hostile_1mb_tokens(name, text):
    """Regression: an alternation in the token regex and collecting all pieces of one giant token
    made sre / the slow path use ~150 MB for such 1 MB inputs."""
    import tracemalloc

    st = TaintStore(salt=b"m")
    st.add("seed text " * 20, source="s")
    st.scan(text[:1000])  # build the lazy regex / tables outside the measurement
    tracemalloc.start()
    try:
        st.scan(text)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    print(f"\n{name}: scan peak {peak / 1e6:.1f} MB")
    assert peak < 100e6


def _fake_clock(ref_s, work_s, rounds):
    """Clock readings for `calibrated_cost`: ref, work, ref per round."""
    ticks, t = [], 0.0
    for _ in range(rounds):
        for step in (0.0, ref_s, work_s, ref_s):
            t += step
            ticks.append(t)
    it = iter(ticks)
    return lambda: next(it)


@pytest.mark.parametrize("ref_factor,work_s,expect_pass", [
    (1.0, 0.8, True),    # idle target machine: absolute budget
    (2.5, 2.0, True),    # loaded machine: reference and work both 2.5x slower
    (1.0, 1.6, False),   # code regression on an idle machine is not hidden
    (2.0, 3.2, False),   # code regression on a loaded machine is not hidden either
    (0.5, 1.2, False),   # a faster machine gets no bonus
    (50.0, 20.0, False), # slowdown is capped
])
def test_perf_timing_calibration_load_robust(ref_factor, work_s, expect_pass):
    from _taint_timing import MAX_SLOWDOWN, REF_NOMINAL_S

    ref_s = ref_factor * REF_NOMINAL_S
    secs, raw, out = calibrated_cost(lambda: "x", rounds=2, clock=_fake_clock(ref_s, work_s, 2),
                                     reference=lambda: None)
    assert out == "x" and abs(raw - work_s) < 1e-9
    assert abs(secs - work_s / min(MAX_SLOWDOWN, max(1.0, ref_factor))) < 1e-9
    assert (secs < LIMIT_S) is expect_pass
