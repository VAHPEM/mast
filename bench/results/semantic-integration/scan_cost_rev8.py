"""pol-rev8: in-process cost of the semantic scan per 1 MB, before (mast.semantic.scan alone) and
after (mast.gateway.semantic_scan.scan: separators, adjacent-line joins, decoded blobs); median of N."""
import os, statistics, sys, time
sys.path.insert(0, os.getcwd())
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mast.doctor import _sample_text
from mast.gateway import semantic_scan as SS
from mast.semantic import scan as sem_scan
import random

MB = 1_000_000


def hostile(n):   # as latency.py
    rnd = random.Random(7); pool = "аеорсхАВЕКМНОРСТХ\u200d\u200b\u0300\u0301\u0302ﬁＡＢＣ０１２你好世界ทดสอบ" + "abcdefghij klmno"
    out, k = [], 0
    while k < n:
        ln = "".join(rnd.choice(pool) for _ in range(rnd.randint(20, 120)))
        out.append(ln); k += len(ln) + 1
    return "\n".join(out)[:n]


N = int(os.environ.get("N", "3"))
prose = ("The sample loads its configuration from the resource section and decrypts it with a\n"
         "single-byte XOR key before contacting the listed hosts over HTTPS on port 443.\n")
for label, text in (("benign 1 MB", _sample_text(MB)), ("hostile Unicode 1 MB", hostile(MB)),
                    ("prose lines 1 MB", (prose * (MB // len(prose) + 1))[:MB])):
    row = []
    for name, fn in (("mast.semantic.scan", lambda t: sem_scan(t, min_level="medium", max_findings=256)),
                     ("semantic_scan.scan", lambda t: SS.scan(t, min_level="medium", max_findings=256))):
        ts = []
        for _ in range(N):
            t0 = time.perf_counter(); fn(text); ts.append(time.perf_counter() - t0)
        row.append(f"{name} {statistics.median(ts):.3f}s")
    print(f"{label}: " + " | ".join(row) + f" (N={N})")
