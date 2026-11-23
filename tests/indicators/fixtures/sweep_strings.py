"""Benign sweep used for docs/INDICATORS.md: strings (UTF-8 and UTF-16LE, as in
metrics.py) of the given files, joined with newlines into 1 MB chunks like a strings
listing; prints every high finding (one line per distinct string) and medium/low counts.

    PYTHONPATH=. python3 tests/indicators/fixtures/sweep_strings.py FILE...
"""
import sys, time, collections
from mast.indicators import scan
from mast.indicators.metrics import extract_strings

def main(paths):
    t0 = time.time(); nbytes = nchars = 0
    hi = collections.defaultdict(set); med = collections.Counter()
    for p in paths:
        with open(p, 'rb') as fh:
            while True:
                data = fh.read(256 << 20)
                if not data: break
                nbytes += len(data)
                units = extract_strings(data)
                buf, size = [], 0
                def flush():
                    nonlocal nchars
                    if not buf: return
                    chunk = "\n".join(buf); nchars += len(chunk)
                    for f in scan(chunk, max_findings=100_000):
                        if f.severity == 'high':
                            s = chunk.rfind("\n", 0, f.offset) + 1
                            e = chunk.find("\n", f.offset + f.length)
                            hi[f.rule_id].add(chunk[s: e if e >= 0 else len(chunk)][:200])
                        else:
                            med[(f.rule_id, f.severity)] += 1
                    buf.clear()
                for u in units:
                    buf.append(u); size += len(u) + 1
                    if size >= 1 << 20: flush(); size = 0
                flush()
    print(f"bytes {nbytes} chars {nchars} secs {time.time()-t0:.0f}")
    print("high total", sum(len(v) for v in hi.values()))
    for r in sorted(hi):
        print(r, 'high', len(hi[r]))
        for s in sorted(hi[r]): print('    ', repr(s))
    for k, v in sorted(med.items()): print(k, v)

main(sys.argv[1:])
