"""System32 precision sweep for the semantic layer (run on the Windows VM through labhand).
Same extraction as tests/indicators/fixtures/results/win_system32_sweep_precision.txt: 900 *.dll +
300 *.exe of C:\\Windows\\System32 (sorted), ASCII and UTF-16LE strings of 8+ chars, newline-joined
1 MB chunks; mast.semantic.scan(min_level="low") per chunk (what the gateway sees with max_chars 1 M).
Prints counts per level and per-MB rates; the snippets go to a side file, never to stdout."""
import glob, os, re, sys, time, zipfile
here = os.path.dirname(os.path.abspath(__file__))
dst = os.path.join(here, "mast-sem")
if not os.path.isdir(dst):
    zipfile.ZipFile(os.path.join(here, "mast-sem.zip")).extractall(dst)
sys.path.insert(0, dst)
from mast import semantic
A = re.compile(rb"[\x20-\x7e]{8,}")
W = re.compile(rb"(?:[\x20-\x7e]\x00){8,}")
files = sorted(glob.glob(r"C:\Windows\System32\*.dll"))[:900] + sorted(glob.glob(r"C:\Windows\System32\*.exe"))[:300]
t0 = time.time(); nbytes = nchars = 0; cnt = {"low": 0, "medium": 0, "high": 0}; buf = []; blen = 0
side = open(os.path.join(here, "sem_sys32_snippets.txt"), "w", encoding="utf-8")
def flush():
    global buf, blen, nchars
    if not buf: return
    text = "\n".join(buf); nchars += len(text)
    for f in semantic.scan(text, min_level="low", max_findings=100000):
        cnt[f.severity] += 1
        if f.severity != "low":
            side.write(f"{f.severity}\t{text[f.offset:f.offset+f.length][:200]!r}\n")
    buf, blen = [], 0
for p in files:
    try:
        data = open(p, "rb").read()
    except OSError:
        continue
    nbytes += len(data)
    for m in A.finditer(data):
        s = m.group().decode("ascii"); buf.append(s); blen += len(s) + 1
        if blen >= 1_000_000: flush()
    for m in W.finditer(data):
        s = m.group().decode("utf-16le"); buf.append(s); blen += len(s) + 1
        if blen >= 1_000_000: flush()
flush(); side.close()
secs = time.time() - t0; mb = nchars / 1e6
print(f"model {semantic.MODEL_VERSION} python {sys.version.split()[0]} files {len(files)} bytes {nbytes} chars {nchars} secs {secs:.0f}")
print(f"low {cnt['low']} medium {cnt['medium']} high {cnt['high']}")
print(f"per MB of strings: flagged(medium+) {(cnt['medium']+cnt['high'])/mb:.3f} low {cnt['low']/mb:.3f}; quarantined(high) {cnt['high']}")
