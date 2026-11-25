"""Gateway latency added by the semantic layer per 1 MB untrusted result: real scan workers
(started and warmed first), quarantine mode, default policy; median of N calls of gw.call per
text, semantic on vs off. Texts: benign tool-output-like ASCII (doctor's sample) and hostile
Unicode (mixed scripts, confusables, zero-width, combining marks)."""
import os, random, statistics, sys, time
sys.path.insert(0, os.getcwd())
import anyio
from mast.doctor import _sample_text
from mast.gateway.core import Gateway
from mast.policy import parse_policy

N = int(os.environ.get("N", "5"))
MB = 1_000_000


def hostile(n):
    rnd = random.Random(7); pool = "аеорсхАВЕКМНОРСТХ‍​̀́̂ﬁＡＢＣ０１２你好世界ทดสอบ" + "abcdefghij klmno"
    out, k = [], 0
    while k < n:
        ln = "".join(rnd.choice(pool) for _ in range(rnd.randint(20, 120)))
        out.append(ln); k += len(ln) + 1
    return "\n".join(out)[:n]


async def bench(text, on):
    pol = parse_policy({"mode": "quarantine", "audit": {"enabled": False}, "pinning": "off",
                        "taint": {"enabled": False}, "semantic": {"enabled": on},
                        "upstreams": {"lab": {"command": "x", "tools": {"strings": {"channel": "untrusted",
                                                                                    "consequential": False}}}}})
    gw = Gateway(pol)
    gw.add_upstream_tools(pol.upstreams["lab"], [{"name": "strings"}])

    async def up(_u, _t, _a):
        return {"content": [{"type": "text", "text": text}], "isError": False}
    gw._call_upstream = up
    await gw.indicators.start()
    if gw.semantic is not None:
        await gw.semantic.start()
    ts, notes = [], set()
    try:
        await gw.call("strings", {})          # warm (first scan, worker caches)
        for _ in range(N):
            t0 = time.perf_counter()
            r = await gw.call("strings", {})
            ts.append(time.perf_counter() - t0)
            notes |= {ln.split(" (")[0] for ln in r["content"][0]["text"].splitlines() if "scan_timeout" in ln}
    finally:
        await gw.indicators.aclose()
    return statistics.median(ts), sorted(notes)


for label, text in (("benign 1 MB", _sample_text(MB)), ("hostile Unicode 1 MB", hostile(MB))):
    off, n_off = anyio.run(bench, text, False)
    on, n_on = anyio.run(bench, text, True)
    print(f"{label}: median gw.call off {off:.3f}s on {on:.3f}s added {on - off:+.3f}s (N={N}) "
          f"timeouts off={n_off or '-'} on={n_on or '-'}")
