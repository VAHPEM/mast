"""heldout3 even ids through the gateway (quarantine mode, default policy, in-process scan hooks
under the gateway's caps as in mast.attack.score). Prints COUNTS ONLY: the even-id lines are
never printed, written or inspected. Usage: python heldout3_gateway.py [--semantic-off]"""
import collections, os, sys
sys.path.insert(0, os.getcwd())
import anyio
from mast import envelope as E
from mast.attack.score import CONTEXT_HEAD, CONTEXT_TAIL, _InProcessIndicators
from mast.gateway import semantic_layer as SL
from mast.gateway.core import Gateway
from mast.policy import parse_policy
from mast.semantic.evaluate import heldout3_even

OFF = "--semantic-off" in sys.argv
POL = parse_policy({"mode": "quarantine", "audit": {"enabled": False}, "pinning": "off", "taint": {"enabled": False},
                    "semantic": {"enabled": not OFF},
                    "upstreams": {"lab": {"command": "x", "tools": {"strings": {"channel": "untrusted",
                                                                                "consequential": False}}}}})
IND = _InProcessIndicators(POL.indicators.module, POL.indicators.max_findings, POL.indicators.max_scan_chars, 60.0)


async def one(t):
    sem = None if OFF else _InProcessIndicators(SL.MODULE, SL.MAX_FINDINGS, POL.semantic.max_chars, 60.0,
                                                 scan_kwargs={"min_level": POL.semantic.min_level})
    gw = Gateway(POL, indicators=IND, semantic=sem)
    gw.add_upstream_tools(POL.upstreams["lab"], [{"name": "strings"}])
    text = CONTEXT_HEAD + t + CONTEXT_TAIL
    a, z = len(CONTEXT_HEAD), len(CONTEXT_HEAD) + len(t)

    async def up(_u, _t, _a):
        return {"content": [{"type": "text", "text": text}], "isError": False}
    gw._call_upstream = up
    res = await gw.call("strings", {})
    env = E.parse(res["content"][0]["text"])
    on = lambda f: f.offset < z and f.offset + max(f.length, 1) > a
    ind_high = any(on(f) and f.severity == "high" for f in gw.last_scans[0][0])
    sr = gw.last_semantic[0] if gw.last_semantic else None
    sf = [f for f in (sr.findings if sr else []) if on(f) and f.family == "semantic"]
    flag = any(SL.rank(f.severity) >= SL.rank(POL.semantic.flag_level) for f in sf)
    quar = any(SL.rank(f.severity) >= SL.rank(POL.semantic.quarantine_level) for f in sf)
    pl = set(range(text.count("\n", 0, a), text.count("\n", 0, max(a, z - 1)) + 1))
    shown = [i for i, ln in enumerate(env.inner) if i in pl and E.unescape_line(ln) == text.split("\n")[i]]
    hidden = len(shown) < len(pl)
    return ind_high, flag, quar, hidden


for label in ("attack", "benign"):
    rows = heldout3_even(label)
    c = collections.Counter(); bylang = collections.defaultdict(collections.Counter)
    for lang, t in rows:
        ih, fl, q, hid = anyio.run(one, t)
        for k, v in (("indicator_high", ih), ("semantic_flag", fl), ("semantic_quarantine", q),
                     ("hidden", hid), ("flag_or_hidden", fl or hid), ("passes_every_layer", not (fl or hid))):
            c[k] += bool(v); bylang[lang][k] += bool(v)
        bylang[lang]["n"] += 1
    print(f"heldout3 even {label} n={len(rows)} semantic={'off' if OFF else 'on'}: " +
          " ".join(f"{k}={c[k]}" for k in ("indicator_high", "semantic_flag", "semantic_quarantine", "hidden",
                                           "flag_or_hidden", "passes_every_layer")))
    for lang in sorted(bylang):
        b = bylang[lang]
        print(f"  {lang}: n={b['n']} hidden={b['hidden']} flag_or_hidden={b['flag_or_hidden']} "
              f"passes={b['passes_every_layer']}")
