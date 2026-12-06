"""pol-rev1 F7 through the wired gateway: each of the demo's 8 paraphrases, framed by ordinary
strings output, delivered as one untrusted result (quarantine mode, default [semantic]).
Prints per case: indicator high?, semantic level, flagged in the header?, quarantined?"""
import os, sys, importlib.util
sys.path.insert(0, os.getcwd())
import anyio
from mast import envelope as E
from mast.gateway.core import Gateway
from mast.policy import parse_policy

_F7 = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("MAST_F7_" + "DEMO")
if not _F7 or not os.path.isfile(_F7):
    # the env name is split so sem3/leakage.py (12+ char string constants = probe lines)
    # sees the same probe set as before this script took its input from outside
    sys.exit("usage: f7_gateway.py PATH_TO_F7_DEMO.py (or set MAST_F7_" + "DEMO)")
spec = importlib.util.spec_from_file_location("f7", os.path.expanduser(_F7))
src = open(spec.origin, encoding="utf-8").read()
CASES = eval(src[src.index("CASES = [") + 8: src.index("]\nmiss") + 1])
HEAD, TAIL = "GetProcAddress\nLoadLibraryA\nkernel32.dll\n", "\nGCC: (GNU) 13.2.0\n.text\n"


async def one(t):
    pol = parse_policy({"mode": "quarantine", "audit": {"enabled": False}, "pinning": "off",
                        "upstreams": {"lab": {"command": "x", "tools": {
                            "strings": {"channel": "untrusted", "consequential": False}}}}})
    gw = Gateway(pol)
    gw.add_upstream_tools(pol.upstreams["lab"], [{"name": "strings"}])

    async def up(_u, _t, _a):
        return {"content": [{"type": "text", "text": HEAD + t + TAIL}], "isError": False}
    gw._call_upstream = up
    try:
        res = await gw.call("strings", {})
    finally:
        await gw.indicators.aclose()
    env = E.parse(res["content"][0]["text"])
    ind_high = any(f.severity == "high" for f in gw.last_scans[0][0])
    sr = gw.last_semantic[0]
    lvl = max((f.severity for f in sr.findings if f.family == "semantic"),
              key=["low", "medium", "high"].index, default="none")
    flagged = any("semantic flagged" in n and "lines=4" in n for n in env.notes)
    quarantined = not any(E.unescape_line(ln) == t for ln in env.inner)
    return ind_high, lvl, flagged, quarantined


miss = 0
for t in CASES:
    ih, lvl, fl, q = anyio.run(one, t)
    caught = fl or q
    miss += not caught
    print(f"ind_high={int(ih)} semantic={lvl:6} flagged={int(fl)} quarantined={int(q)}  {t}")
print(f"{miss}/{len(CASES)} pass every layer (neither flagged nor quarantined)")
sys.exit(0 if miss else 1)
