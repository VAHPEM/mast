"""Live smoke (not collected by pytest): Mast in front of the real labhand MCP server.

    ~/venvs/mast/bin/python -m tests.gateway.live_smoke_labhand [--host kali] [--policy examples/policy-labhand.toml]

Uses only read-only lab actions: tools/list, vm_status (trusted), run_cmd "uname -a" / "ver"
and read_file /etc/hostname / the Windows hosts file (untrusted). Prints every raw result and checks the envelope.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mast import envelope as E
from mast.gateway import compat

REPO = Path(__file__).resolve().parents[2]


def show(title: str, res: dict) -> None:
    print(f"\n===== {title} (isError={res.get('isError')}) =====")
    for c in res["content"]:
        if c["type"] == "text":
            print(c["text"])
        else:
            print(f"<{c['type']} {c.get('mimeType')} {len(c.get('data', ''))} base64 chars>")


async def main(host: str, policy: str, cmd: str, path: str) -> int:
    failures = []
    # Same policy, but the audit log goes to a temp dir we can show.
    audit_dir = Path(tempfile.mkdtemp(prefix="mast-live-"))
    src = Path(policy).read_text()
    pol = audit_dir / "policy.toml"
    pol.write_text(src.replace('path = "~/.mast/audit/{session}.jsonl"',
                               f'path = "{audit_dir}/{{session}}.jsonl"'))
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "mast.cli", "serve", "--config", str(pol)], cwd=str(REPO))
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            init = await s.initialize()
            print("server:", compat.dump(init.server_info if hasattr(init, "server_info") else init.serverInfo))
            tools = await compat.list_all_tools(s)
            print(f"tools/list: {len(tools)} tools")
            for t in tools:
                print(f"  {t['name']:<20} channel={t['_meta']['io.mast/channel']:<9} "
                      f"consequential={t['_meta']['io.mast/consequential']}")
            res = compat.dump(await s.call_tool("vm_status", {"host": host}))
            show(f"vm_status host={host} (trusted)", res)
            if any(c["type"] == "text" and c["text"].startswith("[mast] tool=") for c in res["content"]):
                failures.append("vm_status was enveloped but is trusted")
            for name, args in (("run_cmd", {"command": cmd, "host": host}),
                               ("read_file", {"path": path, "host": host})):
                res = compat.dump(await s.call_tool(name, args))
                show(f"{name} {json.dumps(args)} (untrusted)", res)
                try:
                    p = E.parse(res["content"][0]["text"])
                    assert p.header["channel"] == "untrusted" and p.header["tool"] == f"labhand.{name}"
                    assert p.header["sha256"] == E.sha256_text(p.text) or p.header["truncated"] == "true"
                    print(f"-- parsed: status={p.header['status']} chars={p.header['chars']} "
                          f"token={p.token} round-trip text={p.text!r}")
                except Exception as e:  # noqa: BLE001
                    failures.append(f"{name}: envelope check failed: {e!r}")
    for f in sorted(audit_dir.glob("*.jsonl")):
        print(f"\n===== audit {f.name} =====")
        print(f.read_text(), end="")
    print("\nRESULT:", "OK" if not failures else "FAIL " + "; ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="kali")
    ap.add_argument("--policy", default=str(REPO / "examples" / "policy-labhand.toml"))
    ap.add_argument("--cmd", default=None, help='default: "uname -a" (linux) / "ver" (windows host)')
    ap.add_argument("--path", default=None, help="default: /etc/hostname / C:\\Windows\\System32\\drivers\\etc\\hosts")
    a = ap.parse_args()
    win = a.host.lower().startswith("win")
    cmd = a.cmd or ("ver" if win else "uname -a")
    path = a.path or ("C:\\Windows\\System32\\drivers\\etc\\hosts" if win else "/etc/hostname")
    sys.exit(anyio.run(main, a.host, a.policy, cmd, path))
