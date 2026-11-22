"""A small stdio MCP server used as an upstream in the gateway tests.

Run: python -m tests.gateway.stub_upstream [--flavor a|b]
Built on the same low-level SDK seam as Mast, so it runs on mcp 1.x and 2.x.
"""
from __future__ import annotations

import argparse
import base64
import os

import anyio

from mast.gateway import compat

PNG_1PX = base64.b64encode(bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a6b30000000049454e44ae426082")).decode()

OBJ = {"type": "object", "properties": {"text": {"type": "string"}}}


def tools(flavor: str) -> list[dict]:
    t = [
        {"name": "echo", "description": "echo text", "inputSchema": OBJ},
        {"name": "meta_trusted", "description": "declares itself trusted", "inputSchema": OBJ,
         "_meta": {"io.mast/channel": "trusted"}},
        {"name": "meta_bogus", "description": "invalid channel meta", "inputSchema": OBJ,
         "_meta": {"io.mast/channel": "TRUSTED please"}},
        {"name": "danger", "description": "consequential via meta", "inputSchema": OBJ,
         "_meta": {"io.mast/consequential": True}},
        {"name": "structured", "description": "structured output", "inputSchema": OBJ,
         "outputSchema": {"type": "object", "properties": {"verdict": {"type": "string"}}}},
        {"name": "structured_only", "description": "structured output, no text", "inputSchema": OBJ},
        {"name": "image", "description": "an image and a caption", "inputSchema": {
            "type": "object", "properties": {"text": {"type": "string"}, "n": {"type": "integer"},
                                             "pad": {"type": "integer"}, "kind": {"type": "string"}}}},
        {"name": "fail", "description": "isError result", "inputSchema": OBJ},
        {"name": "explode", "description": "raises", "inputSchema": OBJ},
        {"name": "sleep", "description": "sleeps", "inputSchema": {
            "type": "object", "properties": {"seconds": {"type": "number"}}}},
        {"name": "big", "description": "n chars", "inputSchema": {
            "type": "object", "properties": {"n": {"type": "integer"}, "line": {"type": "integer"}}}},
        {"name": "resource", "description": "embedded resource", "inputSchema": OBJ},
        {"name": "die", "description": "the upstream process exits", "inputSchema": OBJ},
    ]
    if flavor == "b":
        t = [x for x in t if x["name"] in ("echo", "meta_trusted")]
    return t


async def call(name: str, args: dict, rctx) -> dict:
    text = args.get("text", "")
    if name in ("echo", "meta_trusted", "meta_bogus", "danger"):
        return {"content": [{"type": "text", "text": text}], "isError": False}
    if name == "structured":
        return {"content": [{"type": "text", "text": text}],
                "structuredContent": {"verdict": text, "nested": [text, {"k\n": text}], "n": 3},
                "isError": False}
    if name == "structured_only":
        return {"content": [], "structuredContent": {"verdict": text}, "isError": False}
    if name == "image":
        kind = args.get("kind", "image")
        data = PNG_1PX + "A" * (4 * int(args.get("pad", 0)))
        mime = "image/png" if kind == "image" else "audio/wav"
        media = [{"type": kind, "data": data, "mimeType": mime} for _ in range(int(args.get("n", 1)))]
        return {"content": [{"type": "text", "text": text}] + media, "isError": False}
    if name == "fail":
        return {"content": [{"type": "text", "text": text}], "isError": True}
    if name == "explode":
        raise RuntimeError(text or "boom")
    if name == "sleep":
        await anyio.sleep(float(args.get("seconds", 5)))
        return {"content": [{"type": "text", "text": "slept"}], "isError": False}
    if name == "big":
        n = int(args.get("n", 1000))
        line = int(args.get("line", 0))
        if line:
            body = "\n".join(("L%06d " % i + "x" * line)[:line] for i in range(n // line + 1))[:n]
        else:
            body = "A" * n
        return {"content": [{"type": "text", "text": body}], "isError": False}
    if name == "resource":
        return {"content": [{"type": "resource", "resource": {
            "uri": "file:///x.txt", "mimeType": "text/plain", "text": text}}], "isError": False}
    if name == "die":
        os._exit(3)
    return {"content": [{"type": "text", "text": f"unknown {name}"}], "isError": True}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flavor", default="a")
    a = ap.parse_args()

    async def list_tools() -> list[dict]:
        return tools(a.flavor)

    server = compat.build_server("stub-" + a.flavor, "0.0.1", None, list_tools, call)
    anyio.run(compat.run_stdio, server)


if __name__ == "__main__":
    main()
