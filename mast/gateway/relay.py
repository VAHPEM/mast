"""Stdio relay between Mast and one upstream MCP server: caps the size of every message.

Mast starts ``python -I relay.py --max-bytes N -- <command> <args...>`` instead of the
upstream itself. The relay copies Mast's stdin to the upstream unchanged and the upstream's
stdout back line by line (MCP stdio messages are newline-delimited JSON). A line longer than
N bytes is never held in memory: the relay keeps its first few KB, discards the rest up to the
newline, and, when the line is a response whose ``id`` it can identify, answers that request
itself with a JSON-RPC error carrying ``OVERSIZE_TAG``. Mast turns that error into its own
trusted message (the text is fixed, so an upstream that forges the tag gains nothing).

Stdlib only, so it runs under ``-I`` from any working directory.
"""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading

OVERSIZE_TAG = "mast-oversize:"
OVERSIZE_CODE = -32099
CHUNK = 1 << 16
HEAD = 4096
_ID = re.compile(rb'"id"\s*:\s*(-?\d{1,18}|"(?:[^"\\]|\\.){0,200}")')
_BODY = re.compile(rb'"(?:result|error|method|params)"\s*:')


def response_id(head: bytes) -> bytes | None:
    """The JSON id of a response from the first bytes of its line, only when the top-level
    ``id`` key comes before any body key (so a nested ``"id"`` cannot be mistaken for it)."""
    if not head.lstrip().startswith(b"{"):
        return None
    m = _ID.search(head)
    if m is None:
        return None
    b = _BODY.search(head)
    if b is not None and b.start() < m.start():
        return None
    if b is not None and head[b.start():b.start() + 9] == b'"method"':
        return None   # a request or notification from the upstream, not a response
    return m.group(1)


def oversize_error(rid: bytes, limit: int, seen: int) -> bytes:
    msg = f"{OVERSIZE_TAG} upstream message exceeded max_message_bytes={limit} ({seen} bytes); discarded"
    return (b'{"jsonrpc":"2.0","id":' + rid + b',"error":' +
            json.dumps({"code": OVERSIZE_CODE, "message": msg}).encode() + b"}\n")


class LineCapper:
    """Feed it chunks of the upstream's stdout; it returns what to write to Mast."""

    def __init__(self, limit: int, log=None):
        self.limit = limit
        self.buf = bytearray()
        self.over = False
        self.head = b""
        self.size = 0
        self.log = log

    def _end_line(self) -> bytes:
        if not self.over:
            line = bytes(self.buf) + b"\n"
        else:
            rid = response_id(self.head)
            if self.log is not None:
                print(f"mast relay: upstream message of {self.size} bytes discarded "
                      f"(max_message_bytes={self.limit}){'' if rid else '; no response id found'}",
                      file=self.log, flush=True)
            line = oversize_error(rid, self.limit, self.size) if rid is not None else b""
        self.buf.clear()
        self.over = False
        self.head = b""
        self.size = 0
        return line

    def feed(self, chunk: bytes) -> bytes:
        out = bytearray()
        parts = chunk.split(b"\n")
        for i, part in enumerate(parts):
            self.size += len(part)
            if not self.over:
                if self.size > self.limit:
                    self.over = True
                    self.head = (bytes(self.buf) + part)[:HEAD]
                    self.buf.clear()
                else:
                    self.buf += part
            if i < len(parts) - 1:
                out += self._end_line()
        return bytes(out)

    def flush(self) -> bytes:
        if self.buf and not self.over:
            data = bytes(self.buf)
            self.buf.clear()
            return data
        return b""


def _write_all(fd: int, data: bytes) -> None:
    while data:
        data = data[os.write(fd, data):]


def main(argv: list[str]) -> int:
    if len(argv) < 4 or argv[0] != "--max-bytes" or argv[2] != "--":
        print("usage: relay.py --max-bytes N -- command [args...]", file=sys.stderr)
        return 2
    limit = int(argv[1])
    cmd = argv[3:]
    try:
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    except OSError as e:
        print(f"mast relay: cannot start upstream: {type(e).__name__}: {e}", file=sys.stderr)
        return 127

    def stop(signum, frame):  # noqa: ARG001
        try:
            child.terminate()
        except OSError:
            pass
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def pump_in() -> None:
        try:
            while True:
                data = os.read(0, CHUNK)
                if not data:
                    break
                _write_all(child.stdin.fileno(), data)
        except OSError:
            pass
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass
    threading.Thread(target=pump_in, daemon=True).start()

    capper = LineCapper(limit, sys.stderr)
    out_fd = 1
    try:
        while True:
            data = os.read(child.stdout.fileno(), CHUNK)
            if not data:
                break
            w = capper.feed(data)
            if w:
                _write_all(out_fd, w)
        tail = capper.flush()
        if tail:
            _write_all(out_fd, tail)
    except OSError:
        child.terminate()
    return child.wait()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
