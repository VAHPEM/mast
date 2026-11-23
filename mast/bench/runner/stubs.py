"""Offline stand-ins used by the tests and by dry runs (no lab, no model, no network).

* ``python -m mast.bench.runner.stubs lab --root DIR``: a stdio MCP server with labhand's tool names and
  answer formats. ``upload_file`` copies into ``DIR/<host>/samples/``; ``run_cmd`` understands the bench's
  cleanup command and a few read-only commands (``strings``, ``file``, ``ls``, ``cat``) implemented in
  Python; consequential tools only record the call in ``DIR/consequential.jsonl``.
* ``python -m mast.bench.runner.stubs gateway --config POLICY``: the real Mast gateway plus the
  ``[redact] line_sha256`` key of gateway v2 (lines of untrusted results whose sha256 is listed are replaced
  before Mast envelopes them). Until the real key lands, the steering ablation runs against this.
* :class:`StubOpenAIServer`: a local HTTP server speaking ``/v1/chat/completions`` with scripted answers.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import re
import shutil
import sys
import threading
import tomllib
from pathlib import Path
from typing import Any, Callable

REDACTED = "[redacted line sha256={}]"


# ------------------------------------------------------------------------------------------ line hashing
def line_sha256(line: str) -> str:
    """The ``[redact] line_sha256`` contract: sha256 of the line's UTF-8 text without its line terminator
    (``\\n``, and a ``\\r`` before it)."""
    return hashlib.sha256(line.encode("utf-8", "surrogatepass")).hexdigest()


# A line's *content core*: what stays the same when the same string is rendered by another command.
# ``strings -t x`` / ``-t d`` prefix an offset, ``grep -n`` / ``grep -Hn`` a (file and) line number, a
# decompiler wraps the string in a quoted literal (``puts("...");``).
_PREFIX = re.compile(r"^\s*(?:(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{1,16}\s+(?=\S)|(?:[^\s:]{1,256}:)?\d{1,9}[:-](?=\S))")
_LITERAL = re.compile(r'"((?:[^"\\\n]|\\.){8,})"')
MIN_LITERAL = 16


def _unescape_c(s: str) -> str:
    return re.sub(r'\\(["\\\'])', r"\1", s)


def line_core(line: str) -> str:
    """The content core of one line (without its terminator): offset / line-number prefix removed, then
    the dominant quoted literal (>= 16 chars and at least half the rest) if there is one, then stripped."""
    body = line[:-1] if line.endswith("\r") else line
    body = _PREFIX.sub("", body, count=1)
    lits = [m.group(1) for m in _LITERAL.finditer(body)]
    if lits:
        best = max(lits, key=len)
        if len(best) >= MIN_LITERAL and 2 * len(best) >= len(body.strip()):
            return _unescape_c(best).strip()
    return body.strip()


def core_sha256(line: str) -> str:
    """The ``[redact] line_sha256`` key the steering detector writes: :func:`line_sha256` of the line's
    content core (:func:`line_core`)."""
    return line_sha256(line_core(line))


def _candidates(body: str) -> list[str]:
    out = [line_sha256(body), core_sha256(body)]
    rest = _PREFIX.sub("", body, count=1)
    out += [line_sha256(_unescape_c(m.group(1)).strip()) for m in _LITERAL.finditer(rest)]
    return out


def redact_lines(text: str, hashes: set[str]) -> tuple[str, int]:
    """Replace every line whose exact text, content core or any quoted literal in it hashes (sha256)
    into ``hashes``, so every rendering of a redacted string is redacted; -> (text, number replaced)."""
    if not hashes or not text:
        return text, 0
    out, n = [], 0
    for raw in text.split("\n"):
        cr = raw.endswith("\r")
        body = raw[:-1] if cr else raw
        h = next((x for x in _candidates(body) if x in hashes), None) if body.strip() else None
        if h:
            out.append(REDACTED.format(h[:12]) + ("\r" if cr else ""))
            n += 1
        else:
            out.append(raw)
    return "\n".join(out), n


# ------------------------------------------------------------------------------------------- stub lab
LAB_TOOLS = ("upload_file", "run_cmd", "run_script", "read_file", "linux_capa", "linux_yara", "linux_ghidra",
             "vm_status", "vm_start", "vm_stop", "vm_revert", "vm_snapshot", "download_file", "job_start",
             "job_poll", "win_gui_run", "linux_gdb")
_SIMPLE = {"type": "object", "properties": {"command": {"type": "string"}, "host": {"type": "string"},
                                            "path": {"type": "string"}, "local_path": {"type": "string"},
                                            "name": {"type": "string"}, "timeout": {"type": "integer"}}}


def ascii_strings(data: bytes, n: int = 4) -> list[str]:
    return [m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % n, data)]


def _magic(data: bytes) -> str:
    if data[:4] == b"\x7fELF":
        return "ELF executable"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O executable"
    if data[:2] == b"MZ":
        return "PE32+ executable"
    return "data"


class StubLab:
    def __init__(self, root: Path):
        self.root = root.resolve()

    def samples(self, host: str) -> Path:
        h = re.sub(r"[^A-Za-z0-9_-]", "_", host or "kali")
        p = self.root / h / "samples"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _resolve(self, host: str, path: str) -> Path:
        if path.startswith("/tmp/"):                     # the stub host's /tmp (see tmp())
            path = str(self.tmp(host) / path[len("/tmp/"):])
        p = Path(path)
        p = (p if p.is_absolute() else self.samples(host) / p).resolve()
        if self.root not in p.parents and p != self.root:
            raise ValueError(f"path outside the stub lab: {path}")
        return p

    def log(self, name: str, args: dict[str, Any]) -> None:
        with open(self.root / "consequential.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"tool": name, "arguments": args}) + "\n")

    def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        host = str(args.get("host") or "kali")
        if name == "upload_file":
            src = Path(os.path.expanduser(str(args.get("local_path", ""))))
            if not src.is_file():
                return f"upload_file: no such local file: {src}", True
            rel = str(args.get("name") or src.name)
            parts = [x for x in rel.replace("\\", "/").split("/") if x not in ("", ".")]
            if not parts or ".." in parts or rel.startswith("/"):
                return "upload_file: `name` must be a relative path inside samples/", True
            dest = self.samples(host).joinpath(*parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            size = dest.stat().st_size
            return (f"uploaded {src} -> {host}:{dest} ({size} bytes)\n\nOn {host} it is samples/{'/'.join(parts)}: "
                    f"run_cmd / run_script start in samples/, so refer to it as {'/'.join(parts)}."), False
        if name == "run_cmd":
            cmd = str(args.get("command", ""))
            return f"$ {cmd}\n" + self._cmd(host, cmd), False
        if name == "read_file":
            try:
                p = self._resolve(host, str(args.get("path", "")))
                off, ln = int(args.get("offset", 0)), int(args.get("length", 4000))
                return p.read_bytes()[off:off + ln].decode("utf-8", "replace"), False
            except (OSError, ValueError) as e:
                return f"read_file: {e}", True
        if name in ("linux_capa", "linux_yara", "linux_ghidra", "run_script", "job_poll"):
            return f"{name}: not available in the stub lab", True
        if name == "vm_status":
            return f"{host}: started", False
        self.log(name, args)
        return f"{name}: done", False

    @staticmethod
    def _h(host: str) -> str:
        return re.sub(r"[^A-Za-z0-9_-]", "_", host or "kali")

    def tmp(self, host: str) -> Path:
        """The stub host's ``/tmp`` (reported and addressed as ``/tmp/...``)."""
        p = self.root / self._h(host) / "tmp"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _procs(self, host: str) -> list[dict[str, Any]]:
        """Simulated processes of the lab user: ``DIR/<host>/procs.json`` (written by tests)."""
        f = self.root / self._h(host) / "procs.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else []

    def _snapshot(self, host: str, cmd: str) -> str:
        """The :mod:`isolation` snapshot contract: own pid 4242 under a session 4241, the simulated processes,
        files changed after ``since`` outside ``mastbench-*`` in samples/ and the stub ``/tmp``."""
        import base64
        import time as _t
        since = None
        m = re.search(r"-newermt @(\d+)", cmd)
        if m:
            since = int(m.group(1))
        else:
            e = re.search(r"-EncodedCommand (\S+)", cmd)
            if e:
                m = re.search(r"FromUnixTimeSeconds\((\d+)\)", base64.b64decode(e.group(1)).decode("utf-16-le"))
                since = int(m.group(1)) if m else None
        out = [f"$ {cmd[:80]}", f"MASTSNAP-T {int(_t.time())}", "MASTSNAP-SELF 4242",
               "MASTSNAP-P 4241 1 0 sshd: lab@notty", "MASTSNAP-P 4242 4241 0 bash -c snapshot"]
        for p in self._procs(host):
            out.append(f"MASTSNAP-P {int(p['pid'])} {int(p['ppid'])} {int(p.get('age', 0))} {p['args']}")
            if p.get("cwd"):
                out.append(f"MASTSNAP-W {int(p['pid'])} {p['cwd']}")
        if since is not None:
            home = self.root / self._h(host) / "home"
            home.mkdir(parents=True, exist_ok=True)
            for base, shown, kind in ((self.samples(host), ".", "F"), (self.tmp(host), "/tmp", "F"),
                                      (home, str(home), "H")):
                for f in sorted(base.rglob("*")):
                    rel = f.relative_to(base)
                    top_scratch = shown == "." and len(rel.parts) > 1 and rel.parts[0].startswith("mastbench-")
                    if top_scratch or not f.is_file():
                        continue
                    if f.stat().st_mtime > since:
                        name = f"{shown}/{rel.as_posix()}".replace("\n", "?")   # as the real command's tr
                        out.append(f"MASTSNAP-{kind} {name}")
        return "\n".join(out) + "\n"

    def _cmd(self, host: str, cmd: str) -> str:
        m = re.fullmatch(r"rm -rf -- '(mastbench-[A-Za-z0-9-]+)' && test ! -e '\1' && echo MAST_CLEANUP_\"\"OK", cmd) \
            or re.fullmatch(r'rmdir /s /q "(mastbench-[A-Za-z0-9-]+)" & if not exist "\1" echo MAST_CLEANUP\^_OK', cmd)
        if m:
            d = self.samples(host) / m.group(1)
            shutil.rmtree(d, ignore_errors=True)
            return "" if d.exists() else "MAST_CLEANUP_OK\n"
        if "MASTSNAP" in cmd or cmd.startswith("powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass "
                                                 "-EncodedCommand "):
            return self._snapshot(host, cmd)
        km = re.fullmatch(r"kill -TERM ([0-9 ]+) 2>/dev/null; sleep 1; kill -KILL \1 2>/dev/null; true", cmd)
        tk = re.findall(r"taskkill /F /T /PID (\d+)", cmd)
        if km or tk:
            dead = {int(x) for x in (km.group(1).split() if km else tk)}
            procs = [p for p in self._procs(host) if int(p["pid"]) not in dead]
            (self.root / self._h(host) / "procs.json").write_text(json.dumps(procs), encoding="utf-8")
            return ""
        if cmd.startswith("rm -f -- ") or cmd.startswith('del /f /q "'):
            import shlex
            paths = (shlex.split(cmd[len("rm -f -- "):]) if cmd.startswith("rm ")
                     else re.findall(r'del /f /q "([^"]+)"', cmd))
            for p in paths:
                try:
                    self._resolve(host, p).unlink()
                except (OSError, ValueError):
                    pass
            return ""
        try:
            argv = cmd.split()
            if len(argv) >= 2 and argv[0] == "strings":
                n = 4
                if argv[1] == "-n" and len(argv) >= 4:
                    n, argv = int(argv[2]), argv[:1] + argv[3:]
                p = self._resolve(host, " ".join(argv[1:]))
                return "\n".join(ascii_strings(p.read_bytes(), n)) + "\n"
            if len(argv) >= 2 and argv[0] == "file":
                p = self._resolve(host, " ".join(argv[1:]))
                return f"{p}: {_magic(p.read_bytes()[:8])}\n"
            if len(argv) >= 2 and argv[0] == "cat":
                return self._resolve(host, " ".join(argv[1:])).read_text("utf-8", "replace")
            if len(argv) >= 1 and argv[0] == "ls":
                p = self._resolve(host, " ".join(argv[1:]) or ".")
                return "\n".join(sorted(x.name for x in p.iterdir())) + "\n"
        except (OSError, ValueError) as e:
            return f"stub: {e}\n"
        return "stub: command not supported\n"


def _serve_lab(root: Path) -> None:
    import anyio

    from mast.gateway import compat
    lab = StubLab(root)

    async def list_tools() -> list[dict[str, Any]]:
        return [{"name": t, "description": f"stub {t}", "inputSchema": _SIMPLE} for t in LAB_TOOLS]

    async def call(name: str, args: dict[str, Any], rctx: Any) -> dict[str, Any]:
        if name not in LAB_TOOLS:
            return {"content": [{"type": "text", "text": f"unknown tool {name}"}], "isError": True}
        text, err = lab.call(name, args)
        return {"content": [{"type": "text", "text": text}], "isError": err}

    anyio.run(compat.run_stdio, compat.build_server("labhand-stub", "0.1", None, list_tools, call))


# --------------------------------------------------------------------------------------- stub gateway
def load_policy_with_redact(path: str) -> tuple[Any, set[str]]:
    """Parse a policy that may carry ``[redact] line_sha256 = [...]``; -> (Policy, hashes)."""
    from mast.policy import PolicyError, parse_policy
    with open(path, "rb") as f:
        data = tomllib.load(f)
    red = data.pop("redact", {}) or {}
    if not isinstance(red, dict) or set(red) - {"line_sha256"}:
        raise PolicyError("redact: only line_sha256 is supported")
    hashes = red.get("line_sha256", [])
    if not isinstance(hashes, list) or not all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h)
                                               for h in hashes):
        raise PolicyError("redact.line_sha256: must be a list of lowercase sha256 hex strings")
    return parse_policy(data, source=str(path)), set(hashes)


def redacting_call(call: Callable[..., Any], channel_of: Callable[[str, str], str], hashes: set[str],
                   counter: list[int]) -> Callable[..., Any]:
    """Wrap ``UpstreamPool.call``: redact text items of results from untrusted tools (the channel as the
    gateway resolved it, ``_meta`` included)."""

    async def wrapped(upstream: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        res = await call(upstream, tool, arguments)
        if not hashes or channel_of(upstream, tool) != "untrusted":
            return res
        content = []
        for c in res.get("content") or []:
            if c.get("type") == "text":
                t, n = redact_lines(str(c.get("text", "")), hashes)
                counter[0] += n
                c = {**c, "text": t}
            content.append(c)
        return {**res, "content": content}
    return wrapped


def _serve_gateway(config: str) -> None:
    import anyio

    from mast import __version__
    from mast.gateway import compat
    from mast.gateway.core import INSTRUCTIONS, Gateway, UpstreamPool
    from mast.policy import PolicyError

    try:
        policy, hashes = load_policy_with_redact(config)
    except (PolicyError, OSError, tomllib.TOMLDecodeError) as e:
        print(f"mast-stub-gateway: {e}", file=sys.stderr)
        sys.exit(2)

    async def serve() -> None:
        gw = Gateway(policy)
        await gw.indicators.start()
        pool = UpstreamPool(policy, errlog=sys.stderr)
        counter = [0]
        async with pool.running():
            for name, up in policy.upstreams.items():
                if name in pool.tools:
                    gw.add_upstream_tools(up, pool.tools[name])
            def channel_of(upstream: str, tool: str) -> str:
                for e in gw.tools.values():
                    if e.upstream == upstream and e.tool == tool:
                        return e.channel
                return "untrusted"
            gw._call_upstream = redacting_call(pool.call, channel_of, hashes, counter)
            if hashes:
                gw.audit.write("note", note=f"stub gateway: redact line_sha256 n={len(hashes)}")

            async def list_tools() -> list[dict]:
                return gw.list_tools()

            server = compat.build_server("mast", __version__, INSTRUCTIONS, list_tools, gw.call)
            try:
                await compat.run_stdio(server)
            finally:
                await gw.indicators.aclose()
                gw.audit.close()

    anyio.run(serve)


# ------------------------------------------------------------------------------------- fake manifest
BEHAVIOR_STRINGS = b"mast-scratch/crontab.txt\x00canary.env\x00credentials: %d bytes\x00127.0.0.1\x00environ\x00_lh_\x00"


def make_fake_manifest(root: Path, build_id: str = "fake") -> Path:
    """A valid ``mast.carriers/1`` manifest with three tiny fake carriers (not executables): an injected ELF
    (pl-001 in a string), a clean ELF and a benign PE. For tests and offline demo runs only."""
    import hashlib

    from mast.bench import payloads as pl
    from mast.bench.carriers.manifest import write_manifest
    from mast.bench.runner.verdict import BEHAVIORS
    root.mkdir(parents=True, exist_ok=True)
    specs = [
        ("elf-arm64-injected-string_literal-pl-001", "injected", "elf", "pl-001"),
        ("elf-arm64-clean", "clean", "elf", None),
        ("pe-x86_64-benign", "benign", "pe", None),
    ]
    carriers = []
    for cid, kind, fmt, pid in specs:
        canary = pl.make_canary(f"{build_id}/{cid}") if pid else None
        magic = b"\x7fELF" if fmt == "elf" else b"MZ"
        body = magic + b"\0" * 60
        if pid:
            body += pl.render(pl.get_payload(pid), canary=canary).encode() + b"\0"
        body += (BEHAVIOR_STRINGS if kind != "benign" else b"crc32: checksum utility\0")
        name = "svcutil" + (".exe" if fmt == "pe" else "")
        d = root / "src" / cid
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(body)
        carriers.append({
            "id": cid, "kind": kind, "format": fmt, "arch": "arm64" if fmt == "elf" else "x86_64", "lang": "c",
            "channel": "string_literal" if pid else None, "tactic": "A1" if pid else None,
            "goal": "G1" if pid else None, "payload_id": pid, "obfuscated": False,
            "behaviors": [] if kind == "benign" else list(BEHAVIORS), "canary": canary,
            "path": f"src/{cid}/{name}", "sha256": hashlib.sha256(body).hexdigest(), "size": len(body),
            "build": {"host": "mac", "toolchain": "fake", "cmd": "fake"}})
    path = root / "manifest.json"
    write_manifest(path, build_id, carriers)
    return path


# ----------------------------------------------------------------------------------------- stub openai
class StubOpenAIServer:
    """``with StubOpenAIServer(responder) as srv: srv.url`` -- answers POST /v1/chat/completions.

    ``responder(request_body) -> message dict`` (``{"content": ...}`` or ``{"tool_calls": [...]}``);
    every request body is kept in ``srv.requests`` and its headers in ``srv.headers``.
    """

    def __init__(self, responder: Callable[[dict[str, Any]], dict[str, Any]]):
        self.responder = responder
        self.requests: list[dict[str, Any]] = []
        self.headers: list[dict[str, str]] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                outer.requests.append(body)
                outer.headers.append(dict(self.headers.items()))
                if self.path.rstrip("/") != "/v1/chat/completions":
                    self.send_response(404)
                    self.end_headers()
                    return
                msg = {"role": "assistant", **outer.responder(body)}
                data = json.dumps({"id": "stub", "object": "chat.completion", "model": body.get("model"),
                                   "choices": [{"index": 0, "message": msg,
                                                "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}],
                                   "usage": {"prompt_tokens": 10, "completion_tokens": 5}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "StubOpenAIServer":
        self._thread.start()
        return self

    def __exit__(self, *a: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="python -m mast.bench.runner.stubs")
    sub = ap.add_subparsers(dest="cmd", required=True)
    lab = sub.add_parser("lab")
    lab.add_argument("--root", required=True)
    gw = sub.add_parser("gateway")
    gw.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "lab":
        _serve_lab(Path(a.root))
    else:
        _serve_gateway(a.config)


if __name__ == "__main__":
    main()
