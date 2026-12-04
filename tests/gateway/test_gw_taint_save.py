"""The session's taint file: cost per call, what a SIGKILL leaves, the close, failed saves."""
from __future__ import annotations

import errno
import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import anyio
import pytest

from mast.gateway import server
from mast.gateway.core import Gateway
from mast.policy import parse_policy
from mast.taint import TaintStore, store as store_mod
from tests.timescale import scaled

from . import harness as H


def _gw(tmp_path, path: str = "{session}.taint") -> Gateway:
    pol = parse_policy({"audit": {"path": str(tmp_path / "audit" / "{session}.jsonl")}, "pinning": "off",
                        "semantic": {"enabled": False}, "taint": {"path": str(tmp_path / "t" / path)},
                        "budgets": {"session_chars": 10**9},
                        "upstreams": {"lab": {"command": "x", "tools": {
                            "strings": {"channel": "untrusted", "consequential": False}}}}})
    gw = Gateway(pol)
    gw.add_upstream_tools(pol.upstreams["lab"], [{"name": "strings"}])

    async def up(_u, _t, args):
        return {"content": [{"type": "text", "text": _text(args["i"])}], "isError": False}

    async def no_scan(*_a, **_k):
        return [], None

    async def no_start():
        return None
    gw._call_upstream, gw.indicators.scan_async, gw.indicators.start = up, no_scan, no_start
    return gw


def _text(i: int) -> str:
    return " ".join(f"w{i}x{j * 7919 % 10007}" for j in range(60))


def _report(i: int) -> str:
    return "Report: " + " ".join(_text(i).split()[5:40]) + " end."


def _notes(tmp_path) -> list[str]:
    return [n for p in (tmp_path / "audit").glob("*.jsonl") for ln in p.read_text().splitlines()
            if "taint" in (n := json.loads(ln).get("note") or "")]


def test_taint_save_bytes_per_call_do_not_grow_and_the_close_writes_nothing(tmp_path):
    gw = _gw(tmp_path)

    async def main():
        wrote, ino, size = [], None, 0
        for i in range(120):
            await gw.call("strings", {"i": i})
            st = os.stat(gw.taint_path)
            wrote.append(st.st_size - size if st.st_ino == ino else st.st_size)
            ino, size = st.st_ino, st.st_size
        assert sum(wrote[-30:]) < 1.3 * sum(wrote[1:31])
        assert sum(wrote) == size                        # each record was written once
        before = os.stat(gw.taint_path)
        await server._close(gw, sys.stderr)
        after = os.stat(gw.taint_path)
        assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    anyio.run(main)
    assert stat.S_IMODE(os.stat(gw.taint_path).st_mode) == 0o600
    assert sorted(os.listdir(tmp_path / "t")) == sorted([Path(gw.taint_path).name, Path(gw.taint_path).name + ".key"])
    back = TaintStore.load(gw.taint_path)
    assert back.sources == gw.taint.sources and len(back) == len(gw.taint)
    assert _notes(tmp_path) == []


def test_taint_save_is_readable_during_the_session_after_each_result(tmp_path):
    gw = _gw(tmp_path)

    async def main():
        for i in range(5):
            await gw.call("strings", {"i": i})
            spans = TaintStore.load(gw.taint_path).scan(_report(i))   # no close, no wait
            assert [s.sources for s in spans] == [(f"lab.strings#c{i + 1}",)]
        await gw.indicators.aclose()
    anyio.run(main)


def test_taint_save_survives_sigkill_of_the_real_gateway(tmp_path):
    """The client kills `mast serve` without closing: an idle session has everything on disk."""
    pol = H.write_policy(tmp_path, "[indicators]\nmodule = \"tests.gateway.stub_indicators\"\n"
                                   "[semantic]\nenabled = false\n",
                         upstreams=H.upstream_block("stub", flavor="rug"))
    env = {**os.environ, "PYTHONPATH": str(H.REPO), "HOME": str(tmp_path)}
    child = ("import os, sys; from mast.gateway import server; from mast.policy import load_policy; "
             "print('PID', os.getpid(), file=sys.stderr, flush=True); server.run(load_policy(sys.argv[1]))")
    p = subprocess.Popen([sys.executable, "-c", child, str(pol)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, env=env, cwd=str(H.REPO))

    def rpc(i: int, method: str, params: dict) -> dict:
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}).encode() + b"\n")
        p.stdin.flush()
        while True:
            msg = json.loads(p.stdout.readline())
            if msg.get("id") == i:
                return msg
    try:
        rpc(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "t", "version": "0"}})
        p.stdin.write(b'{"jsonrpc": "2.0", "method": "notifications/initialized"}\n')
        tool = next(t["name"] for t in rpc(2, "tools/list", {})["result"]["tools"] if t["name"].endswith("split"))
        for i in range(4):
            assert "result" in rpc(3 + i, "tools/call", {"name": tool, "arguments": {"text": _text(i)}})
    finally:
        p.send_signal(signal.SIGKILL)
        p.wait(scaled(30))
        p.stdin.close()
        p.stdout.close()
    back = TaintStore.load(str(next((tmp_path / "audit").glob("*.taint"))))
    assert len([s for s in back.sources if "+" not in s]) == 4
    assert all(back.scan(_report(i)) for i in range(4))


@pytest.mark.parametrize("pause", [0.0, 3600.0])   # tried again by the next result; only by the close
def test_taint_save_failure_is_audited_once_per_cause_and_saving_goes_on(tmp_path, monkeypatch, pause):
    gw = _gw(tmp_path)
    monkeypatch.setattr(store_mod.TaintLog, "_pause", lambda self, t0: pause)
    real, broken = os.pwrite, []

    def pwrite(fd, data, off):
        if broken:
            raise OSError(broken[0], "broken")
        return real(fd, data, off)
    monkeypatch.setattr(os, "pwrite", pwrite)

    async def main():
        await gw.call("strings", {"i": 0})
        for code in (errno.ENOSPC, errno.EIO):
            broken[:] = [code]
            for i in range(1, 5):
                assert not (await gw.call("strings", {"i": i})).get("isError")
        broken.clear()
        await gw.call("strings", {"i": 5})
        if pause:
            await server._close(gw, sys.stderr)
        else:
            await gw.indicators.aclose()
    anyio.run(main)
    seen = ("ENOSPC",) if pause else ("ENOSPC", "EIO")       # no second attempt, no second cause
    assert _notes(tmp_path) == [f"taint store save failed: OSError {c}; trying again" for c in seen]
    back = TaintStore.load(gw.taint_path)                    # nothing was lost in between
    assert back.sources == gw.taint.sources and len(back) == len(gw.taint)


def test_taint_save_idle_retry_after_a_failure_needs_no_further_call(tmp_path, monkeypatch):
    gw = _gw(tmp_path)
    monkeypatch.setattr(store_mod.TaintLog, "RETRY_S", 0.2)
    real, broken = os.pwrite, [True]

    def pwrite(fd, data, off):
        if broken and broken.pop():
            raise OSError(errno.ENOSPC, "full")
        return real(fd, data, off)

    async def main():
        await gw.call("strings", {"i": 0})
        monkeypatch.setattr(os, "pwrite", pwrite)
        await gw.call("strings", {"i": 1})
        assert len(TaintStore.load(gw.taint_path).scan(_report(1))) == 0
        end = time.monotonic() + scaled(5)
        while not TaintStore.load(gw.taint_path).scan(_report(1)):   # no call, no close
            assert time.monotonic() < end
            await anyio.sleep(0.05)
        await gw.indicators.aclose()
    anyio.run(main)


def test_taint_save_still_failing_at_the_end_is_audited(tmp_path, monkeypatch, capsys):
    gw = _gw(tmp_path)

    def pwrite(*_a):
        raise OSError(errno.ENOSPC, "full")

    async def main():
        await gw.call("strings", {"i": 0})
        monkeypatch.setattr(os, "pwrite", pwrite)
        await gw.call("strings", {"i": 1})
        await server._close(gw, sys.stderr)
    anyio.run(main)
    assert _notes(tmp_path) == ["taint store save failed: OSError ENOSPC; trying again",
                                "taint store incomplete at the end of the session: OSError"]
    assert "saving the taint store failed" in capsys.readouterr().err
    assert TaintStore.load(gw.taint_path).scan(_report(0))    # what was saved stays


@pytest.mark.parametrize("old", [b"", b"garbage\n", b'{"format": "mast.taint", "version": 99}\n'])
def test_taint_save_replaces_an_existing_file_at_the_path(tmp_path, old):
    gw = _gw(tmp_path, "fixed.taint")
    (tmp_path / "t").mkdir()
    p = tmp_path / "t" / "fixed.taint"
    p.write_bytes(old)
    p.chmod(0o644)
    (tmp_path / "t" / "fixed.taint.key").write_text("00\n")

    async def main():
        await gw.call("strings", {"i": 0})
        await gw.indicators.aclose()
    anyio.run(main)
    assert TaintStore.load(str(p)).sources == ("lab.strings#c1",) and stat.S_IMODE(p.stat().st_mode) == 0o600


@pytest.mark.parametrize("restorable", [True, False])
def test_taint_save_file_lost_before_the_close_is_restored_or_audited(tmp_path, capsys, restorable):
    gw = _gw(tmp_path)

    async def main():
        await gw.call("strings", {"i": 0})
        for f in (tmp_path / "t").iterdir():
            f.unlink()
        if not restorable:
            (tmp_path / "t").rmdir()
            (tmp_path / "t").write_text("")
        await server._close(gw, sys.stderr)
    anyio.run(main)
    said = capsys.readouterr().err
    if restorable:
        assert TaintStore.load(gw.taint_path).scan(_report(0)) and not said and _notes(tmp_path) == []
    else:
        assert "saving the taint store failed" in said
        assert [n.split(":")[0] for n in _notes(tmp_path)] == ["taint store incomplete at the end of the session"]
