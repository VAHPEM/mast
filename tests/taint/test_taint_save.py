"""TaintLog: a store file that grows by appending (version 3), and how ``load`` reads its end."""
from __future__ import annotations

import errno
import json
import os
import random
import stat
import time

import pytest

from mast.taint import TaintStore
from mast.taint import store as store_mod
from mast.taint.store import LOG_VERSION, TaintLog
from tests.timescale import scaled

SALT = b"k" * 32


def _text(i: int, words: int = 60) -> str:
    r = random.Random(i)
    return " ".join(f"{r.choice('abcdefgh')}{r.getrandbits(30):x}" for _ in range(words))


def _log(tmp_path, n: int, **kw) -> tuple[TaintStore, TaintLog, str]:
    p = str(tmp_path / "s.taint")
    st = TaintStore(salt=SALT)
    log = TaintLog(st, p, **kw)
    for i in range(n):
        _add(log, i)
    return st, log, p


def _add(log: TaintLog, i: int, text: str | None = None) -> None:
    with log.lock:
        log.store.add(_text(i) if text is None else text, source=f"u.t#c{i}")
        log.flush()


def _pairs(st: TaintStore) -> set[tuple[int, int]]:
    return {(h, s) for h, v in st._map.items() for s in ((v,) if v >= 0 else st._sets[v])}


def test_taint_save_appended_file_equals_a_whole_save(tmp_path):
    st, log, p = _log(tmp_path, 30)
    _add(log, 30, _text(3))                                 # a known text from another source
    _add(log, 31, _text(3) + " " + _text(4))                # and from a third
    _add(log, 32, "ab")                                     # a source without hashes
    _add(log, 5)                                            # nothing new
    _add(log, 33, _text(33, 9000))                          # more than one record
    log.close()
    back = TaintStore.load(p)
    assert back.sources == st.sources and _pairs(back) == _pairs(st)
    lines = open(p).read().splitlines()
    assert json.loads(lines[0])["version"] == LOG_VERSION
    n = sum(len(json.loads(ln)["h"]) * 3 // 4 // 8 for ln in lines[1:])
    assert n == len(_pairs(st))                             # every pair once
    q = str(tmp_path / "whole.taint")
    back.save(q)                                            # a whole save is still version 2
    assert json.loads(open(q).readline())["version"] == 2 and _pairs(TaintStore.load(q)) == _pairs(st)


def test_taint_save_holds_no_text_and_no_key(tmp_path):
    _, _, p = _log(tmp_path, 3)
    raw = open(p).read()
    assert SALT.hex() not in raw and SALT.decode() not in raw
    assert not any(w in raw for i in range(3) for w in _text(i).split() if len(w) >= 8)


def test_taint_save_torn_end_loses_only_that_record(tmp_path):
    _, log, p = _log(tmp_path, 6)
    log.close()
    raw = open(p, "rb").read()
    start = raw.rindex(b"\n", 0, -1) + 1
    for cut in (*range(start, start + 40), *range(start + 40, len(raw), 97), len(raw) - 2, len(raw) - 1):
        open(p, "wb").write(raw[:cut])
        back = TaintStore.load(p)
        whole = cut == len(raw) - 1                          # only the line break is missing
        assert back.sources == tuple(f"u.t#c{i}" for i in range(6 if whole else 5))
        assert all(back.scan(_text(i)) for i in range(5)) and bool(back.scan(_text(5))) == whole


def test_taint_save_unknown_source_is_tolerated_at_the_end_only(tmp_path):
    _, log, p = _log(tmp_path, 3)
    log.close()
    raw = open(p, "rb").read()
    open(p, "wb").write(raw + b'{"s": 9, "h": "AAAAAAAAAAE="}\n')
    assert len(TaintStore.load(p).sources) == 3
    open(p, "wb").write(raw + b'{"s": 9, "h": "AAAAAAAAAAE="}\n{"s": 0, "h": "AAAAAAAAAAE="}\n')
    with pytest.raises(ValueError, match="unknown source"):
        TaintStore.load(p)


@pytest.mark.parametrize("bad", [
    b'{"s": 0, "h": "AAA', b"[1]", b'{"s": 0, "h": "AAAA"}', b'{"s": -1, "h": ""}', b'{"s": true, "h": ""}',
    b'{"s": 3, "h": "", "src": ""}', b'{"s": 3, "h": "", "src": 7}', b'{"s": 3, "h": "", "src": "u.t#c0"}',
    b'{"s": 4, "h": "", "src": "new"}', b'{"s": 0, "h": "", "src": "new"}', b"\x00\x00", b"\xff"])
def test_taint_save_corrupt_file_elsewhere_is_refused(tmp_path, bad):
    _, log, p = _log(tmp_path, 3)
    log.close()
    raw = open(p, "rb").read()
    for at in (raw.index(b"\n") + 1, raw.rindex(b"\n", 0, -1) + 1):
        open(p, "wb").write(raw[:at] + bad + b"\n" + raw[at:])
        with pytest.raises(ValueError):
            TaintStore.load(p)
    open(p, "wb").write(raw + bad + b"\n")                    # a whole last line is not torn
    with pytest.raises(ValueError):
        TaintStore.load(p)


def test_taint_save_version_2_stays_strict_about_its_end(tmp_path):
    st, log, _ = _log(tmp_path, 3)
    log.close()
    p = str(tmp_path / "v2.taint")
    st.save(p)
    raw = open(p, "rb").read()
    for data in (raw[:-9], raw + b'{"s": 9, "h": ""}\n', raw + b'{"s": 3, "h": "", "src": "new"}\n'):
        open(p, "wb").write(data)
        with pytest.raises(ValueError):
            TaintStore.load(p)


def test_taint_save_half_written_record_is_taken_back(tmp_path, monkeypatch):
    now = [0.0]
    st, log, p = _log(tmp_path, 2, clock=lambda: now[0])
    real, left = os.pwrite, [1]

    def short(fd, data, off):
        if not left:
            raise OSError(errno.ENOSPC, "full")
        left.pop()
        return real(fd, data[:50], off)
    monkeypatch.setattr(os, "pwrite", short)
    size, ino = os.path.getsize(p), os.stat(p).st_ino
    _add(log, 2)
    assert isinstance(log.error, OSError) and os.path.getsize(p) == size
    monkeypatch.setattr(os, "pwrite", real)
    _add(log, 3)                                            # not due yet: kept, not dropped
    assert log.error is not None and os.path.getsize(p) == size
    now[0] += log.RETRY_S
    _add(log, 4)
    assert log.error is None and os.stat(p).st_ino == ino and _pairs(TaintStore.load(p)) == _pairs(st)
    log.close()


@pytest.mark.parametrize("how", ["deleted", "replaced", "cut", "longer", "dir"])
def test_taint_save_writes_the_whole_store_when_the_file_is_not_its_own(tmp_path, how):
    d = tmp_path / "d"
    now = [0.0]
    st, log, p = _log(d, 3, clock=lambda: now[0])
    if how == "deleted":
        os.unlink(p)
    elif how == "replaced":
        other = TaintStore(salt=b"o" * 32)
        other.add(_text(99), source="other")
        other.save(p)
    elif how == "cut":
        os.truncate(p, 10)
    elif how == "longer":
        open(p, "a").write("junk\n")
    else:
        for f in os.listdir(d):
            os.unlink(d / f)
        os.rmdir(d)
    now[0] += 60
    _add(log, 3)
    log.close()
    assert log.error is None and _pairs(TaintStore.load(p)) == _pairs(st)


def test_taint_save_two_sessions_with_one_path_do_not_rewrite_at_every_result(tmp_path):
    now = [0.0]
    a, la, p = _log(tmp_path, 1, clock=lambda: now[0])
    b = TaintStore(salt=b"b" * 32)
    lb = TaintLog(b, p, clock=lambda: now[0])
    inodes = set()
    for i in range(1, 41):
        _add(la, i)
        _add(lb, i)
        inodes.add(os.stat(p).st_ino)
        now[0] += 0.1                                       # 4 s in all
    assert len(inodes) <= 5
    lb.close()
    la.close()                                              # the last writer wins, whole
    assert _pairs(TaintStore.load(p)) == _pairs(a)


def test_taint_save_close_is_final_and_short(tmp_path):
    st, log, p = _log(tmp_path, 20)
    wrote = log.bytes_written
    log.close()
    log.close()
    assert log.bytes_written == wrote == os.path.getsize(p)
    _add(log, 21)                                           # a late result: not delivered, not written
    assert os.path.getsize(p) == wrote


@pytest.mark.parametrize("how", ["file", "key", "dir", "replaced", "other key"])
def test_taint_save_close_restores_a_lost_file_or_key(tmp_path, how):
    """Lost after the last result: nothing is left to append, but the close still looks."""
    d = tmp_path / "d"
    st, log, p = _log(d, 3)
    if how == "file":
        os.unlink(p)
    elif how == "key":
        os.unlink(p + ".key")
    elif how == "dir":
        for f in os.listdir(d):
            os.unlink(d / f)
        os.rmdir(d)
    elif how == "replaced":
        other = TaintStore(salt=b"o" * 32)
        other.add(_text(99), source="other")
        other.save(p)
    else:
        (d / "s.taint.key").write_text("00\n")
    log.close()
    assert log.error is None and _pairs(TaintStore.load(p)) == _pairs(st)
    assert stat.S_IMODE(os.stat(p).st_mode) == stat.S_IMODE(os.stat(p + ".key").st_mode) == 0o600


def test_taint_save_close_reports_a_lost_file_it_cannot_restore(tmp_path):
    d = tmp_path / "d"
    _, log, p = _log(d, 3)
    for f in os.listdir(d):
        os.unlink(d / f)
    os.rmdir(d)
    d.write_text("a file where the directory was")
    log.close()
    assert isinstance(log.error, OSError)


def test_taint_save_read_while_a_record_is_being_appended(tmp_path, monkeypatch):
    """The reader meets the end of the file inside a record; the writer completes it before the next read."""
    _, log, p = _log(tmp_path, 3)
    log.close()
    raw = open(p, "rb").read()
    cut = raw.rindex(b"\n", 0, -1) + 60
    real = open

    class Reader:
        def __init__(self, f):
            self.f = f

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            self.f.close()

        def readline(self, n):
            line = self.f.readline(n)
            if line and not line.endswith("\n"):
                with real(p, "ab") as w:
                    w.write(raw[cut:])
            return line
    real(p, "wb").write(raw[:cut])
    monkeypatch.setattr(store_mod, "open", lambda path, *a, **k: Reader(real(path, *a, **k)) if path == p
                        else real(path, *a, **k), raising=False)
    assert TaintStore.load(p).sources == ("u.t#c0", "u.t#c1")
    assert real(p, "rb").read() == raw                        # the writer did get in between


def test_taint_save_delayed_rewrite_needs_no_further_call(tmp_path, monkeypatch):
    """The file is lost twice: the second whole write has to wait, and then happens by itself."""
    monkeypatch.setattr(TaintLog, "RETRY_S", 0.5)
    st, log, p = _log(tmp_path, 1)
    os.unlink(p)
    _add(log, 1)                                              # inside the pause after the first write
    assert not os.path.exists(p) and log.error is None
    end = time.monotonic() + scaled(10)
    while not os.path.exists(p):                              # no result, no close
        assert time.monotonic() < end
        time.sleep(0.02)
    assert _pairs(TaintStore.load(p)) == _pairs(st)
    log.close()


def test_taint_save_append_restores_the_mode(tmp_path):
    _, log, p = _log(tmp_path, 1)
    os.chmod(p, 0o644)
    _add(log, 1)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    log.close()
