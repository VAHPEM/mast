"""Split the suite into CI shards: ``MAST_TEST_SHARD=<i>/<n>`` (1 <= i <= n) keeps the tests whose test
file falls into shard i, deselecting the rest (tests/conftest.py). A file stays whole, so its module
fixtures (one Rust carrier build, one stub lab) are built once; the file's path relative to ``tests/``
decides its shard, so every test lands in exactly one shard on every OS and Python, and the n shards
together are the whole suite. Unset: no split. CONTRIBUTING.md, "CI"."""
from __future__ import annotations

import os
import zlib

ENV = "MAST_TEST_SHARD"


def parse(value: str | None) -> tuple[int, int] | None:
    """``"2/3"`` -> (2, 3); empty or unset -> None; anything else is an error (a typo must not run nothing)."""
    if not value:
        return None
    i, sep, n = value.partition("/")
    if not (sep and i.isdigit() and n.isdigit() and 1 <= int(i) <= int(n)):
        raise ValueError(f"{ENV}={value!r}: expected <i>/<n> with 1 <= i <= n")
    return int(i), int(n)


def unit(nodeid: str) -> str:
    """The test file of a node id, relative to tests/ (``tests/a/test_b.py::t[x]`` -> ``a/test_b.py``)."""
    path = nodeid.split("::", 1)[0]
    return path[len("tests/"):] if path.startswith("tests/") else path


def shard_of(nodeid: str, n: int) -> int:
    """1-based shard of a node id among n."""
    return zlib.crc32(unit(nodeid).encode("utf-8")) % n + 1


def selected(nodeid: str, value: str | None = None) -> bool:
    spec = parse(os.environ.get(ENV) if value is None else value)
    return spec is None or shard_of(nodeid, spec[1]) == spec[0]
