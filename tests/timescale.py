"""One knob for the tests' wall-clock deadlines on a slow host.

``MAST_TEST_TIME_SCALE`` (default 1) multiplies every deadline a test passes through ``scaled``:
an emulated or loaded host (e.g. linux/amd64 under qemu on an arm64 Mac) runs with
``MAST_TEST_TIME_SCALE=4``. It only lengthens waits; what a test checks stays the same.
"""
from __future__ import annotations

import os

ENV = "MAST_TEST_TIME_SCALE"


def time_scale() -> float:
    raw = os.environ.get(ENV, "").strip()
    if not raw:
        return 1.0
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{ENV}={raw!r}: expected a number >= 1") from None
    if not value >= 1.0:    # also rejects nan
        raise ValueError(f"{ENV}={raw!r}: expected a number >= 1 (it only lengthens deadlines)")
    return value


def scaled(seconds: float) -> float:
    """``seconds`` times ``MAST_TEST_TIME_SCALE``."""
    return seconds * time_scale()
