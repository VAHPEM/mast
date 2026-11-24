"""Tests marked `slow` (retraining, minutes) run only when selected: `-m slow`."""

import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: long-running; run with -m slow")


def pytest_collection_modifyitems(config, items):
    if "slow" in (config.getoption("-m") or ""):
        return
    skip = pytest.mark.skip(reason="slow test: select with -m slow")
    for item in items:
        if "slow" in item.keywords:
            item.add_marker(skip)
