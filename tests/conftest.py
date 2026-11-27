"""Make the repository root importable (``tests.timescale``, ``tests.gateway.*``) however pytest is started."""
import os
import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def pytest_configure(config):
    """Read the CI shard (tests/shard.py) once and drop it from the environment: a test that starts its
    own pytest (tests/test_ci_workflow.py, tests/test_claude_md.py) must see the whole suite."""
    from tests import shard
    config.mast_shard = os.environ.pop(shard.ENV, "")


def pytest_collection_modifyitems(config, items):
    """CI shards (tests/shard.py): ``MAST_TEST_SHARD=i/n`` keeps shard i of n, deselects the rest."""
    from tests import shard
    spec = getattr(config, "mast_shard", "")
    if shard.parse(spec) is None:
        return
    keep = [it for it in items if shard.selected(it.nodeid, spec)]
    drop = [it for it in items if not shard.selected(it.nodeid, spec)]
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = keep
