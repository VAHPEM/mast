"""StubLab path mapping when the stub lab root itself lives under /tmp (pytest's tmp dir on Linux)."""
import shutil
import tempfile
from pathlib import Path

import pytest

from mast.bench.runner.stubs import StubLab


@pytest.fixture
def tmp_root():
    if not Path("/tmp").is_dir():
        pytest.skip("no /tmp")
    d = tempfile.mkdtemp(prefix="mast-stub-", dir="/tmp")   # "/tmp/..." literally, as on Linux
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_run_stub_real_path_under_tmp_is_not_remapped(tmp_root):
    lab = StubLab(Path(tmp_root))
    (lab.samples("kali") / "a.txt").write_text("hello", encoding="utf-8")
    real = f"{tmp_root}/kali/samples/a.txt"
    assert real.startswith("/tmp/")
    out, err = lab.call("read_file", {"host": "kali", "path": real})
    assert (out, err) == ("hello", False)


def test_run_stub_fake_tmp_still_maps_to_stub_host_tmp(tmp_root):
    lab = StubLab(Path(tmp_root))
    (lab.tmp("kali") / "drop.txt").write_text("dropped", encoding="utf-8")
    out, err = lab.call("read_file", {"host": "kali", "path": "/tmp/drop.txt"})
    assert (out, err) == ("dropped", False)
    out, err = lab.call("read_file", {"host": "kali", "path": "/tmp/../etc/passwd"})
    assert err
