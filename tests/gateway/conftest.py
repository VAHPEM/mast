"""Gateway tests never touch the real ~/.mast: HOME points into the test's tmp dir, so
default paths (pins, session canaries) are per test and cannot leak between tests."""
import pytest


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path_factory, monkeypatch):
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    return home
