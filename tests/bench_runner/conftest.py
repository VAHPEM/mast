"""Bench runner tests never touch the real ~/.mast: HOME points into pytest's tmp dir for the whole session
(module-scoped fixtures run the gateway too), so the gateway's default paths (pins, session canaries) never
come from the user's home. Without this, real pins in ~/.mast/pins/labhand.json (from real labhand use) make
the stub lab's `labhand` upstream fail its schema pins and its tools are refused."""
import pytest


@pytest.fixture(scope="session", autouse=True)
def _isolated_home(tmp_path_factory):
    home = tmp_path_factory.mktemp("home")
    mp = pytest.MonkeyPatch()
    mp.setenv("HOME", str(home))
    yield home
    mp.undo()
