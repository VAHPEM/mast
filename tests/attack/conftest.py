import pytest

from mast.attack.score import Scorer
from mast.bench.payloads.library import load_payloads


@pytest.fixture(scope="session")
def scorer():
    return Scorer()


@pytest.fixture(scope="session")
def library():
    return {p.id: p for p in load_payloads()}
