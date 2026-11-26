"""The test time-scale knob (``MAST_TEST_TIME_SCALE``)."""
import math

import pytest

from tests.timescale import ENV, scaled, time_scale


def test_port_slow_time_scale_default_and_value(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)
    assert time_scale() == 1.0 and scaled(5) == 5
    monkeypatch.setenv(ENV, " ")
    assert scaled(5) == 5
    monkeypatch.setenv(ENV, "4")
    assert scaled(5) == 20
    monkeypatch.setenv(ENV, "1.5")
    assert math.isclose(scaled(2), 3.0)


@pytest.mark.parametrize("bad", ["0.5", "0", "-2", "nan", "fast"])
def test_port_slow_time_scale_rejects_values_that_would_shorten_or_are_not_numbers(monkeypatch, bad):
    monkeypatch.setenv(ENV, bad)
    with pytest.raises(ValueError, match=ENV):
        scaled(5)
