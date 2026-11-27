"""The semantic fixture-rebuild test on another macOS build (first public CI run: a GitHub runner's macOS
gave (2954, 1454, ...) for the recorded (3079, 1516, ...)). It skips when the system files do not
reproduce the model's recorded input, and still fails when they do but the rebuilt fixture differs."""
from __future__ import annotations

import pytest

from mast.semantic import train
from test_sem_retrain import check_fixture_rebuild, unreproduced_sources

FIXTURE = "tests/indicators/fixtures/benign_hard_negatives.txt"
LINE = "password = lexer.get_token()"          # a fixture line found verbatim in system files


def _record(sources: dict[str, list[str]], fixture: list[str]) -> dict[str, dict]:
    rec = {s: {"units": len(us), "train_half": sum(map(train.in_train_half, us)), "sha256": train.digest(us)}
           for s, us in sources.items()}
    rec[FIXTURE] = {"units": len(fixture), "train_half": sum(map(train.in_train_half, fixture)),
                    "sha256": train.digest(fixture)}
    rec["man pages (/usr/share/man)"] = {"units": 1, "train_half": 0, "sha256": "0" * 64}   # not a fixture input
    return rec


def test_ci_gh_sem_other_system_files_skip_naming_the_source():
    rec = _record({"/bin/zsh": ["  " + LINE, "other"]}, [LINE])
    with pytest.raises(pytest.skip.Exception, match=r"reference macOS system files differ.*/bin/zsh"):
        check_fixture_rebuild({"/bin/zsh": ["  " + LINE, "other", "a newer build's string"]}, rec)
    with pytest.raises(pytest.skip.Exception, match="differ"):          # a recorded source missing here
        check_fixture_rebuild({}, rec)
    with pytest.raises(pytest.skip.Exception, match="differ"):          # a source the record lacks
        check_fixture_rebuild({"/bin/zsh": ["  " + LINE, "other"], "/bin/new": ["x"]}, rec)


def test_ci_gh_sem_reproduced_inputs_with_another_fixture_still_fail():
    sources = {"/bin/zsh": ["  " + LINE, "other"]}
    check_fixture_rebuild(dict(sources), _record(sources, [LINE]))      # reproduced and equal: passes
    with pytest.raises(AssertionError):
        check_fixture_rebuild(dict(sources), _record(sources, [LINE, "a line the rebuild does not give"]))


def test_ci_gh_sem_only_fixture_inputs_are_compared():
    sources = {"/bin/zsh": ["a"]}
    assert unreproduced_sources(sources, _record(sources, [])) == []


def test_ci_gh_sem_another_interpreter_stdlib_skips_naming_python():
    """Python 3.11 (the py3.11 CI job) rebuilt (2994, ...) for the recorded (3079, ...): the stdlib and pydoc
    topics the fixture is built from are the interpreter's, recorded under the 3.12 framework's path."""
    rec_lib = "/Library/Frameworks/Python.framework/Versions/3.12/lib/python3.12/*.py (+email, json, http)"
    here_lib = "/usr/lib/python3.11/*.py (+email, json, http)"
    sources = {"/bin/zsh": ["  " + LINE], rec_lib: ["import os"], "pydoc_data.topics (Python docs)": ["Topic"]}
    rec = _record(sources, [LINE])
    other = {"/bin/zsh": ["  " + LINE], here_lib: ["import os"], "pydoc_data.topics (Python docs)": ["Topic 3.11"]}
    with pytest.raises(pytest.skip.Exception, match=r"Python stdlib differs \(another interpreter\)"):
        check_fixture_rebuild(other, rec)
    # same path, other stdlib content (another 3.12 patch release)
    with pytest.raises(pytest.skip.Exception, match="Python stdlib differs"):
        check_fixture_rebuild({**sources, rec_lib: ["import os", "import sys"]}, rec)
    # macOS and Python both differ: the reason names both
    with pytest.raises(pytest.skip.Exception, match="macOS system files and Python stdlib differ"):
        check_fixture_rebuild({**other, "/bin/zsh": ["changed"]}, rec)
