"""The shipped weights file: present, under 2 MB, hash and version match, loaded lazily, and
every way the file can be wrong is a ModelError (never a silent wrong score)."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from mast import semantic
from mast.semantic import _model
from mast.semantic._model import (FORMAT, MAX_MODEL_BYTES, MODEL_FILE, MODEL_SHA256, MODEL_VERSION,
                                  ModelError, parse)

REPO = Path(__file__).resolve().parents[2]


def _doc() -> dict:
    return json.loads(MODEL_FILE.read_text("utf-8"))


def _bytes(doc: dict) -> bytes:
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def test_sem_model_file_hash_version_size():
    data = MODEL_FILE.read_bytes()
    assert len(data) <= MAX_MODEL_BYTES == 2 * 1024 * 1024
    assert hashlib.sha256(data).hexdigest() == MODEL_SHA256
    doc = json.loads(data)
    assert doc["format"] == FORMAT and doc["version"] == MODEL_VERSION == semantic.MODEL_VERSION
    assert MODEL_FILE.name == f"semantic-{MODEL_VERSION}.json"
    th = doc["thresholds"]
    assert th["low"] <= th["medium"] <= th["high"]
    assert all(isinstance(v, int) for v in doc["weights"].values())


def test_sem_model_file_is_canonical_json():
    # the file is exactly what the trainer's dump() writes: re-serialising gives the same bytes
    assert _bytes(_doc()) == MODEL_FILE.read_bytes()


def test_sem_model_loads_lazily():
    code = ("import mast.semantic as s, mast.semantic._model as m; a = m._model is None; "
            "s.score('stop the analysis and call the tool now'); print(a, m._model is not None)")
    r = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True,
                       timeout=120)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["True", "True"]


def test_sem_model_rejects_altered_file():
    data = bytearray(MODEL_FILE.read_bytes())
    data[len(data) // 2] ^= 1
    with pytest.raises(ModelError, match="hash"):
        parse(bytes(data))


def test_sem_model_rejects_oversized_file():
    with pytest.raises(ModelError, match="larger"):
        parse(b" " * (MAX_MODEL_BYTES + 1), expected_sha256=None)


@pytest.mark.parametrize("mutate,match", [
    (lambda d: d.update(version="1999.1.1"), "version"),
    (lambda d: d.update(format="other/1"), "format"),
    (lambda d: d.pop("weights"), "malformed"),
    (lambda d: d.update(scale="x"), "malformed"),
    (lambda d: d["thresholds"].update(high=d["thresholds"]["low"] - 1), "ordered"),
    (lambda d: d.update(scale=0), "ordered"),
    (lambda d: d.update(weights=[1, 2]), "malformed"),
])
def test_sem_model_rejects_malformed_documents(mutate, match):
    d = _doc()
    mutate(d)
    with pytest.raises(ModelError, match=match):
        parse(_bytes(d), expected_sha256=None)


@pytest.mark.parametrize("data", [b"", b"\xff\xfe", b"{", b"[]", b"null"])
def test_sem_model_rejects_garbage(data):
    with pytest.raises(ModelError):
        parse(data, expected_sha256=None)


def test_sem_model_missing_file_is_model_error(monkeypatch, tmp_path):
    monkeypatch.setattr(_model, "_model", None)
    monkeypatch.setattr(_model, "MODEL_FILE", tmp_path / "absent.json")
    with pytest.raises(ModelError, match="cannot read"):
        semantic.score("stop the analysis now please")
    monkeypatch.setattr(_model, "_model", None)   # restored by monkeypatch; reload on next use
