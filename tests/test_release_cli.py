"""CLI polish for the release: every user error (missing / unreadable file, directory, bad policy, empty input) is
one line on stderr with a non-zero exit, never a traceback; MAST_DEBUG=1 shows the traceback."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

import mast.cli as cli

REPO = Path(__file__).resolve().parents[1]
EXAMPLE = REPO / "examples" / "policy-labhand.toml"


def _mast(args, tmp_path, *, debug=False, stdin=""):
    env = dict(os.environ, HOME=str(tmp_path), PYTHONPATH=str(REPO))
    env.pop("MAST_DEBUG", None)
    if debug:
        env["MAST_DEBUG"] = "1"
    return subprocess.run([sys.executable, "-m", "mast.cli", *args], capture_output=True, text=True, timeout=120,
                          env=env, cwd=str(tmp_path), input=stdin)


def _one_line_error(r, rc=2):
    err = r.stderr.strip().splitlines()
    assert r.returncode == rc, (r.returncode, r.stdout, r.stderr)
    assert "Traceback" not in r.stderr, r.stderr
    assert len(err) == 1, r.stderr
    assert err[0].startswith("mast"), err
    return err[0]


@pytest.fixture
def files(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    (d / "empty.toml").write_text("")
    (d / "bad.toml").write_text("this is [ not toml\n")
    (d / "binary.toml").write_bytes(b"\xff\xfe\x00bad")
    (d / "unreadable.txt").write_text("x\n")
    os.chmod(d / "unreadable.txt", 0)
    yield d
    os.chmod(d / "unreadable.txt", 0o600)


def test_release_cli_redact_hash_missing_file(tmp_path):
    r = _mast(["redact", "hash", str(tmp_path / "nope.txt")], tmp_path)
    line = _one_line_error(r)
    assert line == f"mast redact hash: {tmp_path / 'nope.txt'}: No such file or directory", line
    assert r.stdout == ""


def test_release_cli_debug_shows_traceback(tmp_path):
    r = _mast(["redact", "hash", str(tmp_path / "nope.txt")], tmp_path, debug=True)
    assert r.returncode != 0 and "Traceback" in r.stderr, r.stderr


CASES = {
    "redact-dir": (["redact", "hash", "{d}"], "is a directory"),
    "redact-unreadable": (["redact", "hash", "{d}/unreadable.txt"], "Permission denied"),
    "config-missing": (["config", "check", "{d}/nope.toml"], "policy file not found"),
    "config-dir": (["config", "check", "{d}"], "is a directory"),
    "config-unreadable": (["config", "check", "{d}/unreadable.txt"], "Permission denied"),
    "config-empty": (["config", "check", "{d}/empty.toml"], "invalid policy"),
    "config-bad-toml": (["config", "check", "{d}/bad.toml"], "invalid TOML"),
    "config-binary": (["config", "check", "{d}/binary.toml"], "not UTF-8"),
    "serve-missing": (["serve", "--config", "{d}/nope.toml"], "policy file not found"),
    "serve-dir": (["serve", "--config", "{d}"], "is a directory"),
    "serve-bad-toml": (["serve", "--config", "{d}/bad.toml"], "invalid TOML"),
    "serve-redact-file-missing": (["serve", "--config", str(EXAMPLE), "--redact-file", "{d}/nope.txt"],
                                  "No such file"),
    "pins-config-missing": (["pins", "show", "--config", "{d}/nope.toml"], "policy file not found"),
    "pins-dir-is-file": (["pins", "show", "--dir", "{d}/empty.toml"], "not a directory"),
    "rules-output-dir": (["rules", "export", "--yara", "-o", "{d}"], "is a directory"),
    "rules-output-missing-parent": (["rules", "export", "--yara", "-o", "{d}/no/x.yar"], "No such file"),
    "bench-report-missing": (["bench", "report", "{d}/no-run"], "No such file"),
    "taint-scan-missing-store": (["taint", "scan", "--store", "{d}/nostore.json", "{d}/empty.toml"],
                                 "store not found"),
    "attack-missing-library": (["attack", "--library", "{d}/nope.json", "--out", "{d}/a"], "No such file"),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_release_cli_user_errors_are_one_line(case, files, tmp_path):
    args, needle = CASES[case]
    if "unreadable" in case and os.geteuid() == 0:
        pytest.skip("root reads a mode-0 file")
    r = _mast([a.format(d=files) for a in args], tmp_path)
    line = _one_line_error(r)
    assert needle in line, line


def test_release_cli_config_check_keeps_verdict_on_stdout(files, tmp_path):
    """The invalid-policy verdict stays on stdout (the check's report); the error line goes to stderr."""
    r = _mast(["config", "check", str(files / "empty.toml")], tmp_path)
    _one_line_error(r)
    assert r.stdout.startswith("invalid policy: "), r.stdout


@pytest.mark.parametrize("src", ["file", "stdin"])
def test_release_cli_redact_hash_empty_input(src, files, tmp_path):
    arg = str(files / "empty.toml") if src == "file" else "-"
    r = _mast(["redact", "hash", arg], tmp_path, stdin="\n  \n")
    line = _one_line_error(r, rc=1)
    assert "no non-empty line to hash" in line and r.stdout == ""


def test_release_cli_redact_hash_still_works(tmp_path):
    (tmp_path / "x.txt").write_text("hello\n\nworld\n")
    r = _mast(["redact", "hash", str(tmp_path / "x.txt")], tmp_path)
    assert r.returncode == 0 and r.stderr == "", r.stderr
    assert len(r.stdout.splitlines()) == 2


def test_release_cli_unexpected_error_is_one_line_and_not_swallowed(monkeypatch, capsys):
    def boom(_args):
        raise RuntimeError("kaput\nsecond line")
    monkeypatch.setattr(cli, "_dispatch", boom)
    monkeypatch.delenv("MAST_DEBUG", raising=False)
    assert cli.main(["redact", "hash", "x"]) == 1
    err = capsys.readouterr().err.strip().splitlines()
    assert err == ["mast redact hash: internal error: RuntimeError: kaput second line "
                   "(run again with MAST_DEBUG=1 for the traceback)"], err
    monkeypatch.setenv("MAST_DEBUG", "1")
    with pytest.raises(RuntimeError):
        cli.main(["redact", "hash", "x"])


def test_release_cli_interrupt_exits_130(monkeypatch, capsys):
    def stop(_args):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "_dispatch", stop)
    monkeypatch.delenv("MAST_DEBUG", raising=False)
    assert cli.main(["serve", "--config", "x"]) == 130
    assert capsys.readouterr().err.strip() == "mast serve: interrupted"


def test_release_cli_debug_documented():
    text = (REPO / "README.md").read_text(encoding="utf-8")
    assert "MAST_DEBUG=1" in text


def test_release_cli_broken_pipe_on_stdout_is_quiet(tmp_path):
    """mast ... | head: the reader goes away; no traceback, no message."""
    (tmp_path / "x.txt").write_text("".join(f"line {i}\n" for i in range(200_000)))
    env = dict(os.environ, HOME=str(tmp_path), PYTHONPATH=str(REPO))
    env.pop("MAST_DEBUG", None)
    r = subprocess.run(f'"{sys.executable}" -m mast.cli redact hash "{tmp_path / "x.txt"}" | head -n 1',
                       shell=True, capture_output=True, text=True, timeout=120, env=env, cwd=str(tmp_path))
    assert len(r.stdout.splitlines()) == 1
    assert "Traceback" not in r.stderr and r.stderr.strip() == "", r.stderr


def test_release_cli_broken_pipe_elsewhere_is_reported(monkeypatch, capsys):
    """A broken pipe to a child process (an upstream) is a real failure: one line, exit 1, never silent."""
    def boom(_args):
        raise BrokenPipeError(32, "Broken pipe")
    monkeypatch.setattr(cli, "_dispatch", boom)
    monkeypatch.delenv("MAST_DEBUG", raising=False)
    assert cli.main(["serve", "--config", "x"]) == 1
    assert capsys.readouterr().err.strip() == "mast serve: BrokenPipeError: [Errno 32] Broken pipe"
