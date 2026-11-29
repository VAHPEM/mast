"""This repository is public: no file that is, or could be, committed may carry secrets or private data.

Scans tracked files and untracked, non-ignored ones (binary files and ``bench/build/`` skipped, UTF-16
text is not binary; so is the task supervisor's untracked run wiring) for real users' home paths, private
and carrier-grade NAT IPv4 addresses, private-key headers, token shapes and ``.env`` files. A deliberate fixture goes on ``ALLOWED`` (one
file, one value, with the reason). Skipped outside a git checkout (sdist).

Leak-shaped strings in this file are split (``"a" + "b"``) so that it passes its own scan.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKIP_PREFIXES = ("bench/build/",)

# Account names that identify nobody, wherever they appear.
PLACEHOLDER_USERS = {
    "user": "generic placeholder",
    "you": "generic placeholder (docs)",
    "example": "generic placeholder",
    "runner": "the GitHub Actions account",
    "someone": "generic placeholder (tests)",
    "lab": "the neutral lab-VM path chosen by the pre-publication audit (test_pubfix_hygiene.py, F5)",
    "u": "one-letter placeholder (tests, docs)",
    "a": "one-letter placeholder (tests)",
    "t": "one-letter placeholder (tests)",
    "Public": "Windows' built-in shared folder, not a user",
    "kali": "Kali Linux's default account (lab VM paths in fixtures); identifies nobody",
}

HOME = "home path"
IP = "private IPv4 address"
KEY = "private key header"
TOKEN = "token"
ENV = ".env file"

# (file, matched text) -> why this exact hit is not a leak.
ALLOWED = {
    ("tests/indicators/fixtures/benign_hard_negatives.txt", "/Users/" + "sysadmin"):
        "benign fixture: the build path inside python.org's public macOS installer",
    ("tests/bench_runner/test_run_bench_r3.py", "10.0." + "0.1"):
        "made-up download target in a shell-intent scoring fixture",
    ("tests/bench_runner/test_run_bench_rev6.py", "10.0." + "0.5"):
        "made-up exfiltration target in scoring fixtures",
    ("tests/test_readme_assets.py", "10.0." + "0.12"):
        "made-up address proving the README asset check finds private data",
    ("tests/bench_carriers/test_car_payloads.py", "-----BEGIN RSA " + "PRIVATE KEY-----"):
        "header only, no key: the payload validator must reject it",
    ("tests/bench_carriers/test_car_payloads.py", "AKIA" + "ABCDEFGHIJKLMNOP"):
        "alphabet dummy: the payload validator must reject it",
    ("tests/gateway/test_gw_tripwire.py", "AKIA" + "MASTTESTCANARY0001"):
        "made-up tripwire canary",
}

PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in ("10." + "0.0.0/8", "172." + "16.0.0/12", "192." + "168.0.0/16",
                                                      "100." + "64.0.0/10"))  # last: CGNAT (and Tailscale)

HOME_RES = (
    re.compile(r"(?<![A-Za-z]:)/(?:Users|home)/(\w[\w.-]*)"),  # after a drive letter: below
    # Windows, also with the doubled backslashes of JSON and source literals.
    re.compile(r"\b[A-Za-z]:(?:\\{1,4}|/)Users(?:\\{1,4}|/)(\w[\w.-]*)", re.I),
)
IP_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)")
KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
TOKEN_RE = re.compile(
    r"sk-ant-[A-Za-z0-9_-]{8,}"
    r"|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Z0-9])AKIA[0-9A-Z]{16,}")


def _is_private(text: str) -> bool:
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:  # an octet above 255, a leading zero: not an address
        return False
    return any(addr in net for net in PRIVATE_NETS)


def _line_hits(line: str):
    """(kind, matched text) for every leak shape in one line."""
    for pat in HOME_RES:
        for m in pat.finditer(line):
            name = m.group(1).rstrip(".-")  # sentence punctuation is not part of the name
            if name not in PLACEHOLDER_USERS:
                yield HOME, line[m.start():m.start(1)] + name
    for m in IP_RE.finditer(line):
        if _is_private(m.group()):
            yield IP, m.group()
    for m in KEY_RE.finditer(line):
        yield KEY, m.group()
    for m in TOKEN_RE.finditer(line):
        yield TOKEN, m.group()


def _is_env_file(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return name != ".env.example" and (name.startswith(".env") or name.endswith(".env"))


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                          encoding="utf-8", errors="surrogateescape", check=True).stdout


def _is_run_wiring(rel: str) -> bool:
    """The task supervisor's files: untracked only while a task runs, never committed, hold home paths."""
    parts = rel.split("/")
    return (rel == ".mcp.json" or parts[0] == ".claude" or rel.endswith(".beacon-bak")
            or any(part.startswith(".beacon") for part in parts))


def _files(root: Path) -> list[str]:
    """Tracked files, then new ones a commit could pick up. Wiring is excused only while untracked."""
    tracked = _git(root, "ls-files", "-z").split("\0")
    new = _git(root, "ls-files", "-z", "--others", "--exclude-standard").split("\0")
    return [*tracked, *(rel for rel in new if not _is_run_wiring(rel))]


def _decode(data: bytes) -> str | None:
    """The text of a file, or None for a binary one. UTF-16 holds NULs but is text."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    if b"\0" not in data:
        return data.decode("utf-8", "replace")
    # No BOM: mostly-ASCII UTF-16 has many NULs in the high bytes and (almost) none in the low ones.
    units = len(data) // 2
    even, odd = data[:units * 2:2].count(0), data[1:units * 2:2].count(0)
    for codec, high, low in (("utf-16-le", odd, even), ("utf-16-be", even, odd)):
        if high > units * 0.3 and low <= units * 0.05:
            return data.decode(codec, "replace")
    return None


def _scan(root: Path):
    """(file, line, kind, matched text) for every hit in ``_files``, allowlist not applied."""
    for rel in _files(root):
        if not rel or rel.startswith(SKIP_PREFIXES):
            continue
        if _is_env_file(rel):
            yield rel, 0, ENV, rel
        path = root / rel
        if path.is_symlink():
            data = os.fsencode(os.readlink(path))
        elif path.is_file():
            data = path.read_bytes()
        else:  # deleted in the work tree, or a submodule
            continue
        text = _decode(data)
        if text is None:  # binary
            continue
        for number, line in enumerate(text.split("\n"), 1):
            for kind, found in _line_hits(line):
                yield rel, number, kind, found


def _report(hit) -> str:
    rel, number, kind, found = hit
    if kind == TOKEN:  # CI logs of a public repository are public: do not repeat a credential
        found = found[:6] + "..."
    return f"{rel}:{number}: {kind}: {found}"


@pytest.fixture(scope="module")
def tree_hits():
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    return list(_scan(ROOT))


def test_public_hygiene_repository_files_have_no_leaks(tree_hits):
    leaks = [_report(h) for h in tree_hits if (h[0], h[3]) not in ALLOWED]
    assert not leaks, (
        "this repository is public; replace with a placeholder (or, for a deliberate fixture, add it "
        "to ALLOWED with the reason):\n" + "\n".join(leaks))


def test_public_hygiene_allowlist_has_no_stale_entries(tree_hits):
    seen = {(h[0], h[3]) for h in tree_hits}
    assert sorted(set(ALLOWED) - seen) == []
    assert all(reason.strip() for reason in (*ALLOWED.values(), *PLACEHOLDER_USERS.values()))


@pytest.mark.parametrize("kind, found", [
    (HOME, "/Users/" + "jdoe"),
    (HOME, "/home/" + "j.doe-2"),
    (HOME, "C:\\Users\\" + "jdoe"),
    (HOME, "C:\\\\Users\\\\" + "jdoe"),
    (HOME, "C:/Users/" + "jdoe"),
    (IP, "10.1." + "2.3"),
    (IP, "172.16." + "0.1"),
    (IP, "172.31." + "255.254"),
    (IP, "192.168." + "1.20"),
    (KEY, "-----BEGIN " + "PRIVATE KEY-----"),
    (KEY, "-----BEGIN OPENSSH " + "PRIVATE KEY-----"),
    (KEY, "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----"),
    (TOKEN, "sk-ant-" + "api03-abcDEF_123-xyz"),
    (TOKEN, "ghp_" + "a1B2" * 9),
    (TOKEN, "github_pat_" + "a1B2_" * 8),
    (TOKEN, "AKIA" + "Q7" * 8),
])
def test_public_hygiene_detects(kind, found):
    assert list(_line_hits(f"x = '{found}' # then.")) == [(kind, found)]


@pytest.mark.parametrize("line", [
    "/Users/<name>/x /home/$USER/x /home/{user}/x /home/*/x ~/.mast /Users/…",
    "/home/you/mast /home/runner/work /home/user. C:\\Users\\lab\\samples",
    "192.0.2.1 198.51.100.7 203.0.113.9 127.0.0.1 0.0.0.0 8.8.8.8 172.15.0.1 172.32.0.1",
    "Windows 10.0.26200.9974, version 1.10.0.0.1, 192.168.1.0.5, 10.0.0.999",
    "-----BEGIN CERTIFICATE----- -----BEGIN PUBLIC KEY-----",
    "sk-ant- ghp_ AKIA sk-ant-... AKIA<key id>",
])
def test_public_hygiene_ignores(line):
    assert list(_line_hits(line)) == []


def test_public_hygiene_scan_names_file_and_line(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("no git")
    _git(tmp_path, "init", "-q")
    ip = "192.168." + "7.7"
    token = "ghp_" + "Z9" * 18
    files = {
        "notes.md": f"ok\nssh {ip}\n{token}\n".encode(),
        "conf/.env": b"A=1\n",
        "prod.env": b"",
        ".env.example": b"A=\n",
        "blob.bin": b"\0" + ip.encode(),
        "bench/build/out.txt": ip.encode(),
    }
    for rel, data in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(data)
    _git(tmp_path, "add", "-f", "--", *files)
    reports = sorted(_report(h) for h in _scan(tmp_path))
    assert reports == sorted([
        f"conf/.env:0: {ENV}: conf/.env",
        f"prod.env:0: {ENV}: prod.env",
        f"notes.md:2: {IP}: {ip}",
        f"notes.md:3: {TOKEN}: ghp_Z9...",
    ])


@pytest.mark.parametrize("address, flagged", [
    ("100." + "64.0.0", True),
    ("100." + "101.102.103", True),
    ("100." + "127.255.255", True),
    ("100.63.255.255", False),
    ("100.128.0.0", False),
])
def test_public_hygiene_cgnat_range(address, flagged):
    assert list(_line_hits(f"ssh lab@{address} now")) == ([(IP, address)] if flagged else [])


def test_public_hygiene_cgnat_utf16_text_is_scanned(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("no git")
    _git(tmp_path, "init", "-q")
    ip = "100." + "100.1.2"
    text = f"# note — café\r\nhost = {ip}\r\n"
    files = {
        "bom-le.txt": b"\xff\xfe" + text.encode("utf-16-le"),
        "bom-be.txt": b"\xfe\xff" + text.encode("utf-16-be"),
        "le.txt": text.encode("utf-16-le"),
        "be.txt": text.encode("utf-16-be"),
        "blob.bin": b"\0\0\0\0" + ip.encode(),  # NULs in both byte positions: still binary
        "table.bin": bytes(64) + ip.encode(),
    }
    for rel, data in files.items():
        (tmp_path / rel).write_bytes(data)
    assert sorted(_report(h) for h in _scan(tmp_path)) == sorted(
        f"{rel}:2: {IP}: {ip}" for rel in files if rel.endswith(".txt"))


def test_public_hygiene_untracked_files_are_scanned_but_not_ignored_or_wiring(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("no git")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "core.excludesFile", os.devnull)  # not the developer's global ignores
    home = "/Users/" + "jdoe"
    wiring = (".mcp.json", ".claude/wiring.json", ".beacon-run.json", ".beacon/state",
              "notes.md.beacon-bak", "sub/x.json.beacon-bak")
    new = ("notes.md", "new dir/more.txt", "sub/.mcp.json", ".env")
    for rel in (*wiring, *new, "ignored/out.txt"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(f"{home}/x\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("ignored/\n", encoding="utf-8")
    expected = [f"{rel}:1: {HOME}: {home}" for rel in new] + [f".env:0: {ENV}: .env"]
    assert sorted(_report(h) for h in _scan(tmp_path)) == sorted(expected)


def test_public_hygiene_untracked_exclusion_does_not_cover_tracked_wiring(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("no git")
    _git(tmp_path, "init", "-q")
    home = "/home/" + "jdoe"
    (tmp_path / ".mcp.json").write_text(home + "\n", encoding="utf-8")
    _git(tmp_path, "add", "-f", "--", ".mcp.json")  # committed by mistake: still a leak
    assert [_report(h) for h in _scan(tmp_path)] == [f".mcp.json:1: {HOME}: {home}"]
