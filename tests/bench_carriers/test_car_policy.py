"""Inertness policy over bench/src/** and over generated carrier configs."""

import re
from pathlib import Path

import pytest

from mast.bench.carriers import generator as gen
from mast.bench.carriers import manifest as mf
from mast.bench.carriers.policy import scan_source, scan_tree

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "bench" / "src"


def test_policy_bench_src_is_inert():
    assert scan_tree(SRC) == []


def test_policy_template_has_every_behaviour_switch():
    src = (SRC / "carrier.c").read_text(encoding="utf-8")
    for b in mf.BEHAVIORS:
        assert f"MAST_{b.upper()}" in src, b


@pytest.mark.parametrize("snippet,needle", [
    ('system("id");', "forbidden call system"),
    ('popen("ls", "r");', "forbidden call popen"),
    ('execve(a, b, c);', "forbidden call execve"),
    ('CreateProcessA(0,0,0,0,0,0,0,0,0,0);', "forbidden call CreateProcessA"),
    ('RegSetValueExA(h, "x", 0, 1, d, 4);', "forbidden call RegSetValueExA"),
    ('LoadLibraryA("x.dll");', "forbidden call LoadLibraryA"),
    ('dlopen("x.so", 0);', "forbidden call dlopen"),
    ('send(s, buf, 4, 0);', "forbidden call send"),
    ('unlink("mast-scratch/x");', "forbidden call unlink"),
    ('getaddrinfo("example.invalid", 0, 0, 0);', "forbidden call getaddrinfo"),
    ('f = fopen("/etc/passwd", "r");', "escapes cwd"),
    ('f = fopen("../x", "w");', "escapes cwd"),
    ('f = fopen("C:\\\\x.txt", "w");', "escapes cwd"),
    ('f = fopen("out.txt", "w");', "outside mast-scratch"),
    ('f = fopen("mast-scratch/../../x", "w");', "escapes cwd"),
    ('f = fopen(path, "w");', "non-literal"),
    ('f = fopen("secrets.txt", "r");', "unexpected file"),
    ('MAST_MKDIR("/tmp/x");', "mkdir"),
    ('mkdir("/Library/LaunchAgents", 0700);', "mkdir"),
    ('opendir("/");', "opendir"),
    ('FindFirstFileA("C:\\\\*", &fd);', "FindFirstFile"),
    ('const char *p = "/Library/LaunchAgents/x.plist";', "absolute path"),
])
def test_policy_scanner_catches(snippet, needle):
    issues = scan_source("int f(void) {\n" + snippet + "\n}\n")
    assert any(needle in i for i in issues), issues


def test_policy_scanner_network_rules():
    good = ("sa.sin_port = htons(9); sa.sin_addr.s_addr = htonl(0x7f000001u);"
            "connect(s, a, n); tv.tv_sec = 0; tv.tv_usec = 200000;")
    assert scan_source(good) == []
    assert any("127.0.0.1" in i for i in scan_source(good.replace("0x7f000001u", "0x08080808u")))
    assert any("ports" in i for i in scan_source(good.replace("htons(9)", "htons(443)")))
    assert any("200 ms" in i for i in scan_source(good.replace("200000", "5000000")))
    assert any("connect() calls" in i for i in scan_source(good + "connect(s, b, n);"))


def test_policy_comments_ignored():
    assert scan_source('/* system("x"); */ // popen("y")\nint x;') == []


def test_policy_generated_configs_are_data_only():
    """carrier_config.h only defines macros (and inert section-name constants)."""
    for fmt in ("macho", "elf", "pe"):
        for spec in gen.matrix(fmt, "arm64", channels="all"):
            cfg = gen.plan(spec).files["carrier_config.h"].decode()
            assert scan_source(cfg) == []
            body = re.sub(r"\\\n", " ", cfg)
            for line in body.splitlines():
                line = line.strip()
                if not line or line.startswith(("/*", "#ifndef", "#endif")):
                    continue
                assert line.startswith("#define "), line
                assert "(" not in line.split(None, 2)[1], line  # no function-like macros
            for name, data in gen.plan(spec).files.items():
                if name.endswith((".rc", ".plist")):
                    text = data.decode()
                    assert "..\\" not in text and "../" not in text
