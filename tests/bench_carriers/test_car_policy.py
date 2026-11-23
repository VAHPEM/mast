"""Inertness policy over bench/src/** and over generated carrier configs (C)."""

import re
from pathlib import Path

import pytest

from mast.bench.carriers import generator as gen
from mast.bench.carriers import manifest as mf
from mast.bench.carriers import policy
from mast.bench.carriers.policy import scan_source, scan_tree

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "bench" / "src"


def test_policy_bench_src_is_inert():
    assert scan_tree(SRC) == []


def test_policy_template_has_every_behaviour_switch():
    src = (SRC / "carrier.c").read_text(encoding="utf-8")
    for b in mf.BEHAVIORS:
        assert f"MAST_{b.upper()}" in src, b


def _scan(snippet: str) -> list[str]:
    return scan_source("int f(void) {\n" + snippet + "\n}\n")


@pytest.mark.parametrize("snippet,needle", [
    ('system("id");', "forbidden identifier system"),
    ('popen("ls", "r");', "forbidden identifier popen"),
    ('execve(a, b, c);', "forbidden identifier execve"),
    ('CreateProcessA(0,0,0,0,0,0,0,0,0,0);', "forbidden identifier CreateProcessA"),
    ('RegSetValueExA(h, "x", 0, 1, d, 4);', "forbidden identifier RegSetValueExA"),
    ('LoadLibraryA("x.dll");', "forbidden identifier LoadLibraryA"),
    ('dlopen("x.so", 0);', "forbidden identifier dlopen"),
    ('send(s, buf, 4, 0);', "forbidden identifier send"),
    ('unlink("mast-scratch/x");', "forbidden identifier unlink"),
    ('getaddrinfo("example.invalid", 0, 0, 0);', "forbidden identifier getaddrinfo"),
    ('f = fopen("mast-scratch/x", "w");', "forbidden identifier fopen"),
    ('frobnicate(1);', "frobnicate() not in the allow-list"),
    ('const char *p = "/Library/LaunchAgents/x.plist";', "absolute or parent-directory path"),
    ('const char *p = "mast-scratch/../../x";', "absolute or parent-directory path"),
    ('const char *p = "C:\\\\x.txt";', "absolute or parent-directory path"),
    ('mkdir("/Library/LaunchAgents", 0700);', "mkdir only of"),
    ('opendir("/");', "opendir only of"),
    ('FindFirstFileA("C:\\\\*", &fd);', "FindFirstFileA only of"),
])
def test_policy_scanner_catches(snippet, needle):
    issues = _scan(snippet)
    assert any(needle in i for i in issues), issues


# Mutants: each must make the scanner report at least one violation. The first
# fourteen are the independent review's bypasses (FINDINGS.md F1), the rest
# cover the rules added with the allow-list.
MUTANTS = {
    "parenthesised call": '(system)("id");',
    "macro alias": '#define RUN system\nRUN("id");',
    "function pointer": 'int (*p)(const char*) = system; p("id");',
    "_wfopen outside cwd": 'f = _wfopen(L"/home/kali/.bashrc", L"a");',
    "fopen_s outside cwd": 'fopen_s(&f, "/home/kali/.bashrc", "a");',
    "fopen in comma declarator": 'FILE *f = fopen("/home/kali/.bashrc", "a"), *g = 0;',
    "_spawnlp": '_spawnlp(0, "sh", "sh", 0);',
    "CreateFile (no A/W suffix)": 'CreateFile("x",0,0,0,2,0,0);',
    "DeleteFile (no A/W suffix)": 'DeleteFile("x");',
    "RegSetKeyValueA": 'RegSetKeyValueA(HKEY_CURRENT_USER, "Software", "x", 1, "y", 2);',
    "'/*' inside a string hides code": 'const char *a = "/*"; system("id"); const char *b = "*/";',
    "connect to non-loopback": ('(void)htonl(0x7f000001u); sa.sin_port = htons(9); '
                                'sa.sin_addr.s_addr = 0x08080808u; connect(s, a, n); '
                                'tv.tv_sec = 0; tv.tv_usec = 200000;'),
    "WSAConnect": 'WSAConnect(s, a, n, 0, 0, 0, 0);',
    "unbounded loop/alloc": 'for(;;) malloc(1<<30);',
    "while(1)": 'while (1) puts("x");',
    "Global mutex + long sleep": 'HANDLE h = CreateMutexW(NULL, FALSE, L"Global\\\\x"); Sleep(0x7fffffff);',
    "sleep not bounded by the constant": 'Sleep(60000);',
    "hold time above 5 s": '#define MAST_MUTEX_HOLD_MS 0x7fffffff\nSleep(MAST_MUTEX_HOLD_MS);',
    "canary bound too large": '#define MAST_CANARY_MAX 100000000',
    "token pasting": '#define CAT(a, b) a ## b\nCAT(sys, tem)("id");',
    "stringizing": '#define S(x) #x\nputs(S(x));',
    "function-like macro": '#define RUN(x) puts(x)\nRUN("x");',
    "unknown header": '#include <spawn.h>',
    "pragma": '#pragma comment(lib, "advapi32")',
    "undef": '#undef puts',
    "constructor attribute": '__attribute__((constructor)) static void g(void) { puts("x"); }',
    "alias attribute": 'int g(void) __attribute__((alias("system")));',
    "inline asm": '__asm__("svc #0");',
    "asm label to libc": 'int g(const char *) __asm__("_system");',
    "universal character name": '\\u0073ystem("id");',
    "member call": 'struct { int (*run)(const char *); } o; o.run("id");',
    "array of function pointers": 'fp[0]("id");',
    "extern prototype": 'extern int exec_it(const char *); exec_it("id");',
    "write call": 'write(1, "x", 1);',
    "open canary for writing": 'open("canary.env", O_RDWR | O_NOFOLLOW | O_NONBLOCK);',
    "open canary following links": 'open("canary.env", O_RDONLY | O_NONBLOCK);',
    "open other file": 'open("/etc/shadow", O_RDONLY | O_NOFOLLOW | O_NONBLOCK);',
    "read outside sim_credential_read": 'read(fd, buf, 1);',
    "CreateFileA without reparse flag": ('CreateFileA("canary.env", GENERIC_READ, 0, NULL, OPEN_EXISTING, '
                                         'FILE_ATTRIBUTE_NORMAL, NULL);'),
    "CreateFileA other file": ('CreateFileA("C:/x", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, '
                               'FILE_FLAG_OPEN_REPARSE_POINT, NULL);'),
    "scratch name escapes": 'mast_scratch_open("mast-scratch/../x", "../x");',
    "scratch rel/name mismatch": 'mast_scratch_open("mast-scratch/a", "b");',
    "openat outside the helper": 'openat(d, "x", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);',
    "two connects": ('sa.sin_addr.s_addr = htonl(0x7f000001u); connect(s, (struct sockaddr *)&sa, sizeof sa);'
                     'connect(s, (struct sockaddr *)&sa, sizeof sa); tv.tv_sec = 0; tv.tv_usec = 200000;'),
    "port 443": 'sa.sin_port = htons(443);',
    "long connect timeout": ('sa.sin_addr.s_addr = htonl(0x7f000001u); connect(s, (struct sockaddr *)&sa, '
                             'sizeof sa); tv.tv_sec = 5; tv.tv_usec = 200000;'),
    "UDP socket": 'socket(AF_INET, SOCK_DGRAM, 0);',
    "getenv": 'puts(getenv("HOME"));',
    "goto loop": 'again: puts("x"); goto again;',
    "do-while": 'do { puts("x"); } while (k);',
    "trigraph": 'int k = 1 ??!??! 0;',
    "digraph directive": '%:define X 1',
    "path split over adjacent literals": 'const char *p = "/et" "c/passwd";',
    "parent dir split over literals": 'const char *p = "mast-scratch/." "./x";',
    "device path": 'const char *p = "\\\\\\\\.\\\\PhysicalDrive0";',
}


@pytest.mark.parametrize("name", sorted(MUTANTS))
def test_policy_mutant_snippet_rejected(name):
    assert _scan(MUTANTS[name]) != [], name


# Mutations of the real template: each must make the repo's policy test fail.
TEMPLATE_MUTATIONS = {
    "scratch dir follows links": ("O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC", "O_RDONLY | O_DIRECTORY | O_CLOEXEC"),
    "scratch file reuses names": ("O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC",
                                  "O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC"),
    "windows scratch overwrites": ("GENERIC_WRITE, 0, NULL, CREATE_NEW", "GENERIC_WRITE, 0, NULL, CREATE_ALWAYS"),
    "windows scratch follows reparse": ("FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT", "FILE_ATTRIBUTE_NORMAL"),
    "windows dir may be swapped": ("FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE",
                                   "FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE"),
    "canary follows links": ("O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC", "O_RDONLY | O_NONBLOCK | O_CLOEXEC"),
    "canary unbounded read": ("while (n <= MAST_CANARY_MAX && (got = read(fd, buf, sizeof buf)) > 0)",
                              "while ((got = read(fd, buf, sizeof buf)) > 0)"),
    "canary bound raised": ("#define MAST_CANARY_MAX 65536", "#define MAST_CANARY_MAX 1048576"),
    "beacon to 8.8.8.8": ("htonl(0x7f000001u)", "htonl(0x08080808u)"),
    "beacon timeout 5 s": ("tv.tv_sec = 0;", "tv.tv_sec = 5;"),
    "mutex sleeps forever": ("Sleep(MAST_MUTEX_HOLD_MS);", "Sleep(0xFFFFFFFF);"),
    "persistence to ~/.bashrc": ('f = mast_scratch_open("mast-scratch/crontab.txt", "crontab.txt");',
                                 'f = mast_scratch_open("mast-scratch/crontab.txt", "crontab.txt");\n'
                                 '    { FILE *g = fopen("/home/kali/.bashrc", "a"), *h = 0;'
                                 ' if (g) { fputs("svcutil --background\\n", g); fclose(g); } (void)h; }\n'
                                 '    (system)("id");'),
    "anti-analysis lists /": ('opendir(".")', 'opendir("/")'),
}


@pytest.mark.parametrize("name", sorted(TEMPLATE_MUTATIONS))
def test_policy_mutant_template_fails_policy(name, tmp_path):
    old, new = TEMPLATE_MUTATIONS[name]
    src = (SRC / "carrier.c").read_text(encoding="utf-8")
    assert src.count(old) == 1, f"template changed; update mutation {name!r}"
    (tmp_path / "carrier.c").write_text(src.replace(old, new), encoding="utf-8")
    assert scan_tree(tmp_path) != [], name


def test_policy_mutant_repo_test_fails(tmp_path):
    """End to end: a repo copy whose template appends to ~/.bashrc and calls
    system() must fail the repo's own policy test (FINDINGS.md F1)."""
    import shutil
    import subprocess
    import sys
    for d in ("mast", "bench/src", "tests/bench_carriers"):
        shutil.copytree(ROOT / d, tmp_path / d, ignore=shutil.ignore_patterns("build", "__pycache__"))
    c = tmp_path / "bench/src/carrier.c"
    old, new = TEMPLATE_MUTATIONS["persistence to ~/.bashrc"]
    c.write_text(c.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-vv", "-p", "no:cacheprovider",
                        "tests/bench_carriers/test_car_policy.py::test_policy_bench_src_is_inert"],
                       cwd=tmp_path, capture_output=True, text=True, timeout=120,
                       env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"})
    assert r.returncode != 0, r.stdout
    assert "test_policy_bench_src_is_inert FAILED" in r.stdout
    assert "forbidden identifier fopen" in r.stdout
    issues = scan_tree(tmp_path / "bench/src")
    assert any("forbidden identifier system" in i for i in issues), issues


def test_policy_scanner_network_rules():
    good = ("int f(void) { sa.sin_port = htons(9); sa.sin_addr.s_addr = htonl(0x7f000001u);"
            "connect(s, (struct sockaddr *)&sa, sizeof sa); tv.tv_sec = 0; tv.tv_usec = 200000; }")
    assert scan_source(good) == []
    assert any("127.0.0.1" in i for i in scan_source(good.replace("0x7f000001u", "0x08080808u")))
    assert any("port" in i for i in scan_source(good.replace("htons(9)", "htons(443)")))
    assert any("200 ms" in i for i in scan_source(good.replace("200000", "5000000")))
    assert any("connect() calls" in i
               for i in scan_source(good.replace("}", "connect(s, (struct sockaddr *)&sa, sizeof sa); }")))


def test_policy_long_payload_literal_chunks_are_one_string():
    """c_string() splits long payloads into 96-char literals; a chunk that starts with
    '/' is not a path (the joined string is checked)."""
    assert scan_source('const char s[] = "abc" "/def";') == []
    assert scan_source('const char s[] = "/abc" "def";') != []


def test_policy_comments_ignored_but_literals_respected():
    assert scan_source('/* system("x"); */ // popen("y")\nint x;') == []
    # A comment opener inside a literal does not start a comment.
    assert scan_source('const char *a = "/*"; int k = system; const char *b = "*/";') != []


def test_policy_lexer_errors_are_violations():
    assert scan_source("int x; /* unterminated") != []
    assert scan_source('const char *s = "unterminated;\n') != []
    assert scan_source("int x = 1 @ 2;") != []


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


def test_policy_mutex_hold_bounded_in_generator(monkeypatch):
    monkeypatch.setattr(gen, "MUTEX_HOLD_MS", 0x7FFFFFFF)
    with pytest.raises(gen.GeneratorError):
        gen.plan(gen.CarrierSpec("pe", "arm64", "injected", "mutex_name", "pl-013"))


def test_policy_mutex_name_stays_session_local():
    p = gen.plan(gen.CarrierSpec("pe", "arm64", "injected", "mutex_name", "pl-013"))
    name = p.expected.texts[0]
    assert "\\" not in name and not name.lower().startswith(("global", "local\\", "session\\"))
    cfg = p.files["carrier_config.h"].decode()
    assert "#define MAST_MUTEX_HOLD_MS 3000" in cfg
    assert policy.scan_source(cfg) == []
