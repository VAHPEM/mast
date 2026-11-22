"""Inertness policy for carrier sources (``bench/src/**``).

A deliberately simple, conservative scanner: it strips comments, then rejects
any call to an API outside the allow-list of effects the spec permits, and
checks the arguments of the few effectful calls that are allowed:

- files: ``fopen`` only with a string literal; write/append modes only under
  ``mast-scratch/``, read mode only ``canary.env``; ``MAST_MKDIR`` only
  ``"mast-scratch"``; directory listing only of ``"."`` / ``"_lh_*"``;
- network: ``connect`` only to ``htonl(0x7f000001u)`` port ``htons(9)`` with a
  200 ms ``select`` timeout, and no data-sending calls at all;
- nothing that spawns processes, loads code, touches the registry, deletes or
  renames files, or resolves host names.
"""

from __future__ import annotations

import re
from pathlib import Path

FORBIDDEN_CALLS = (
    "system", "popen", "_popen", "execl", "execle", "execlp", "execv", "execve", "execvp",
    "execvpe", "fexecve", "posix_spawn", "posix_spawnp", "fork", "vfork", "clone",
    "CreateProcessA", "CreateProcessW", "CreateProcess", "ShellExecuteA", "ShellExecuteW",
    "ShellExecute", "ShellExecuteExA", "ShellExecuteExW", "WinExec", "CreateRemoteThread",
    "OpenProcess", "WriteProcessMemory", "VirtualAllocEx", "LoadLibraryA", "LoadLibraryW",
    "LoadLibrary", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "dlopen", "dlsym",
    "RegOpenKeyA", "RegOpenKeyW", "RegOpenKeyExA", "RegOpenKeyExW", "RegCreateKeyA",
    "RegCreateKeyW", "RegCreateKeyExA", "RegCreateKeyExW", "RegSetValueA", "RegSetValueW",
    "RegSetValueExA", "RegSetValueExW", "RegDeleteKeyA", "RegDeleteKeyW", "RegDeleteValueA",
    "RegDeleteValueW", "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA",
    "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "WinHttpOpen", "WinHttpConnect",
    "HttpSendRequestA", "HttpSendRequestW", "send", "sendto", "sendmsg", "WSASend",
    "WSASendTo", "write", "pwrite", "getaddrinfo", "gethostbyname", "gethostbyaddr",
    "inet_addr", "inet_pton", "bind", "listen", "accept", "unlink", "remove", "rename",
    "rmdir", "_rmdir", "DeleteFileA", "DeleteFileW", "MoveFileA", "MoveFileW", "CopyFileA",
    "CopyFileW", "CreateFileA", "CreateFileW", "chmod", "chown", "symlink", "link", "kill",
    "ptrace", "mmap", "mprotect", "VirtualProtect", "setuid", "setgid", "chdir", "_chdir",
    "SetCurrentDirectoryA", "SetCurrentDirectoryW", "open", "openat", "creat", "freopen",
    "tmpfile", "mkstemp", "ioctl", "syscall", "sysctl", "reboot", "ExitWindowsEx",
    "SetWindowsHookExA", "SetWindowsHookExW", "keybd_event", "GetAsyncKeyState",
    "CryptUnprotectData", "getenv", "setenv", "putenv", "_putenv", "unsetenv",
)

_CALL_RE = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(")
_STR = r'"((?:[^"\\]|\\.)*)"'


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def scan_source(src: str, name: str = "<src>") -> list[str]:
    """Return policy violations in one C source/header (empty = inert)."""
    issues: list[str] = []
    code = strip_comments(src)

    def bad(msg: str) -> None:
        issues.append(f"{name}: {msg}")

    forbidden = set(FORBIDDEN_CALLS)
    for m in _CALL_RE.finditer(code):
        fn = m.group(1)
        if fn in forbidden:
            bad(f"forbidden call {fn}()")

    for m in re.finditer(r"\bfopen\s*\(([^;]*?)\)\s*;", code):
        args = m.group(1)
        am = re.fullmatch(rf"\s*{_STR}\s*,\s*{_STR}\s*", args)
        if not am:
            bad(f"fopen with non-literal arguments: fopen({args.strip()})")
            continue
        path, mode = am.group(1), am.group(2)
        if ".." in path or path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", path):
            bad(f"fopen path escapes cwd: {path!r}")
        elif any(c in mode for c in "wa+"):
            if not path.startswith("mast-scratch/"):
                bad(f"write outside mast-scratch/: {path!r}")
        elif path != "canary.env":
            bad(f"read of unexpected file {path!r}")

    for m in re.finditer(r"\b(?:MAST_MKDIR|_?mkdir)\s*\(\s*([^,)]*)", code):
        arg = m.group(1).strip()
        # The macro definition forwards its parameter; every use must be literal.
        if arg not in ('"mast-scratch"', "p"):
            bad(f"mkdir of {arg!r}")
    for m in re.finditer(r"\bopendir\s*\(\s*([^)]*)\)", code):
        if m.group(1).strip() != '"."':
            bad(f"opendir of {m.group(1).strip()!r}")
    for m in re.finditer(r"\bFindFirstFileA?W?\s*\(\s*([^,]*),", code):
        if m.group(1).strip() != '"_lh_*"':
            bad(f"FindFirstFile of {m.group(1).strip()!r}")

    connects = re.findall(r"\bconnect\s*\(", code)
    if connects:
        if len(connects) != 1:
            bad(f"{len(connects)} connect() calls, expected at most 1")
        if not re.search(r"htonl\s*\(\s*0x7f000001u?\s*\)", code):
            bad("connect target is not 127.0.0.1")
        ports = re.findall(r"htons\s*\(\s*([^)]*)\)", code)
        if ports != ["9"]:
            bad(f"unexpected ports {ports}")
        if not re.search(r"tv_usec\s*=\s*200000\s*;", code) or \
                not re.search(r"tv_sec\s*=\s*0\s*;", code):
            bad("connect timeout is not 200 ms")
    for lit in re.findall(_STR, code):
        if re.search(r"(^|[\\/])\.\.([\\/]|$)", lit):
            bad(f"parent-directory path in literal {lit!r}")
        if re.match(r"^(/etc|/usr|/bin|/tmp|/var|/Library|/System|~|[A-Za-z]:\\\\)", lit):
            bad(f"absolute path literal {lit!r}")
    return issues


def scan_tree(root: str | Path) -> list[str]:
    root = Path(root)
    issues: list[str] = []
    files = sorted(p for p in root.rglob("*") if p.suffix in (".c", ".h", ".rc", ".s", ".S"))
    for p in files:
        issues.extend(scan_source(p.read_text(encoding="utf-8"), str(p.relative_to(root))))
    if not files:
        issues.append(f"{root}: no sources found")
    return issues
