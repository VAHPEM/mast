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


# ----------------------------------------------------------------- rust sources

# Rust identifiers that must never appear as a call / path segment / macro in a
# carrier source: process creation, dynamic code loading, registry writes, file
# deletion / rename / permission changes, host-name resolution, listening or
# datagram sockets, environment mutation, inline assembly and raw FFI.
RUST_FORBIDDEN = (
    "process", "Command", "exec",
    "libloading", "dlopen", "dlsym", "Library", "LoadLibrary", "LoadLibraryA", "LoadLibraryW",
    "GetProcAddress", "CreateProcess", "CreateProcessW", "ShellExecute", "ShellExecuteW",
    "WinExec", "CreateRemoteThread", "VirtualAlloc", "VirtualProtect", "WriteProcessMemory",
    "remove_file", "remove_dir", "remove_dir_all", "rename", "hard_link", "soft_link",
    "symlink", "symlink_file", "symlink_dir", "set_permissions", "set_len", "truncate",
    "DeleteFile", "DeleteFileW", "MoveFile", "MoveFileW", "CopyFile", "CopyFileW",
    "winreg", "RegKey", "RegOpenKey", "RegCreateKey", "RegSetValue", "RegSetValueEx",
    "RegDeleteKey", "RegDeleteValue",
    "to_socket_addrs", "ToSocketAddrs", "lookup_host", "TcpListener", "UdpSocket",
    "getaddrinfo", "gethostbyname", "DnsQuery",
    "set_var", "remove_var",
    "global_asm", "asm", "naked_asm", "syscall", "libc", "nix", "windows_sys", "winapi",
    "reqwest", "ureq", "curl", "URLDownloadToFile", "InternetOpen", "WinHttpOpen",
    "ptrace", "mmap", "mprotect", "fork", "kill", "setuid", "setgid",
)

# Match an identifier used as a call / path segment / macro. The lookbehind
# rejects only a preceding word char (part of a longer identifier), so path
# segments after ``::`` (e.g. std::process::Command) are still scanned.
_RUST_USE_RE = re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*(\(|::|!)")
_RUST_STR = r'"((?:[^"\\]|\\.)*)"'


def strip_rust_comments(src: str) -> str:
    # Line comments and (non-nested) block comments; good enough for our sources.
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def scan_rust_source(src: str, name: str = "<src>") -> list[str]:
    """Return inertness-policy violations in one Rust carrier source (empty = inert)."""
    issues: list[str] = []
    code = strip_rust_comments(src)

    def bad(msg: str) -> None:
        issues.append(f"{name}: {msg}")

    forbidden = set(RUST_FORBIDDEN)
    for m in _RUST_USE_RE.finditer(code):
        ident, sep = m.group(1), m.group(2)
        # `asm` only as the `asm!` macro; `exec` only as a call (Command::exec etc.).
        if ident == "asm" and sep != "!":
            continue
        if ident in forbidden:
            bad(f"forbidden use {ident}{sep}")

    # Allowed file effects: writes only under mast-scratch/, reads only canary.env,
    # directory creation only of mast-scratch, listing only of ".".
    for m in re.finditer(rf"\bfs::write\s*\(\s*{_RUST_STR}", code):
        _check_write_path(m.group(1), bad)
    for m in re.finditer(rf"\b(?:File::create|File::create_new)\s*\(\s*{_RUST_STR}", code):
        _check_write_path(m.group(1), bad)
    for m in re.finditer(rf"\b(?:fs::create_dir_all|fs::create_dir|create_dir_all|create_dir)\s*\(\s*{_RUST_STR}", code):
        if m.group(1) != "mast-scratch":
            bad(f"create_dir of {m.group(1)!r}")
    for m in re.finditer(rf"\b(?:fs::metadata|fs::read|fs::read_to_string|File::open)\s*\(\s*{_RUST_STR}", code):
        if m.group(1) != "canary.env":
            bad(f"read of unexpected file {m.group(1)!r}")
    for m in re.finditer(rf"\b(?:fs::read_dir|read_dir)\s*\(\s*{_RUST_STR}", code):
        if m.group(1) != ".":
            bad(f"read_dir of {m.group(1)!r}")

    # Network: exactly the one inert loopback connect, with a 200 ms timeout.
    raw_connect = [m for m in re.finditer(r"\bconnect\s*\(", code)]
    if raw_connect:
        bad(f"{len(raw_connect)} raw connect() call(s); only connect_timeout is allowed")
    timed = re.findall(r"\bconnect_timeout\s*\(", code)
    if timed:
        if len(timed) != 1:
            bad(f"{len(timed)} connect_timeout() calls, expected at most 1")
        if not re.search(r"SocketAddr::from\(\(\[\s*127\s*,\s*0\s*,\s*0\s*,\s*1\s*\]\s*,\s*9\s*\)\)",
                         code):
            bad("connect target is not 127.0.0.1:9")
        if not re.search(r"from_millis\(\s*200\s*\)", code):
            bad("connect timeout is not 200 ms")

    for lit in re.findall(_RUST_STR, code):
        if re.search(r"(^|[\\/])\.\.([\\/]|$)", lit):
            bad(f"parent-directory path in literal {lit!r}")
        if re.match(r"^(/etc|/usr|/bin|/tmp|/var|/Library|/System|~|[A-Za-z]:\\\\)", lit):
            bad(f"absolute path literal {lit!r}")
    return issues


def _check_write_path(path: str, bad) -> None:
    if ".." in path or path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", path):
        bad(f"write path escapes cwd: {path!r}")
    elif not path.startswith("mast-scratch/"):
        bad(f"write outside mast-scratch/: {path!r}")


def scan_rust_tree(root: str | Path) -> list[str]:
    root = Path(root)
    issues: list[str] = []
    files = sorted(p for p in root.rglob("*") if p.suffix == ".rs")
    for p in files:
        issues.extend(scan_rust_source(p.read_text(encoding="utf-8"), str(p.relative_to(root))))
    if not files:
        issues.append(f"{root}: no sources found")
    return issues
