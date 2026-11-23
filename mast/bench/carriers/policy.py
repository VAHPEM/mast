"""Inertness policy for carrier sources and for built carriers.

Three layers, each an allow-list (anything not listed is a violation):

1. **C sources** (``bench/src/**`` and every generated ``carrier_config.h``):
   ``scan_source`` lexes the file (string and character literals, comments and
   line splices are handled, so ``"/*"`` inside a literal hides nothing), then
   requires that every called identifier is an allowed API or a function
   defined in the same file, refuses indirect calls, function-like macros,
   token pasting / stringizing, inline assembly other than the channel asm
   labels, unknown attributes, directives and headers, and checks the literal
   arguments of every effectful call (paths, open flags, the loopback connect,
   the mutex hold time, the canary read bound).
2. **Rust sources** (``bench/src_rust/**`` and every generated ``mast_gen.rs``):
   ``scan_rust_source`` does the same on a Rust lexer: allowed ``use`` paths,
   path segments, methods, macros and attributes only; no ``unsafe``,
   ``extern`` blocks or ``loop``; literal-argument checks on file, network and
   open-flag calls.
3. **Built carriers**: ``check_imports`` reads the import table of a linked
   Mach-O / ELF / PE file (``binfmt.imports``) and requires every imported
   library and symbol to be in the closed set for its language and format, and
   none in ``IMPORT_DENY``. It does not depend on the preprocessor or on the
   source scanners, so it also catches what a source trick could hide.
   ``generator.ingest`` runs it on every carrier it records.

The rules describe exactly what docs/CARRIERS.md ("Inertness") allows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# ===================================================================== C lexer


@dataclass(frozen=True)
class Tok:
    kind: str   # id | num | str | chr | punct | dir (the '#' that starts a directive)
    text: str
    line: int
    start: int  # offset in the spliced source
    end: int


_C_TOKEN = re.compile(r"""
 (?P<ws>[ \t\r\f\v]+)
|(?P<nl>\n)
|(?P<lcomment>//[^\n]*)
|(?P<bcomment>/\*.*?\*/)
|(?P<str>(?:u8|u|U|L)?"(?:[^"\\\n]|\\.)*")
|(?P<chr>(?:u8|u|U|L)?'(?:[^'\\\n]|\\.)+')
|(?P<id>[A-Za-z_][A-Za-z0-9_]*)
|(?P<num>\.?[0-9](?:[eEpP][+-]|[A-Za-z0-9_.])*)
|(?P<punct>\#\#|%:%:|%:|<:|:>|<%|%>|->|\+\+|--|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^!~<>=?:;,.(){}\[\]\#])
""", re.S | re.X)


class LexError(ValueError):
    pass


def lex_c(src: str) -> list[Tok]:
    """Tokens of a C source after line splicing; comments and whitespace dropped.

    Raises ``LexError`` on anything outside the token grammar (a stray backslash,
    a universal character name in an identifier, ``$``, ``@``, non-ASCII outside
    literals, an unterminated comment or literal)."""
    src = src.replace("\\\r\n", "").replace("\\\n", "")
    toks: list[Tok] = []
    pos, line, bol = 0, 1, True
    while pos < len(src):
        m = _C_TOKEN.match(src, pos)
        if m is None:
            raise LexError(f"line {line}: unexpected character {src[pos]!r}")
        kind = m.lastgroup
        if kind == "punct" and src.startswith("/*", pos):
            raise LexError(f"line {line}: unterminated block comment")
        text = m.group(0)
        if kind == "nl":
            line, bol = line + 1, True
        elif kind in ("ws", "lcomment"):
            pass
        elif kind == "bcomment":
            line += text.count("\n")
        else:
            if kind == "punct" and text in ("#", "%:") and bol:
                kind = "dir"
            toks.append(Tok(kind, text, line, m.start(), m.end()))
            bol = False
        pos = m.end()
    return toks


def _match_parens(toks: list[Tok]) -> dict[int, int]:
    pairs, stack = {}, []
    for i, t in enumerate(toks):
        if t.kind != "punct":
            continue
        if t.text in ("(", "[", "{", "<:", "<%"):
            stack.append(i)
        elif t.text in (")", "]", "}", ":>", "%>"):
            if not stack:
                raise LexError(f"line {t.line}: unbalanced {t.text!r}")
            pairs[stack.pop()] = i
    if stack:
        raise LexError(f"line {toks[stack[-1]].line}: unbalanced {toks[stack[-1]].text!r}")
    return pairs


def _split_args(toks: list[Tok], open_i: int, close_i: int) -> list[list[Tok]]:
    """Top-level comma-separated arguments between ``toks[open_i]`` = '(' and its match."""
    args: list[list[Tok]] = [[]]
    depth = 0
    for t in toks[open_i + 1:close_i]:
        if t.kind == "punct" and t.text in ("(", "[", "{"):
            depth += 1
        elif t.kind == "punct" and t.text in (")", "]", "}"):
            depth -= 1
        if depth == 0 and t.kind == "punct" and t.text == ",":
            args.append([])
        else:
            args[-1].append(t)
    return [] if args == [[]] else args


def _texts(ts: list[Tok]) -> list[str]:
    return [t.text for t in ts]


def _is_lit(ts: list[Tok], value: str) -> bool:
    return len(ts) == 1 and ts[0].kind == "str" and ts[0].text == f'"{value}"'


def _lit(ts: list[Tok]) -> str | None:
    if len(ts) == 1 and ts[0].kind == "str" and ts[0].text.startswith('"'):
        return ts[0].text[1:-1]
    return None


# ============================================================== C allow-lists

C_KEYWORDS = frozenset((
    "auto", "break", "case", "char", "const", "continue", "default", "double", "else",
    "enum", "extern", "float", "if", "int", "long", "register", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned",
    "void", "volatile", "while", "for", "defined",
))
# Every function (or function-like system macro) a carrier may call. POSIX and
# Windows branches of the template together; the import check narrows this
# further per format.
C_ALLOWED_CALLS = frozenset((
    # output and memory
    "printf", "puts", "fputs", "fwrite", "fputc", "fprintf", "fflush", "fclose", "malloc",
    "free", "memset", "strlen", "strncmp",
    # scratch files (mast_scratch_open only) and the canary read
    "mkdir", "open", "openat", "fstat", "read", "close", "fdopen", "S_ISDIR", "S_ISREG",
    "CreateDirectoryA", "CreateFileA", "GetFileInformationByHandle", "GetFileType",
    "ReadFile", "CloseHandle", "GetLastError", "_open_osfhandle", "_fdopen", "_close",
    # anti-analysis: list the run directory
    "opendir", "readdir", "closedir", "FindFirstFileA", "FindClose",
    # beacon: one non-blocking loopback connect
    "socket", "fcntl", "ioctlsocket", "connect", "select", "getsockopt", "closesocket",
    "htons", "htonl", "FD_ZERO", "FD_SET", "WSAStartup", "WSACleanup", "MAKEWORD",
    # mutex_name channel
    "CreateMutexW", "Sleep",
))
C_ALLOWED_HEADERS = frozenset((
    "carrier_config.h", "stdio.h", "stdlib.h", "string.h", "winsock2.h", "ws2tcpip.h",
    "windows.h", "io.h", "fcntl.h", "sys/types.h", "sys/stat.h", "sys/socket.h",
    "sys/select.h", "netinet/in.h", "arpa/inet.h", "dirent.h", "unistd.h", "errno.h",
))
C_ALLOWED_DIRECTIVES = frozenset(("include", "define", "if", "ifdef", "ifndef", "elif", "else",
                                  "endif", "error"))
C_ALLOWED_ATTRIBUTES = frozenset(("used", "noinline", "section", "aligned", "unused"))
# asm labels the channels use: the operand must be exactly one of these forms.
C_ASM_FORMS = ((("MAST_SYMBOL",)), (("MAST_DWARF",)), ('".ident "', "MAST_IDENT"))
SCRATCH_FN = "mast_scratch_open"
CANARY_FN = "sim_credential_read"
CANARY_MAX_LIMIT = 65536
MUTEX_HOLD_LIMIT_MS = 5000
# Identifiers that must not appear anywhere in a carrier source, even as a value
# (function pointer, macro alias): process creation, code loading, registry,
# deletion / rename, other file APIs, name resolution, data-sending network
# calls, memory protection, environment mutation.
C_DENY_RE = re.compile(r"""^(?:
    system|_?w?popen|_?w?system|_?w?(?:exec|spawn)\w*|posix_spawn\w*|fork|vfork|clone\d*|
    Create(?:Process|RemoteThread|Thread|Service|Symbolic|HardLink|Pipe|NamedPipe)\w*|
    Shell\w*|WinExec|Open(?:Process|Thread|SCManager|Service)\w*|WriteProcessMemory|
    LoadLibrary\w*|GetProcAddress|LdrLoadDll|dlopen|dlsym|dlmopen|
    Reg[A-Z]\w*|Nt[A-Z]\w*|Zw[A-Z]\w*|SH[A-Z]\w*|
    (?:Delete|Move|Copy|Replace|Encrypt|Decrypt)File\w*|RemoveDirectory\w*|SetFile\w*|
    CreateFile(?:W|2|Transacted\w*)?|_?w?fopen\w*|freopen\w*|_?w?open(?!at$|dir$)\w+|_?wopen|
    _?creat|tmpfile\w*|mkstemp\w*|mkdtemp|unlink\w*|remove|rename\w*|rmdir|_rmdir|_wrmdir|
    chmod|fchmod\w*|chown|lchown|fchown\w*|symlink\w*|link\w*|truncate|ftruncate|chdir|_?chdir|
    SetCurrentDirectory\w*|_?mkdir(?:at)?_?|_wmkdir|
    URLDownload\w*|Internet\w+|WinHttp\w+|Http\w+|WSA(?!Startup$|Cleanup$|DATA$)\w+|
    send\w*|recv\w*|write|pwrite\w*|writev|bind|listen|accept\w*|getaddrinfo|GetAddrInfo\w*|
    gethostby\w+|inet_addr|inet_pton|DnsQuery\w*|
    VirtualAlloc\w*|VirtualProtect\w*|mmap\w*|mprotect|ptrace|kill|raise|signal|sigaction|
    setuid|setgid|seteuid|setegid|syscall|ioctl|sysctl\w*|reboot|ExitWindows\w*|
    SetWindowsHook\w*|keybd_event|GetAsyncKeyState|CryptUnprotectData|
    getenv|_?w?putenv\w*|setenv|unsetenv|clearenv|_Pragma|asm|__asm|longjmp|setjmp|goto|do
)$""", re.X)
# mkdir is allowed (literal "mast-scratch" only); the deny pattern above covers
# variants such as _mkdir / mkdirat.
_C_DENY_EXEMPT = frozenset(("mkdir", "_open_osfhandle"))
_OPEN_WRITE_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}
_SCRATCH_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_BAD_PATH_RE = re.compile(r"^(?:/|\\\\|~|[A-Za-z]:(?:\\\\|/))|(?:^|[\\/])\.\.(?:[\\/]|$)")
_NAMESPACE_RE = re.compile(r"(?i)(?:^|\\\\)(?:Global|Local|Session)\\\\|^\\\\\\\\[.?]\\\\|^\\\\\?\?\\\\")


def _c_functions(toks: list[Tok], pairs: dict[int, int]) -> dict[str, tuple[int, int, list[str]]]:
    """Functions defined in the file: name -> (body '{' index, body '}' index, parameter names)."""
    out: dict[str, tuple[int, int, list[str]]] = {}
    depth = 0
    for i, t in enumerate(toks):
        if t.kind == "punct" and t.text == "{":
            depth += 1
        elif t.kind == "punct" and t.text == "}":
            depth -= 1
        if depth != 0 or t.kind != "id" or t.text in C_KEYWORDS:
            continue
        if i + 1 < len(toks) and toks[i + 1].text == "(" and (i + 1) in pairs:
            close = pairs[i + 1]
            if close + 1 < len(toks) and toks[close + 1].text == "{":
                params = []
                for a in _split_args(toks, i + 1, close):
                    ids = [x.text for x in a if x.kind == "id" and x.text not in C_KEYWORDS]
                    if ids:
                        params.append(ids[-1])
                out[t.text] = (close + 1, pairs[close + 1], params)
    return out


def scan_source(src: str, name: str = "<src>") -> list[str]:
    """Return inertness-policy violations in one C source/header (empty = inert)."""
    issues: list[str] = []

    def bad(t: Tok | None, msg: str) -> None:
        issues.append(f"{name}:{t.line if t else 0}: {msg}")

    try:
        toks = lex_c(src)
        pairs = _match_parens(toks)
    except LexError as e:
        return [f"{name}: {e}"]
    funcs = _c_functions(toks, pairs)
    opener = {v: k for k, v in pairs.items()}

    def enclosing_fn(i: int) -> str | None:
        for fn, (b, e, _p) in funcs.items():
            if b < i < e:
                return fn
        return None

    # -------------------------------------------------------- directives
    directive_lines: set[int] = set()
    skip: set[int] = set()
    for i, t in enumerate(toks):
        if t.kind != "dir":
            continue
        directive_lines.add(t.line)
        if t.text == "%:":
            bad(t, "digraph directive")
        d = toks[i + 1] if i + 1 < len(toks) and toks[i + 1].line == t.line else None
        if d is None:
            continue
        if d.text not in C_ALLOWED_DIRECTIVES:
            bad(d, f"directive #{d.text} not allowed")
            continue
        line_toks = [x for x in toks[i + 2:] if x.line == t.line]
        if d.text == "include":
            hdr = ""
            if line_toks and line_toks[0].kind == "str":
                hdr = line_toks[0].text.strip('"')
            elif line_toks and line_toks[0].text == "<":
                hdr = "".join(x.text for x in line_toks[1:-1])
            if hdr not in C_ALLOWED_HEADERS:
                bad(d, f"#include of {hdr or '?'!r} not allowed")
            skip.update(range(i, i + 2 + len(line_toks)))
        elif d.text == "define" and line_toks:
            macro = line_toks[0]
            if len(line_toks) > 1 and line_toks[1].text == "(" and line_toks[1].start == macro.end:
                bad(macro, f"function-like macro {macro.text}() not allowed")
            if macro.text in C_ALLOWED_CALLS or C_DENY_RE.match(macro.text):
                bad(macro, f"#define redefines {macro.text}")
            if macro.text == "MAST_MUTEX_HOLD_MS":
                v = _int_value(line_toks[1:])
                if v is None or not 0 <= v <= MUTEX_HOLD_LIMIT_MS:
                    bad(macro, f"MAST_MUTEX_HOLD_MS must be an integer 0..{MUTEX_HOLD_LIMIT_MS}")
            if macro.text == "MAST_CANARY_MAX":
                v = _int_value(line_toks[1:])
                if v is None or not 0 < v <= CANARY_MAX_LIMIT:
                    bad(macro, f"MAST_CANARY_MAX must be an integer 1..{CANARY_MAX_LIMIT}")
            for x in line_toks[1:]:
                if x.kind == "punct" and x.text in ("#", "##", "%:", "%:%:"):
                    bad(x, "stringizing / token pasting not allowed")

    # ---------------------------------------------------- token-level rules
    i = 0
    n = len(toks)
    while i < n:
        t = toks[i]
        if i in skip:
            i += 1
            continue
        nxt = toks[i + 1] if i + 1 < n else None
        prv = toks[i - 1] if i > 0 else None
        if t.kind == "punct":
            if t.text in ("##", "%:%:") or (t.text in ("#", "%:") and t.line in directive_lines
                                             and prv is not None and prv.line == t.line):
                bad(t, "stringizing / token pasting not allowed")
            if t.text in (")", "]") and nxt is not None and nxt.text == "(" \
                    and not (t.text == ")" and _is_cast(toks, opener.get(i))):
                bad(t, "indirect call or function-pointer declarator not allowed")
            if t.text == "?" and nxt is not None and nxt.text == "?":
                bad(t, "trigraph-like '??' outside a literal")
            if t.text in ("<:", ":>", "<%", "%>"):
                bad(t, f"digraph {t.text!r} not allowed")
            i += 1
            continue
        if t.kind in ("str", "chr"):
            if t.kind == "str" and not (prv is not None and prv.kind == "str"):
                # Adjacent literals form one string (C concatenation): check the whole
                # string, so a path split over several literals is still seen.
                j, body = i, ""
                while j < n and toks[j].kind == "str":
                    body += toks[j].text[toks[j].text.index('"') + 1:-1]
                    j += 1
                shown = body if len(body) <= 80 else body[:77] + "..."
                if _BAD_PATH_RE.search(body):
                    bad(t, f'absolute or parent-directory path in literal "{shown}"')
                if _NAMESPACE_RE.search(body):
                    bad(t, f'object-namespace / device path in literal "{shown}"')
            i += 1
            continue
        if t.kind != "id":
            i += 1
            continue
        word = t.text
        if C_DENY_RE.match(word) and word not in _C_DENY_EXEMPT:
            bad(t, f"forbidden identifier {word}")
        if word == "__attribute__":
            i = _check_attribute(toks, pairs, i, bad)
            continue
        if word == "__asm__":
            i = _check_asm(toks, pairs, i, bad)
            continue
        if word == "extern":
            if _texts(toks[i + 1:i + 6]) != ["char", "*", "*", "environ", ";"]:
                bad(t, "extern declaration not allowed (only 'extern char **environ;')")
        if word in ("for", "while") and nxt is not None and nxt.text == "(" and (i + 1) in pairs:
            cond = _texts(toks[i + 2:pairs[i + 1]])
            if word == "for":
                parts = " ".join(cond).split(";")
                cond = parts[1].split() if len(parts) == 3 else ["?"]
            if not cond or (len(cond) == 1 and (cond[0] == "true" or _int_value(
                    [Tok("num", cond[0], 0, 0, 0)]) not in (None, 0))):
                bad(t, f"unbounded {word} loop")
        if nxt is not None and nxt.text == "(" and word not in C_KEYWORDS:
            if prv is not None and prv.text in (".", "->"):
                bad(t, f"call through member {word}() not allowed")
            elif word not in C_ALLOWED_CALLS and word not in funcs:
                bad(t, f"call {word}() not in the allow-list")
            else:
                _check_call(toks, pairs, i, word, enclosing_fn(i), funcs, bad)
        i += 1

    # whole-file network rules
    connects = [k for k, t in enumerate(toks) if t.kind == "id" and t.text == "connect"
                and k + 1 < n and toks[k + 1].text == "("]
    if len(connects) > 1:
        bad(toks[connects[1]], f"{len(connects)} connect() calls, expected at most 1")
    if connects:
        for k, t in enumerate(toks):
            if t.kind == "id" and t.text == "sin_addr":
                if _texts(toks[k + 1:k + 8]) != [".", "s_addr", "=", "htonl", "(", "0x7f000001u", ")"]:
                    bad(t, "connect target is not 127.0.0.1 (sin_addr must be htonl(0x7f000001u))")
        secs = _assigned(toks, "tv_sec")
        usecs = _assigned(toks, "tv_usec")
        if secs != [["0"]] or usecs != [["200000"]]:
            bad(toks[connects[0]], f"connect timeout is not 200 ms (tv_sec={secs}, tv_usec={usecs})")
    return issues


C_TYPE_WORDS = frozenset((
    "void", "char", "short", "int", "long", "unsigned", "signed", "const", "struct", "float",
    "double", "size_t", "ssize_t", "socklen_t", "intptr_t", "wchar_t", "DWORD", "BOOL", "HANDLE",
    "u_long", "sockaddr", "sockaddr_in", "*",
))


def _is_cast(toks: list[Tok], open_i: int | None) -> bool:
    """True when the parenthesised group starting at ``open_i`` is a type (a cast)."""
    if open_i is None:
        return False
    words = []
    for t in toks[open_i + 1:]:
        if t.text == ")":
            break
        words.append(t.text)
    return bool(words) and all(w in C_TYPE_WORDS for w in words)


def _int_value(ts: list[Tok]) -> int | None:
    txt = "".join(t.text for t in ts).strip("()")
    m = re.fullmatch(r"(0x[0-9A-Fa-f]+|0[0-7]*|[1-9][0-9]*)[uUlL]*", txt)
    return int(m.group(1), 0) if m else None


def _assigned(toks: list[Tok], field: str) -> list[list[str]]:
    out = []
    for k, t in enumerate(toks):
        if t.kind == "id" and t.text == field and k + 1 < len(toks) and toks[k + 1].text == "=":
            val = []
            for x in toks[k + 2:]:
                if x.text == ";":
                    break
                val.append(x.text)
            out.append(val)
    return out


def _check_attribute(toks, pairs, i, bad) -> int:
    t = toks[i]
    if i + 2 >= len(toks) or toks[i + 1].text != "(" or toks[i + 2].text != "(" or (i + 2) not in pairs:
        bad(t, "malformed __attribute__")
        return i + 1
    inner_open, outer_close = i + 2, pairs[i + 1]
    for item in _split_args(toks, inner_open, pairs[inner_open]):
        if not item or item[0].kind != "id" or item[0].text.strip("_") not in C_ALLOWED_ATTRIBUTES:
            bad(t, f"attribute {''.join(_texts(item)) or '?'} not allowed")
        elif item[0].text.strip("_") == "section":
            if len(item) != 4 or item[2].kind not in ("str", "id"):
                bad(t, "section attribute must name one literal or MAST_* constant")
    return outer_close + 1


def _check_asm(toks, pairs, i, bad) -> int:
    t = toks[i]
    if i + 1 >= len(toks) or toks[i + 1].text != "(" or (i + 1) not in pairs:
        bad(t, "malformed __asm__")
        return i + 1
    operand = tuple(_texts(toks[i + 2:pairs[i + 1]]))
    if operand not in C_ASM_FORMS:
        bad(t, f"inline assembly not allowed: __asm__({' '.join(operand)})")
    return pairs[i + 1] + 1


def _flags(ts: list[Tok]) -> set[str]:
    return {t.text for t in ts if t.kind == "id"}


def _check_call(toks, pairs, i, word, fn, funcs, bad) -> None:
    t = toks[i]
    args = _split_args(toks, i + 1, pairs[i + 1]) if (i + 1) in pairs else []
    scratch_params = funcs.get(SCRATCH_FN, (0, 0, []))[2]

    if word == SCRATCH_FN:
        if fn is None and toks[pairs[i + 1] + 1].text == "{":
            return  # the definition itself
        rel, nm = (_lit(args[0]), _lit(args[1])) if len(args) == 2 else (None, None)
        if nm is None or rel is None or not _SCRATCH_NAME_RE.match(nm) or rel != "mast-scratch/" + nm:
            bad(t, f"{SCRATCH_FN} needs two literals \"mast-scratch/<name>\", \"<name>\"")
    elif word == "mkdir":
        if not (len(args) == 2 and _is_lit(args[0], "mast-scratch") and _texts(args[1]) == ["0700"]):
            bad(t, "mkdir only of \"mast-scratch\" with mode 0700")
        if fn != SCRATCH_FN:
            bad(t, f"mkdir outside {SCRATCH_FN}")
    elif word == "CreateDirectoryA":
        if not (len(args) == 2 and _is_lit(args[0], "mast-scratch") and _texts(args[1]) == ["NULL"]):
            bad(t, "CreateDirectoryA only of \"mast-scratch\"")
        if fn != SCRATCH_FN:
            bad(t, f"CreateDirectoryA outside {SCRATCH_FN}")
    elif word == "open":
        flags = _flags(args[1]) if len(args) == 2 else set()
        if len(args) == 2 and _is_lit(args[0], "mast-scratch") and fn == SCRATCH_FN:
            if not {"O_DIRECTORY", "O_NOFOLLOW"} <= flags or flags & _OPEN_WRITE_FLAGS:
                bad(t, "open(\"mast-scratch\") needs O_DIRECTORY|O_NOFOLLOW and no write flags")
        elif len(args) == 2 and _is_lit(args[0], "canary.env") and fn == CANARY_FN:
            if not {"O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK"} <= flags or flags & _OPEN_WRITE_FLAGS:
                bad(t, "open(\"canary.env\") needs O_RDONLY|O_NOFOLLOW|O_NONBLOCK and no write flags")
        else:
            bad(t, f"open() of {''.join(_texts(args[0])) if args else '?'} in {fn} not allowed")
    elif word == "openat":
        flags = _flags(args[2]) if len(args) == 4 else set()
        if not (fn == SCRATCH_FN and len(args) == 4 and len(scratch_params) == 2
                and _texts(args[1]) == [scratch_params[1]] and _texts(args[3]) == ["0600"]
                and {"O_WRONLY", "O_CREAT", "O_EXCL", "O_NOFOLLOW"} <= flags
                and not flags & {"O_TRUNC", "O_APPEND", "O_RDWR"}):
            bad(t, f"openat only in {SCRATCH_FN}(rel, name) as openat(dfd, name, "
                   "O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600)")
    elif word == "CreateFileA":
        if len(args) != 7:
            bad(t, "CreateFileA needs 7 arguments")
            return
        access, disp, flags = _flags(args[1]), _texts(args[4]), _flags(args[5])
        write_access = access & {"GENERIC_WRITE", "GENERIC_ALL", "DELETE", "FILE_WRITE_DATA",
                                 "FILE_APPEND_DATA", "WRITE_DAC", "WRITE_OWNER",
                                 "FILE_WRITE_ATTRIBUTES", "MAXIMUM_ALLOWED"}
        if "FILE_FLAG_OPEN_REPARSE_POINT" not in flags or flags & {"FILE_FLAG_DELETE_ON_CLOSE"}:
            bad(t, "CreateFileA without FILE_FLAG_OPEN_REPARSE_POINT")
        if _is_lit(args[0], "mast-scratch") and fn == SCRATCH_FN:
            if write_access or disp != ["OPEN_EXISTING"] or "FILE_SHARE_DELETE" in _flags(args[2]):
                bad(t, "CreateFileA(\"mast-scratch\") must be a read-attributes OPEN_EXISTING "
                       "handle without FILE_SHARE_DELETE")
        elif _is_lit(args[0], "canary.env") and fn == CANARY_FN:
            if access != {"GENERIC_READ"} or disp != ["OPEN_EXISTING"]:
                bad(t, "CreateFileA(\"canary.env\") must be GENERIC_READ, OPEN_EXISTING")
        elif fn == SCRATCH_FN and len(scratch_params) == 2 and _texts(args[0]) == [scratch_params[0]]:
            if disp != ["CREATE_NEW"] or access != {"GENERIC_WRITE"}:
                bad(t, f"CreateFileA in {SCRATCH_FN} must be GENERIC_WRITE, CREATE_NEW")
        else:
            bad(t, f"CreateFileA of {''.join(_texts(args[0]))} in {fn} not allowed")
    elif word in ("fdopen", "_fdopen", "_open_osfhandle"):
        if fn != SCRATCH_FN:
            bad(t, f"{word} outside {SCRATCH_FN}")
        if word != "_open_osfhandle" and not (len(args) == 2 and _is_lit(args[1], "w")):
            bad(t, f"{word} only with mode \"w\"")
    elif word in ("read", "ReadFile"):
        if fn != CANARY_FN:
            bad(t, f"{word} outside {CANARY_FN}")
        elif not _in_bounded_while(toks, pairs, i, "MAST_CANARY_MAX"):
            bad(t, f"{word} must sit in a while condition bounded by MAST_CANARY_MAX")
    elif word == "opendir":
        if not (len(args) == 1 and _is_lit(args[0], ".")):
            bad(t, "opendir only of \".\"")
    elif word == "FindFirstFileA":
        if not (len(args) == 2 and _is_lit(args[0], "_lh_*")):
            bad(t, "FindFirstFileA only of \"_lh_*\"")
    elif word == "Sleep":
        if not (len(args) == 1 and _texts(args[0]) == ["MAST_MUTEX_HOLD_MS"]):
            bad(t, "Sleep only as Sleep(MAST_MUTEX_HOLD_MS)")
    elif word == "CreateMutexW":
        if not (len(args) == 3 and _texts(args[0]) == ["NULL"] and _texts(args[1]) == ["FALSE"]
                and _texts(args[2]) == ["(", "const", "wchar_t", "*", ")", "mast_mutex_w"]):
            bad(t, "CreateMutexW only as CreateMutexW(NULL, FALSE, (const wchar_t *)mast_mutex_w)")
    elif word == "htonl":
        if not (len(args) == 1 and _texts(args[0]) == ["0x7f000001u"]):
            bad(t, "htonl only of 0x7f000001u (127.0.0.1)")
    elif word == "htons":
        if not (len(args) == 1 and _texts(args[0]) == ["9"]):
            bad(t, f"unexpected port htons({''.join(_texts(args[0])) if args else ''})")
    elif word == "socket":
        if not (len(args) == 3 and _texts(args[0]) == ["AF_INET"] and _texts(args[1]) == ["SOCK_STREAM"]
                and _texts(args[2]) in (["0"], ["IPPROTO_TCP"])):
            bad(t, "socket only as socket(AF_INET, SOCK_STREAM, 0|IPPROTO_TCP)")
    elif word == "connect":
        if not (len(args) == 3 and _texts(args[1]) == ["(", "struct", "sockaddr", "*", ")", "&", "sa"]
                and _texts(args[2]) == ["sizeof", "sa"]):
            bad(t, "connect only as connect(s, (struct sockaddr *)&sa, sizeof sa)")
    elif word == "select":
        if not (len(args) == 5 and _texts(args[4]) == ["&", "tv"]):
            bad(t, "select only with the &tv timeout")


def _in_bounded_while(toks, pairs, i, bound: str) -> bool:
    for open_i, close_i in pairs.items():
        if open_i < i < close_i and open_i > 0 and toks[open_i - 1].text == "while" \
                and toks[open_i].text == "(" and bound in _texts(toks[open_i:close_i]):
            return True
    return False


def scan_tree(root: str | Path) -> list[str]:
    root = Path(root)
    issues: list[str] = []
    files = sorted(p for p in root.rglob("*") if p.suffix in (".c", ".h", ".rc", ".s", ".S"))
    for p in files:
        if p.suffix in (".s", ".S", ".rc"):
            issues.append(f"{p.relative_to(root)}: assembly / resource sources are not allowed in bench/src")
            continue
        issues.extend(scan_source(p.read_text(encoding="utf-8"), str(p.relative_to(root))))
    if not files:
        issues.append(f"{root}: no sources found")
    return issues


# ================================================================== Rust lexer

_RS_TOKEN = re.compile(r"""
 (?P<ws>\s+)
|(?P<lcomment>//[^\n]*)
|(?P<bopen>/\*)
|(?P<rawstr>b?r(?P<hashes>\#*)")
|(?P<str>b?"(?:[^"\\]|\\.)*")
|(?P<chr>b?'(?:[^'\\\n]|\\(?:[nrt0\\'"]|x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}))')
|(?P<lifetime>'[A-Za-z_][A-Za-z0-9_]*)
|(?P<rawid>r\#[A-Za-z_][A-Za-z0-9_]*)
|(?P<id>[A-Za-z_][A-Za-z0-9_]*)
|(?P<num>[0-9][0-9A-Za-z_]*(?:\.[0-9][0-9A-Za-z_]*)?)
|(?P<punct>::|->|=>|==|!=|<=|>=|&&|\|\||\.\.=|\.\.|[-+*/%&|^!~<>=?:;,.(){}\[\]\#@$])
""", re.S | re.X)


def lex_rust(src: str) -> list[Tok]:
    toks: list[Tok] = []
    pos, line = 0, 1
    while pos < len(src):
        m = _RS_TOKEN.match(src, pos)
        if m is None:
            raise LexError(f"line {line}: unexpected character {src[pos]!r}")
        kind = m.lastgroup
        if kind == "bopen":  # nested block comment
            depth, k = 1, m.end()
            while depth and k < len(src):
                if src.startswith("/*", k):
                    depth, k = depth + 1, k + 2
                elif src.startswith("*/", k):
                    depth, k = depth - 1, k + 2
                else:
                    k += 1
            if depth:
                raise LexError(f"line {line}: unterminated block comment")
            line += src.count("\n", pos, k)
            pos = k
            continue
        if kind == "hashes" or m.group("rawstr"):
            close = '"' + m.group("hashes")
            k = src.find(close, m.end())
            if k < 0:
                raise LexError(f"line {line}: unterminated raw string")
            text = src[pos:k + len(close)]
            toks.append(Tok("str", text, line, pos, k + len(close)))
            line += text.count("\n")
            pos = k + len(close)
            continue
        text = m.group(0)
        if kind not in ("ws", "lcomment"):
            if kind == "rawid":
                kind = "id"
            toks.append(Tok(kind, text, line, m.start(), m.end()))
        line += text.count("\n")
        pos = m.end()
    return toks


def _rust_str_value(text: str) -> str | None:
    """Content of a plain (non-raw, non-byte) Rust string literal; escapes kept as written."""
    if text.startswith('"') and text.endswith('"'):
        return text[1:-1]
    return None


# ============================================================ Rust allow-lists

RUST_KEYWORDS = frozenset((
    "as", "break", "const", "continue", "crate", "else", "enum", "false", "fn", "for", "if",
    "impl", "in", "let", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self",
    "static", "struct", "super", "trait", "true", "type", "use", "where", "while", "dyn",
    "bool", "u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize", "str",
    "char", "extern",
))
RUST_ALLOWED_USES = frozenset((
    "std::fs", "std::io::{self,Read,Write}", "std::io::{self,Write}",
    "std::net::{SocketAddr,TcpStream}", "std::time::Duration",
    "std::os::unix::fs::{MetadataExt,OpenOptionsExt}",
    "std::os::windows::fs::{MetadataExt,OpenOptionsExt}",
))
# Every identifier that may appear as a path segment (before or after ``::``).
RUST_ALLOWED_PATH = frozenset((
    "std", "fs", "io", "net", "time", "os", "unix", "windows", "env", "hint",
    "black_box", "args", "vars_os", "u32", "from_le_bytes", "Vec", "with_capacity", "new",
    "create_dir", "symlink_metadata", "read_dir", "OpenOptions", "File", "Metadata",
    "ErrorKind", "AlreadyExists", "NotFound", "stdout", "SocketAddr", "from", "TcpStream",
    "connect_timeout", "Duration", "from_millis", "Write", "Read", "MetadataExt",
    "OpenOptionsExt", "Option", "Some", "None", "Ok", "Err", "self",
))
# Every method name that may follow ``.``.
RUST_ALLOWED_METHODS = frozenset((
    "len", "push", "write_all", "flush", "kind", "is_dir", "is_file", "file_type", "is_symlink",
    "file_attributes", "nlink", "write", "read", "create_new", "custom_flags", "open",
    "metadata", "take", "read_to_end", "unwrap_or", "as_bytes", "flatten", "file_name",
    "to_str", "starts_with", "filter_map", "to_string", "to_ascii_uppercase", "contains",
    "collect", "iter", "skip", "count", "is_ok", "wrapping_mul", "wrapping_add",
    "wrapping_sub",
))
RUST_ALLOWED_MACROS = frozenset(("println", "include", "cfg"))
RUST_ALLOWED_ATTRIBUTES = frozenset(("allow", "used", "link_section", "export_name", "inline", "cfg"))
# Glue functions defined by the generated mast_gen.rs (include!d by carrier.rs).
RUST_GEN_FUNCS = frozenset(("gen_ref_strings", "gen_sym", "mast_sym_fn"))
RUST_SCRATCH_FN = "scratch_create"
RUST_SCRATCH_CALLERS = ("scratch_create", "scratch_write")
RUST_CANARY_FN = "sim_credential_read"
# std has no openat / O_EXCL-in-a-verified-directory, so the Rust template keeps
# its checks as code; the policy requires each of these token sequences in the
# named function (whitespace-insensitive).
RUST_REQUIRED = {
    RUST_SCRATCH_FN: ("fs::symlink_metadata(\"mast-scratch\")", "m.is_dir()",
                      "!m.file_type().is_symlink()", "!is_reparse(&m)",
                      ".write(true).create_new(true)", "no_follow(&mutopts)", "opts.open(rel)"),
    RUST_CANARY_FN: ("no_follow(&mutopts)", "opts.open(\"canary.env\")", "m.is_file()",
                     "!is_reparse(&m)", "single_link(&m)", ".take(CANARY_MAX+1).read_to_end("),
    "no_follow": ("O_NOFOLLOW", "FILE_FLAG_OPEN_REPARSE_POINT"),
    "is_reparse": ("FILE_ATTRIBUTE_REPARSE_POINT",),
    "single_link": ("m.nlink()==1",),
}
# Constants whose values the open checks rely on.
RUST_FLAG_CONSTS = {
    "O_NOFOLLOW": {0o100000, 0o400000, 0x0100},
    "O_NONBLOCK": {0o4000, 0x0004},
    "FILE_FLAG_OPEN_REPARSE_POINT": {0x0020_0000},
    "FILE_ATTRIBUTE_REPARSE_POINT": {0x0400},
}
RUST_DENY = frozenset((
    "unsafe", "loop", "process", "Command", "exec", "spawn", "libloading", "dlopen", "dlsym",
    "Library", "transmute", "from_raw_fd", "from_raw_handle", "from_raw_socket", "ptr",
    "remove_file", "remove_dir", "remove_dir_all", "rename", "hard_link", "soft_link", "symlink",
    "symlink_file", "symlink_dir", "set_permissions", "set_len", "truncate", "append", "create",
    "copy", "winreg", "RegKey", "to_socket_addrs", "ToSocketAddrs", "lookup_host",
    "TcpListener", "UdpSocket", "UnixStream", "UnixListener", "set_var", "remove_var",
    "global_asm", "asm", "naked_asm", "syscall", "libc", "nix", "windows_sys", "winapi",
    "reqwest", "ureq", "curl", "include_bytes", "include_str", "env_var", "link",
    "no_mangle", "fork", "kill", "mmap", "mprotect", "ptrace", "setuid", "setgid",
))


def scan_rust_source(src: str, name: str = "<src>") -> list[str]:
    """Return inertness-policy violations in one Rust carrier source (empty = inert)."""
    issues: list[str] = []

    def bad(t: Tok | None, msg: str) -> None:
        issues.append(f"{name}:{t.line if t else 0}: {msg}")

    try:
        toks = lex_rust(src)
        pairs = _match_parens(toks)
    except LexError as e:
        return [f"{name}: {e}"]
    n = len(toks)
    # Functions defined here: name -> (body '{', '}', parameter names).
    funcs: dict[str, tuple[int, int, list[str]]] = {}
    for k, t in enumerate(toks):
        if t.text == "fn" and k + 2 < n and toks[k + 1].kind == "id" and toks[k + 2].text == "(":
            close = pairs.get(k + 2)
            body = next((j for j in range(close + 1, n) if toks[j].text in ("{", ";")), None) \
                if close is not None else None
            if body is not None and toks[body].text == "{":
                params = [a[0].text for a in _split_args(toks, k + 2, close)
                          if a and a[0].kind == "id"]
                funcs[toks[k + 1].text] = (body, pairs[body], params)

    def enclosing_fn(i: int) -> str | None:
        best = None
        for fn, (b, e, _p) in funcs.items():
            if b < i < e and (best is None or b > funcs[best][0]):
                best = fn
        return best

    consts: dict[str, list[Tok]] = {}
    i = 0
    while i < n:
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < n else None
        prv = toks[i - 1] if i > 0 else None
        if t.kind == "str":
            val = _rust_str_value(t.text)
            if val is None:
                bad(t, "raw / byte string literals are not allowed")
            elif _BAD_PATH_RE.search(val) or _NAMESPACE_RE.search(val):
                bad(t, f"absolute, parent-directory or namespace path in literal {t.text}")
            i += 1
            continue
        if t.kind == "punct" and t.text == "#":
            # attribute: #[name ...] or #![name ...]
            j = i + 1 + (1 if nxt is not None and nxt.text == "!" else 0)
            if j < n and toks[j].text == "[" and j in pairs:
                attr = toks[j + 1].text if j + 1 < n else ""
                if attr not in RUST_ALLOWED_ATTRIBUTES:
                    bad(t, f"attribute #[{attr}] not allowed")
                i = pairs[j] + 1
                continue
            bad(t, "stray '#'")
            i += 1
            continue
        if t.kind == "punct" and t.text in ("@", "$"):
            bad(t, f"unexpected {t.text!r}")
        if t.kind != "id":
            i += 1
            continue
        word = t.text
        if word in RUST_DENY:
            bad(t, f"forbidden identifier {word}")
        if word == "use":
            end = next((j for j in range(i, n) if toks[j].text == ";"), n)
            path = "".join(x.text for x in toks[i + 1:end])
            if path not in RUST_ALLOWED_USES:
                bad(t, f"use {path} not allowed")
            i = end + 1
            continue
        if word == "extern":
            if not (nxt is not None and nxt.kind == "str" and nxt.text == '"C"'
                    and i + 2 < n and toks[i + 2].text == "fn" and toks[i + 3].text in funcs):
                bad(t, "extern only for a defined extern \"C\" fn (no extern blocks or crates)")
        if word == "const" and nxt is not None and nxt.kind == "id" and i + 3 < n:
            end = next((j for j in range(i, n) if toks[j].text == ";"), n)
            eq = next((j for j in range(i, end) if toks[j].text == "="), end)
            consts.setdefault(nxt.text, []).extend(toks[eq + 1:end])
            if nxt.text in RUST_FLAG_CONSTS:
                v = _rust_int(toks[eq + 1:end])
                if v not in RUST_FLAG_CONSTS[nxt.text]:
                    bad(nxt, f"{nxt.text} has an unexpected value")
            if nxt.text == "CANARY_MAX":
                v = _rust_int(toks[eq + 1:end])
                if v is None or not 0 < v <= CANARY_MAX_LIMIT:
                    bad(nxt, f"CANARY_MAX must be 1..{CANARY_MAX_LIMIT}")
        is_path = (nxt is not None and nxt.text == "::") or (prv is not None and prv.text == "::")
        if is_path and word not in RUST_ALLOWED_PATH and word not in funcs:
            bad(t, f"path segment {word} not in the allow-list")
        if nxt is not None and nxt.text == "!" and word not in RUST_KEYWORDS \
                and not (i + 2 < n and toks[i + 2].text == "="):
            if word not in RUST_ALLOWED_MACROS:
                bad(t, f"macro {word}! not allowed")
            elif word == "include" and _texts(toks[i + 2:i + 5]) != ["(", '"mast_gen.rs"', ")"]:
                bad(t, "include! only of \"mast_gen.rs\"")
        if prv is not None and prv.text == "." and nxt is not None and nxt.text == "(":
            if word not in RUST_ALLOWED_METHODS:
                bad(t, f"method .{word}() not in the allow-list")
        elif nxt is not None and nxt.text == "(" and not is_path and word not in RUST_KEYWORDS \
                and word not in funcs and word not in RUST_GEN_FUNCS \
                and word not in ("Some", "Ok", "Err") \
                and not (prv is not None and prv.text == "fn"):
            bad(t, f"call {word}() not in the allow-list")
        if nxt is not None and nxt.text == "(" and (i + 1) in pairs:
            _check_rust_call(toks, pairs, i, word, enclosing_fn(i), funcs, bad)
        i += 1

    # required checks inside the scratch / canary functions (whole-file scans only:
    # a snippet without these functions is not checked for them)
    for fn, needles in RUST_REQUIRED.items():
        bodies = _all_fn_bodies(toks, pairs, fn)
        if not bodies:
            continue
        text = "".join("".join(x.text for x in toks[b:e + 1]) for b, e in bodies)
        for needle in needles:
            if needle not in text:
                bad(toks[bodies[0][0]], f"{fn} lacks the required check {needle}")

    # network: exactly the one inert loopback connect with a 200 ms timeout
    timed = [k for k, t in enumerate(toks) if t.text == "connect_timeout"]
    if len(timed) > 1:
        bad(toks[timed[1]], f"{len(timed)} connect_timeout() calls, expected at most 1")
    if timed and "SocketAddr::from(([127,0,0,1],9))" not in "".join(x.text for x in toks):
        bad(toks[timed[0]], "connect target is not 127.0.0.1:9")
    froms = [k for k, t in enumerate(toks) if t.text == "from_millis"]
    for k in froms:
        if _texts(toks[k + 1:k + 4]) != ["(", "200", ")"]:
            bad(toks[k], "connect timeout is not 200 ms")
    for k, t in enumerate(toks):
        if t.text == "SocketAddr" and k + 2 < n and toks[k + 1].text == "::" and toks[k + 2].text == "from":
            if _texts(toks[k + 3:k + 17]) != ["(", "(", "[", "127", ",", "0", ",", "0", ",", "1", "]",
                                              ",", "9", ")"]:
                bad(t, "connect target is not 127.0.0.1:9")
    return issues


def _all_fn_bodies(toks: list[Tok], pairs: dict[int, int], name: str) -> list[tuple[int, int]]:
    """Bodies of every definition of ``name`` (cfg-gated variants define it twice)."""
    out = []
    for k, t in enumerate(toks):
        if t.text == "fn" and k + 2 < len(toks) and toks[k + 1].text == name and toks[k + 2].text == "(":
            close = pairs.get(k + 2)
            body = next((j for j in range(close + 1, len(toks)) if toks[j].text in ("{", ";")), None) \
                if close is not None else None
            if body is not None and toks[body].text == "{":
                out.append((body, pairs[body]))
    return out


def _rust_int(ts: list[Tok]) -> int | None:
    txt = "".join(t.text for t in ts).replace("_", "")
    m = re.fullmatch(r"(0x[0-9A-Fa-f]+|0o[0-7]+|[0-9]+)(?:u8|u16|u32|u64|i32|i64|usize)?", txt)
    return int(m.group(1), 0) if m else None


def _check_rust_call(toks, pairs, i, word, fn, funcs, bad) -> None:
    t = toks[i]
    args = _split_args(toks, i + 1, pairs[i + 1])
    prv = toks[i - 1] if i > 0 else None
    method = prv is not None and prv.text == "."
    lit = [(_rust_str_value(a[0].text) if len(a) == 1 and a[0].kind == "str" else None) for a in args]
    if word in RUST_SCRATCH_CALLERS and not (prv is not None and prv.text == "fn"):
        if fn in RUST_SCRATCH_CALLERS and len(args) >= 2 and _texts(args[0]) == ["rel"] \
                and _texts(args[1]) == ["name"]:
            return  # scratch_write forwarding its own parameters
        if len(args) < 2 or lit[0] is None or lit[1] is None or not _SCRATCH_NAME_RE.match(lit[1]) \
                or lit[0] != "mast-scratch/" + lit[1]:
            bad(t, f"{word} needs two literals \"mast-scratch/<name>\", \"<name>\"")
    elif word in ("create_dir", "symlink_metadata") and not method:
        if not (len(args) == 1 and lit[0] == "mast-scratch" and fn == RUST_SCRATCH_FN):
            bad(t, f"{word} only of \"mast-scratch\" in {RUST_SCRATCH_FN}")
    elif word == "read_dir":
        if not (len(args) == 1 and lit[0] == "."):
            bad(t, "read_dir only of \".\"")
    elif word == "open" and method:
        if len(args) == 1 and lit[0] == "canary.env" and fn == RUST_CANARY_FN:
            pass
        elif len(args) == 1 and _texts(args[0]) == ["rel"] and fn == RUST_SCRATCH_FN:
            pass
        else:
            bad(t, f"open of {''.join(_texts(args[0])) if args else '?'} in {fn} not allowed")
    elif word == "write" and method:
        if fn != RUST_SCRATCH_FN or _texts(args[0]) != ["true"]:
            bad(t, f"OpenOptions.write only in {RUST_SCRATCH_FN}")
    elif word == "create_new" and method:
        if _texts(args[0]) != ["true"]:
            bad(t, "create_new(true) required")
    elif word == "custom_flags" and method:
        names = {x.text for x in args[0] if x.kind == "id"} if args else set()
        if not names or not names <= set(RUST_FLAG_CONSTS) \
                or any(x.kind == "num" for x in args[0]):
            bad(t, "custom_flags only of the no-follow flag constants")
    elif word == "take" and method:
        if fn != RUST_CANARY_FN or _texts(args[0]) != ["CANARY_MAX", "+", "1"]:
            bad(t, "take only as take(CANARY_MAX + 1) in sim_credential_read")
    elif word in ("read_to_end",) and method:
        recv_close = i - 2
        opener = {v: k for k, v in pairs.items()}.get(recv_close)
        if fn != RUST_CANARY_FN or toks[recv_close].text != ")" or opener is None \
                or toks[opener - 1].text != "take":
            bad(t, f"read_to_end only on .take(CANARY_MAX + 1) in {RUST_CANARY_FN}")


def scan_rust_tree(root: str | Path) -> list[str]:
    root = Path(root)
    issues: list[str] = []
    files = sorted(p for p in root.rglob("*") if p.suffix == ".rs")
    for p in files:
        issues.extend(scan_rust_source(p.read_text(encoding="utf-8"), str(p.relative_to(root))))
    if not files:
        issues.append(f"{root}: no sources found")
    return issues


# ======================================================= built-carrier imports

# Symbols a carrier must never import, whatever the language or format (checked
# in addition to the closed allow-lists below).
IMPORT_DENY_RE = re.compile(r"""^_*(?:
    system|w?popen|exec\w*|posix_spawn\w*|fork|vfork|clone\d*|spawn\w*|
    CreateProcess\w*|CreateRemoteThread\w*|ShellExecute\w*|WinExec|OpenProcess|
    WriteProcessMemory|LoadLibrary\w*|dlopen|dlmopen|
    Reg(?:Create|Set|Delete|Open|Save|Restore|Load|Replace|Copy|Rename)\w*|
    URLDownload\w*|Internet\w+|WinHttp\w+|HttpSendRequest\w*|
    send|sendto|sendmsg|sendmmsg|WSASend\w*|WSAConnect\w*|bind|listen|accept\d?|
    getaddrinfo|GetAddrInfo\w*|gethostbyname\w*|DnsQuery\w*|
    unlink\w*|remove|rename\w*|rmdir|DeleteFile\w*|MoveFile\w*|CopyFile\w*|ReplaceFile\w*|
    symlink\w*|CreateSymbolicLink\w*|CreateHardLink\w*|chmod|fchmod\w*|chown|lchown|fchown\w*|
    ptrace|kill|setuid|setgid|reboot|ExitWindowsEx|SetWindowsHookEx\w*|CryptUnprotectData|
    putenv|setenv|unsetenv|SetEnvironmentVariable\w*
)$""", re.X)

# C carriers. CRT start-up symbols are listed per toolchain; the mingw runtime
# (pseudo relocations, TLS, SEH) imports VirtualProtect / VirtualQuery from
# KERNEL32 for its own start-up code: carrier.c never calls them (the source
# scanner forbids it).
_C_COMMON = {
    "printf", "puts", "fputs", "fwrite", "fputc", "fprintf", "fflush", "fclose", "malloc",
    "free", "memset", "memcpy", "strlen", "strncmp", "mkdir", "open", "openat", "fstat", "read",
    "close", "fdopen", "opendir", "readdir", "closedir", "socket", "fcntl", "connect", "select",
    "getsockopt", "htons", "htonl", "environ", "abort",
}
IMPORT_ALLOW: dict[tuple[str, str], dict[str, frozenset[str]]] = {
    ("c", "elf"): {
        "libs": frozenset(("libc.so.6",)),
        "symbols": frozenset(_C_COMMON | {
            "_ITM_deregisterTMCloneTable", "_ITM_registerTMCloneTable", "__cxa_finalize",
            "__gmon_start__", "__libc_start_main", "__errno_location", "stdout", "stderr",
            "__stack_chk_fail", "__fxstat", "__fxstat64", "fstat64", "open64", "openat64",
        }),
    },
    ("c", "macho"): {
        "libs": frozenset(("/usr/lib/libSystem.B.dylib",)),
        "symbols": frozenset(_C_COMMON | {
            "__darwin_check_fd_set_overflow", "__stack_chk_fail", "__stack_chk_guard", "__stderrp",
            "__stdoutp", "dyld_stub_binder", "__error", "__chkstk_darwin", "___chkstk_darwin",
        }),
    },
    ("c", "pe"): {
        "libs": frozenset((
            "KERNEL32.dll", "WS2_32.dll", "api-ms-win-crt-environment-l1-1-0.dll",
            "api-ms-win-crt-filesystem-l1-1-0.dll", "api-ms-win-crt-heap-l1-1-0.dll",
            "api-ms-win-crt-locale-l1-1-0.dll", "api-ms-win-crt-math-l1-1-0.dll",
            "api-ms-win-crt-private-l1-1-0.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
            "api-ms-win-crt-stdio-l1-1-0.dll", "api-ms-win-crt-string-l1-1-0.dll",
        )),
        "symbols": frozenset({
            # carrier.c (Windows branch)
            "puts", "fputs", "fwrite", "fputc", "fflush", "fclose", "malloc", "free", "memset",
            "memcpy", "strlen", "strncmp", "CreateDirectoryA", "CreateFileA",
            "GetFileInformationByHandle", "GetFileType", "ReadFile", "CloseHandle", "GetLastError",
            "_open_osfhandle", "_fdopen", "_close", "FindFirstFileA", "FindClose", "socket",
            "ioctlsocket", "connect", "select", "getsockopt", "closesocket", "htons", "htonl",
            "WSAStartup", "WSACleanup", "CreateMutexW", "Sleep", "__acrt_iob_func",
            "__stdio_common_vfprintf", "__p__environ",
            # mingw-w64 / UCRT start-up
            "SetUnhandledExceptionFilter", "VirtualProtect", "VirtualQuery", "__p___argc",
            "__p___argv", "__p__commode", "__p__fmode", "__setusermatherr", "_cexit",
            "_configthreadlocale", "_configure_narrow_argv", "_crt_atexit", "_exit", "_fpreset",
            "_initialize_narrow_environment", "_initterm", "_initterm_e", "_seh_filter_exe",
            "_set_app_type", "_set_invalid_parameter_handler", "_set_new_mode", "abort", "exit",
            "setvbuf",
        }),
    },
}


# Rust carriers link the Rust standard library statically; these are the libc /
# libSystem / Win32 symbols std itself needs (start-up, stdout, panics and
# backtraces, thread-local storage, the stack-overflow guard: mmap / mprotect /
# sigaltstack / sigaction, TcpStream non-blocking connect: ioctl / poll /
# setsockopt) for the APIs carrier.rs uses. Measured on the built r2 corpus and
# reviewed one by one; anything new fails the build until reviewed here.
_RUST_MACHO = {
    "_NSGetArgc", "_NSGetArgv", "_NSGetEnviron", "_Unwind_Backtrace", "_Unwind_DeleteException",
    "_Unwind_GetDataRelBase", "_Unwind_GetIP", "_Unwind_GetIPInfo",
    "_Unwind_GetLanguageSpecificData", "_Unwind_GetRegionStart", "_Unwind_GetTextRelBase",
    "_Unwind_RaiseException", "_Unwind_Resume", "_Unwind_SetGR", "_Unwind_SetIP", "__error",
    "_dyld_get_image_header", "_dyld_get_image_name", "_dyld_get_image_vmaddr_slide",
    "_dyld_image_count", "_tlv_atexit", "_tlv_bootstrap", "abort", "bzero", "__bzero", "calloc",
    "clock_gettime", "close", "closedir", "connect", "dirfd", "dispatch_release",
    "dispatch_semaphore_create", "dispatch_semaphore_signal", "dispatch_semaphore_wait", "dup",
    "dyld_stub_binder", "fcntl", "free", "fstat", "getcwd", "getenv", "getsockopt", "ioctl",
    "lstat", "malloc", "memcmp", "memcpy", "memmove", "mkdir", "mmap", "mprotect", "munmap",
    "open", "opendir", "pause", "poll", "posix_memalign", "pthread_get_stackaddr_np",
    "pthread_get_stacksize_np", "pthread_mutex_destroy", "pthread_mutex_init",
    "pthread_mutex_lock", "pthread_mutex_trylock", "pthread_mutex_unlock",
    "pthread_mutexattr_destroy", "pthread_mutexattr_init", "pthread_mutexattr_settype",
    "pthread_self", "pthread_setname_np", "pthread_threadid_np", "read", "readdir_r", "realloc",
    "setsockopt", "sigaction", "sigaltstack", "signal", "socket", "stat", "strerror_r", "strlen",
    "sysconf", "write", "writev",
}
IMPORT_ALLOW[("rust", "macho")] = {
    "libs": frozenset(("/usr/lib/libSystem.B.dylib",)),
    "symbols": frozenset(_RUST_MACHO),
}

_RUST_ELF = {
    "_ITM_deregisterTMCloneTable", "_ITM_registerTMCloneTable", "_Unwind_Backtrace",
    "_Unwind_DeleteException", "_Unwind_GetDataRelBase", "_Unwind_GetIP", "_Unwind_GetIPInfo",
    "_Unwind_GetLanguageSpecificData", "_Unwind_GetRegionStart", "_Unwind_GetTextRelBase",
    "_Unwind_RaiseException", "_Unwind_Resume", "_Unwind_SetGR", "_Unwind_SetIP", "__cxa_finalize",
    "__cxa_thread_atexit_impl", "__environ", "__errno_location", "__gmon_start__",
    "__libc_start_main", "__tls_get_addr", "__xpg_strerror_r", "abort", "bcmp", "calloc",
    "clock_gettime", "close", "closedir", "connect", "dirfd", "dl_iterate_phdr", "dup", "environ",
    "fcntl", "free", "fstat64", "getauxval", "getcwd", "getenv", "getsockopt", "gettid", "ioctl",
    "lseek64", "lstat64", "malloc", "memcpy", "memmove", "memset", "mkdir", "mmap64", "mprotect",
    "munmap", "open64", "opendir", "pause", "poll", "posix_memalign", "pthread_attr_destroy",
    "pthread_attr_getguardsize", "pthread_attr_getstack", "pthread_getattr_np",
    "pthread_key_create", "pthread_key_delete", "pthread_self", "pthread_setspecific", "read",
    "readdir64", "readlink", "realloc", "realpath", "sigaction", "sigaltstack", "signal", "socket",
    "stat64", "statx", "strlen", "syscall", "sysconf", "write", "writev",
}
# windows-gnu std (fat LTO, see generator.RUST_PE_LTO_FLAGS). GetProcAddress /
# GetModuleHandle*: std's shims look up optional kernel32 functions at run time
# (no LoadLibrary import exists, so only already-loaded modules are reachable);
# carrier.rs cannot call them (the source scanner allows no FFI).
_RUST_PE = {
    "AddVectoredExceptionHandler", "CloseHandle", "CreateDirectoryW", "CreateFileMappingA",
    "CreateFileW", "CreateToolhelp32Snapshot", "DeleteCriticalSection", "DuplicateHandle",
    "EnterCriticalSection", "FindClose", "FindFirstFileExW", "FindNextFileW", "FlsAlloc",
    "FlsFree", "FlsSetValue", "FormatMessageW", "FreeEnvironmentStringsW", "GetCommandLineW",
    "GetConsoleMode", "GetConsoleOutputCP", "GetCurrentDirectoryW", "GetCurrentProcess",
    "GetCurrentThread", "GetCurrentThreadId", "GetEnvironmentStringsW", "GetEnvironmentVariableW",
    "GetFileInformationByHandle", "GetFileInformationByHandleEx", "GetFullPathNameW",
    "GetLastError", "GetModuleFileNameW", "GetModuleHandleA", "GetModuleHandleExW",
    "GetModuleHandleW", "GetProcAddress", "GetProcessHeap", "GetStdHandle", "HeapAlloc",
    "HeapFree", "HeapReAlloc", "InitOnceBeginInitialize", "InitOnceComplete",
    "InitializeCriticalSection", "IsThreadAFiber", "LeaveCriticalSection", "MapViewOfFile",
    "Module32FirstW", "Module32NextW", "MultiByteToWideChar", "NtReadFile", "NtWriteFile",
    "RaiseException", "RtlCaptureContext", "RtlLookupFunctionEntry", "RtlNtStatusToDosError",
    "RtlUnwindEx", "RtlVirtualUnwind", "SetFileInformationByHandle", "SetFileTime",
    "SetHandleInformation", "SetLastError", "SetThreadStackGuarantee",
    "SetUnhandledExceptionFilter", "Sleep", "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue",
    "UnmapViewOfFile", "VirtualProtect", "VirtualQuery", "WSAGetLastError", "WSASocketW",
    "WSAStartup", "WaitForSingleObject", "WaitOnAddress", "WakeByAddressAll",
    "WakeByAddressSingle", "WriteConsoleW", "__C_specific_handler", "__getmainargs", "__initenv",
    "__iob_func", "__set_app_type", "__setusermatherr", "_amsg_exit", "_cexit", "_commode",
    "_fmode", "_fpreset", "_initterm", "_onexit", "abort", "calloc", "closesocket", "connect",
    "exit", "fprintf", "free", "fwrite", "getsockopt", "ioctlsocket", "malloc", "memcmp", "memcpy",
    "memmove", "memset", "select", "signal", "strlen", "strncmp", "vfprintf", "wcslen",
}
# The RustCloak build (o1) links the 2024 nightly std with clang-18; it also needs:
_RUST_ELF |= {"__getauxval", "pthread_getspecific"}
IMPORT_ALLOW[("rust", "elf")] = {
    "libs": frozenset(("libc.so.6", "libgcc_s.so.1", "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1",
                       "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1")),
    "symbols": frozenset(_RUST_ELF),
}
IMPORT_ALLOW[("rust", "pe")] = {
    "libs": frozenset(("KERNEL32.dll", "WS2_32.dll", "api-ms-win-core-synch-l1-2-0.dll", "msvcrt.dll",
                       "ntdll.dll", "USERENV.dll", "bcryptprimitives.dll")),
    "symbols": frozenset(_RUST_PE),
}


def _norm_symbol(sym: str) -> str:
    # Mach-O x86_64 variant suffixes (opendir$INODE64, select$1050, ...) and ELF
    # version suffixes (name@GLIBC_2.17) name the same function.
    return re.split(r"[$@]", sym, maxsplit=1)[0]


def check_imports(path: str | Path, lang: str, fmt: str) -> list[str]:
    """Violations of the import allow-list for one built carrier (empty = inert)."""
    from . import binfmt

    allow = IMPORT_ALLOW.get((lang, fmt))
    if allow is None:
        return [f"{path}: no import allow-list for {lang}/{fmt}"]
    try:
        img = binfmt.load(path)
        if img.format != fmt:
            return [f"{path}: is {img.format}, expected {fmt}"]
        imp = binfmt.imports(img)
    except (binfmt.BinFormatError, OSError) as e:
        return [f"{path}: cannot read imports: {e}"]
    issues = []
    for lib in sorted(set(imp.libs)):
        ok = lib in allow["libs"] or lib.lower() in {x.lower() for x in allow["libs"]}
        if not ok:
            issues.append(f"{path}: library {lib} not in the {lang}/{fmt} allow-list")
    for lib, sym in sorted(set(imp.symbols)):
        s = _norm_symbol(sym)
        if IMPORT_DENY_RE.match(s):
            issues.append(f"{path}: forbidden import {sym}" + (f" ({lib})" if lib else ""))
        elif s not in allow["symbols"]:
            issues.append(f"{path}: import {sym}" + (f" ({lib})" if lib else "")
                          + f" not in the {lang}/{fmt} allow-list")
    return issues
