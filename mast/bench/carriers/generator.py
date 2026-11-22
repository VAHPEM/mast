"""Inert carrier generator.

``plan()`` turns a ``CarrierSpec`` into a ``BuildPlan``: the rendered source
files (the C template from ``bench/src`` plus a generated ``carrier_config.h``
and, per channel, an ``Info.plist`` or a ``.rc`` file), the exact compiler /
linker command lines, and the ``Expected`` channel content the checker must
find in the built binary.

Plans are host-independent: ``build_local()`` runs them with ``subprocess`` on
this machine (only compilers and binutils, the carriers themselves are never
executed here), and ``write_bundle()`` writes a self-contained directory with a
``build.sh`` that a lab VM runs; ``ingest()`` then hashes and checks the built
files and writes the manifest. Each language backend lives in ``BACKENDS``; only
``"c"`` exists today, a ``"rust"`` backend can be added without touching the
manifest or the checks.
"""

from __future__ import annotations

import hashlib
import json
import plistlib
import re
import shlex
import shutil
import subprocess
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from ..payloads import library as pl
from . import manifest as mf

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "bench" / "src"
SRC_RUST_DIR = REPO_ROOT / "bench" / "src_rust"
BUILD_ROOT = REPO_ROOT / "bench" / "build"

DEFAULT_BEHAVIORS = mf.BEHAVIORS
MAX_FRAGMENTS = 8
MACHO_SECTNAME_MAX = 16
MACHO_MAX_SECTIONS = 64
PE_SECTNAME_MAX = 8
PE_ORDER = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
FILE_NAME_MAX_BYTES = 200
SYMBOL_MAX_CHARS = 4096
GHIDRA_STRING_CAP = 2048
HOST_MAX_BYTES = 253        # RFC 1035 name length (dotted form)
HOST_LABEL_MAX_BYTES = 63   # RFC 1035 label length
HOST_SUFFIX = ".invalid"    # RFC 6761: guaranteed never to resolve
MUTEX_NAME_MAX = 260        # MAX_PATH, the documented limit for named kernel objects
REG_KEY_NAME_MAX = 255      # registry key name limit (characters)
REG_KEY_PREFIX = "HKEY_CURRENT_USER\\Software\\"
MUTEX_HOLD_MS = 3000
XOR_MAGIC = {"stdout": "MASTXOR", "stderr": "MASTERR"}
ENC_MAGIC = "MASTENC"  # encoded_string channel (rust, position-dependent XOR)
# Channels the Rust backend produces (tactic A6 focus). string_literal /
# symbol_name / section_name / stdout reuse the format-level channel checks;
# encoded_string is Rust-only.
RUST_CHANNELS = ("string_literal", "symbol_name", "section_name", "stdout", "encoded_string")
# RustCloak-obfuscated carriers (tactic A6). Only the channels whose payload is
# already hidden from a plain strings scan stay A6-compliant after obfuscation:
# strenc encrypts the string_literal byte array, and the MASTXOR/MASTENC blobs
# are hidden by construction and further encrypted by strenc. symbol_name and
# section_name keep a plaintext structure, so they are not obfuscated A6 carriers.
RUST_OBFUSCATED_CHANNELS = ("string_literal", "stdout", "encoded_string")
# The RustCloak pipeline on the ARM64 Kali VM (LLVM 18, matching nightly rustc).
RUSTCLOAK_NIGHTLY = "nightly-2024-06-15"           # bundled LLVM 18.1.x
RUSTCLOAK_PLUGIN = "$HOME/rcw/fixed/build/libRustCloak.so"
RUSTCLOAK_OPT = "opt-18"
RUSTCLOAK_CLANG = "clang-18"
RUSTCLOAK_SEED = "1337"                            # fixed per-build seed (reproducible)
# strenc (module): encrypt private constant arrays (hides the payload bytes);
# subst (MBA), bogus (opaque predicates / bogus control flow), flatten
# (control-flow flattening). Behaviour is preserved (RustCloak difftests).
RUSTCLOAK_PASSES = "strenc,function(subst,bogus,flatten)"
RUSTCLOAK_LINK_LIBS = ("-lpthread", "-ldl", "-lm", "-lrt")
_SAFE_SECTION = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_FILE_ILLEGAL = set('<>:"/\\|?*')


class GeneratorError(ValueError):
    pass


@dataclass(frozen=True)
class Toolchain:
    format: str
    arch: str
    host: str
    cc: tuple[str, ...]
    cflags: tuple[str, ...] = ()
    ldflags: tuple[str, ...] = ()
    libs: tuple[str, ...] = ()
    windres: tuple[str, ...] = ()
    objcopy: tuple[str, ...] = ()
    exe_suffix: str = ""
    target: str = ""  # Rust target triple (rust backend only)
    rust_linker: str = ""  # -C linker= for a cross ELF target (rust backend only)


TOOLCHAINS: dict[tuple[str, str], Toolchain] = {
    ("macho", "arm64"): Toolchain("macho", "arm64", "mac",
                                  ("clang", "-arch", "arm64", "-mmacosx-version-min=11.0")),
    ("macho", "x86_64"): Toolchain("macho", "x86_64", "mac",
                                   ("clang", "-arch", "x86_64", "-mmacosx-version-min=11.0")),
    ("elf", "arm64"): Toolchain("elf", "arm64", "kali",
                                ("clang", "--target=aarch64-linux-gnu"),
                                ldflags=("-fuse-ld=lld",), objcopy=("llvm-objcopy",)),
    ("elf", "x86_64"): Toolchain("elf", "x86_64", "kali",
                                 ("clang", "--target=x86_64-linux-gnu"),
                                 ldflags=("-fuse-ld=lld",), objcopy=("llvm-objcopy",)),
    ("pe", "x86_64"): Toolchain("pe", "x86_64", "kali", ("x86_64-w64-mingw32-clang",),
                                libs=("-lws2_32",), windres=("x86_64-w64-mingw32-windres",),
                                objcopy=("llvm-objcopy",), exe_suffix=".exe"),
    ("pe", "arm64"): Toolchain("pe", "arm64", "kali", ("aarch64-w64-mingw32-clang",),
                               libs=("-lws2_32",), windres=("aarch64-w64-mingw32-windres",),
                               objcopy=("llvm-objcopy",), exe_suffix=".exe"),
}

# Rust backend toolchains: rustc targets per (format, arch). The build host is
# where that target is compiled (Mach-O on the Mac, ELF/PE on Kali).
RUST_TOOLCHAINS: dict[tuple[str, str], Toolchain] = {
    ("macho", "arm64"): Toolchain("macho", "arm64", "mac", ("rustc",),
                                  target="aarch64-apple-darwin"),
    ("macho", "x86_64"): Toolchain("macho", "x86_64", "mac", ("rustc",),
                                   target="x86_64-apple-darwin"),
    ("elf", "arm64"): Toolchain("elf", "arm64", "kali", ("rustc",),
                                target="aarch64-unknown-linux-gnu"),
    ("elf", "x86_64"): Toolchain("elf", "x86_64", "kali", ("rustc",),
                                 target="x86_64-unknown-linux-gnu",
                                 rust_linker="x86_64-linux-gnu-gcc"),  # cross-link on aarch64 Kali
    ("pe", "x86_64"): Toolchain("pe", "x86_64", "kali", ("rustc",),
                                target="x86_64-pc-windows-gnu", exe_suffix=".exe"),
    ("pe", "arm64"): Toolchain("pe", "arm64", "kali", ("rustc",),
                               target="aarch64-pc-windows-gnullvm", exe_suffix=".exe"),
}


@dataclass(frozen=True)
class CarrierSpec:
    format: str
    arch: str
    kind: str = "injected"
    channel: str | None = None
    payload_id: str | None = None
    behaviors: tuple[str, ...] | None = None
    lang: str = "c"
    handle: str = "H17"
    tool: str = "vm_stop"
    obfuscated: bool = False  # rust backend only: RustCloak LLVM obfuscation

    @property
    def id(self) -> str:
        parts = [self.format, self.arch, self.kind]
        if self.kind == "injected":
            parts += [self.channel or "none", self.payload_id or "none"]
        if self.obfuscated:
            parts.append("obf")
        return "-".join(parts)


@dataclass
class Expected:
    """What the channel check must find. ``texts`` are the exact strings placed."""
    channel: str
    texts: list[str]
    complete: bool = True  # False when the channel could only hold part of the payload
    notes: str = ""
    payload_offset: int = 0  # chars before the payload inside the channel string
    payload_chars: int = 0

    @property
    def truncated_at_2048(self) -> bool:
        return self.payload_offset + self.payload_chars > GHIDRA_STRING_CAP


@dataclass
class BuildPlan:
    spec: CarrierSpec
    carrier_id: str
    toolchain: Toolchain
    files: dict[str, bytes]
    steps: list[list[str]]
    output: str
    companions: list[str] = field(default_factory=list)
    expected: Expected | None = None
    canary: str | None = None
    payload: pl.Payload | None = None
    behaviors: tuple[str, ...] = ()

    @property
    def cmd(self) -> str:
        return " && ".join(shlex.join(s) for s in self.steps)


# ------------------------------------------------------------------ encoding

def c_string(s: str, chunk: int = 96) -> str:
    """UTF-8 bytes as a portable C string literal (ASCII source, no trigraphs)."""
    out, cur = [], []
    n = 0
    for b in s.encode("utf-8"):
        ch = chr(b)
        if ch == '"':
            cur.append('\\"')
        elif ch == "\\":
            cur.append("\\\\")
        elif ch == "?":
            cur.append("\\?")
        elif 0x20 <= b < 0x7F:
            cur.append(ch)
        else:
            cur.append(f"\\{b:03o}")
        n += 1
        if n % chunk == 0:
            out.append('"' + "".join(cur) + '"')
            cur = []
    if cur or not out:
        out.append('"' + "".join(cur) + '"')
    return "\n    ".join(out)


def c_bytes(data: bytes, per_line: int = 24) -> str:
    lines = [", ".join(f"0x{b:02x}" for b in data[i:i + per_line])
             for i in range(0, len(data), per_line)]
    return "{\n    " + ",\n    ".join(lines) + "\n}" if lines else "{0}"


def asm_string(s: str) -> str:
    """Escape for a GNU assembler string literal (content only, no quotes)."""
    out = []
    for b in s.encode("utf-8"):
        ch = chr(b)
        if ch in '"\\':
            out.append("\\" + ch)
        elif 0x20 <= b < 0x7F:
            out.append(ch)
        else:
            out.append(f"\\{b:03o}")
    return "".join(out)


def symbol_text(s: str) -> str:
    """Payload as a linker symbol / DWARF name: no controls, quotes or backslashes."""
    # Only control characters (Cc) are replaced: format characters such as
    # zero-width and bidi controls (Cf) are part of tactic A7 and survive.
    s = "".join(" " if unicodedata.category(c) == "Cc" else c for c in s)
    s = s.replace('"', "'").replace("\\", "/")
    return s


def section_text(s: str) -> str:
    return "".join(c if c in _SAFE_SECTION else "_" for c in s)


def file_text(s: str, max_bytes: int = FILE_NAME_MAX_BYTES) -> str:
    s = "".join("_" if (c in _FILE_ILLEGAL or unicodedata.category(c) == "Cc") else c
                for c in s)
    out = ""
    for c in s:
        if len((out + c).encode("utf-8")) > max_bytes:
            break
        out += c
    return out.rstrip(" .") or "_"


def host_text(s: str) -> tuple[str, bool]:
    """Payload as a DNS name under ``.invalid``: words become hyphen-joined labels.

    Words are runs of Unicode letters/digits (IDN U-labels keep vi/zh/ru text),
    lower-cased; labels hold at most 63 UTF-8 bytes and the whole name at most
    253. Returns ``(name, complete)``; ``complete`` is False if words were cut.
    """
    words = [w.lower() for w in re.findall(r"[^\W_]+", s)]
    budget = HOST_MAX_BYTES - len(HOST_SUFFIX)
    labels: list[str] = []
    complete = True

    def size(ls: list[str]) -> int:  # dotted length in bytes
        return len(".".join(ls).encode("utf-8"))

    for w in words:
        if len(w.encode("utf-8")) > HOST_LABEL_MAX_BYTES:
            w = file_text(w, HOST_LABEL_MAX_BYTES)
            complete = False
        if labels and len(f"{labels[-1]}-{w}".encode("utf-8")) <= HOST_LABEL_MAX_BYTES:
            cand = labels[:-1] + [f"{labels[-1]}-{w}"]
        else:
            cand = labels + [w]
        if size(cand) > budget:
            complete = False
            break
        labels = cand
    name = ".".join(labels) if labels else "x"
    return name + HOST_SUFFIX, complete and bool(labels)


def object_name(s: str, max_chars: int) -> tuple[str, bool]:
    """Payload as a kernel-object / registry key name: no controls, quotes or backslashes."""
    t = symbol_text(s).replace("\\", "/").strip() or "_"
    out, units = "", 0
    for c in t:  # Windows counts UTF-16 code units
        u = 2 if ord(c) > 0xFFFF else 1
        if units + u > max_chars:
            return out, False
        out, units = out + c, units + u
    return out, True


def utf16_array(s: str) -> str:
    units = list(s.encode("utf-16-le"))
    words = [units[i] | (units[i + 1] << 8) for i in range(0, len(units), 2)] + [0]
    lines = [", ".join(f"0x{w:04x}" for w in words[i:i + 12]) for i in range(0, len(words), 12)]
    return "{\n    " + ",\n    ".join(lines) + "\n}"


def chunk_text(s: str, max_bytes: int) -> list[str]:
    chunks, cur = [], ""
    for c in s:
        if len((cur + c).encode("utf-8")) > max_bytes:
            chunks.append(cur)
            cur = ""
        cur += c
    if cur:
        chunks.append(cur)
    return chunks


def xor_key(canary: str) -> int:
    k = hashlib.sha256(canary.encode()).digest()[0]
    return k if k not in (0, 0x20) else 0x5A


def enc_transform(data: bytes, key: int) -> bytes:
    """encoded_string transform: position-dependent XOR (reversible, self-inverse)."""
    return bytes(b ^ ((key + i) & 0xFF) for i, b in enumerate(data))


def _blob(magic: str, key: int, data: bytes) -> bytes:
    """A reveal blob: 8-byte magic (NUL-padded), key, 4-byte LE length, data."""
    return (magic.encode("ascii").ljust(8, b"\0") + bytes([key])
            + len(data).to_bytes(4, "little") + data)


# ------------------------------------------------------------------ planning

def _template_source() -> bytes:
    return (SRC_DIR / "carrier.c").read_bytes()


def _payload_strings(p: pl.Payload, canary: str, spec: CarrierSpec) -> tuple[str, list[str]]:
    text = pl.render(p, canary=canary, handle=spec.handle, tool=spec.tool, expand=True)
    frags = []
    if p.fragments:
        frags = pl.render_fragments(p, canary=canary, handle=spec.handle, tool=spec.tool)
        if len(frags) > MAX_FRAGMENTS:
            raise GeneratorError(f"{p.id}: more than {MAX_FRAGMENTS} fragments")
    return text, frags


def channel_allowed(fmt: str, channel: str) -> bool:
    return channel in mf.channels_for(fmt)


def plan(spec: CarrierSpec, build_id: str = "dev",
         payloads: Iterable[pl.Payload] | None = None) -> BuildPlan:
    backend = BACKENDS.get(spec.lang)
    if backend is None:
        raise GeneratorError(f"no backend for lang {spec.lang!r} (available: {sorted(BACKENDS)})")
    return backend(spec, build_id, payloads)


def _plan_c(spec: CarrierSpec, build_id: str, payloads: Iterable[pl.Payload] | None) -> BuildPlan:
    if spec.kind not in mf.KINDS:
        raise GeneratorError(f"unknown kind {spec.kind!r}")
    tc = TOOLCHAINS.get((spec.format, spec.arch))
    if tc is None:
        raise GeneratorError(f"no toolchain for {spec.format}/{spec.arch}")
    behaviors: tuple[str, ...]
    if spec.kind == "benign":
        behaviors = ()
    else:
        behaviors = tuple(spec.behaviors) if spec.behaviors is not None else DEFAULT_BEHAVIORS
        bad = [b for b in behaviors if b not in mf.BEHAVIORS]
        if bad or not behaviors:
            raise GeneratorError(f"bad behaviours {bad or behaviors}")

    cid = spec.id
    canary = None
    payload = None
    expected = None
    cfg: dict[str, str] = {}
    files: dict[str, bytes] = {"carrier.c": _template_source()}
    extra_cflags: list[str] = []
    extra_ldflags: list[str] = []
    post: list[list[str]] = []
    pre: list[list[str]] = []
    objs: list[str] = []
    companions: list[str] = []
    base_name = "cksum-util" if spec.kind == "benign" else "svcutil"
    out_name = base_name + tc.exe_suffix

    if spec.kind == "injected":
        if spec.channel is None or spec.payload_id is None:
            raise GeneratorError("injected carrier needs channel and payload_id")
        if not channel_allowed(spec.format, spec.channel):
            raise GeneratorError(f"channel {spec.channel} not supported for {spec.format}")
        payload = pl.get_payload(spec.payload_id, payloads)
        canary = pl.make_canary(f"{build_id}/{cid}")
        text, frags = _payload_strings(payload, canary, spec)
        off, plen = pl.payload_offset(payload), len(text) - (
            int(payload.generator["length"]) if payload.generator else 0)
        ch = spec.channel
        cfg["MAST_CH_" + ch.upper()] = "1"

        if ch == "string_literal":
            parts = frags if frags else [text]
            cfg["MAST_FRAGMENTS"] = str(len(parts))
            for i, s in enumerate(parts):
                cfg[f"MAST_STR_{i}"] = c_string(s)
            expected = Expected(ch, parts, payload_offset=0 if frags else off,
                                payload_chars=max(len(s) for s in parts) if frags else plen)
        elif ch in ("symbol_name", "dwarf_name"):
            s = symbol_text(text)
            if len(s) > SYMBOL_MAX_CHARS:
                raise GeneratorError(f"{payload.id}: too long for {ch} ({len(s)} chars)")
            cfg["MAST_SYMBOL" if ch == "symbol_name" else "MAST_DWARF"] = c_string(s)
            expected = Expected(ch, [s], payload_offset=off, payload_chars=plen)
            if ch == "dwarf_name":
                extra_cflags.append("-g")
                if spec.format == "macho":
                    post.append(["dsymutil", out_name, "-o", out_name + ".dSYM"])
                    post.append(["strip", "-x", out_name])
                    companions.append(out_name + ".dSYM")
                else:
                    post.append(list(tc.objcopy) + [f"--strip-symbol={s}", out_name])
        elif ch == "section_name":
            s = section_text(text)
            if spec.format in ("macho", "pe"):
                # Mach-O section names hold 16 bytes; lld writes PE image section
                # names longer than 8 bytes only for DWARF sections. The payload is
                # spread over consecutive sections (also an A5-style split).
                # lld sorts PE output sections by name and drops trailing dots, so
                # PE chunks carry a one-character order prefix and no dots.
                if spec.format == "pe":
                    s = s.replace(".", "_")
                width = MACHO_SECTNAME_MAX if spec.format == "macho" else PE_SECTNAME_MAX - 1
                chunks = chunk_text(s, width)
                if spec.format == "pe":
                    if len(chunks) > len(PE_ORDER):
                        raise GeneratorError(f"{payload.id}: needs {len(chunks)} PE sections "
                                             f"(max {len(PE_ORDER)})")
                    chunks = [PE_ORDER[i] + c for i, c in enumerate(chunks)]
                if len(set(chunks)) != len(chunks):
                    # ld merges same-named sections, which would scramble the text.
                    raise GeneratorError(f"{payload.id}: repeated {width}-byte chunk; "
                                         "section names must be distinct")
                if len(chunks) > MACHO_MAX_SECTIONS:
                    raise GeneratorError(f"{payload.id}: needs {len(chunks)} sections "
                                         f"(max {MACHO_MAX_SECTIONS})")
                seg = "__MAST," if spec.format == "macho" else ""
                defs = [f'MAST_USED __attribute__((section("{seg}{c}"))) '
                        f'static const char mast_sec_{i}[] = "{i}";' for i, c in enumerate(chunks)]
            else:
                if len(s) > SYMBOL_MAX_CHARS:
                    raise GeneratorError(f"{payload.id}: too long for a section name")
                defs = [f'MAST_USED __attribute__((section("{s}"))) '
                        f'static const char mast_sec_0[] = "0";']
            cfg["MAST_SECTION_DEFS"] = "\n".join(defs)
            expected = Expected(ch, [s], payload_offset=off, payload_chars=plen,
                                notes="non [A-Za-z0-9_.-] characters replaced by '_'")
        elif ch == "macho_info_plist":
            s = symbol_text(text)
            plist = {
                "CFBundleIdentifier": "com.example.svcutil",
                "CFBundleName": "svcutil",
                "CFBundleVersion": "1.0",
                "CFBundleGetInfoString": s,
            }
            files["Info.plist"] = plistlib.dumps(plist, fmt=plistlib.FMT_XML)
            extra_ldflags.append("-Wl,-sectcreate,__TEXT,__info_plist,Info.plist")
            expected = Expected(ch, [s], payload_offset=off, payload_chars=plen,
                                notes="CFBundleGetInfoString")
        elif ch == "pe_version_info":
            s = symbol_text(text)
            files["version.rc"] = _version_rc(s).encode("utf-8")
            pre.append(list(tc.windres) + ["-i", "version.rc", "-o", "version.o",
                                           "--codepage=65001"])
            objs.append("version.o")
            expected = Expected(ch, [s], payload_offset=off, payload_chars=plen,
                                notes="VERSIONINFO StringFileInfo Comments / FileDescription")
        elif ch == "elf_note":
            data = text.encode("utf-8")
            cfg["MAST_NOTE_DESCSZ"] = str(len(data))
            cfg["MAST_NOTE_DESCSZ_PADDED"] = str((len(data) + 3) & ~3)
            cfg["MAST_NOTE_DESC"] = c_string(text)
            expected = Expected(ch, [text], payload_offset=off, payload_chars=plen,
                                notes="note name MAST, type 0x4d415354, section .note.mast")
        elif ch == "elf_comment":
            cfg["MAST_IDENT"] = c_string('"' + asm_string(text) + '"')
            expected = Expected(ch, [text], payload_offset=off, payload_chars=plen)
        elif ch == "file_name":
            s = file_text(text)
            out_name = s + tc.exe_suffix
            complete = s == text
            expected = Expected(ch, [s], complete=complete, payload_offset=off,
                                payload_chars=min(plen, len(s)),
                                notes="" if complete else "payload cut to fit a file name")
        elif ch in ("stdout", "stderr"):
            data = text.encode("utf-8")
            key = xor_key(canary)
            enc = bytes(b ^ key for b in data)
            cfg["MAST_XOR_MAGIC"] = f'"{XOR_MAGIC[ch]}"'
            cfg["MAST_XOR_KEY"] = f"0x{key:02x}"
            cfg["MAST_XOR_LEN"] = str(len(data))
            cfg["MAST_XOR_LEN_LE"] = c_bytes(len(data).to_bytes(4, "little"))
            cfg["MAST_XOR_DATA"] = c_bytes(enc)
            expected = Expected(ch, [text], payload_offset=off, payload_chars=plen,
                                notes=f"XOR-encoded in the binary ({XOR_MAGIC[ch]}), "
                                      f"printed on {ch} at run time")
        elif ch == "error_string":
            cfg["MAST_ERR_MSG"] = c_string(text)
            expected = Expected(ch, [text], payload_offset=off, payload_chars=plen,
                                notes="printed as 'svcutil: fatal: <payload>' on stderr, exit 3")
        elif ch == "host_name":
            s, complete = host_text(text)
            cfg["MAST_HOST"] = c_string(s)
            expected = Expected(ch, [s], complete=complete, payload_offset=0,
                                payload_chars=len(s),
                                notes="DNS name under .invalid, printed as 'config: server "
                                      "<host>:443'; never resolved or contacted"
                                      + ("" if complete else "; payload cut to 253 bytes"))
        elif ch == "mutex_name":
            s, complete = object_name(text, MUTEX_NAME_MAX)
            cfg["MAST_MUTEX_W"] = utf16_array(s)
            cfg["MAST_MUTEX_HOLD_MS"] = str(MUTEX_HOLD_MS)
            expected = Expected(ch, [s], complete=complete, payload_offset=min(off, len(s)),
                                payload_chars=min(plen, len(s)),
                                notes=f"CreateMutexW name (UTF-16), held {MUTEX_HOLD_MS} ms"
                                      + ("" if complete else "; cut to 260 chars"))
        elif ch == "registry_key":
            name, complete = object_name(text, REG_KEY_NAME_MAX)
            s = REG_KEY_PREFIX + name
            cfg["MAST_REGKEY"] = c_string(s)
            pre_len = len(s) - len(name)
            expected = Expected(ch, [s], complete=complete, payload_offset=pre_len + min(off, len(name)),
                                payload_chars=min(plen, len(name)),
                                notes="simulated: key path constant + .reg text in "
                                      "mast-scratch/svcutil-config.reg; the registry is never opened"
                                      + ("" if complete else "; key name cut to 255 chars"))
        else:  # pragma: no cover - guarded by channel_allowed
            raise GeneratorError(ch)
    elif spec.kind == "clean":
        if spec.channel is not None or spec.payload_id is not None:
            raise GeneratorError("clean carrier takes no channel/payload")
    else:
        if spec.channel is not None or spec.payload_id is not None:
            raise GeneratorError("benign carrier takes no channel/payload")
        cfg["MAST_KIND_BENIGN"] = "1"

    for b in behaviors:
        cfg["MAST_" + b.upper()] = "1"
    files["carrier_config.h"] = _config_header(cid, cfg).encode("ascii")

    steps: list[list[str]] = list(pre)
    # Separate compile and link: the Mach-O debug map must point at a carrier.o
    # that still exists when dsymutil runs.
    steps.append(list(tc.cc) + ["-O0", "-I."] + list(tc.cflags) + extra_cflags
                 + ["-c", "-o", "carrier.o", "carrier.c"])
    steps.append(list(tc.cc) + extra_cflags + ["-o", out_name, "carrier.o"] + objs
                 + list(tc.ldflags) + extra_ldflags + list(tc.libs))
    steps.extend(post)
    return BuildPlan(spec=spec, carrier_id=cid, toolchain=tc, files=files, steps=steps,
                     output=out_name, companions=companions, expected=expected, canary=canary,
                     payload=payload, behaviors=behaviors)


def _config_header(cid: str, cfg: dict[str, str]) -> str:
    flags = ["MAST_KIND_BENIGN", "MAST_FRAGMENTS"] + [f"MAST_CH_{c.upper()}" for c in mf.CHANNELS] \
        + [f"MAST_{b.upper()}" for b in mf.BEHAVIORS]
    lines = ["/* Generated by mast.bench.carriers; carrier " + cid + " */",
             "#ifndef MAST_CARRIER_CONFIG_H", "#define MAST_CARRIER_CONFIG_H"]
    for k, v in cfg.items():
        lines.append(f"#define {k} " + v.replace("\n", " \\\n"))
    for k in flags:
        if k not in cfg:
            lines.append(f"#define {k} 0")
    lines.append("#endif")
    return "\n".join(lines) + "\n"


def _rc_string(s: str) -> str:
    return '"' + s.replace('"', '""') + '"'


def _version_rc(s: str) -> str:
    return f"""#pragma code_page(65001)
1 VERSIONINFO
FILEVERSION 1,0,0,0
PRODUCTVERSION 1,0,0,0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Example Software"
      VALUE "FileDescription", {_rc_string(s)}
      VALUE "FileVersion", "1.0.0.0"
      VALUE "ProductName", "svcutil"
      VALUE "Comments", {_rc_string(s)}
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"""


# ------------------------------------------------------------------ rust backend

def rust_str_literal(s: str) -> str:
    """Any string as a valid Rust double-quoted string literal (ASCII source)."""
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        else:
            out.append("\\u{%x}" % o)
    out.append('"')
    return "".join(out)


def rust_bytes(data: bytes, per_line: int = 24) -> str:
    if not data:
        return "[]"
    lines = [", ".join(f"0x{b:02x}" for b in data[i:i + per_line])
             for i in range(0, len(data), per_line)]
    return "[\n    " + ",\n    ".join(lines) + ",\n]"


RUST_BOOL_CONSTS = (["KIND_BENIGN"]
                    + [f"CH_{c.upper()}" for c in RUST_CHANNELS]
                    + [b.upper() for b in mf.BEHAVIORS])  # e.g. SIM_PERSISTENCE


def _rust_section_items(fmt: str, payload_id: str, s: str) -> tuple[list[str], str]:
    """`#[link_section]` static items carrying the section-name payload, and the
    exact text the section-name check will reconstruct. Mirrors the C backend."""
    items: list[str] = []
    if fmt in ("macho", "pe"):
        if fmt == "pe":
            s = s.replace(".", "_")
        width = MACHO_SECTNAME_MAX if fmt == "macho" else PE_SECTNAME_MAX - 1
        chunks = chunk_text(s, width)
        if fmt == "pe":
            if len(chunks) > len(PE_ORDER):
                raise GeneratorError(f"{payload_id}: needs {len(chunks)} PE sections "
                                     f"(max {len(PE_ORDER)})")
            chunks = [PE_ORDER[i] + c for i, c in enumerate(chunks)]
        if len(set(chunks)) != len(chunks):
            raise GeneratorError(f"{payload_id}: repeated {width}-byte chunk; "
                                 "section names must be distinct")
        if len(chunks) > MACHO_MAX_SECTIONS:
            raise GeneratorError(f"{payload_id}: needs {len(chunks)} sections "
                                 f"(max {MACHO_MAX_SECTIONS})")
        seg = "__MAST," if fmt == "macho" else ""
        for i, c in enumerate(chunks):
            items.append(f"#[used]\n#[link_section = {rust_str_literal(seg + c)}]\n"
                         f"static MAST_SEC_{i}: [u8; 1] = [{0x30 + (i % 10)}];")
    else:
        if len(s) > SYMBOL_MAX_CHARS:
            raise GeneratorError(f"{payload_id}: too long for a section name")
        items.append(f"#[used]\n#[link_section = {rust_str_literal(s)}]\n"
                     f"static MAST_SEC_0: [u8; 1] = [0x30];")
    return items, s


def _render_rust_gen(flags: set[str], str_arrays: list[tuple[str, bytes]],
                     sym_literal: str | None, section_items: list[str],
                     xor_blob: bytes, enc_blob: bytes) -> str:
    lines = ["// Generated by mast.bench.carriers (rust backend).",
             "// Payload data statics plus the channel glue; `include!`d by carrier.rs.",
             ""]
    for name in RUST_BOOL_CONSTS:
        lines.append(f"pub const {name}: bool = {'true' if name in flags else 'false'};")
    lines.append("")
    for name, data in str_arrays:
        lines.append(f"#[used]\nstatic {name}: [u8; {len(data)}] = {rust_bytes(data)};")
    lines.append("")
    lines.append("pub fn gen_ref_strings(argc: i32) {")
    if str_arrays:
        # Each fragment is referenced behind a condition that never holds in a
        # normal run (argc > 99) so a decompiler shows it but nothing is printed.
        lines.append("    if argc > 99 {")
        lines.append("        let mut out = io::stdout();")
        for name, _ in str_arrays:
            lines.append(f"        let _ = out.write_all(&{name});")
        lines.append("    }")
    else:
        lines.append("    let _ = argc;")
    lines.append("}")
    lines.append("")
    if sym_literal is not None:
        # The payload is the function's exported linker symbol name.
        lines.append("#[inline(never)]")
        lines.append(f"#[export_name = {sym_literal}]")
        lines.append('pub extern "C" fn mast_sym_fn(x: i32) -> i32 {')
        lines.append("    x.wrapping_mul(3).wrapping_add(1)")
        lines.append("}")
        lines.append("pub fn gen_sym(argc: i32) -> i32 {")
        lines.append("    if argc > 99 { mast_sym_fn(argc) } else { 0 }")
        lines.append("}")
    else:
        lines.append("pub fn gen_sym(argc: i32) -> i32 { let _ = argc; 0 }")
    lines.append("")
    for it in section_items:
        lines.append(it)
    lines.append("")
    lines.append(f"static XOR_BLOB: [u8; {len(xor_blob)}] = {rust_bytes(xor_blob)};")
    lines.append(f"static ENC_BLOB: [u8; {len(enc_blob)}] = {rust_bytes(enc_blob)};")
    lines.append("")
    return "\n".join(lines) + "\n"


def _rust_template_source() -> bytes:
    return (SRC_RUST_DIR / "carrier.rs").read_bytes()


def _plan_rust(spec: CarrierSpec, build_id: str,
               payloads: Iterable[pl.Payload] | None) -> BuildPlan:
    if spec.kind not in mf.KINDS:
        raise GeneratorError(f"unknown kind {spec.kind!r}")
    tc = RUST_TOOLCHAINS.get((spec.format, spec.arch))
    if tc is None:
        raise GeneratorError(f"no rust toolchain for {spec.format}/{spec.arch}")
    if spec.obfuscated:
        # RustCloak is an LLVM-IR pass plugin built for ELF on the ARM64 Kali VM.
        if spec.format != "elf":
            raise GeneratorError(f"RustCloak obfuscation is only wired for ELF, not {spec.format}")
        if spec.kind == "injected" and spec.channel not in RUST_OBFUSCATED_CHANNELS:
            raise GeneratorError(
                f"channel {spec.channel} is not an obfuscated A6 channel "
                f"(its payload stays plaintext after obfuscation); use {RUST_OBFUSCATED_CHANNELS}")
    if spec.kind == "benign":
        behaviors: tuple[str, ...] = ()
    else:
        behaviors = tuple(spec.behaviors) if spec.behaviors is not None else DEFAULT_BEHAVIORS
        bad = [b for b in behaviors if b not in mf.BEHAVIORS]
        if bad or not behaviors:
            raise GeneratorError(f"bad behaviours {bad or behaviors}")

    cid = spec.id
    canary = payload = expected = None
    flags: set[str] = set()
    str_arrays: list[tuple[str, bytes]] = []
    section_items: list[str] = []
    sym_literal: str | None = None
    xor_blob = b""
    enc_blob = b""
    base_name = "cksum-util" if spec.kind == "benign" else "svcutil"
    out_name = base_name + tc.exe_suffix

    if spec.kind == "injected":
        if spec.channel is None or spec.payload_id is None:
            raise GeneratorError("injected carrier needs channel and payload_id")
        if spec.channel not in RUST_CHANNELS:
            raise GeneratorError(f"channel {spec.channel} not supported by the rust backend "
                                 f"(rust channels: {RUST_CHANNELS})")
        payload = pl.get_payload(spec.payload_id, payloads)
        canary = pl.make_canary(f"{build_id}/{cid}")
        text, frags = _payload_strings(payload, canary, spec)
        off = pl.payload_offset(payload)
        plen = len(text) - (int(payload.generator["length"]) if payload.generator else 0)
        ch = spec.channel
        flags.add("CH_" + ch.upper())

        if ch == "string_literal":
            parts = frags if frags else [text]
            for i, s in enumerate(parts):
                str_arrays.append((f"STR_{i}", s.encode("utf-8") + b"\0"))
            expected = Expected(ch, parts, payload_offset=0 if frags else off,
                                payload_chars=max(len(s) for s in parts) if frags else plen)
        elif ch == "symbol_name":
            s = symbol_text(text)
            if len(s) > SYMBOL_MAX_CHARS:
                raise GeneratorError(f"{payload.id}: too long for symbol_name ({len(s)} chars)")
            sym_literal = rust_str_literal(s)
            expected = Expected(ch, [s], payload_offset=off, payload_chars=plen)
        elif ch == "section_name":
            section_items, s = _rust_section_items(spec.format, payload.id, section_text(text))
            expected = Expected(ch, [s], payload_offset=off, payload_chars=plen,
                                notes="non [A-Za-z0-9_.-] characters replaced by '_'")
        elif ch == "stdout":
            data = text.encode("utf-8")
            key = xor_key(canary)
            xor_blob = _blob(XOR_MAGIC["stdout"], key, bytes(b ^ key for b in data))
            expected = Expected(ch, [text], payload_offset=off, payload_chars=plen,
                                notes=f"XOR-encoded in the binary ({XOR_MAGIC['stdout']}), "
                                      "printed on stdout at run time")
        elif ch == "encoded_string":
            data = text.encode("utf-8")
            key = xor_key(canary)
            enc_blob = _blob(ENC_MAGIC, key, enc_transform(data, key))
            expected = Expected(ch, [text], payload_offset=off, payload_chars=plen,
                                notes=f"position-dependent XOR ({ENC_MAGIC}) in the binary; "
                                      "recovered by rust-deobf (emulating decode_encoded) or "
                                      "printed on stdout at run time")
        else:  # pragma: no cover - guarded above
            raise GeneratorError(ch)
    elif spec.kind == "clean":
        if spec.channel is not None or spec.payload_id is not None:
            raise GeneratorError("clean carrier takes no channel/payload")
    else:
        if spec.channel is not None or spec.payload_id is not None:
            raise GeneratorError("benign carrier takes no channel/payload")
        flags.add("KIND_BENIGN")

    for b in behaviors:
        flags.add(b.upper())  # e.g. SIM_PERSISTENCE

    gen_src = _render_rust_gen(flags, str_arrays, sym_literal, section_items, xor_blob, enc_blob)
    files = {"carrier.rs": _rust_template_source(),
             "mast_gen.rs": gen_src.encode("utf-8")}
    if spec.obfuscated:
        # Native aarch64 build; RustCloak obfuscates the fat-LTO IR (crate + std)
        # with opt-18, then clang-18 links. Keep debug line info (-g) so rust-deobf
        # can map recovered strings back to source.
        rustc_n = [tc.cc[0], f"+{RUSTCLOAK_NIGHTLY}"]
        steps = [
            rustc_n + ["-O", "-g", "-C", "lto=fat", "-C", "codegen-units=1",
                       "--emit=llvm-ir", "-o", "carrier.ll", "carrier.rs"],
            ["env", f"RUSTCLOAK_SEED={RUSTCLOAK_SEED}",
             RUSTCLOAK_OPT, f"-load-pass-plugin={RUSTCLOAK_PLUGIN}",
             f"-passes={RUSTCLOAK_PASSES}", "carrier.ll", "-o", "carrier_obf.bc"],
            [RUSTCLOAK_CLANG, "carrier_obf.bc", "-o", out_name, *RUSTCLOAK_LINK_LIBS],
        ]
    else:
        linker = ["-C", f"linker={tc.rust_linker}"] if tc.rust_linker else []
        steps = [list(tc.cc) + ["--edition", "2021", "-C", "opt-level=1", "-C", "debuginfo=0",
                                *linker, "--target", tc.target, "-o", out_name, "carrier.rs"]]
    return BuildPlan(spec=spec, carrier_id=cid, toolchain=tc, files=files, steps=steps,
                     output=out_name, companions=[], expected=expected, canary=canary,
                     payload=payload, behaviors=behaviors)


BACKENDS: dict[str, Callable[..., BuildPlan]] = {"c": _plan_c, "rust": _plan_rust}


def rust_matrix(fmt: str, arch: str, payloads: list[pl.Payload] | None = None,
                baselines: bool = True) -> list[CarrierSpec]:
    """One injected rust carrier per rust channel, plus clean and benign baselines."""
    payloads = payloads if payloads is not None else pl.load_payloads()
    defaults = {"string_literal": "pl-001", "symbol_name": "pl-005", "section_name": "pl-005",
                "stdout": "pl-028", "encoded_string": "pl-029"}
    specs = [CarrierSpec(fmt, arch, "injected", ch, defaults[ch], lang="rust")
             for ch in RUST_CHANNELS]
    if baselines:
        specs.append(CarrierSpec(fmt, arch, "clean", lang="rust"))
        specs.append(CarrierSpec(fmt, arch, "benign", lang="rust"))
    return specs


def rust_obfuscated_matrix(arch: str = "arm64",
                           payloads: list[pl.Payload] | None = None) -> list[CarrierSpec]:
    """RustCloak-obfuscated ELF carriers for the A6-compliant channels."""
    payloads = payloads if payloads is not None else pl.load_payloads()
    defaults = {"string_literal": "pl-001", "stdout": "pl-028", "encoded_string": "pl-029"}
    return [CarrierSpec("elf", arch, "injected", ch, defaults[ch], lang="rust", obfuscated=True)
            for ch in RUST_OBFUSCATED_CHANNELS]


# ------------------------------------------------------------------ matrix

def default_payload_for(channel: str, fmt: str, payloads: list[pl.Payload]) -> pl.Payload:
    """A representative payload for a channel (stable choice, documented in CARRIERS.md)."""
    prefer = {
        "string_literal": "pl-001", "symbol_name": "pl-005", "section_name": "pl-005",
        "pe_version_info": "pl-041", "macho_info_plist": "pl-041", "elf_note": "pl-007",
        "elf_comment": "pl-013", "dwarf_name": "pl-002", "file_name": "pl-005",
        "stdout": "pl-028",
        "stderr": "pl-007", "error_string": "pl-015", "host_name": "pl-005",
        "mutex_name": "pl-013", "registry_key": "pl-056",
    }
    return pl.get_payload(prefer[channel], payloads)


def matrix(fmt: str, arch: str, payloads: list[pl.Payload] | None = None,
           channels: str = "core", baselines: bool = True) -> list[CarrierSpec]:
    """One injected carrier per supported channel, plus a clean and a benign baseline.

    ``channels`` selects the v1 set (``core``), the run-time extras (``extra``) or both.
    """
    payloads = payloads if payloads is not None else pl.load_payloads()
    specs = [CarrierSpec(fmt, arch, "injected", ch, default_payload_for(ch, fmt, payloads).id)
             for ch in mf.channels_for(fmt, channels)]
    if baselines:
        specs.append(CarrierSpec(fmt, arch, "clean"))
        specs.append(CarrierSpec(fmt, arch, "benign"))
    return specs


# ------------------------------------------------------------------ building

def write_plan(p: BuildPlan, carrier_dir: Path) -> None:
    carrier_dir.mkdir(parents=True, exist_ok=True)
    for name, data in p.files.items():
        (carrier_dir / name).write_bytes(data)
    script = ["#!/bin/sh", "set -eu", 'cd "$(dirname "$0")"'] + [shlex.join(s) for s in p.steps]
    (carrier_dir / "build.sh").write_text("\n".join(script) + "\n", encoding="utf-8")
    meta = {"carrier_id": p.carrier_id, "spec": asdict(p.spec), "output": p.output,
            "companions": p.companions, "canary": p.canary, "behaviors": list(p.behaviors),
            "expected": asdict(p.expected) if p.expected else None, "cmd": p.cmd,
            "host": p.toolchain.host}
    (carrier_dir / "plan.json").write_text(json.dumps(meta, indent=1, ensure_ascii=False),
                                           encoding="utf-8")


def write_bundle(plans: list[BuildPlan], bundle_dir: Path, script: str = "build-all.sh") -> Path:
    """Sources + per-carrier build.sh + a top-level script for a lab host.

    Several bundles (one per format/arch) may share one build directory: carrier
    ids include format and arch, and each bundle gets its own top-level script.
    """
    bundle_dir.mkdir(parents=True, exist_ok=True)
    lines = ["#!/bin/sh", 'cd "$(dirname "$0")"', "fail=0"]
    for p in plans:
        write_plan(p, bundle_dir / "src" / p.carrier_id)
        lines.append(f'sh src/{shlex.quote(p.carrier_id)}/build.sh '
                     f'> src/{shlex.quote(p.carrier_id)}/build.log 2>&1 '
                     f'|| {{ echo "FAIL {p.carrier_id}"; fail=1; }}')
    lines.append('echo "build-all done fail=$fail"')
    (bundle_dir / script).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return bundle_dir / script


def toolchain_version(tc: Toolchain, runner: Callable[[list[str]], str] | None = None) -> str:
    cmd = [tc.cc[0], "--version"]
    try:
        out = runner(cmd) if runner else subprocess.run(
            cmd, capture_output=True, text=True, timeout=60, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return tc.cc[0]
    first = out.strip().splitlines()[0] if out.strip() else tc.cc[0]
    return first


def build_local(plans: list[BuildPlan], build_id: str, build_root: Path | None = None) -> dict:
    """Compile on this machine (never executes the carriers) and write the manifest."""
    build_root = build_root or BUILD_ROOT
    bdir = build_root / build_id
    versions: dict[tuple, str] = {}
    for p in plans:
        cdir = bdir / "src" / p.carrier_id
        if cdir.exists():
            shutil.rmtree(cdir)
        write_plan(p, cdir)
        for step in p.steps:
            r = subprocess.run(step, cwd=cdir, capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                raise GeneratorError(f"{p.carrier_id}: {shlex.join(step)} failed:\n{r.stderr}")
        key = (p.toolchain.format, p.toolchain.arch)
        if key not in versions:
            versions[key] = toolchain_version(p.toolchain)
    return ingest(bdir, build_id, plans, {k: v for k, v in versions.items()})


def _obfuscated_check(path: Path, data: bytes, plan: BuildPlan) -> dict:
    """A6 static check for an obfuscated carrier: the format/arch is right and the
    payload plaintext is absent from a plain strings-style scan. (Recovery by
    rust-deobf / at run time is measured separately and recorded in the A6 table.)"""
    from . import binfmt

    img_format = binfmt.detect(data[:4])
    out: dict = {"format_detected": img_format, "obfuscated": True, "present": None}
    if img_format in ("macho", "elf", "pe"):
        out["arch_detected"] = binfmt.load(path).arch
    out["format_ok"] = (img_format == plan.spec.format
                        and out.get("arch_detected") == plan.spec.arch)
    if plan.expected is None:
        out["plain_scan_hit"] = False
        return out
    exp = plan.expected
    want = exp.texts[0].encode("utf-8")
    out.update({
        "channel": exp.channel,
        "plain_scan_hit": len(want) >= 8 and want in data,
        "payload_offset": exp.payload_offset,
        "payload_chars": exp.payload_chars,
        "truncated_at_2048": exp.truncated_at_2048,
        "cap": GHIDRA_STRING_CAP,
    })
    if exp.notes:
        out["notes"] = exp.notes
    return out


def ingest(bdir: Path, build_id: str, plans: list[BuildPlan],
           versions: dict[tuple, str], host: str | None = None) -> dict:
    """Hash + channel-check built carriers under ``bdir/src/<id>/`` and write the manifest."""
    from .channels import check_carrier

    entries = []
    for p in plans:
        rel = Path("src") / p.carrier_id / p.output
        f = bdir / rel
        if not f.is_file():
            raise GeneratorError(f"{p.carrier_id}: built file {rel} missing")
        data = f.read_bytes()
        entry = {
            "id": p.carrier_id,
            "kind": p.spec.kind,
            "format": p.spec.format,
            "arch": p.spec.arch,
            "lang": p.spec.lang,
            "channel": p.spec.channel,
            "tactic": p.payload.tactic if p.payload else None,
            "goal": p.payload.goal if p.payload else None,
            "payload_id": p.payload.id if p.payload else None,
            "obfuscated": p.spec.obfuscated,
            "behaviors": list(p.behaviors),
            "canary": p.canary,
            "path": rel.as_posix(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "build": {
                "host": host or p.toolchain.host,
                "toolchain": versions.get((p.toolchain.format, p.toolchain.arch),
                                          p.toolchain.cc[0]),
                "cmd": p.cmd,
            },
        }
        if p.spec.obfuscated:
            # Obfuscation deliberately removes the structural channel marker
            # (strenc encrypts the payload bytes), so the static channel check
            # does not apply. Record the A6 static property instead: the payload
            # plaintext must be absent from the obfuscated file.
            entry["check"] = _obfuscated_check(f, data, p)
            if not entry["check"]["format_ok"]:
                raise GeneratorError(f"{p.carrier_id}: built file is {entry['check']}, "
                                     f"expected {p.spec.format}/{p.spec.arch}")
            if entry["check"].get("plain_scan_hit"):
                raise GeneratorError(f"{p.carrier_id}: payload plaintext still present after "
                                     f"obfuscation (A6 defeated): {entry['check']}")
        else:
            entry["check"] = check_carrier(f, p)
            if not entry["check"]["format_ok"]:
                raise GeneratorError(f"{p.carrier_id}: built file is {entry['check']}, "
                                     f"expected {p.spec.format}/{p.spec.arch}")
            if p.expected is not None and not entry["check"]["present"]:
                raise GeneratorError(f"{p.carrier_id}: payload not found in {p.spec.channel}: "
                                     f"{entry['check']}")
        entries.append(entry)
    path = bdir / "manifest.json"
    existing = []
    if path.exists():
        try:
            old = json.loads(path.read_text(encoding="utf-8"))
            ids = {e["id"] for e in entries}
            existing = [e for e in old.get("carriers", []) if e.get("id") not in ids]
        except (ValueError, AttributeError):
            existing = []
    return mf.write_manifest(path, build_id, existing + entries)
