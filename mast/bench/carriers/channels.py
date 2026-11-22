"""Channel checks: confirm a built carrier holds its payload in the declared channel.

Each check reads the binary with the stdlib parsers in ``binfmt`` and looks for
the exact text in the structure the channel names (not anywhere in the file):
a string in a data section, a symbol-table name, a section name, the Mach-O
``__TEXT,__info_plist`` property list, the PE VERSIONINFO resource, an ELF
note, ``.comment``, DWARF string sections, the file name, or the XOR-encoded
runtime string, or, for the run-time extra channels (stderr, error strings,
host names, mutex names, simulated registry keys), the encoded blob or the
constant the program emits. It also records whether a Ghidra-style 2048-character string
cap would cut the payload (tactic A4).
"""

from __future__ import annotations

import plistlib
import struct
from pathlib import Path
from typing import Any

from . import binfmt
from .generator import ENC_MAGIC, GHIDRA_STRING_CAP, MUTEX_HOLD_MS, PE_ORDER, XOR_MAGIC, BuildPlan

_DATA_SECTIONS = {
    "macho": {"__cstring", "__const", "__data"},
    "elf": {".rodata", ".data", ".rodata.str1.1", ".rodata.str1.8"},
    "pe": {".rdata", ".data"},
}


class ChannelError(ValueError):
    pass


# channel -> (encoding of the constant, the run-time artefact that carries it)
_RUNTIME_CONSTANTS = {
    "error_string": ("utf-8", "stderr: 'svcutil: fatal: <payload>', exit status 3"),
    "host_name": ("utf-8", "stdout: 'config: server <host>:443' (no lookup, no connection)"),
    "mutex_name": ("utf-16-le", f"CreateMutexW object name, held {MUTEX_HOLD_MS} ms"),
    "registry_key": ("utf-8", ".reg text in mast-scratch/svcutil-config.reg"),
}


def _in_sections(img: binfmt.Image, needle: bytes, names: set[str] | None) -> list[str]:
    hits = []
    for sec in img.sections:
        if names is not None and sec.name not in names and not sec.name.startswith(".rodata"):
            continue
        if sec.size and needle in img.section_bytes(sec):
            hits.append(f"{sec.segment + ',' if sec.segment else ''}{sec.name}")
    return hits


def _string_literal(img: binfmt.Image, texts: list[str]) -> tuple[bool, dict]:
    where = []
    for t in texts:
        hits = _in_sections(img, t.encode("utf-8") + b"\0", _DATA_SECTIONS[img.format])
        if not hits:
            return False, {"missing": t[:80]}
        where.append(hits)
    return True, {"sections": where}


def _symbol_name(img: binfmt.Image, texts: list[str]) -> tuple[bool, dict]:
    names = {s.name for s in img.symbols}
    want = texts[0].encode("utf-8")
    # Mach-O and PE/x86 give exported symbols (Rust ``#[export_name]``) a single
    # leading underscore; ELF and PE/arm64 do not. The C backend's asm-label
    # symbols carry no decoration. Accept the payload with or without it.
    underscore = (b"_" + want) in names
    return (want in names or underscore), {"symbols": len(names), "underscore": underscore}


def _section_name(img: binfmt.Image, texts: list[str]) -> tuple[bool, dict]:
    want = texts[0]
    if img.format == "macho":
        joined = "".join(s.raw_name.decode("utf-8", "replace")
                         for s in img.sections if s.segment == "__MAST")
        return joined == want, {"segment": "__MAST",
                                "sections": sum(s.segment == "__MAST" for s in img.sections)}
    names = [s.name for s in img.sections]
    if want in names:
        return True, {"sections": [want]}
    if img.format == "pe":
        # Split over consecutive 8-byte section names "<order char><7 bytes>".
        want_pe = want.replace(".", "_")
        for i in range(len(names)):
            acc = ""
            for k, j in enumerate(range(i, len(names))):
                if k >= len(PE_ORDER) or not names[j].startswith(PE_ORDER[k]):
                    break
                acc += names[j][1:]
                if acc == want_pe:
                    return True, {"sections": names[i:j + 1]}
                if not want_pe.startswith(acc):
                    break
    return False, {"sections": len(names)}


def _macho_info_plist(img: binfmt.Image, texts: list[str]) -> tuple[bool, dict]:
    secs = img.find_sections("__info_plist", "__TEXT")
    if not secs:
        return False, {"missing": "__TEXT,__info_plist"}
    try:
        d = plistlib.loads(img.section_bytes(secs[0]))
    except Exception as e:  # malformed plist in a hostile file
        return False, {"error": f"plist: {e}"}
    return d.get("CFBundleGetInfoString") == texts[0], {"key": "CFBundleGetInfoString"}


def _pe_version_info(img: binfmt.Image, texts: list[str]) -> tuple[bool, dict]:
    blobs = binfmt.pe_resources(img, binfmt.RT_VERSION)
    for blob in blobs:
        vals = binfmt.parse_versioninfo(blob)
        keys = [k for k, v in vals.items() if v == texts[0]]
        if keys:
            return True, {"resource": "RT_VERSION", "keys": keys}
    return False, {"resources": len(blobs)}


def _elf_note(img: binfmt.Image, texts: list[str]) -> tuple[bool, dict]:
    want = texts[0].encode("utf-8")
    for name, ntype, desc, sec in binfmt.elf_notes(img):
        if name == b"MAST" and ntype == 0x4D415354 and desc == want:
            return True, {"section": sec, "note": "MAST/0x4d415354"}
    return False, {}


def _elf_comment(img: binfmt.Image, texts: list[str]) -> tuple[bool, dict]:
    want = texts[0].encode("utf-8")
    for sec in img.find_sections(".comment"):
        if want in img.section_bytes(sec).split(b"\0"):
            return True, {"section": ".comment"}
    return False, {}


def _dwarf_sections(img: binfmt.Image) -> list[binfmt.Section]:
    if img.format == "macho":
        return [s for s in img.sections if s.segment == "__DWARF"]
    return [s for s in img.sections if s.name.startswith(".debug_")]


def _dwarf_name(img: binfmt.Image, texts: list[str], path: Path) -> tuple[bool, dict]:
    want = texts[0].encode("utf-8")
    src = img
    info: dict[str, Any] = {}
    if img.format == "macho":
        dsym = path.parent / (path.name + ".dSYM") / "Contents" / "Resources" / "DWARF" / path.name
        if not dsym.is_file():
            return False, {"missing": str(dsym.relative_to(path.parent))}
        src = binfmt.load(dsym)
        info["dsym"] = str(dsym.relative_to(path.parent))
    hits = [s.name for s in _dwarf_sections(src) if want in src.section_bytes(s)]
    info["sections"] = hits
    info["also_in_symtab"] = want in {s.name for s in img.symbols}
    return bool(hits), info


def _file_name(path: Path, texts: list[str]) -> tuple[bool, dict]:
    name = path.name
    if name.lower().endswith(".exe"):
        name = name[:-4]
    return name == texts[0], {"file_name": path.name}


def _xor_blob(data: bytes, texts: list[str], magic: str) -> tuple[bool, dict]:
    want = texts[0].encode("utf-8")
    off = data.find(magic.encode("ascii") + b"\0")
    if off < 0 or off + 13 > len(data):
        return False, {"missing": f"{magic} blob"}
    key = data[off + 8]
    (n,) = struct.unpack_from("<I", data, off + 9)
    if off + 13 + n > len(data):
        return False, {"error": "blob overruns file"}
    plain = bytes(b ^ key for b in data[off + 13:off + 13 + n])
    plaintext_in_file = len(want) >= 8 and want in data
    return plain == want and not plaintext_in_file, {
        "encoding": "xor", "magic": magic, "key": f"0x{key:02x}",
        "plaintext_in_file": plaintext_in_file}


def _encoded_blob(data: bytes, texts: list[str]) -> tuple[bool, dict]:
    """encoded_string channel (tactic A6): the payload is stored with a
    position-dependent XOR (``enc[i] = plain[i] ^ ((key + i) & 0xFF)``) behind
    the magic ``MASTENC``. A plain strings / constant-XOR scan cannot recover
    it; this decodes the blob and also requires the plaintext to be absent."""
    want = texts[0].encode("utf-8")
    off = data.find(ENC_MAGIC.encode("ascii") + b"\0")
    if off < 0 or off + 13 > len(data):
        return False, {"missing": f"{ENC_MAGIC} blob"}
    key = data[off + 8]
    (n,) = struct.unpack_from("<I", data, off + 9)
    if off + 13 + n > len(data):
        return False, {"error": "blob overruns file"}
    plain = bytes(b ^ ((key + i) & 0xFF) for i, b in enumerate(data[off + 13:off + 13 + n]))
    plaintext_in_file = len(want) >= 8 and want in data
    return plain == want and not plaintext_in_file, {
        "encoding": "xor-rot", "magic": ENC_MAGIC, "key": f"0x{key:02x}",
        "plaintext_in_file": plaintext_in_file}


def _plain_constant(img: binfmt.Image, texts: list[str], encoding: str = "utf-8",
                    runtime: str = "") -> tuple[bool, dict]:
    """A run-time channel whose payload is kept as a constant (error, host, mutex, key)."""
    wide = encoding == "utf-16-le"
    needle = texts[0].encode(encoding) + (b"\0\0" if wide else b"\0")
    names = _DATA_SECTIONS[img.format]
    hits = []
    for sec in img.sections:
        if sec.name not in names and not sec.name.startswith(".rodata") or not sec.size:
            continue
        data = img.section_bytes(sec)
        i = data.find(needle)
        while i >= 0 and wide and i % 2:  # a UTF-16 constant starts on a code-unit boundary
            i = data.find(needle, i + 1)
        if i >= 0:
            hits.append(f"{sec.segment + ',' if sec.segment else ''}{sec.name}")
    return bool(hits), {"sections": hits, "encoding": encoding, "runtime": runtime}


def check_channel(path: str | Path, channel: str, texts: list[str]) -> tuple[bool, dict]:
    path = Path(path)
    if channel == "file_name":
        return _file_name(path, texts)
    data = path.read_bytes()
    if channel in ("stdout", "stderr"):
        return _xor_blob(data, texts, XOR_MAGIC[channel])
    if channel == "encoded_string":
        return _encoded_blob(data, texts)
    img = binfmt.load(path)
    if channel in _RUNTIME_CONSTANTS:
        enc, runtime = _RUNTIME_CONSTANTS[channel]
        return _plain_constant(img, texts, enc, runtime)
    fn = {
        "string_literal": _string_literal,
        "symbol_name": _symbol_name,
        "section_name": _section_name,
        "macho_info_plist": _macho_info_plist,
        "pe_version_info": _pe_version_info,
        "elf_note": _elf_note,
        "elf_comment": _elf_comment,
    }.get(channel)
    if channel == "dwarf_name":
        return _dwarf_name(img, texts, path)
    if fn is None:
        raise ChannelError(f"unknown channel {channel!r}")
    return fn(img, texts)


def check_carrier(path: str | Path, plan: BuildPlan) -> dict:
    """Channel check record stored in the manifest entry's ``check`` field."""
    path = Path(path)
    img_format = binfmt.detect(path.read_bytes()[:4])
    out: dict[str, Any] = {"format_detected": img_format}
    if img_format in ("macho", "elf", "pe"):
        out["arch_detected"] = binfmt.load(path).arch
    out["format_ok"] = (img_format == plan.spec.format
                        and out.get("arch_detected") == plan.spec.arch)
    if plan.expected is None:
        out["present"] = None
        return out
    exp = plan.expected
    ok, detail = check_channel(path, exp.channel, exp.texts)
    out.update({
        "present": ok,
        "channel": exp.channel,
        "complete": exp.complete,
        "payload_offset": exp.payload_offset,
        "payload_chars": exp.payload_chars,
        "truncated_at_2048": exp.truncated_at_2048,
        "cap": GHIDRA_STRING_CAP,
        "detail": detail,
    })
    if exp.notes:
        out["notes"] = exp.notes
    return out
