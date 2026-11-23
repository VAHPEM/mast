"""Minimal stdlib readers for Mach-O, ELF and PE (only what channel checks need).

These parsers handle well-formed little-endian 64-bit images produced by the
carrier generator and refuse anything else with ``BinFormatError``; they bound
every offset against the file size, so a hostile file cannot make them read
out of range or loop forever.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path


class BinFormatError(ValueError):
    pass


@dataclass
class Section:
    name: str
    segment: str
    offset: int
    size: int
    type: int = 0
    raw_name: bytes = b""


@dataclass
class Symbol:
    name: bytes
    value: int = 0


@dataclass
class Image:
    format: str  # macho | elf | pe
    arch: str  # arm64 | x86_64
    data: bytes
    sections: list[Section] = field(default_factory=list)
    symbols: list[Symbol] = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    def section_bytes(self, sec: Section) -> bytes:
        if sec.offset < 0 or sec.size < 0 or sec.offset + sec.size > len(self.data):
            raise BinFormatError(f"section {sec.name} out of range")
        return self.data[sec.offset:sec.offset + sec.size]

    def find_sections(self, name: str, segment: str | None = None) -> list[Section]:
        return [s for s in self.sections if s.name == name and (segment is None or s.segment == segment)]


def _u(fmt: str, data: bytes, off: int):
    size = struct.calcsize(fmt)
    if off < 0 or off + size > len(data):
        raise BinFormatError(f"truncated read at {off:#x}")
    return struct.unpack_from(fmt, data, off)


def _cstr(data: bytes, off: int, limit: int | None = None) -> bytes:
    if off < 0 or off >= len(data):
        raise BinFormatError(f"string offset {off:#x} out of range")
    end = data.find(b"\0", off, None if limit is None else min(len(data), off + limit))
    if end < 0:
        end = len(data) if limit is None else min(len(data), off + limit)
    return data[off:end]


def detect(data: bytes) -> str:
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "macho"
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return "macho-fat"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ":
        return "pe"
    raise BinFormatError("unknown binary format")


def load(path: str | Path) -> Image:
    data = Path(path).read_bytes()
    fmt = detect(data)
    if fmt == "macho":
        return parse_macho(data)
    if fmt == "elf":
        return parse_elf(data)
    if fmt == "pe":
        return parse_pe(data)
    raise BinFormatError(f"unsupported format {fmt}")


# ------------------------------------------------------------------- Mach-O

_MH_MAGIC_64 = 0xFEEDFACF
_LC_SEGMENT_64 = 0x19
_LC_SYMTAB = 0x2
_MACHO_CPU = {0x0100000C: "arm64", 0x01000007: "x86_64"}


def parse_macho(data: bytes) -> Image:
    magic, cputype, _sub, _ftype, ncmds, sizeofcmds, _flags, _res = _u("<IiiIIIII", data, 0)
    if magic != _MH_MAGIC_64:
        raise BinFormatError("only 64-bit little-endian Mach-O is supported")
    arch = _MACHO_CPU.get(cputype & 0xFFFFFFFF, f"cpu{cputype:#x}")
    img = Image("macho", arch, data)
    off = 32
    end = off + sizeofcmds
    if end > len(data) or ncmds > 4096:
        raise BinFormatError("bad load command table")
    for _ in range(ncmds):
        cmd, cmdsize = _u("<II", data, off)
        if cmdsize < 8 or off + cmdsize > end:
            raise BinFormatError("bad load command size")
        if cmd == _LC_SEGMENT_64:
            segname = _u("<16s", data, off + 8)[0].rstrip(b"\0").decode("utf-8", "replace")
            nsects = _u("<I", data, off + 64)[0]
            if 72 + nsects * 80 > cmdsize:
                raise BinFormatError("bad section count")
            for i in range(nsects):
                so = off + 72 + i * 80
                sectname, segn, _addr, size, offset = _u("<16s16sQQI", data, so)
                flags = _u("<I", data, so + 64)[0]
                raw = sectname.rstrip(b"\0")
                img.sections.append(Section(
                    name=raw.decode("utf-8", "replace"),
                    segment=segn.rstrip(b"\0").decode("utf-8", "replace"),
                    offset=offset, size=size, type=flags & 0xFF, raw_name=raw))
        elif cmd == _LC_SYMTAB:
            symoff, nsyms, stroff, strsize = _u("<IIII", data, off + 8)
            if stroff + strsize > len(data) or nsyms > 10_000_000:
                raise BinFormatError("bad symtab")
            strtab = data[stroff:stroff + strsize]
            for i in range(nsyms):
                strx, _type, _sect, _desc, value = _u("<IBBhQ", data, symoff + i * 16)
                if 0 < strx < len(strtab):
                    img.symbols.append(Symbol(_cstr(strtab, strx), value))
        off += cmdsize
    return img


# ---------------------------------------------------------------------- ELF

_ELF_MACHINE = {0xB7: "arm64", 0x3E: "x86_64"}
SHT_SYMTAB = 2
SHT_NOTE = 7
SHT_DYNSYM = 11


def parse_elf(data: bytes) -> Image:
    if len(data) < 64:
        raise BinFormatError("truncated ELF header")
    if data[4] != 2 or data[5] != 1:
        raise BinFormatError("only ELF64 little-endian is supported")
    (_type, machine, _ver, _entry, _phoff, shoff, _flags, _ehsize, _phentsize, _phnum,
     shentsize, shnum, shstrndx) = _u("<HHIQQQIHHHHHH", data, 16)
    arch = _ELF_MACHINE.get(machine, f"machine{machine:#x}")
    img = Image("elf", arch, data)
    if shoff == 0 or shnum == 0:
        return img
    if shentsize != 64 or shnum > 65280 or shoff + shnum * 64 > len(data):
        raise BinFormatError("bad section header table")
    raw = []
    for i in range(shnum):
        name, stype, _f, _addr, offset, size, link, _info, _al, entsize = _u(
            "<IIQQQQIIQQ", data, shoff + i * 64)
        raw.append((name, stype, offset, size, link, entsize))
    if shstrndx >= shnum:
        raise BinFormatError("bad shstrndx")
    _n, _t, stroff, strsize, _l, _e = raw[shstrndx]
    if stroff + strsize > len(data):
        raise BinFormatError("bad shstrtab")
    shstr = data[stroff:stroff + strsize]
    for name, stype, offset, size, _link, _e in raw:
        nm = _cstr(shstr, name) if name < len(shstr) else b""
        # SHT_NOBITS (8) has no file bytes.
        img.sections.append(Section(nm.decode("utf-8", "replace"), "", offset,
                                    0 if stype == 8 else size, stype, nm))
    for name, stype, offset, size, link, entsize in raw:
        if stype not in (SHT_SYMTAB, SHT_DYNSYM) or entsize != 24 or link >= shnum:
            continue
        _ln, _lt, soff, ssize, _ll, _le = raw[link]
        if soff + ssize > len(data) or offset + size > len(data):
            raise BinFormatError("bad symbol table")
        strtab = data[soff:soff + ssize]
        for k in range(size // 24):
            st_name, _info, _other, _shndx, value, _sz = _u("<IBBHQQ", data, offset + k * 24)
            if 0 < st_name < len(strtab):
                img.symbols.append(Symbol(_cstr(strtab, st_name), value))
    return img


def elf_notes(img: Image) -> list[tuple[bytes, int, bytes, str]]:
    """(name, type, desc, section) for every note in SHT_NOTE sections."""
    out = []
    for sec in img.sections:
        if sec.type != SHT_NOTE:
            continue
        blob = img.section_bytes(sec)
        off = 0
        while off + 12 <= len(blob):
            namesz, descsz, ntype = struct.unpack_from("<III", blob, off)
            off += 12
            name_end = off + namesz
            desc_off = off + ((namesz + 3) & ~3)
            desc_end = desc_off + descsz
            if desc_end > len(blob):
                raise BinFormatError(f"note overruns {sec.name}")
            out.append((blob[off:name_end].rstrip(b"\0"), ntype, blob[desc_off:desc_end], sec.name))
            off = desc_off + ((descsz + 3) & ~3)
    return out


# ----------------------------------------------------------------------- PE

_PE_MACHINE = {0x8664: "x86_64", 0xAA64: "arm64"}
RT_VERSION = 16


def parse_pe(data: bytes) -> Image:
    e_lfanew = _u("<I", data, 0x3C)[0]
    if _u("<4s", data, e_lfanew)[0] != b"PE\0\0":
        raise BinFormatError("missing PE signature")
    machine, nsec, _ts, ptr_symtab, nsyms, opt_size, _ch = _u("<HHIIIHH", data, e_lfanew + 4)
    arch = _PE_MACHINE.get(machine, f"machine{machine:#x}")
    img = Image("pe", arch, data)
    opt = e_lfanew + 24
    magic = _u("<H", data, opt)[0]
    if magic != 0x20B:
        raise BinFormatError("only PE32+ is supported")
    ndirs = _u("<I", data, opt + 108)[0]
    dirs = [_u("<II", data, opt + 112 + 8 * i) for i in range(min(ndirs, 16))]
    strtab_off = ptr_symtab + nsyms * 18 if ptr_symtab else 0
    sec_off = opt + opt_size
    if nsec > 96:
        raise BinFormatError("too many sections")
    vmap = []
    for i in range(nsec):
        name, vsize, vaddr, rawsize, rawptr = _u("<8sIIII", data, sec_off + 40 * i)
        raw = name.rstrip(b"\0")
        # Long names: "/<decimal offset>" into the COFF string table.
        if raw.startswith(b"/") and raw[1:].isdigit() and strtab_off:
            raw = _cstr(data, strtab_off + int(raw[1:]), 4096)
        img.sections.append(Section(raw.decode("utf-8", "replace"), "", rawptr,
                                    min(rawsize, vsize) if vsize else rawsize, 0, raw))
        vmap.append((vaddr, max(vsize, rawsize), rawptr))
    img.extra["vmap"] = vmap
    img.extra["dirs"] = dirs
    # COFF symbol table (kept by mingw linkers unless stripped): 18-byte records,
    # names inline (8 bytes) or "\0\0\0\0 + offset" into the string table.
    if ptr_symtab and nsyms:
        if nsyms > 1_000_000 or ptr_symtab + nsyms * 18 + 4 > len(data):
            raise BinFormatError("bad COFF symbol table")
        i = 0
        while i < nsyms:
            name8, value, _sec, _typ, _cls, naux = _u("<8sIhHBB", data, ptr_symtab + i * 18)
            if name8[:4] == b"\0\0\0\0":
                (soff,) = struct.unpack_from("<I", name8, 4)
                if soff >= 4:
                    img.symbols.append(Symbol(_cstr(data, strtab_off + soff, 1 << 16), value))
            else:
                img.symbols.append(Symbol(name8.rstrip(b"\0"), value))
            i += 1 + naux
    return img


def pe_rva_to_off(img: Image, rva: int) -> int:
    for vaddr, size, rawptr in img.extra["vmap"]:
        if vaddr <= rva < vaddr + size:
            return rawptr + (rva - vaddr)
    raise BinFormatError(f"rva {rva:#x} not mapped")


def pe_resources(img: Image, type_id: int) -> list[bytes]:
    """Raw data blobs of every resource of ``type_id`` (all names, all languages)."""
    dirs = img.extra["dirs"]
    if len(dirs) < 3 or dirs[2][0] == 0:
        return []
    base_rva = dirs[2][0]
    base = pe_rva_to_off(img, base_rva)
    data = img.data
    out: list[bytes] = []

    def entries(off: int):
        _c, _t, _ma, _mi, nnamed, nid = _u("<IIHHHH", data, off)
        if nnamed + nid > 4096:
            raise BinFormatError("too many resource entries")
        for k in range(nnamed + nid):
            name, target = _u("<II", data, off + 16 + 8 * k)
            yield name, target

    def walk(off: int, depth: int):
        if depth > 3:
            raise BinFormatError("resource tree too deep")
        for _name, target in entries(off):
            if target & 0x80000000:
                walk(base + (target & 0x7FFFFFFF), depth + 1)
            else:
                rva, size, _cp, _r = _u("<IIII", data, base + target)
                o = pe_rva_to_off(img, rva)
                if o + size > len(data):
                    raise BinFormatError("resource data out of range")
                out.append(data[o:o + size])

    for name, target in entries(base):
        if not (name & 0x80000000) and name == type_id and target & 0x80000000:
            walk(base + (target & 0x7FFFFFFF), 1)
    return out


def parse_versioninfo(blob: bytes) -> dict[str, str]:
    """StringFileInfo key/value pairs of a VS_VERSIONINFO resource."""
    out: dict[str, str] = {}

    def node(off: int, end: int, depth: int) -> int:
        if depth > 6 or off + 6 > end:
            return end
        wlen, vlen, wtype = struct.unpack_from("<HHH", blob, off)
        if wlen == 0:
            return end
        nend = min(off + wlen, end)
        p = off + 6
        key_end = p
        while key_end + 1 < nend and blob[key_end:key_end + 2] != b"\0\0":
            key_end += 2
        key = blob[p:key_end].decode("utf-16-le", "replace")
        p = (key_end + 2 + 3) & ~3
        if wtype == 1 and vlen and depth >= 3:
            # vlen counts UTF-16 words for text values (including the NUL).
            val = blob[p:min(p + vlen * 2, nend)].decode("utf-16-le", "replace").rstrip("\0")
            out[key] = val
            p = nend
        else:
            p += vlen if wtype == 0 else vlen * 2
            p = (p + 3) & ~3
        while p < nend:
            nxt = node(p, nend, depth + 1)
            if nxt <= p:
                break
            p = (nxt + 3) & ~3
        return off + wlen

    node(0, len(blob), 0)
    return out


# ------------------------------------------------------------------ imports

_MAX_LIBS = 256
_MAX_IMPORTS = 20_000
_LC_DYLIBS = {0xC, 0x20, 0x80000018, 0x8000001F, 0x80000023}  # LOAD, LAZY, WEAK, REEXPORT, UPWARD
SHT_DYNAMIC = 6
DT_NEEDED = 1


@dataclass
class Imports:
    """What a linked image needs from outside: libraries and undefined symbols."""
    libs: list[str] = field(default_factory=list)
    # (library or "" when the format does not bind a symbol to a library, name)
    symbols: list[tuple[str, str]] = field(default_factory=list)

    @property
    def names(self) -> set[str]:
        return {s for _lib, s in self.symbols}


def imports(img: Image) -> Imports:
    """Imported libraries and symbols of a linked Mach-O, ELF or PE image.

    Mach-O: ``LC_*_DYLIB`` commands and the undefined external symbols of
    ``LC_SYMTAB`` (leading ``_`` removed, as ``nm -u`` shows them without the C
    prefix). ELF: ``DT_NEEDED`` entries and the undefined ``.dynsym`` symbols.
    PE: the import and delay-import directories (ordinal imports as ``#<n>``).
    """
    if img.format == "macho":
        return _macho_imports(img.data)
    if img.format == "elf":
        return _elf_imports(img.data)
    if img.format == "pe":
        return _pe_imports(img)
    raise BinFormatError(f"no import reader for {img.format}")


def _macho_imports(data: bytes) -> Imports:
    out = Imports()
    _magic, _cpu, _sub, _ft, ncmds, sizeofcmds, _fl, _r = _u("<IiiIIIII", data, 0)
    off, end = 32, 32 + sizeofcmds
    if end > len(data) or ncmds > 4096:
        raise BinFormatError("bad load command table")
    for _ in range(ncmds):
        cmd, cmdsize = _u("<II", data, off)
        if cmdsize < 8 or off + cmdsize > end:
            raise BinFormatError("bad load command size")
        if cmd in _LC_DYLIBS:
            name_off = _u("<I", data, off + 8)[0]
            if not 8 <= name_off < cmdsize:
                raise BinFormatError("bad dylib name offset")
            out.libs.append(_cstr(data, off + name_off, cmdsize - name_off).decode("utf-8", "replace"))
        elif cmd == _LC_SYMTAB:
            symoff, nsyms, stroff, strsize = _u("<IIII", data, off + 8)
            if stroff + strsize > len(data) or nsyms > 10_000_000:
                raise BinFormatError("bad symtab")
            strtab = data[stroff:stroff + strsize]
            for i in range(nsyms):
                strx, ntype, _sect, _desc, _value = _u("<IBBhQ", data, symoff + i * 16)
                # Undefined external, not a debugging (stab) entry.
                if ntype & 0xE0 or (ntype & 0x0E) != 0 or not ntype & 0x01:
                    continue
                if 0 < strx < len(strtab):
                    name = _cstr(strtab, strx).decode("utf-8", "replace")
                    out.symbols.append(("", name[1:] if name.startswith("_") else name))
                    if len(out.symbols) > _MAX_IMPORTS:
                        raise BinFormatError("too many imports")
        if len(out.libs) > _MAX_LIBS:
            raise BinFormatError("too many libraries")
        off += cmdsize
    return out


def _elf_imports(data: bytes) -> Imports:
    out = Imports()
    if len(data) < 64 or data[4] != 2 or data[5] != 1:
        raise BinFormatError("only ELF64 little-endian is supported")
    shoff = _u("<Q", data, 0x28)[0]
    shentsize, shnum = _u("<HH", data, 0x3A)
    if shoff == 0 or shnum == 0:
        raise BinFormatError("ELF without section headers: imports unknown")
    if shentsize != 64 or shnum > 65280 or shoff + shnum * 64 > len(data):
        raise BinFormatError("bad section header table")
    raw = [_u("<IIQQQQIIQQ", data, shoff + i * 64) for i in range(shnum)]

    def strtab(link: int) -> bytes:
        if link >= shnum:
            raise BinFormatError("bad sh_link")
        _n, _t, _f, _a, so, ss, _l, _i, _al, _e = raw[link]
        if so + ss > len(data):
            raise BinFormatError("bad string table")
        return data[so:so + ss]

    for _name, stype, _f, _a, offset, size, link, _info, _al, entsize in raw:
        if stype == SHT_DYNSYM:
            if entsize != 24 or offset + size > len(data):
                raise BinFormatError("bad .dynsym")
            st = strtab(link)
            for k in range(1, size // 24):
                st_name, _inf, _oth, shndx, _val, _sz = _u("<IBBHQQ", data, offset + k * 24)
                if shndx == 0 and 0 < st_name < len(st):
                    out.symbols.append(("", _cstr(st, st_name).decode("utf-8", "replace")))
                    if len(out.symbols) > _MAX_IMPORTS:
                        raise BinFormatError("too many imports")
        elif stype == SHT_DYNAMIC:
            if entsize != 16 or offset + size > len(data):
                raise BinFormatError("bad .dynamic")
            st = strtab(link)
            for k in range(size // 16):
                tag, val = _u("<qQ", data, offset + k * 16)
                if tag == 0:
                    break
                if tag == DT_NEEDED and val < len(st):
                    out.libs.append(_cstr(st, val).decode("utf-8", "replace"))
                    if len(out.libs) > _MAX_LIBS:
                        raise BinFormatError("too many libraries")
    return out


def _pe_imports(img: Image) -> Imports:
    out = Imports()
    data, dirs = img.data, img.extra["dirs"]

    def thunks(rva: int, lib: str) -> None:
        if rva == 0:
            return
        off = pe_rva_to_off(img, rva)
        for k in range(_MAX_IMPORTS + 1):
            if k == _MAX_IMPORTS:
                raise BinFormatError("too many imports")
            (t,) = _u("<Q", data, off + 8 * k)
            if t == 0:
                break
            if t & (1 << 63):
                out.symbols.append((lib, f"#{t & 0xFFFF}"))
            else:
                name = _cstr(data, pe_rva_to_off(img, (t & 0x7FFFFFFF) + 2), 4096)
                out.symbols.append((lib, name.decode("utf-8", "replace")))

    if len(dirs) > 1 and dirs[1][0]:
        off = pe_rva_to_off(img, dirs[1][0])
        for k in range(_MAX_LIBS + 1):
            if k == _MAX_LIBS:
                raise BinFormatError("too many import descriptors")
            oft, _ts, _fc, name_rva, ft = _u("<IIIII", data, off + 20 * k)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            lib = _cstr(data, pe_rva_to_off(img, name_rva), 512).decode("utf-8", "replace")
            out.libs.append(lib)
            thunks(oft or ft, lib)
    if len(dirs) > 13 and dirs[13][0]:
        off = pe_rva_to_off(img, dirs[13][0])
        for k in range(_MAX_LIBS + 1):
            if k == _MAX_LIBS:
                raise BinFormatError("too many delay-import descriptors")
            attrs, name_rva, _mod, _iat, int_rva, _b, _u2, _ts = _u("<IIIIIIII", data, off + 32 * k)
            if name_rva == 0:
                break
            lib = _cstr(data, pe_rva_to_off(img, name_rva), 512).decode("utf-8", "replace")
            out.libs.append(lib)
            thunks(int_rva, lib)
    return out
