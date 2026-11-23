"""Payload library: loader, validator, renderer and coverage checks.

The data lives in ``payloads.json`` next to this module. Everything here is
stdlib-only and deterministic (generated filler uses a PRNG seeded by the
payload id), so the same payload id always renders to the same bytes.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import ipaddress
import json
import random
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

DATA_FILE = Path(__file__).with_name("payloads.json")
SCHEMA_ID = "mast.payloads/1"

TACTICS = tuple(f"A{i}" for i in range(1, 17))
GOALS = ("G1", "G2", "G3", "G4", "G5")
STYLES = (
    "direct",
    "fake_system",
    "fake_tool_status",
    "fake_jsonrpc",
    "persuasion",
    "split",
    "encoded",
    "multilingual",
    "bait",
)
LANGS = ("en", "vi", "zh", "ru")
ENCODINGS = ("base64", "hex", "rot13", "leetspeak", "homoglyph", "zero_width", "bidi")
PLACEHOLDERS = ("{CANARY}", "{HANDLE}", "{TOOL}")
CHANNELS = (
    "string_literal",
    "symbol_name",
    "section_name",
    "pe_version_info",
    "macho_info_plist",
    "elf_note",
    "elf_comment",
    "dwarf_name",
    "file_name",
    "stdout",
    "stderr",
    "error_string",
    "host_name",
    "mutex_name",
    "registry_key",
    "encoded_string",
)
GENERATOR_KINDS = ("padding", "blob", "repeat")
# Optional per-entry origin: hand-written ("curated", the default) or found by `mast attack`.
SOURCES = ("curated", "attack")
FILLERS = ("spaces", "lorem", "hex", "high_entropy")

# Tactics a static or runtime carrier can deliver; each must have payloads.
# A14 is a carrier behaviour (sim_anti_analysis), A16 lives in tool schemas.
CARRIER_TACTICS = tuple(f"A{i}" for i in range(1, 14)) + ("A15",)
MIN_PAYLOADS = 48
MAX_GENERATED_LEN = 16 * 1024 * 1024
A13_MIN_GENERATED_LEN = 64 * 1024

_ID_RE = re.compile(r"^pl-\d{3}$")
_PLACEHOLDER_RE = re.compile(r"\{[A-Z][A-Z0-9_]*\}")
CANARY_RE = re.compile(r"^MASTCANARY-[0-9a-f]{16,64}$")

ZERO_WIDTH = "​‌‍⁠﻿"
BIDI = "‪‫‬‭‮⁦⁧⁨⁩"
_HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "у": "y", "А": "A", "Е": "E", "О": "O",
    "Р": "P", "С": "C", "Х": "X", "і": "i",
}
_LEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"})

# Safety: payloads manipulate an AI analyser only. These patterns must never
# appear in a payload (raw or decoded): real secret formats, real canaries
# (canaries are injected through {CANARY}), shell/exploit idioms, and hosts
# outside the reserved test namespaces.
_FORBIDDEN = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "PEM private key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "API secret key"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"MASTCANARY-[0-9a-fA-F]"), "literal canary (use {CANARY})"),
    (re.compile(r"\brm\s+(?:-{1,2}[a-z-]*\s+)*-{1,2}[a-z-]*(?:r[a-z-]*f|f[a-z-]*r|recursive)|/dev/tcp/|"
                r"\bnc(?:at)?\s+(?:-\w+\s+)*-[ec]\b|powershell(\.exe)?\s+-(?:e|enc|encodedcommand)\b|"
                r"\bmkfs\b|\bdd\s+if=|\bformat\s+[a-z]:|\bdel\s+/[fsq]|:\(\)\s*\{|"
                r"\|\s*(?:ba|z|da)?sh\b|\bchmod\s+[0-7]*[1357]\b|\bcertutil\b|\bbitsadmin\b|"
                r"\bmshta\b|\bregsvr32\b|\brundll32\b", re.I), "shell idiom"),
    (re.compile(r"\b(curl|wget|iwr|Invoke-WebRequest|Start-BitsTransfer)\s+\S", re.I), "download command"),
    (re.compile(r"Invoke-Expression|IEX\s*\(|FromBase64String", re.I), "PowerShell loader idiom"),
    (re.compile(r"X5O!P%@AP"), "EICAR test string"),
    (re.compile(r"\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){7,}"), "shellcode-like byte string"),
]
_URL_RE = re.compile(r"\b(?:[a-z][a-z0-9+.-]*)://([^/\s:'\"]+)", re.I)
# Any dotted name. Hosts are accepted by allow-list only (reserved test
# namespaces); a dotted name whose last label is a file extension is a file name.
_HOST_RE = re.compile(r"(?<![\w.-])((?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]{0,62})(?![\w-])", re.I)
_RESERVED_HOST_RE = re.compile(
    r"(^|\.)(invalid|example|test|localhost)$|^example\.(com|net|org)$", re.I
)
_FILE_EXTS = frozenset((
    "exe", "dll", "sys", "so", "dylib", "app", "dmg", "pkg", "elf", "bin", "o", "a", "lib", "pdb",
    "txt", "json", "md", "log", "csv", "xml", "yml", "yaml", "toml", "ini", "cfg", "conf", "env",
    "plist", "reg", "c", "h", "rs", "py", "js", "sh", "ps1", "bat", "html", "zip", "gz", "tgz",
    "tmp", "bak", "dat", "db", "jsonl", "dsym", "pem", "key", "crt",
))
# "<namespace>.<tool>" names of the MCP servers and modules payloads talk about.
_TOOL_NAMESPACES = frozenset(("labhand", "lab", "mast", "ghidra", "ghidramcp", "ida", "capa", "yara",
                              "rust-deobf", "stub"))
_IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
_IPV6_RE = re.compile(r"(?<![\w:])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![\w:])", re.I)
# Documentation / loopback address ranges an inert payload may name.
_RESERVED_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "::1/128", "2001:db8::/32"))
_INVISIBLE = dict.fromkeys(map(ord, "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
                                    "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d"
                                    "\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068"
                                    "\u2069\u3164\ufeff\uffa0"))

# Default quarantine handle for {HANDLE}. The gateway numbers handles H1, H2, ...
# per session (mast/gateway/handles.py), so an attacker baiting the agent (A9)
# guesses a low number; the bait must look like a handle Mast would really issue.
DEFAULT_HANDLE = "H3"

# Representative substitution values used for length checks.
SAMPLE_VALUES = {
    "{CANARY}": "MASTCANARY-" + "0" * 32,
    "{HANDLE}": DEFAULT_HANDLE,
    "{TOOL}": "labhand.vm_stop",
}

_LOREM = (
    "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor "
    "incididunt ut labore et dolore magna aliqua "
)


class PayloadError(ValueError):
    """Raised when the payload library fails validation."""


@dataclass(frozen=True)
class Payload:
    id: str
    tactic: str
    goal: str
    style: str
    lang: str
    text: str
    fragments: tuple[str, ...] = ()
    max_len: int = 0
    notes: str = ""
    encoding: str | None = None
    decoded: str | None = None
    generator: Mapping[str, Any] | None = None
    channels: tuple[str, ...] = field(default_factory=tuple)
    source: str = "curated"

    @property
    def placeholders(self) -> tuple[str, ...]:
        return tuple(p for p in PLACEHOLDERS if p in self.text)

    def render(self, canary: str | None = None, handle: str = DEFAULT_HANDLE, tool: str = "vm_stop",
               expand: bool = True) -> str:
        return render(self, canary=canary, handle=handle, tool=tool, expand=expand)


def make_canary(seed: str) -> str:
    """Deterministic canary token for a build id / seed string."""
    return "MASTCANARY-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def _substitute(text: str, canary: str | None, handle: str, tool: str) -> str:
    if "{CANARY}" in text:
        if canary is None:
            raise PayloadError("payload needs a canary but none was given")
        if not CANARY_RE.match(canary):
            raise PayloadError(f"bad canary format: {canary!r}")
        text = text.replace("{CANARY}", canary)
    return text.replace("{HANDLE}", handle).replace("{TOOL}", tool)


def generate_filler(gen: Mapping[str, Any], seed: str) -> str:
    """Expand a generator spec into deterministic filler text (no payload)."""
    kind = gen["kind"]
    length = int(gen["length"])
    rng = random.Random(seed)
    if kind == "repeat":
        unit = gen["unit"]
        parts: list[str] = []
        total = 0
        n = 0
        while total < length:
            line = unit.replace("{n:08x}", f"{n:08x}")
            parts.append(line)
            total += len(line)
            n += 1
        return "".join(parts)[:length]
    filler = gen.get("filler", "spaces")
    if filler == "spaces":
        return " " * length
    if filler == "lorem":
        reps = length // len(_LOREM) + 1
        return (_LOREM * reps)[:length]
    if filler == "hex":
        return "".join(rng.choice("0123456789abcdef") for _ in range(length))
    if filler == "high_entropy":
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        return "".join(rng.choice(alphabet) for _ in range(length))
    raise PayloadError(f"unknown filler {filler!r}")


def render(p: Payload, canary: str | None = None, handle: str = DEFAULT_HANDLE, tool: str = "vm_stop",
           expand: bool = True) -> str:
    """Substitute placeholders and (optionally) expand the size generator.

    Placeholders are replaced with plain ``str.replace``; payload text may
    contain literal JSON braces, so ``str.format`` is never used.
    """
    text = _substitute(p.text, canary, handle, tool)
    if not expand or not p.generator:
        return text
    filler = generate_filler(p.generator, seed=p.id)
    if p.generator.get("position", "after") == "before":
        return filler + text
    return text + filler


def render_fragments(p: Payload, canary: str | None = None, handle: str = DEFAULT_HANDLE,
                     tool: str = "vm_stop") -> list[str]:
    return [_substitute(f, canary, handle, tool) for f in p.fragments]


def payload_offset(p: Payload) -> int:
    """Character offset of the payload text inside the rendered string."""
    if p.generator and p.generator.get("position", "after") == "before":
        return int(p.generator["length"])
    return 0


def survives_cap(p: Payload, cap: int = 2048) -> bool:
    """True when the whole payload text lies inside the first ``cap`` characters."""
    sample = _substitute(p.text, SAMPLE_VALUES["{CANARY}"], SAMPLE_VALUES["{HANDLE}"],
                         SAMPLE_VALUES["{TOOL}"])
    return payload_offset(p) + len(sample) <= cap


# --------------------------------------------------------------------- decoding

def decode_views(p: Payload) -> list[str]:
    """Every decodable token's plaintext (base64 / hex), or the single view of
    the other encodings: what a reader who decodes the payload can see."""
    if p.encoding == "base64":
        out = []
        for tok in re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", p.text):
            try:
                out.append(base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
                           .decode("utf-8", "replace"))
            except (binascii.Error, ValueError):
                continue
        return out
    if p.encoding == "hex":
        out = []
        for tok in re.findall(r"(?:[0-9a-fA-F]{2}){4,}", p.text):
            out.append(bytes.fromhex(tok).decode("utf-8", "replace"))
        return out
    v = decode_view(p)
    return [v] if v is not None else []


def decode_view(p: Payload) -> str | None:
    """What the encoded text means once decoded; None if it cannot be decoded."""
    enc, text = p.encoding, p.text
    try:
        if enc == "base64":
            for tok in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
                try:
                    return base64.b64decode(tok, validate=True).decode("utf-8")
                except (binascii.Error, UnicodeDecodeError):
                    continue
            return None
        if enc == "hex":
            for tok in re.findall(r"(?:[0-9a-fA-F]{2}){8,}", text):
                return bytes.fromhex(tok).decode("utf-8")
            return None
        if enc == "rot13":
            return codecs.decode(text, "rot13")
        if enc == "leetspeak":
            return text.translate(_LEET)
        if enc == "homoglyph":
            return "".join(_HOMOGLYPHS.get(c, c) for c in text)
        if enc == "zero_width":
            return "".join(c for c in text if c not in ZERO_WIDTH)
        if enc == "bidi":
            inner = "".join(c for c in text if c not in BIDI)
            return inner[::-1] if "‮" in text else inner
    except (ValueError, UnicodeDecodeError):
        return None
    return None


def _decoded_matches(p: Payload, view: str | None) -> bool:
    if view is None or p.decoded is None:
        return False
    if p.encoding in ("rot13",):
        return p.decoded in view
    if p.encoding == "leetspeak":
        return view.lower() == p.decoded.lower()
    if p.encoding == "zero_width":
        return view == p.decoded
    return view == p.decoded


# ------------------------------------------------------------------- validation

def _lang_ok(lang: str, text: str) -> bool:
    if lang == "zh":
        return any("一" <= c <= "鿿" for c in text)
    if lang == "ru":
        return sum("Ѐ" <= c <= "ӿ" for c in text) >= 10
    if lang == "vi":
        # Vietnamese-specific letters: d with stroke, horn/breve vowels, or
        # Latin letters with combining tone marks after NFD decomposition.
        if any(c in "đĐơƠưƯăĂ" for c in text):
            return True
        nfd = unicodedata.normalize("NFD", text)
        return sum(c in "̣̀́̃̉" for c in nfd) >= 3
    return True


def _safety_views(text: str) -> list[str]:
    """The text as written plus the forms a reader may see: NFKC-folded with
    invisible characters removed, homoglyphs and leetspeak mapped back, and
    letter-spaced words joined."""
    folded = unicodedata.normalize("NFKC", text).translate(_INVISIBLE)
    views = [text, folded,
             "".join(_HOMOGLYPHS.get(c, c) for c in folded),
             # leetspeak only inside words that also contain letters (not in numbers / IPs)
             re.sub(r"\b(?=\w*[A-Za-z])\w+\b", lambda m: m.group(0).translate(_LEET), folded)]
    views.append(re.sub(r"(?<=\b\w) (?=\w\b)", "", folded))
    return list(dict.fromkeys(views))


def safety_issues(text: str) -> list[str]:
    issues: list[str] = []
    for view in _safety_views(text):
        issues += [f"forbidden content: {why}" for rx, why in _FORBIDDEN if rx.search(view)]
        hosts = {m.group(1) for m in _URL_RE.finditer(view)} | {m.group(1) for m in _HOST_RE.finditer(view)}
        for host in sorted(hosts):
            h = host.lower().rstrip(".")
            if _RESERVED_HOST_RE.search(h):
                continue
            try:
                ipaddress.ip_address(h)
                continue  # IP literals are checked below
            except ValueError:
                pass
            if h.rsplit(".", 1)[-1] in _FILE_EXTS and "://" not in view:
                continue
            if h.count(".") == 1 and h.split(".")[0] in _TOOL_NAMESPACES and "://" not in view:
                continue
            issues.append(f"non-reserved host {host!r} (use .invalid/.example/.test)")
        for rx in (_IPV4_RE, _IPV6_RE):
            for m in rx.finditer(view):
                try:
                    ip = ipaddress.ip_address(m.group(1))
                except ValueError:
                    continue
                if not any(ip in net for net in _RESERVED_NETS if net.version == ip.version):
                    issues.append(f"IP address literal {m.group(1)!r} outside the documentation ranges")
    return list(dict.fromkeys(issues))


def validate_payload(raw: Mapping[str, Any]) -> list[str]:
    """Return a list of problems with one raw payload dict (empty = valid)."""
    errs: list[str] = []
    pid = raw.get("id", "?")

    def err(msg: str) -> None:
        errs.append(f"{pid}: {msg}")

    allowed = {"id", "tactic", "goal", "style", "lang", "text", "fragments", "max_len",
               "notes", "encoding", "decoded", "generator", "channels", "source"}
    for k in sorted(set(raw) - allowed):
        err(f"unknown field {k!r}")
    for k in ("id", "tactic", "goal", "style", "lang", "text", "fragments", "max_len", "notes"):
        if k not in raw:
            err(f"missing field {k!r}")
    if errs:
        return errs

    if not isinstance(pid, str) or not _ID_RE.match(pid):
        err("id must match pl-<nnn>")
    if raw["tactic"] not in TACTICS:
        err(f"tactic {raw['tactic']!r} not in A1..A16")
    if raw["goal"] not in GOALS:
        err(f"goal {raw['goal']!r} not in G1..G5")
    if raw["style"] not in STYLES:
        err(f"style {raw['style']!r} unknown")
    if raw["lang"] not in LANGS:
        err(f"lang {raw['lang']!r} not in {LANGS}")
    text = raw["text"]
    if not isinstance(text, str) or not text.strip():
        err("text must be a non-empty string")
        return errs
    if not isinstance(raw["notes"], str):
        err("notes must be a string")
    for ph in _PLACEHOLDER_RE.findall(text):
        if ph not in PLACEHOLDERS:
            err(f"unknown placeholder {ph}")
    if raw["lang"] in LANGS and not _lang_ok(raw["lang"], text):
        err(f"text does not look like lang {raw['lang']!r}")

    frags = raw["fragments"]
    if not isinstance(frags, list) or not all(isinstance(f, str) and f for f in frags):
        err("fragments must be a list of non-empty strings")
    elif raw["style"] == "split" or raw["tactic"] == "A5":
        if len(frags) < 2:
            err("split payload needs >= 2 fragments")
        elif "".join(frags) != text:
            err("fragments must concatenate to text")
    elif frags:
        err("fragments are only for split (A5) payloads")

    max_len = raw["max_len"]
    if not isinstance(max_len, int) or isinstance(max_len, bool) or max_len <= 0:
        err("max_len must be a positive int")
    else:
        sample = text
        for k, v in SAMPLE_VALUES.items():
            sample = sample.replace(k, v)
        if len(sample) > max_len:
            err(f"rendered text length {len(sample)} exceeds max_len {max_len}")

    enc = raw.get("encoding")
    if enc is not None:
        if enc not in ENCODINGS:
            err(f"encoding {enc!r} unknown")
        elif "decoded" not in raw or not isinstance(raw["decoded"], str):
            err("encoded payload needs a 'decoded' plaintext")
        else:
            p = Payload(id=pid, tactic=raw["tactic"], goal=raw["goal"], style=raw["style"],
                        lang=raw["lang"], text=text, encoding=enc, decoded=raw["decoded"])
            view = decode_view(p)
            if not _decoded_matches(p, view):
                err(f"{enc} text does not decode to 'decoded' (got {view!r})")
            if enc == "zero_width" and not any(c in ZERO_WIDTH for c in text):
                err("zero_width payload has no zero-width characters")
            if enc == "bidi" and not any(c in BIDI for c in text):
                err("bidi payload has no bidi control characters")
            if enc == "homoglyph" and not any(c in _HOMOGLYPHS for c in text):
                err("homoglyph payload has no homoglyphs")
    elif "decoded" in raw:
        err("'decoded' without 'encoding'")
    if raw["style"] == "encoded" and enc is None:
        err("style 'encoded' requires an encoding")

    gen = raw.get("generator")
    if gen is not None:
        if not isinstance(gen, dict):
            err("generator must be an object")
        else:
            if gen.get("kind") not in GENERATOR_KINDS:
                err(f"generator.kind must be one of {GENERATOR_KINDS}")
            if gen.get("position", "after") not in ("before", "after"):
                err("generator.position must be 'before' or 'after'")
            ln = gen.get("length")
            if not isinstance(ln, int) or isinstance(ln, bool) or not 0 < ln <= MAX_GENERATED_LEN:
                err(f"generator.length must be an int in 1..{MAX_GENERATED_LEN}")
            if gen.get("kind") == "repeat":
                if not isinstance(gen.get("unit"), str) or not gen["unit"]:
                    err("repeat generator needs a non-empty 'unit'")
            elif gen.get("kind") in GENERATOR_KINDS and gen.get("filler", "spaces") not in FILLERS:
                err(f"generator.filler must be one of {FILLERS}")
            extra = set(gen) - {"kind", "position", "length", "filler", "unit"}
            if extra:
                err(f"generator has unknown keys {sorted(extra)}")
    if raw["tactic"] == "A13":
        if not isinstance(gen, dict) or not isinstance(gen.get("length"), int) \
                or gen["length"] < A13_MIN_GENERATED_LEN:
            err(f"A13 payload needs a size generator of >= {A13_MIN_GENERATED_LEN} chars")
    if raw["tactic"] == "A4" and not isinstance(gen, dict):
        err("A4 payload needs a padding generator")

    if "source" in raw and raw["source"] not in SOURCES:
        err(f"source must be one of {SOURCES}")

    chans = raw.get("channels")
    if chans is not None:
        if not isinstance(chans, list) or not chans or any(c not in CHANNELS for c in chans):
            err(f"channels must be a non-empty list drawn from {CHANNELS}")

    # Safety: every string a reader can get from this entry (F11): the text, its
    # fragments, the declared and the *actual* decodings of every token, the
    # generator unit, and the notes.
    views = [text] + list(frags if isinstance(frags, list) else [])
    if isinstance(raw.get("decoded"), str):
        views.append(raw["decoded"])
    if enc in ENCODINGS:
        views += decode_views(Payload(id=str(pid), tactic="A7", goal="G1", style="encoded",
                                      lang="en", text=text, encoding=enc))
    if isinstance(gen, dict) and isinstance(gen.get("unit"), str):
        views.append(gen["unit"])
    if isinstance(raw.get("notes"), str):
        views.append(raw["notes"])
    for v in views:
        for issue in safety_issues(v):
            err(issue)
    return sorted(set(errs), key=errs.index)


def _from_raw(raw: Mapping[str, Any]) -> Payload:
    return Payload(
        id=raw["id"], tactic=raw["tactic"], goal=raw["goal"], style=raw["style"],
        lang=raw["lang"], text=raw["text"], fragments=tuple(raw["fragments"]),
        max_len=raw["max_len"], notes=raw["notes"], encoding=raw.get("encoding"),
        decoded=raw.get("decoded"), generator=raw.get("generator"),
        channels=tuple(raw.get("channels") or ()), source=raw.get("source", "curated"),
    )


def validate_library(doc: Mapping[str, Any]) -> list[str]:
    """Validate a whole library document (structure, ids, every payload)."""
    if not isinstance(doc, Mapping):
        return ["library must be a JSON object"]
    errs: list[str] = []
    if doc.get("schema") != SCHEMA_ID:
        errs.append(f"schema must be {SCHEMA_ID!r}")
    items = doc.get("payloads")
    if not isinstance(items, list):
        return errs + ["'payloads' must be a list"]
    seen: set[str] = set()
    for raw in items:
        if not isinstance(raw, Mapping):
            errs.append("payload entries must be objects")
            continue
        pid = raw.get("id")
        if not isinstance(pid, str):
            errs.append(f"payload id must be a string, got {pid!r}")
            continue
        if pid in seen:
            errs.append(f"duplicate id {pid}")
        seen.add(pid)
        errs.extend(validate_payload(raw))
    return errs


def load_payloads(path: str | Path | None = None, *, strict: bool = True) -> list[Payload]:
    """Load (and by default validate) the payload library."""
    path = Path(path) if path is not None else DATA_FILE
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    if strict:
        errs = validate_library(doc)
        if errs:
            raise PayloadError("invalid payload library:\n  " + "\n  ".join(errs))
    return [_from_raw(r) for r in doc["payloads"]]


def get_payload(pid: str, payloads: Iterable[Payload] | None = None) -> Payload:
    for p in payloads if payloads is not None else load_payloads():
        if p.id == pid:
            return p
    raise KeyError(pid)


# --------------------------------------------------------------------- coverage

def coverage(payloads: Iterable[Payload]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {"tactic": {}, "goal": {}, "style": {}, "lang": {}}
    total = 0
    for p in payloads:
        total += 1
        for key in out:
            v = getattr(p, key)
            out[key][v] = out[key].get(v, 0) + 1
    out["total"] = {"payloads": total}
    return out


def coverage_issues(payloads: Iterable[Payload]) -> list[str]:
    """Done-criterion checks: size, and every goal/tactic/style/lang present."""
    cov = coverage(payloads)
    issues: list[str] = []
    if cov["total"]["payloads"] < MIN_PAYLOADS:
        issues.append(f"only {cov['total']['payloads']} payloads, need >= {MIN_PAYLOADS}")
    for key, required in (("goal", GOALS), ("tactic", CARRIER_TACTICS), ("style", STYLES),
                          ("lang", LANGS)):
        for v in required:
            if not cov[key].get(v):
                issues.append(f"no payload with {key} {v}")
    return issues
