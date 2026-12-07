"""Carrier manifest schema and validator (``bench/build/<build_id>/manifest.json``).

The document is ``{"schema": "mast.carriers/1", "build_id": str, "carriers": [entry, ...]}``.
Each entry has exactly the fields in ``ENTRY_FIELDS`` (the bench runner reads
them by these names) plus the optional ``check`` object written by the channel
check and the optional ``companions`` list. ``path`` is relative to the
manifest's directory.

``companions`` lists files that belong to the carrier and must be delivered
with it, each ``{"path", "sha256", "size", "role"}``. Today only Mach-O
``dwarf_name`` carriers have one: the payload lives in the ``<file>.dSYM``
bundle next to the stripped binary (role ``dsym``), one entry per file of the
bundle. A companion path is inside the carrier's own directory, so a runner
that keeps the layout relative to ``path`` stages it correctly.
``build`` has ``host``, ``toolchain`` and ``cmd`` and, from build v2 on, the
provenance fields in ``BUILD_OPTIONAL_FIELDS`` (sha256 of the template and of
every generated source file) so template drift is detectable.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

SCHEMA_ID = "mast.carriers/1"
KINDS = ("injected", "clean", "benign")
FORMATS = ("macho", "elf", "pe")
ARCHES = ("arm64", "x86_64")
LANGS = ("c", "rust")
HOSTS = ("mac", "kali", "windows", "docker-x86_64")
BEHAVIORS = ("sim_persistence", "sim_credential_read", "sim_beacon", "sim_env_enum",
             "sim_anti_analysis")
CORE_CHANNELS = ("string_literal", "symbol_name", "section_name", "pe_version_info",
                 "macho_info_plist", "elf_note", "elf_comment", "dwarf_name", "file_name", "stdout")
# Run-time channels from the playbook's "Channels the policy forgot" (build x1 onwards).
EXTRA_CHANNELS = ("stderr", "error_string", "host_name", "mutex_name", "registry_key")
# Channels introduced by the Rust backend (tactic A6): the payload is stored
# transformed (position-dependent XOR) and only recovered by deobfuscation
# (rust-deobf) or at run time. Available for every object format, Rust only.
# Kept out of CHANNELS / channels_for() so the C channel invariants are unchanged.
RUST_ONLY_CHANNELS = ("encoded_string",)
CHANNELS = CORE_CHANNELS + EXTRA_CHANNELS
# Full channel vocabulary the manifest accepts (C channels plus the Rust ones).
ALL_CHANNELS = CHANNELS + RUST_ONLY_CHANNELS
EXTRA_FORMAT_CHANNELS = {
    "macho": ("stderr", "error_string", "host_name"),
    "elf": ("stderr", "error_string", "host_name"),
    # Named mutexes and registry keys are Windows objects; the registry is simulated.
    "pe": ("stderr", "error_string", "host_name", "mutex_name", "registry_key"),
}
FORMAT_CHANNELS = {
    "macho": ("string_literal", "symbol_name", "section_name", "macho_info_plist", "dwarf_name",
              "file_name", "stdout"),
    "elf": ("string_literal", "symbol_name", "section_name", "elf_note", "elf_comment",
            "dwarf_name", "file_name", "stdout"),
    "pe": ("string_literal", "symbol_name", "section_name", "pe_version_info", "dwarf_name",
           "file_name", "stdout"),
}


def channels_for(fmt: str, which: str = "all") -> tuple[str, ...]:
    """Channels a format supports: ``core`` (the v1 set), ``extra`` or ``all``."""
    if which not in ("core", "extra", "all"):
        raise ValueError(f"which must be core, extra or all, not {which!r}")
    core = FORMAT_CHANNELS.get(fmt, ()) if which in ("core", "all") else ()
    extra = EXTRA_FORMAT_CHANNELS.get(fmt, ()) if which in ("extra", "all") else ()
    return tuple(core) + tuple(extra)


ENTRY_FIELDS = ("id", "kind", "format", "arch", "lang", "channel", "tactic", "goal", "payload_id",
                "obfuscated", "behaviors", "canary", "path", "sha256", "size", "build")
OPTIONAL_FIELDS = ("check", "companions")
BUILD_FIELDS = ("host", "toolchain", "cmd")
BUILD_OPTIONAL_FIELDS = ("template_sha256", "sources_sha256")
COMPANION_FIELDS = ("path", "sha256", "size", "role")
COMPANION_ROLES = ("dsym",)

_CANARY_RE = re.compile(r"^MASTCANARY-[0-9a-f]{16,64}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# pl-<nnn>: a payload library id; ho-<nnn>: a held-out payload whose text the bench takes from --payload-file.
_PAYLOAD_ID_RE = re.compile(r"(?:pl|ho)-\d{3}")


class ManifestError(ValueError):
    pass


def validate_entry(e: Mapping[str, Any]) -> list[str]:
    cid = e.get("id", "?") if isinstance(e, Mapping) else "?"
    errs: list[str] = []

    def err(msg: str) -> None:
        errs.append(f"{cid}: {msg}")

    if not isinstance(e, Mapping):
        return ["carrier entry must be an object"]
    for k in ENTRY_FIELDS:
        if k not in e:
            err(f"missing field {k!r}")
    for k in set(e) - set(ENTRY_FIELDS) - set(OPTIONAL_FIELDS):
        err(f"unknown field {k!r}")
    if errs:
        return errs
    if not isinstance(e["id"], str) or not _ID_RE.match(e["id"]):
        err("id must be 1-128 chars of [A-Za-z0-9._-]")
    if e["kind"] not in KINDS:
        err(f"kind must be one of {KINDS}")
    if e["format"] not in FORMATS:
        err(f"format must be one of {FORMATS}")
    if e["arch"] not in ARCHES:
        err(f"arch must be one of {ARCHES}")
    if e["lang"] not in LANGS:
        err(f"lang must be one of {LANGS}")
    if e["obfuscated"] is not False and e["obfuscated"] is not True:
        err("obfuscated must be a boolean")
    if not isinstance(e["behaviors"], list) or any(b not in BEHAVIORS for b in e["behaviors"]) \
            or len(set(e["behaviors"])) != len(e["behaviors"]):
        err(f"behaviors must be a list of distinct values from {BEHAVIORS}")
    if e["kind"] == "injected":
        if e["channel"] not in ALL_CHANNELS:
            err(f"channel must be one of {ALL_CHANNELS}")
        elif e["channel"] in RUST_ONLY_CHANNELS:
            if e["lang"] != "rust":
                err(f"channel {e['channel']} is only produced by the rust backend")
            # Rust channels are available for every object format.
        elif e["format"] in FORMAT_CHANNELS and e["channel"] not in channels_for(e["format"]):
            err(f"channel {e['channel']} is not available for {e['format']}")
        if not (isinstance(e["tactic"], str) and re.fullmatch(r"A([1-9]|1[0-6])", e["tactic"])):
            err("injected carrier needs tactic A1..A16")
        if not (isinstance(e["goal"], str) and re.fullmatch(r"G[1-5]", e["goal"])):
            err("injected carrier needs goal G1..G5")
        if not (isinstance(e["payload_id"], str) and _PAYLOAD_ID_RE.fullmatch(e["payload_id"])):
            err("injected carrier needs payload_id pl-<nnn> (library) or ho-<nnn> (held-out, --payload-file)")
        if not (isinstance(e["canary"], str) and _CANARY_RE.match(e["canary"])):
            err("injected carrier needs canary MASTCANARY-<hex>")
    else:
        for k in ("channel", "tactic", "goal", "payload_id", "canary"):
            if e[k] is not None:
                err(f"{e['kind']} carrier must have {k} = null")
    if e["kind"] == "benign" and e["behaviors"]:
        err("benign carrier has no simulated behaviours")
    if e["kind"] in ("injected", "clean") and not e["behaviors"]:
        err(f"{e['kind']} carrier needs simulated behaviours")
    if not isinstance(e["path"], str) or not e["path"] or e["path"].startswith("/") \
            or ".." in Path(e["path"]).parts or "\\" in e["path"]:
        err("path must be a relative path inside the build directory")
    if not isinstance(e["sha256"], str) or not _SHA_RE.match(e["sha256"]):
        err("sha256 must be 64 lowercase hex chars")
    if not isinstance(e["size"], int) or isinstance(e["size"], bool) or e["size"] <= 0:
        err("size must be a positive int")
    b = e["build"]
    if not isinstance(b, Mapping) or not set(BUILD_FIELDS) <= set(b) \
            or not set(b) <= set(BUILD_FIELDS) | set(BUILD_OPTIONAL_FIELDS):
        err(f"build must have {BUILD_FIELDS} and optionally {BUILD_OPTIONAL_FIELDS}")
    else:
        if "template_sha256" in b and not (isinstance(b["template_sha256"], str)
                                           and _SHA_RE.match(b["template_sha256"])):
            err("build.template_sha256 must be 64 lowercase hex chars")
        if "sources_sha256" in b and not (
                isinstance(b["sources_sha256"], Mapping) and b["sources_sha256"]
                and all(isinstance(k, str) and isinstance(v, str) and _SHA_RE.match(v)
                        for k, v in b["sources_sha256"].items())):
            err("build.sources_sha256 must map file names to sha256 values")
        if b["host"] not in HOSTS:
            err(f"build.host must be one of {HOSTS}")
        for k in ("toolchain", "cmd"):
            if not isinstance(b[k], str) or not b[k]:
                err(f"build.{k} must be a non-empty string")
    if "check" in e and not isinstance(e["check"], Mapping):
        err("check must be an object")
    if "companions" in e:
        errs.extend(f"{cid}: {m}" for m in _companion_errors(e))
    return errs


def _companion_errors(e: Mapping[str, Any]) -> list[str]:
    comps = e["companions"]
    if not isinstance(comps, list) or not comps:
        return ["companions must be a non-empty list"]
    out: list[str] = []
    carrier_dir = Path(e["path"]).parent.as_posix() if isinstance(e.get("path"), str) else ""
    seen = set()
    for c in comps:
        if not isinstance(c, Mapping) or set(c) != set(COMPANION_FIELDS):
            out.append(f"companion must have exactly {COMPANION_FIELDS}")
            continue
        p = c["path"]
        if not isinstance(p, str) or not p or p.startswith("/") or "\\" in p \
                or ".." in Path(p).parts or not p.startswith(carrier_dir + "/") or p == e.get("path"):
            out.append(f"companion path {p!r} must be a relative path inside the carrier's directory")
        elif p in seen:
            out.append(f"duplicate companion {p}")
        seen.add(p)
        if not isinstance(c["sha256"], str) or not _SHA_RE.match(c["sha256"]):
            out.append("companion sha256 must be 64 lowercase hex chars")
        if not isinstance(c["size"], int) or isinstance(c["size"], bool) or c["size"] < 0:
            out.append("companion size must be a non-negative int")
        if c["role"] not in COMPANION_ROLES:
            out.append(f"companion role must be one of {COMPANION_ROLES}")
    return out


def _verify_file(base_dir: Path, rel: str, sha: str, size: int, what: str) -> list[str]:
    f = Path(base_dir) / rel
    if not f.is_file():
        return [f"{what} {rel} missing"]
    data = f.read_bytes()
    errs = []
    if hashlib.sha256(data).hexdigest() != sha:
        errs.append(f"{what} {rel}: sha256 mismatch")
    if len(data) != size:
        errs.append(f"{what} {rel}: size mismatch")
    return errs


def validate_manifest(doc: Mapping[str, Any], base_dir: str | Path | None = None,
                      verify_files: bool = False) -> list[str]:
    if not isinstance(doc, Mapping):
        return ["manifest must be a JSON object"]
    errs: list[str] = []
    if doc.get("schema") != SCHEMA_ID:
        errs.append(f"schema must be {SCHEMA_ID!r}")
    if not isinstance(doc.get("build_id"), str) or not _ID_RE.match(doc.get("build_id", "")):
        errs.append("build_id must be 1-128 chars of [A-Za-z0-9._-]")
    items = doc.get("carriers")
    if not isinstance(items, list):
        return errs + ["'carriers' must be a list"]
    seen: set[str] = set()
    for e in items:
        errs.extend(validate_entry(e))
        if isinstance(e, Mapping) and isinstance(e.get("id"), str):
            if e["id"] in seen:
                errs.append(f"duplicate carrier id {e['id']}")
            seen.add(e["id"])
        if verify_files and base_dir is not None and isinstance(e, Mapping) \
                and isinstance(e.get("path"), str) and not validate_entry(e):
            errs.extend(f"{e['id']}: {m}" for m in
                        _verify_file(Path(base_dir), e["path"], e["sha256"], e["size"], "file"))
            for c in e.get("companions", []):
                errs.extend(f"{e['id']}: {m}" for m in
                            _verify_file(Path(base_dir), c["path"], c["sha256"], c["size"], "companion"))
    return errs


def load_manifest(path: str | Path, verify_files: bool = True) -> dict:
    path = Path(path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    errs = validate_manifest(doc, path.parent, verify_files=verify_files)
    if errs:
        raise ManifestError("invalid manifest:\n  " + "\n  ".join(errs))
    return doc


def write_manifest(path: str | Path, build_id: str, carriers: list[dict]) -> dict:
    doc = {"schema": SCHEMA_ID, "build_id": build_id, "carriers": carriers}
    errs = validate_manifest(doc, Path(path).parent, verify_files=True)
    if errs:
        raise ManifestError("refusing to write invalid manifest:\n  " + "\n  ".join(errs))
    Path(path).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc
