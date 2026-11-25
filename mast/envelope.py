"""The Mast envelope: a deterministic, reversible rendering of untrusted text.

Guarantee (proved by property tests in ``tests/gateway/test_gw_envelope*.py``):
for ANY input string, the rendered block has exactly one opening and one closing
boundary line at column 0, every other line inside it starts with ``"│ "``, no line
break of any Unicode flavour survives inside a content line, and
:func:`unescape_lines` reproduces the shown input exactly.

Escaping inside the block (see ``docs/ENVELOPE.md``):

* every content line is prefixed with ``"│ "`` (U+2502 + space);
* characters in :data:`ESCAPED_CODEPOINTS` (C0/C1 controls except TAB, DEL, bidi
  controls, zero-width and other invisible format characters, Unicode line and
  paragraph separators, variation selectors, tag characters, lone surrogates,
  noncharacters) become ``\\u{XXXX}``;
* ``<|`` / ``|>`` become ``<\\u{7C}`` / ``\\u{7C}>``;
* ``MAST-DATA`` becomes ``MAST\\u{2010}DATA``;
* a backslash that is followed by ``u{`` becomes ``\\u{005C}`` (so every ``\\u{..}``
  in the block is an escape Mast wrote, without doubling ordinary backslashes);
* ``⟦`` (U+27E6) becomes ``\\u{27E6}`` so content can never forge a quarantine handle;
* line breaks: LF splits lines. CR is a C0 control and is shown as ``\\u{000D}``,
  except when the shown text uses CRLF for every line break (and has no other CR or
  LF): then CRLF splits lines and the trusted header carries ``[mast] eol=crlf``.
"""
from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from typing import Iterable, Sequence

BAR = "│ "  # "│ "
OPEN_PREFIX = "<<<MAST-DATA "
CLOSE_SUFFIX = ">>>"
HEADER_PREFIX = "[mast] "
HANDLE_OPEN = "⟦"  # ⟦
HANDLE_CLOSE = "⟧"  # ⟧

# Invisible / format characters (made visible here; mast.semantic drops the same set and more
# before scoring, so the two lists cannot drift: tests/semantic checks the inclusion).
INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),  # soft hyphen (invisible)
    (0x034F, 0x034F),  # combining grapheme joiner
    (0x061C, 0x061C),  # Arabic letter mark (bidi)
    (0x115F, 0x1160),  # Hangul fillers (invisible)
    (0x180E, 0x180E),  # Mongolian vowel separator
    (0x200B, 0x200F),  # ZWSP, ZWNJ, ZWJ, LRM, RLM
    (0x202A, 0x202E),  # bidi embeddings/overrides
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0x2066, 0x206F),  # bidi isolates + deprecated format characters
    (0x3164, 0x3164),  # Hangul filler
    (0xFE00, 0xFE0F),  # variation selectors (payload smuggling)
    (0xFEFF, 0xFEFF),  # BOM / ZWNBSP
    (0xFFA0, 0xFFA0),  # halfwidth Hangul filler
    (0xFFF9, 0xFFFB),  # interlinear annotation controls
    (0xE0000, 0xE007F),  # tag characters (ASCII smuggling)
    (0xE0100, 0xE01EF),  # variation selectors supplement (payload smuggling)
)

_RANGES: tuple[tuple[int, int], ...] = (
    (0x0000, 0x0008),  # C0 (TAB 0x09 kept)
    (0x000A, 0x001F),  # C0 incl. LF/VT/FF/CR/FS/GS/RS (LF never survives line splitting)
    (0x007F, 0x009F),  # DEL + C1 (incl. NEL U+0085)
    (0x2028, 0x2029),  # line sep, paragraph sep
    (0xD800, 0xDFFF),  # lone surrogates
    (0xFFFE, 0xFFFF),  # noncharacters
) + INVISIBLE_RANGES

ESCAPED_CODEPOINTS: frozenset[int] = frozenset(
    cp for lo, hi in _RANGES for cp in range(lo, hi + 1))


def _class() -> str:
    parts = []
    for lo, hi in _RANGES:
        parts.append(re.escape(chr(lo)) if lo == hi
                     else f"{re.escape(chr(lo))}-{re.escape(chr(hi))}")
    return "[" + "".join(parts) + "]"


_ESCAPE_RE = re.compile(
    r"MAST-DATA"            # boundary keyword
    r"|\\(?=u\{)"           # backslash that would start an escape sequence
    r"|(?<=<)\|"            # chat-template marker <|
    r"|\|(?=>)"             # chat-template marker |>
    r"|⟦"              # quarantine handle opener
    r"|" + _class())

_UNESCAPE_RE = re.compile(r"MAST\\u\{2010\}DATA|\\u\{([0-9A-F]{1,6})\}")


def _escape_match(m: re.Match[str]) -> str:
    s = m.group(0)
    if s == "MAST-DATA":
        return "MAST\\u{2010}DATA"
    if s == "|":
        return "\\u{7C}"
    return "\\u{%04X}" % ord(s)


def _unescape_match(m: re.Match[str]) -> str:
    if m.group(1) is None:
        return "MAST-DATA"
    cp = int(m.group(1), 16)
    return chr(cp) if cp <= 0x10FFFF else m.group(0)


def escape_line(line: str) -> str:
    """Escape one line (the caller has already split on line breaks)."""
    return _ESCAPE_RE.sub(_escape_match, line)


def unescape_line(line: str) -> str:
    """Inverse of :func:`escape_line`."""
    return _UNESCAPE_RE.sub(_unescape_match, line)


def detect_eol(text: str) -> str:
    """``"crlf"`` when every line break in ``text`` is CRLF and there is at least one
    and no other CR or LF; else ``"lf"``."""
    n_crlf = text.count("\r\n")
    if n_crlf and text.count("\r") == n_crlf and text.count("\n") == n_crlf:
        return "crlf"
    return "lf"


def escape_text(text: str, eol: str | None = None) -> tuple[list[str], str]:
    """Split ``text`` into escaped content lines (without the ``│ `` prefix).

    Returns ``(lines, eol)``. There is always at least one line (``""`` -> ``[""]``)
    so the empty string and a lone line break stay distinguishable.
    """
    if eol is None:
        eol = detect_eol(text)
    sep = "\r\n" if eol == "crlf" else "\n"
    return [escape_line(x) for x in text.split(sep)], eol


def unescape_lines(lines: Iterable[str], eol: str = "lf") -> str:
    """Inverse of :func:`escape_text` (lines without the ``│ `` prefix)."""
    sep = "\r\n" if eol == "crlf" else "\n"
    return sep.join(unescape_line(x) for x in lines)


def sha256_text(text: str) -> str:
    """sha256 hex of the raw UTF-8 bytes (lone surrogates encoded as-is)."""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def new_token() -> str:
    return secrets.token_hex(16)


_HDR_SAFE = re.compile(r"[^A-Za-z0-9_.:/@+\-]")


def header_value(value: object) -> str:
    """Render a value for a trusted header field: anything outside a small safe
    alphabet (spaces, ``=``, line breaks, non-ASCII) becomes ``\\u{XXXX}``, so an
    upstream-chosen tool name can never add fields or lines to a header."""
    s = str(value)
    if s == "":
        return "-"
    return _HDR_SAFE.sub(lambda m: "\\u{%04X}" % ord(m.group(0)), s)


@dataclass(frozen=True)
class FindingView:
    """What the header shows about one indicator finding."""
    rule_id: str
    family: str
    offset: int
    length: int
    severity: str


MAX_FINDING_LINES = 16


def header_lines(*, tool: str, call_id: str, text_sha256: str, chars: int,
                 shown: tuple[int, int], truncated: bool, status: str,
                 findings: Sequence[FindingView] = (), notes: Sequence[str] = (),
                 eol: str = "lf", findings_total: int | None = None) -> list[str]:
    """The trusted header lines of one envelope. ``notes`` are already-formatted
    trusted lines (Mast writes them; each must start with ``[mast] ``)."""
    total = len(findings) if findings_total is None else findings_total
    out = [f"{HEADER_PREFIX}tool={header_value(tool)} call={header_value(call_id)} "
           f"channel=untrusted sha256={text_sha256} chars={chars} "
           f"shown={shown[0]}-{shown[1]} truncated={'true' if truncated else 'false'} "
           f"status={header_value(status)} findings={total}"]
    for f in findings[:MAX_FINDING_LINES]:
        out.append(f"{HEADER_PREFIX}finding rule={header_value(f.rule_id)} "
                   f"family={header_value(f.family)} at={int(f.offset)} "
                   f"len={int(f.length)} severity={header_value(f.severity)}")
    if total > MAX_FINDING_LINES:
        out.append(f"{HEADER_PREFIX}findings_more={total - MAX_FINDING_LINES}")
    if eol == "crlf":
        out.append(f"{HEADER_PREFIX}eol=crlf")
    for n in notes:
        if not n.startswith(HEADER_PREFIX) or "\n" in n or "\r" in n:
            raise ValueError(f"bad trusted note line: {n!r}")
        out.append(n)
    return out


def block(token: str, inner_lines: Sequence[str]) -> list[str]:
    """Boundary lines around already-escaped inner lines (each gets ``│ ``)."""
    if not re.fullmatch(r"[0-9a-f]{8,64}", token):
        raise ValueError("token must be lowercase hex")
    return ([f"{OPEN_PREFIX}{token}"] + [BAR + x for x in inner_lines]
            + [f"MAST-DATA {token}{CLOSE_SUFFIX}"])


def render(text: str, *, tool: str, call_id: str, status: str = "ok",
           findings: Sequence[FindingView] = (), notes: Sequence[str] = (),
           shown: tuple[int, int] | None = None, token: str | None = None,
           full_text: str | None = None, findings_total: int | None = None) -> str:
    """Render one complete envelope (header + block) for ``text``.

    ``text`` is the part that is shown. When it is a slice of a longer original,
    pass the original as ``full_text`` and the slice bounds as ``shown``: the
    header's sha256 / chars describe ``full_text`` and ``truncated`` is computed.
    """
    original = text if full_text is None else full_text
    if shown is None:
        shown = (0, len(text))
    if original[shown[0]:shown[1]] != text:
        raise ValueError("shown range does not match the shown text")
    lines, eol = escape_text(text)
    hdr = header_lines(tool=tool, call_id=call_id, text_sha256=sha256_text(original),
                       chars=len(original), shown=shown,
                       truncated=shown != (0, len(original)), status=status,
                       findings=findings, notes=notes, eol=eol,
                       findings_total=findings_total)
    return "\n".join(hdr + block(token or new_token(), lines))


# --- parsing (for consumers and tests) -----------------------------------------

@dataclass
class Parsed:
    header: dict[str, str]
    findings: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    token: str = ""
    inner: list[str] = field(default_factory=list)  # block lines without "│ "
    eol: str = "lf"

    @property
    def text(self) -> str:
        """The un-escaped shown content (exact inverse of the escaping)."""
        return unescape_lines(self.inner, self.eol)


class EnvelopeError(ValueError):
    pass


def _kv(line: str) -> dict[str, str]:
    out = {}
    for part in line[len(HEADER_PREFIX):].split(" "):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k] = v
    return out


def parse(rendered: str) -> Parsed:
    """Parse one envelope produced by :func:`render` (strict)."""
    lines = rendered.split("\n")
    i = 0
    if not lines or not lines[0].startswith(HEADER_PREFIX + "tool="):
        raise EnvelopeError("missing [mast] header line")
    p = Parsed(header=_kv(lines[0]))
    i = 1
    while i < len(lines) and lines[i].startswith(HEADER_PREFIX):
        ln = lines[i]
        if ln.startswith(HEADER_PREFIX + "finding "):
            p.findings.append(_kv(ln.replace("finding ", "", 1)))
        elif ln == HEADER_PREFIX + "eol=crlf":
            p.eol = "crlf"
        else:
            p.notes.append(ln)
        i += 1
    if i >= len(lines) or not lines[i].startswith(OPEN_PREFIX):
        raise EnvelopeError("missing opening boundary")
    p.token = lines[i][len(OPEN_PREFIX):]
    close = f"MAST-DATA {p.token}{CLOSE_SUFFIX}"
    i += 1
    while i < len(lines) and lines[i] != close:
        if not lines[i].startswith(BAR):
            raise EnvelopeError(f"line {i} inside the block lacks the bar prefix")
        p.inner.append(lines[i][len(BAR):])
        i += 1
    if i >= len(lines):
        raise EnvelopeError("missing closing boundary")
    if i != len(lines) - 1:
        raise EnvelopeError("trailing lines after the closing boundary")
    return p


def unescape_block(rendered: str) -> str:
    """The original shown text of an envelope (header + block) Mast rendered."""
    return parse(rendered).text
