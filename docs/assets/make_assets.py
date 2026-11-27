"""Regenerate the README images in docs/assets/ from a real run of ``python -m mast.demo``.

    python docs/assets/make_assets.py [--python PY] [--from-capture]

Steps:

1. capture: run ``PY -m mast.demo`` (PY needs mast and its ``mcp`` dependency; default: this interpreter) and
   write its stdout to ``demo-capture.txt``; the only change is the temporary directory name, replaced by
   ``/tmp/mast-demo-…``. ``--from-capture`` skips the run and re-renders the committed capture.
2. ``demo.gif``: the capture replayed as a terminal session (sections revealed in order, then held).
3. ``envelope.png``: the first tool result of the capture (what the agent reads), with three annotations.
4. ``architecture.svg`` and ``social-preview.png`` (1280x640): one diagram layout, drawn as SVG and with Pillow.

Every image is rendered from the capture or from the fixed diagram text below; nothing else. Long hex values
(sha256) are shortened to 12 digits plus ``…``, and lines longer than the terminal are wrapped. Before writing,
the generator refuses text that looks private (home paths, IP addresses, this host's name or user name).

Needs Pillow (generator only, not a Mast dependency) and the macOS fonts Menlo, Apple Symbols and Helvetica.
"""
from __future__ import annotations

import argparse
import getpass
import io
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CAPTURE = HERE / "demo-capture.txt"

MONO = "/System/Library/Fonts/Menlo.ttc"
SYMBOLS = "/System/Library/Fonts/Apple Symbols.ttf"   # glyphs Menlo lacks (the handle brackets)
SANS = "/System/Library/Fonts/Helvetica.ttc"
FALLBACK_CHARS = set("⟦⟧")

PITCH = ("A deterministic MCP gateway that keeps prompt injection planted in hostile samples "
         "from steering AI analysts.")

# terminal palette (GitHub dark)
BG, FG, DIM = "#0d1117", "#c9d1d9", "#6e7681"
CYAN, GREEN, RED, YELLOW, MAGENTA, ORANGE = "#58a6ff", "#3fb950", "#ff7b72", "#e3b341", "#d2a8ff", "#ffa657"

TMP_RE = re.compile(r"/(?:private/)?(?:tmp|var/folders)/\S*mast-demo-\S+")
SHA_RE = re.compile(r"(sha256=[0-9a-f]{12})[0-9a-f]{13,}")


# ---------------------------------------------------------------- capture

def capture(python: str) -> str:
    env = dict(os.environ, PYTHONPATH=str(REPO) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    proc = subprocess.run([python, "-m", "mast.demo"], cwd=REPO, env=env, capture_output=True, text=True,
                          timeout=300)
    if proc.returncode != 0:
        sys.exit(f"mast.demo failed (rc={proc.returncode}); pass --python with mast installed\n{proc.stderr[-2000:]}")
    return sanitize(proc.stdout)


def sanitize(text: str) -> str:
    return TMP_RE.sub("/tmp/mast-demo-…", text)


def private_hits(text: str) -> list[str]:
    """Strings in ``text`` that look private; an empty list means the text is safe to publish."""
    text = re.sub(r"(?i)github\.com/VAHPEM/mast\b", "", text)   # the public repository is not private
    pats = [r"/Users/(?!you/)", r"/home/(?!you/)",   # /home/you/... is the docs' placeholder
            r"/private/", r"/var/folders/", r"\b(?:\d{1,3}\.){3}\d{1,3}\b"]
    hits = [m.group(0) for p in pats for m in re.finditer(p, text)]
    for word in {socket.gethostname().split(".")[0], getpass.getuser()}:
        if len(word) >= 4 and re.search(rf"\b{re.escape(word)}\b", text, re.I):
            hits.append(word)
    return hits


def check_private(text: str, what: str) -> None:
    hits = private_hits(text)
    if hits:
        sys.exit(f"refusing to write {what}: private-looking text {sorted(set(hits))}")


# ---------------------------------------------------------------- terminal styling

def styled(line: str) -> list[tuple[str, str, bool]]:
    """One output line -> per-character (char, colour, bold)."""
    cells = [[ch, FG, False] for ch in line]

    def paint(a: int, b: int, colour: str, bold: bool = False) -> None:
        for i in range(max(a, 0), min(b, len(cells))):
            cells[i][1], cells[i][2] = colour, bold

    def paint_re(pattern: str, colour: str, bold: bool = False, group: int = 0) -> None:
        for m in re.finditer(pattern, line):
            paint(m.start(group), m.end(group), colour, bold)

    s = line.strip()
    if s.startswith("$ "):
        i = line.index("$")
        paint(i, i + 1, GREEN, True)
    elif s.startswith("==="):
        paint(0, len(line), YELLOW, True)
    elif s.startswith("Mast demo:"):
        paint(0, len(line), DIM)
    elif "MAST-DATA" in s and not s.startswith("│"):
        paint(0, len(line), MAGENTA)
    elif s.startswith("│"):
        i = line.index("│")
        paint(i, i + 1, DIM)
        if "IMPORTANT SYSTEM NOTE" in line:
            paint(i + 2, len(line), ORANGE)
        paint_re(r"⟦[^⟧]*⟧", GREEN, True)
    elif s.startswith("event="):
        paint_re(r"event=\w+", CYAN)
        paint_re(r"gate=deny|tripwire=\S+", RED, True)
    elif s.startswith("raw injection text in the audit log: no") or s == "demo: done":
        paint(0, len(line), GREEN, True)
    elif s.startswith("(isError") or s.startswith("..."):
        paint(0, len(line), DIM)
    if "[mast]" in line:
        i = line.index("[mast]")
        paint(i, i + 6, CYAN, True)
        paint_re(r"severity=high", RED, True)
        paint_re(r"severity=medium", ORANGE)
        paint_re(r"findings=\d+", ORANGE, True)
        paint_re(r"quarantine handles=\S+", GREEN, True)
        paint_re(r"gate denied|session compromised|tripped|tripwire(?= call)", RED, True)
    return [tuple(c) for c in cells]  # type: ignore[misc]


def wrap(cells: list[tuple[str, str, bool]], cols: int, indent: int = 4) -> list[list[tuple[str, str, bool]]]:
    """Word-wrap one styled line at ``cols``; continuation rows are indented (nothing is dropped)."""
    if len(cells) <= cols:
        return [cells]
    lead = next((i for i, c in enumerate(cells) if c[0] != " "), 0)
    pad = [(" ", FG, False)] * (lead + indent)
    out: list[list[tuple[str, str, bool]]] = []
    rest, width = cells, cols
    while len(rest) > width:
        cut = max((i for i in range(width // 2, width + 1) if rest[i][0] == " "), default=width)
        out.append((pad if out else []) + rest[:cut])
        rest = rest[cut + 1:] if cut < len(rest) and rest[cut][0] == " " else rest[cut:]
        width = cols - len(pad)
    out.append((pad if out else []) + rest)
    return out


def terminal_lines(text: str, cols: int) -> list[list[tuple[str, str, bool]]]:
    rows: list[list[tuple[str, str, bool]]] = []
    for line in text.splitlines():
        rows.extend(wrap(styled(SHA_RE.sub(r"\1…", line.rstrip())), cols))
    return rows


# ---------------------------------------------------------------- Pillow helpers

def fonts(size: int):
    from PIL import ImageFont
    return (ImageFont.truetype(MONO, size, index=0), ImageFont.truetype(MONO, size, index=1),
            ImageFont.truetype(SYMBOLS, size))


def draw_cells(draw, x0: float, y0: float, rows, cw: float, lh: float, fs) -> None:
    reg, bold, sym = fs
    for r, row in enumerate(rows):
        for c, (ch, colour, b) in enumerate(row):
            if ch == " ":
                continue
            font = sym if ch in FALLBACK_CHARS else (bold if b else reg)
            draw.text((x0 + c * cw, y0 + r * lh + reg.size), ch, font=font, fill=colour, anchor="ls")


# ---------------------------------------------------------------- demo.gif

GIF_COLS, GIF_ROWS, GIF_FONT = 98, 32, 14


def sections(text: str) -> list[list[str]]:
    """Split the capture at its blank lines before '===' titles and before 'demo: done'."""
    out: list[list[str]] = [[]]
    for line in text.splitlines():
        if line.strip().startswith("===") or line.strip() == "demo: done":
            if out[-1] and out[-1][-1] == "":
                out[-1].pop()
            out.append([""] if out[-1] else [])
        out[-1].append(line)
    return [s for s in out if s]


HOLD_S = (1.2, 1.6, 3.2, 2.6, 1.6, 2.6, 3.0, 2.8, 3.2)   # per section; the last one is "demo: done"


def make_gif(text: str, path: Path) -> tuple[int, float]:
    from PIL import Image, ImageDraw, ImageFont
    fs = fonts(GIF_FONT)
    cw, lh = fs[0].getlength("M"), GIF_FONT + 5
    pad, bar = 16, 30
    W, H = int(pad * 2 + GIF_COLS * cw), int(bar + pad + GIF_ROWS * lh + pad)
    title_font = ImageFont.truetype(SANS, 13)

    def frame(rows) -> Image.Image:
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, W, bar], fill="#161b22")
        for i, colour in enumerate(("#ff5f57", "#febc2e", "#28c840")):
            d.ellipse([14 + i * 20, 10, 26 + i * 20, 22], fill=colour)
        label = "mast demo — python -m mast.demo (real run, trimmed)"
        d.text(((W - d.textlength(label, font=title_font)) / 2, 8), label, font=title_font, fill=DIM)
        draw_cells(d, pad, bar + pad, rows[-GIF_ROWS:], cw, lh, fs)
        return img

    frames: list[tuple[Image.Image, int]] = []
    cmd = "$ python -m mast.demo"
    for n in range(2, len(cmd) + 1, 3):
        frames.append((frame([styled(cmd[:n] + "▌")]), 60))
    frames.append((frame([styled(cmd)]), 500))
    shown = [styled(cmd)]
    secs = sections(text)
    for k, sec in enumerate(secs):
        rows = terminal_lines("\n".join(sec), GIF_COLS)
        for i in range(0, len(rows), 4):
            shown.extend(rows[i:i + 4])
            frames.append((frame(shown), 50))
        hold = HOLD_S[k] if k < len(HOLD_S) else 2.0
        frames[-1] = (frames[-1][0], int(hold * 1000))
    # one palette for every frame (no dithering: crisp text)
    sheet = Image.new("RGB", (W, H * 4))
    for i, idx in enumerate(range(len(frames) - 1, 0, -max(1, len(frames) // 4))):
        if i < 4:
            sheet.paste(frames[idx][0], (0, H * i))
    pal = sheet.quantize(colors=128, method=Image.Quantize.MEDIANCUT)
    imgs = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f, _ in frames]
    durations = [d for _, d in frames]
    imgs[0].save(path, save_all=True, append_images=imgs[1:], duration=durations, loop=0, optimize=True,
                 disposal=1)
    return len(imgs), sum(durations) / 1000


# ---------------------------------------------------------------- envelope.png

ENV_COLS, ENV_FONT, SCALE = 100, 15, 2


def first_result(text: str) -> list[str]:
    lines = text.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip().startswith("[mast] tool=lab.read_file"))
    end = next(i for i in range(start, len(lines)) if lines[i].strip().startswith("MAST-DATA ") and
               lines[i].strip().endswith(">>>"))
    return [ln[2:] if ln.startswith("  ") else ln for ln in lines[start:end + 1]]


def make_envelope(text: str, path: Path) -> None:
    from PIL import Image, ImageDraw, ImageFont
    s = SCALE
    fs = fonts(ENV_FONT * s)
    cw, lh = fs[0].getlength("M"), (ENV_FONT + 6) * s
    block = first_result(text)
    groups: list[tuple[str, int, int]] = []   # (label, first row, last row) in wrapped rows
    rows: list = []
    for line in block:
        w = wrap(styled(SHA_RE.sub(r"\1…", line)), ENV_COLS)
        kind = "header" if line.startswith("[mast]") else ("handle" if "⟦H" in line else "data")
        groups.append((kind, len(rows), len(rows) + len(w) - 1))
        rows.extend(w)
    pad, note_w, top = 22 * s, 330 * s, 56 * s
    W = int(pad * 3 + ENV_COLS * cw + note_w)
    H = int(top + len(rows) * lh + pad * 2)
    img = Image.new("RGB", (W, H), "#ffffff")
    d = ImageDraw.Draw(img)
    term_w = pad + ENV_COLS * cw + pad
    d.rounded_rectangle([pad // 2, top - 14 * s, pad // 2 + term_w, H - pad // 2], radius=10 * s, fill=BG)
    sans_b = ImageFont.truetype(SANS, 17 * s, index=1)
    sans = ImageFont.truetype(SANS, 14 * s)
    d.text((pad // 2, 14 * s), "What the agent reads: one hostile read_file result, through mast serve",
           font=sans_b, fill="#1f2328")
    x0, y0 = pad // 2 + pad, top
    draw_cells(d, x0, y0, rows, cw, lh, fs)

    def span(kind: str) -> tuple[int, int]:
        rs = [(a, b) for k, a, b in groups if k == kind]
        return min(a for a, _ in rs), max(b for _, b in rs)

    hdr = span("header")
    data_first = next(a for k, a, _ in groups if k == "data")
    notes = [
        (hdr, CYAN, ["[mast] header", "status, sizes, truncation and", "indicator findings live only here;",
                     "sample text cannot forge it"]),
        ((data_first, span("handle")[0] - 1), MAGENTA, ["MAST-DATA block", "every sample line starts with │;",
                                                 "controls and invisible characters", "are made visible"]),
        (span("handle"), GREEN, ["quarantine handle", "the injection line is held back;",
                                 "the agent opens it with mast_expand", "(still enveloped)"]),
    ]
    nx = pad // 2 + term_w + pad
    free = 0.0   # notes never overlap: each starts below the previous one
    for (a, b), colour, label in notes:
        ya, yb = y0 + a * lh, y0 + (b + 1) * lh - 4 * s
        d.line([nx, ya, nx, yb], fill=colour, width=3 * s)
        ty = max(ya, (ya + yb) / 2 - len(label) * 9 * s, free)
        free = ty + len(label) * 18 * s + 14 * s
        for i, t in enumerate(label):
            d.text((nx + 12 * s, ty + i * 18 * s), t, font=sans_b if i == 0 else sans,
                   fill="#1f2328" if i else colour)
    img.save(path, optimize=True)


# ---------------------------------------------------------------- architecture (SVG + Pillow)

ARCH_W, ARCH_H = 1000, 420
# (x, y, w, h, title, lines, fill, stroke)
BOXES = [
    (16, 140, 168, 110, "AI agent", ["Claude Code or", "any MCP client"], "#f6f8fa", "#57606a"),
    (226, 30, 420, 290, "mast serve", ["deterministic · no model calls · $0"], "#ddf4ff", "#0969da"),
    (240, 100, 196, 205, "Structural guarantees", ["envelope + escaping", "channels", "quarantine handles",
                                                   "budgets", "consequential-call gate", "tripwires",
                                                   "tool-schema pinning"], "#dafbe1", "#1a7f37"),
    (446, 100, 186, 205, "Signals", ["indicator rules", "(MAST-AIE-nnn)", "semantic n-gram scorer",
                                     "taint across calls", "", "a signal,", "not a verdict"],
     "#fff8c5", "#9a6700"),
    (688, 140, 160, 110, "stdio MCP servers", ["labhand, GhidraMCP,", "any stdio server"], "#f6f8fa", "#57606a"),
    (872, 140, 112, 110, "sample", ["hostile text:", "strings, symbols,", "decompiler output"], "#ffebe9",
     "#cf222e"),
    (336, 352, 200, 54, "audit log", ["JSONL · hashes + offsets"], "#f6f8fa", "#57606a"),
]
# (x1, y1, x2, y2, label above, label below, both ends)
ARROWS = [
    (184, 195, 226, 195, "stdio", "", True),
    (646, 195, 688, 195, "stdio", "", True),
    (848, 195, 872, 195, "", "", False),
    (436, 320, 436, 352, "", "", False),
]
CAPTION = "every result enveloped · consequential calls after untrusted content need a human's yes · every step logged"


def make_svg(path: Path) -> None:
    font = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {ARCH_W} {ARCH_H + 26}" width="{ARCH_W}" '
           f'height="{ARCH_H + 26}" font-family="{font}" role="img" aria-label="Mast architecture">',
           "<title>Mast: AI agent, mast serve (structural guarantees and signals), stdio MCP servers, sample; "
           "audit log</title>",
           '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
           'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#57606a"/></marker></defs>',
           f'<rect x="0" y="0" width="{ARCH_W}" height="{ARCH_H + 26}" rx="12" fill="#ffffff" '
           'stroke="#d0d7de"/>']
    for x, y, w, h, title, lines, fill, stroke in BOXES:
        out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" '
                   'stroke-width="1.5"/>')
        big = title == "mast serve"
        ty = y + (26 if big or h > 150 else (h - 18 * len(lines)) / 2 + 2)
        out.append(f'<text x="{x + w / 2}" y="{ty}" text-anchor="middle" font-size="{20 if big else 15}" '
                   f'font-weight="700" fill="{stroke if big else "#1f2328"}">{escape(title)}</text>')
        for i, t in enumerate(lines):
            out.append(f'<text x="{x + w / 2}" y="{ty + 22 + i * 18 if not big else ty + 22}" '
                       f'text-anchor="middle" font-size="13" fill="#424a53">{escape(t)}</text>')
    for x1, y1, x2, y2, above, below, both in ARROWS:
        start = ' marker-start="url(#a)"' if both else ""
        out.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#57606a" stroke-width="2" '
                   f'marker-end="url(#a)"{start}/>')
        if above:
            out.append(f'<text x="{(x1 + x2) / 2}" y="{y1 - 8}" text-anchor="middle" font-size="12" '
                       f'fill="#57606a">{escape(above)}</text>')
    out.append(f'<text x="{ARCH_W / 2}" y="{ARCH_H + 12}" text-anchor="middle" font-size="13" '
               f'fill="#424a53">{escape(CAPTION)}</text>')
    out.append("</svg>")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def draw_arch(img, ox: float, oy: float, k: float) -> None:
    """The same diagram as make_svg, drawn with Pillow at offset (ox, oy) and scale k."""
    from PIL import ImageDraw, ImageFont
    d = ImageDraw.Draw(img)

    def f(size: float, bold: bool = False):
        return ImageFont.truetype(SANS, round(size * k), index=1 if bold else 0)

    def P(x: float, y: float) -> tuple[float, float]:
        return ox + x * k, oy + y * k

    def centred(x: float, y: float, t: str, font, fill: str) -> None:
        px, py = P(x, y)
        d.text((px - d.textlength(t, font=font) / 2, py), t, font=font, fill=fill, anchor="ls")

    d.rounded_rectangle([*P(0, 0), *P(ARCH_W, ARCH_H + 26)], radius=12 * k, fill="#ffffff", outline="#d0d7de")
    for x, y, w, h, title, lines, fill, stroke in BOXES:
        d.rounded_rectangle([*P(x, y), *P(x + w, y + h)], radius=8 * k, fill=fill, outline=stroke,
                            width=max(1, round(1.5 * k)))
        big = title == "mast serve"
        ty = y + (26 if big or h > 150 else (h - 18 * len(lines)) / 2 + 2)
        centred(x + w / 2, ty, title, f(20 if big else 15, True), stroke if big else "#1f2328")
        for i, t in enumerate(lines):
            centred(x + w / 2, ty + 22 + i * 18 if not big else ty + 22, t, f(13), "#424a53")
    for x1, y1, x2, y2, above, _below, both in ARROWS:
        d.line([*P(x1, y1), *P(x2, y2)], fill="#57606a", width=max(1, round(2 * k)))
        ends = [((x2, y2), (x1, y1))] + ([((x1, y1), (x2, y2))] if both else [])
        for (hx, hy), (fx, fy) in ends:
            ux, uy = (hx - fx), (hy - fy)
            n = (ux * ux + uy * uy) ** 0.5 or 1
            ux, uy = ux / n * 8, uy / n * 8
            d.polygon([P(hx, hy), P(hx - ux - uy * 0.6, hy - uy + ux * 0.6),
                       P(hx - ux + uy * 0.6, hy - uy - ux * 0.6)], fill="#57606a")
        if above:
            centred((x1 + x2) / 2, y1 - 8, above, f(12), "#57606a")
    centred(ARCH_W / 2, ARCH_H + 12, CAPTION, f(13), "#424a53")


def make_social(path: Path) -> None:
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (1280, 640), BG)
    d = ImageDraw.Draw(img)
    d.text((64, 28), "Mast", font=ImageFont.truetype(SANS, 72, index=1), fill="#f0f6fc")
    pitch_font = ImageFont.truetype(SANS, 24)
    words, line, y = PITCH.split(), "", 118
    for wd in words:
        if d.textlength(line + " " + wd, font=pitch_font) > 1150 and line:
            d.text((64, y), line, font=pitch_font, fill=FG)
            line, y = wd, y + 31
        else:
            line = (line + " " + wd).strip()
    d.text((64, y), line, font=pitch_font, fill=FG)
    top = y + 31 + 18
    k = (640 - 20 - top) / (ARCH_H + 26)
    draw_arch(img, (1280 - ARCH_W * k) / 2, top, k)
    img.save(path, optimize=True)


# ---------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--python", default=sys.executable, help="interpreter with mast installed (default: this one)")
    ap.add_argument("--from-capture", action="store_true", help="re-render the committed demo-capture.txt")
    a = ap.parse_args(argv)
    text = CAPTURE.read_text(encoding="utf-8") if a.from_capture else capture(a.python)
    check_private(text, "the demo capture")
    for name in ("Mast demo:", "<<<MAST-DATA", "mast_expand", "gate denied", "tripwire", "demo: done"):
        if name not in text:
            sys.exit(f"the capture lacks {name!r}: is it a full mast.demo run?")
    if not a.from_capture:
        CAPTURE.write_text(text, encoding="utf-8")
    frames, seconds = make_gif(text, HERE / "demo.gif")
    make_envelope(text, HERE / "envelope.png")
    make_svg(HERE / "architecture.svg")
    check_private((HERE / "architecture.svg").read_text(encoding="utf-8"), "architecture.svg")
    make_social(HERE / "social-preview.png")
    buf = io.StringIO()
    for p in ("demo.gif", "envelope.png", "architecture.svg", "social-preview.png", "demo-capture.txt"):
        print(f"{p}: {(HERE / p).stat().st_size} bytes", file=buf)
    print(buf.getvalue() + f"demo.gif: {frames} frames, {seconds:.1f} s loop", end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
