"""The README images in docs/assets/ (made by docs/assets/make_assets.py from a real ``python -m mast.demo`` run)."""
from __future__ import annotations

import importlib.util
import io
import re
import struct
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ASSETS = REPO / "docs" / "assets"
README = REPO / "README.md"
REQUIRED = ("demo.gif", "architecture.svg", "envelope.png", "social-preview.png", "make_assets.py", "README.md",
            "demo-capture.txt", "github-about.txt")
HEX_RE = re.compile(r"\b[0-9a-f]{12,}\b")


def _gen():
    spec = importlib.util.spec_from_file_location("make_assets", ASSETS / "make_assets.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)   # stdlib only at import time (Pillow is imported inside the renderers)
    return mod


def _png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()[:24]
    assert data[:8] == b"\x89PNG\r\n\x1a\n", path
    return struct.unpack(">II", data[16:24])


def _gif_info(path: Path) -> tuple[int, int, int, int]:
    """(width, height, frames, total delay in ms) from the GIF's own blocks."""
    b = path.read_bytes()
    assert b[:6] in (b"GIF87a", b"GIF89a"), b[:6]
    w, h, flags = struct.unpack("<HHB", b[6:11])
    i = 13 + (3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0)
    frames = delay = 0

    def skip_subblocks(j: int) -> int:
        while b[j]:
            j += b[j] + 1
        return j + 1

    while i < len(b):
        tag = b[i]
        if tag == 0x3B:
            break
        if tag == 0x21:
            if b[i + 1] == 0xF9:
                delay += 10 * struct.unpack("<H", b[i + 4:i + 6])[0]
            i = skip_subblocks(i + 2)
        elif tag == 0x2C:
            frames += 1
            lflags = b[i + 9]
            i += 10 + (3 * 2 ** ((lflags & 7) + 1) if lflags & 0x80 else 0)
            i = skip_subblocks(i + 1)   # LZW minimum code size, then the data sub-blocks
        else:
            raise AssertionError(f"unexpected GIF block 0x{tag:02x} at {i}")
    return w, h, frames, delay


def test_readme_assets_files_exist():
    missing = [n for n in REQUIRED if not (ASSETS / n).is_file() or not (ASSETS / n).stat().st_size]
    assert not missing, missing


def test_readme_assets_gif_is_an_animation_in_bounds():
    path = ASSETS / "demo.gif"
    assert path.stat().st_size < 3 * 1024 * 1024
    w, h, frames, delay = _gif_info(path)
    assert 700 <= w <= 1000 and h <= 900, (w, h)        # readable at 800 px: no heavy down-scaling
    assert frames >= 10, frames
    assert 10_000 <= delay <= 25_000, delay             # a 10-25 s loop


def test_readme_assets_pngs_have_the_right_size():
    assert _png_size(ASSETS / "social-preview.png") == (1280, 640)
    assert (ASSETS / "social-preview.png").stat().st_size < 1024 * 1024   # GitHub's social preview limit
    w, h = _png_size(ASSETS / "envelope.png")
    assert w >= 800 and h >= 300, (w, h)


def test_readme_assets_svg_is_self_contained():
    text = (ASSETS / "architecture.svg").read_text(encoding="utf-8")
    root = ET.fromstring(text)
    assert root.tag.endswith("svg")
    lowered = text.lower()
    for bad in ("<script", "<image", "@import", "@font-face", "url(http", "href=\"http", "<foreignobject"):
        assert bad not in lowered, bad
    assert re.findall(r"https?://[^\"']+", text) == ["http://www.w3.org/2000/svg"]
    # an opaque background card, so the diagram reads the same in GitHub's light and dark themes
    rect = next(e for e in root if e.tag.endswith("rect"))
    vb = root.get("viewBox").split()
    assert (rect.get("width"), rect.get("height")) == (vb[2], vb[3]) and rect.get("fill") == "#ffffff"


def test_readme_assets_readme_references_resolve():
    text = README.read_text(encoding="utf-8")
    for name in ("docs/assets/demo.gif", "docs/assets/architecture.svg", "docs/assets/envelope.png"):
        assert name in text, name
    targets = re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r"""src=["']([^"']+)["']""", text)
    slugs = {re.sub(r"[^\w\- ]", "", h.strip().lower()).replace(" ", "-")
             for h in re.findall(r"^#{1,6} (.+)$", text, re.M)}
    bad = []
    for t in targets:
        if re.match(r"[a-z]+:", t):
            continue
        path, _, anchor = t.partition("#")
        if path and not (REPO / path).exists():
            bad.append(t)
        elif not path and anchor not in slugs:
            bad.append(t)
    assert not bad, bad


def test_readme_assets_capture_comes_from_mast_demo():
    """The committed capture is a mast.demo run: a fresh run gives the same lines (hashes and tokens aside).

    If this fails after a change to the demo or the gateway output, regenerate: see docs/assets/README.md."""
    import mast.demo as demo
    gen = _gen()
    buf = io.StringIO()
    assert demo.run(out=buf) == 0
    fresh = HEX_RE.sub("<hex>", gen.sanitize(buf.getvalue())).splitlines()
    committed = HEX_RE.sub("<hex>", (ASSETS / "demo-capture.txt").read_text(encoding="utf-8")).splitlines()
    assert committed == fresh
    assert '"-m", "mast.demo"' in (ASSETS / "make_assets.py").read_text(encoding="utf-8")


def test_readme_assets_nothing_private():
    gen = _gen()
    assert gen.private_hits("/Users/someone/x and 10.0.0.12") == ["/Users/", "10.0.0.12"]
    assert gen.sanitize("in /tmp/mast-demo-ab12_x\n") == "in /tmp/mast-demo-…\n"
    for name in ("demo-capture.txt", "architecture.svg", "github-about.txt", "README.md"):
        assert gen.private_hits((ASSETS / name).read_text(encoding="utf-8")) == [], name
    assert gen.private_hits(README.read_text(encoding="utf-8")) == []


def test_readme_assets_github_about():
    text = (ASSETS / "github-about.txt").read_text(encoding="utf-8")
    desc_part, _, topics_part = text.partition("Topics:")
    desc = [ln for ln in desc_part.splitlines() if ln.strip() and ln.strip() != "Description:"]
    assert len(desc) == 1 and 40 <= len(desc[0]) <= 200, desc
    topics = topics_part.split()
    assert 8 <= len(topics) <= 12 and len(set(topics)) == len(topics), topics
    assert all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,49}", t) for t in topics), topics


@pytest.mark.parametrize("name", ["envelope.png", "social-preview.png"])
def test_readme_assets_png_is_not_huge(name):
    assert (ASSETS / name).stat().st_size < 1024 * 1024
