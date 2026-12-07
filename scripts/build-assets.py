#!/usr/bin/env python3
"""
Builds NeckBeard's canonical 512x512 serrated tax-stamp verification seals (PNG + SVG).

NeckBeard (Ashy Larry / Ashy Lari) is a DARK-IDENTITY persona:
  - assets/seal.png, assets/seal.svg           -> DARK default (Terminal Obsidian & Signal Emerald)
  - assets/seal-dark.png, assets/seal-dark.svg -> DARK explicit
  - assets/seal-light.png, assets/seal-light.svg -> LIGHT explicit (Gallery Paper & Deep Emerald)

Usage:
  python3 scripts/build-assets.py
  # or:
  uv run --with pillow python3 scripts/build-assets.py
"""

from __future__ import annotations

import base64
import io
import math
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError as exc:
    raise SystemExit(
        "Pillow (PIL) is required to build verification seals. "
        "Run with: uv run --with pillow python3 scripts/build-assets.py"
    ) from exc

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
PORTRAIT_SRC = ASSETS / "logo-dark.png"

SEAL_SIZE = 512
SUPERSAMPLE = 2

THEMES = {
    "dark": {
        "ground": (11, 17, 14, 255),          # #0B110E Terminal Obsidian
        "surface": (19, 30, 24, 255),         # #131E18 Deep Pine Medallion Surface
        "ink": (236, 243, 239, 255),          # #ECF3EF High-Contrast Terminal Ink
        "accent": (16, 185, 129, 255),        # #10B981 NeckBeard Signal Emerald
        "accent2": (56, 189, 248, 255),       # #38BDF8 Boundary Sky Cyan
        "ribbon_fill": (4, 120, 87, 255),     # #047857 Deep Emerald (WCAG AA 5.48:1 w/ #FFF)
        "rim_outline": (236, 243, 239, 55),
        "title": "NeckBeard Verification Seal — 3-Gate Verified (Dark)",
        "aria": "NeckBeard Ashy Larry 512x512 serrated verification seal: Safe, Fast at Load, Done (Dark)",
    },
    "light": {
        "ground": (246, 250, 248, 255),       # #F6FAF8 Crisp Mint-Alabaster Ground
        "surface": (233, 241, 237, 255),      # #E9F1ED Soft Sage Parchment Surface
        "ink": (13, 21, 18, 255),             # #0D1512 Deep Obsidian Ink
        "accent": (5, 150, 105, 255),         # #059669 Vibrant Emerald 600
        "accent2": (2, 132, 199, 255),        # #0284C7 Deep Boundary Sky 600
        "ribbon_fill": (4, 120, 87, 255),     # #047857 Deep Emerald (WCAG AA 5.48:1 w/ #FFF)
        "rim_outline": (13, 21, 18, 64),
        "title": "NeckBeard Verification Seal — 3-Gate Verified (Light)",
        "aria": "NeckBeard Ashy Larry 512x512 serrated verification seal: Safe, Fast at Load, Done (Light)",
    },
}

TOP_LABEL = "NECKBEARD · ASHY LARRY"
BOTTOM_LABEL = "3-GATE VERIFIED"


def _assert_not_symlink(path: Path) -> None:
    if path.is_symlink():
        raise SystemExit(f"Refusing symlink path: {path}")
    for parent in path.parents:
        if parent == ROOT:
            break
        if parent.is_symlink():
            raise SystemExit(f"Refusing symlink ancestor: {parent}")


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    def _channel(c: int) -> float:
        s = c / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    r, g, b = rgb
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def _contrast_ratio(rgb1: tuple[int, int, int], rgb2: tuple[int, int, int]) -> float:
    l1 = _relative_luminance(rgb1)
    l2 = _relative_luminance(rgb2)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def load_mono_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    linux_paths = (
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf",
            "/usr/share/fonts/liberation-mono/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
            "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
            "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf",
        ]
    )
    windows_paths = (
        ["C:/Windows/Fonts/consolab.ttf", "C:/Windows/Fonts/consola.ttf"]
        if bold
        else ["C:/Windows/Fonts/consola.ttf"]
    )
    candidates = [
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New Bold.ttf" if bold else "/Library/Fonts/Courier New.ttf",
        "/System/Library/Fonts/Supplemental/Courier New Bold.ttf"
        if bold
        else "/System/Library/Fonts/Supplemental/Courier New.ttf",
        *linux_paths,
        *windows_paths,
    ]
    for candidate in candidates:
        if os.path.exists(candidate):
            try:
                idx = 1 if (bold and candidate.endswith(".ttc")) else 0
                return ImageFont.truetype(candidate, size=size, index=idx)
            except OSError:
                try:
                    return ImageFont.truetype(candidate, size=size)
                except OSError:
                    continue
    print(
        f"[build-assets] WARNING: no system monospace font found (size={size}, bold={bold}); "
        "falling back to Pillow default font",
        file=sys.stderr,
    )
    return ImageFont.load_default()


def _star4_points(cx: float, cy: float, r_outer: float, r_inner: float) -> list[tuple[float, float]]:
    pts = []
    for i in range(8):
        ang = -math.pi / 2 + i * (math.pi / 4)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def _rosette_points(
    cx: float, cy: float, r_outer: float, notches: int, tooth_depth: float
) -> list[tuple[float, float]]:
    pts = []
    total = notches * 2
    r_inner = r_outer - tooth_depth
    for i in range(total):
        ang = -math.pi / 2 + i * (2 * math.pi / total)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def _encode_png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def wrap_svg_with_png_bytes(png_bytes: bytes, width: int, height: int, title: str, aria: str) -> str:
    uri = "data:image/png;base64," + base64.b64encode(png_bytes).decode("ascii")
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label={quoteattr(aria)}>\n'
        f'  <title>{escape(title)}</title>\n'
        f'  <image href="{uri}" x="0" y="0" width="{width}" height="{height}"/>\n'
        f'</svg>\n'
    )
    root = ET.fromstring(svg.encode("utf-8"))
    if root.tag.rsplit("}", 1)[-1] != "svg":
        raise ValueError(f"Expected <svg> root element, got <{root.tag}>")
    return svg


def load_portrait_sticker(src_path: Path) -> Image.Image:
    _assert_not_symlink(src_path)
    if not src_path.is_file():
        raise SystemExit(f"Missing canonical portrait sticker: {src_path}")
    im = Image.open(src_path).convert("RGBA")
    bbox = im.getchannel("A").getbbox()
    if bbox:
        im = im.crop(bbox)
    return im


def build_seal_png(sticker_img: Image.Image, theme: str = "dark") -> Image.Image:
    """Build canonical 512x512 serrated tax-stamp verification medallion (2x supersampled)."""
    if theme not in THEMES:
        raise ValueError(f"Unsupported theme: {theme}")

    pal = THEMES[theme]
    ribbon_contrast = _contrast_ratio(pal["ribbon_fill"][:3], (255, 255, 255))
    if ribbon_contrast < 4.5:
        raise ValueError(
            f"Theme '{theme}' ribbon_fill fails WCAG AA contrast vs #FFFFFF ({ribbon_contrast:.2f}:1 < 4.5:1)"
        )

    S = SUPERSAMPLE
    W = H = SEAL_SIZE * S
    cx = cy = (SEAL_SIZE // 2) * S

    ground = pal["ground"]
    surface = pal["surface"]
    ink = pal["ink"]
    accent = pal["accent"]
    accent2 = pal["accent2"]
    ribbon_fill = pal["ribbon_fill"]
    rim_outline = pal["rim_outline"]

    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # 1. Outer 36-tooth serrated tax-stamp rosette (rOuter=238, rValley=222, toothDepth=16)
    rosette = _rosette_points(cx, cy, 238 * S, 36, 16 * S)
    draw.polygon(rosette, fill=accent)

    # 2. Inner verification ring band
    r_band = 210 * S
    draw.ellipse([cx - r_band, cy - r_band, cx + r_band, cy + r_band], fill=ground)

    r_ring1 = 203 * S
    draw.ellipse([cx - r_ring1, cy - r_ring1, cx + r_ring1, cy + r_ring1], outline=accent2, width=5 * S)

    r_ring2 = 182 * S
    draw.ellipse([cx - r_ring2, cy - r_ring2, cx + r_ring2, cy + r_ring2], outline=accent, width=int(2.5 * S))

    # 3. 6 perimeter 4-point stars along the open left/right ring arcs
    #    (2, 3, 4, 8, 9, 10 o'clock — omitted behind top & bottom pills so zero clipping)
    for i in (0, 1, 5, 6, 7, 11):
        ang = i * (2 * math.pi / 12)
        sx = cx + math.cos(ang) * (192.5 * S)
        sy = cy + math.sin(ang) * (192.5 * S)
        star_col = accent2 if i in (0, 6) else accent
        draw.polygon(_star4_points(sx, sy, 8.0 * S, 2.8 * S), fill=star_col)

    # 4. Centerpiece circular portrait medallion
    med_cx, med_cy = cx, 256 * S
    r_med = 156 * S
    draw.ellipse([med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med], fill=surface)

    # Preserve canonical portrait aspect ratio, clip to r=150, and alpha-composite over `surface`
    r_clip = 150 * S
    portrait_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    target_h = int(268 * S)
    scale = target_h / float(sticker_img.height)
    char_w = max(1, int(round(sticker_img.width * scale)))
    char_h = max(1, int(round(sticker_img.height * scale)))
    char_resized = sticker_img.resize((char_w, char_h), Image.Resampling.LANCZOS)
    px = int(med_cx - char_w // 2)
    py = int(med_cy - char_h // 2)
    portrait_layer.alpha_composite(char_resized, (px, py))

    clip_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(clip_mask).ellipse(
        [med_cx - r_clip, med_cy - r_clip, med_cx + r_clip, med_cy + r_clip],
        fill=255,
    )
    r_ch, g_ch, b_ch, a_ch = portrait_layer.split()
    clipped_alpha = Image.composite(a_ch, Image.new("L", (W, H), 0), clip_mask)
    clipped_portrait = Image.merge("RGBA", (r_ch, g_ch, b_ch, clipped_alpha))
    img.alpha_composite(clipped_portrait)

    # Crisp 4.5px primary-accent outer rim + subtle 1.5px inner hairline
    draw.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        outline=accent,
        width=int(4.5 * S),
    )
    r_inner_rim = 149 * S
    draw.ellipse(
        [med_cx - r_inner_rim, med_cy - r_inner_rim, med_cx + r_inner_rim, med_cy + r_inner_rim],
        outline=rim_outline,
        width=int(1.5 * S),
    )

    # 5. Top Identity Pill: x=103..409 (w=306, h=40, rx=20), y=54..94
    top_w, top_h = 306 * S, 40 * S
    top_x = cx - top_w // 2
    top_y = 54 * S
    draw.rounded_rectangle(
        [top_x, top_y, top_x + top_w, top_y + top_h],
        radius=20 * S,
        fill=ground,
        outline=accent,
        width=3 * S,
    )
    f_top = load_mono_font(15 * S, bold=True)
    tb = draw.textbbox((0, 0), TOP_LABEL, font=f_top)
    tw, th = tb[2] - tb[0], tb[3] - tb[1]
    draw.text(
        (cx - tw / 2 - tb[0], top_y + (top_h - th) / 2 - tb[1]),
        TOP_LABEL,
        fill=ink,
        font=f_top,
    )

    # 6. Bottom Verification Ribbon Pill: x=100..412 (w=312, h=44, rx=22), y=406..450
    bot_w, bot_h = 312 * S, 44 * S
    bot_x = cx - bot_w // 2
    bot_y = 406 * S
    draw.rounded_rectangle(
        [bot_x, bot_y, bot_x + bot_w, bot_y + bot_h],
        radius=22 * S,
        fill=ribbon_fill,
        outline=ground,
        width=int(3.5 * S),
    )
    f_bot = load_mono_font(16 * S, bold=True)
    bb = draw.textbbox((0, 0), BOTTOM_LABEL, font=f_bot)
    bw, bh = bb[2] - bb[0], bb[3] - bb[1]
    check_w = 14 * S
    star_w = 14 * S
    gap = 11 * S
    total_w = check_w + gap + bw + gap + star_w
    start_x = cx - total_w / 2
    mid_y = bot_y + bot_h / 2

    # Geometric vector checkmark (left)
    ck_x = start_x
    draw.line(
        [
            (ck_x, mid_y + 1 * S),
            (ck_x + 4.5 * S, mid_y + 5.5 * S),
            (ck_x + 13 * S, mid_y - 5.5 * S),
        ],
        fill=(255, 255, 255, 255),
        width=int(2.8 * S),
        joint="curve",
    )
    # Centered bold uppercase monospace label
    text_x = start_x + check_w + gap
    draw.text(
        (text_x - bb[0], mid_y - bh / 2 - bb[1]),
        BOTTOM_LABEL,
        fill=(255, 255, 255, 255),
        font=f_bot,
    )
    # Geometric vector 4-point star (right)
    star_cx = text_x + bw + gap + star_w / 2
    draw.polygon(_star4_points(star_cx, mid_y, 7.2 * S, 2.5 * S), fill=(255, 255, 255, 255))

    return img.resize((SEAL_SIZE, SEAL_SIZE), Image.Resampling.LANCZOS)


def _write_bytes_safe(path: Path, payload: bytes) -> None:
    _assert_not_symlink(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    _assert_not_symlink(tmp)
    tmp.write_bytes(payload)
    os.replace(tmp, path)


def main() -> None:
    _assert_not_symlink(ASSETS)
    ASSETS.mkdir(parents=True, exist_ok=True)
    sticker = load_portrait_sticker(PORTRAIT_SRC)

    rendered_png: dict[str, bytes] = {}
    rendered_svg: dict[str, bytes] = {}

    for theme in ("dark", "light"):
        pal = THEMES[theme]
        seal_img = build_seal_png(sticker, theme=theme)
        png_bytes = _encode_png_bytes(seal_img)
        svg_text = wrap_svg_with_png_bytes(
            png_bytes,
            SEAL_SIZE,
            SEAL_SIZE,
            pal["title"],
            pal["aria"],
        )
        rendered_png[theme] = png_bytes
        rendered_svg[theme] = svg_text.encode("utf-8")

    # Dark-identity persona: seal.{png,svg} = DARK default, seal-dark.* = DARK, seal-light.* = LIGHT
    outputs = {
        ASSETS / "seal.png": rendered_png["dark"],
        ASSETS / "seal.svg": rendered_svg["dark"],
        ASSETS / "seal-dark.png": rendered_png["dark"],
        ASSETS / "seal-dark.svg": rendered_svg["dark"],
        ASSETS / "seal-light.png": rendered_png["light"],
        ASSETS / "seal-light.svg": rendered_svg["light"],
    }
    for out_path, payload in outputs.items():
        _write_bytes_safe(out_path, payload)

    print(
        "Built NeckBeard 512x512 serrated tax-stamp verification seals "
        f"(dark default: {len(rendered_png['dark'])} B PNG / {len(rendered_svg['dark'])} B SVG; "
        f"light: {len(rendered_png['light'])} B PNG / {len(rendered_svg['light'])} B SVG)."
    )


if __name__ == "__main__":
    main()
