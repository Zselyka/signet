# -*- coding: utf-8 -*-
"""Generate deterministic Signet brand vector and raster assets.

Outputs:
- system/desktop/assets/signet-mark.svg
- system/desktop/assets/signet-lockup.svg
- system/desktop/assets/signet-{16,32,48,128,256,512}.png
- system/desktop/assets/tray-icon.png (32x32)
- system/desktop/assets/signet.ico (multi-resolution 16, 32, 48, 256)
- system/extension/chrome-mv3/icons/icon{16,48,128}.png

Palette adheres strictly to the Signet Hermes Orange warm-obsidian system:
warm obsidian (#11100F / #161513), hairline border (#2C2926), alabaster
(#F4F1EC), stone crease (#5A554F), and Hermes Orange (#F37021).
"""
from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw

OBSIDIAN_HEX = "#11100F"
SURFACE_HEX = "#161513"
BORDER_HEX = "#2C2926"
STONE_CREASE_HEX = "#5A554F"
ALABASTER_HEX = "#F4F1EC"
HERMES_ORANGE_HEX = "#F37021"

OBSIDIAN_RGBA = (17, 16, 15, 255)
SURFACE_RGBA = (22, 21, 19, 255)
BORDER_RGBA = (44, 41, 38, 255)
STONE_CREASE_RGBA = (90, 85, 79, 255)
ALABASTER_RGBA = (244, 241, 236, 255)
HERMES_ORANGE_RGBA = (243, 112, 33, 255)

ASSETS_DIR = Path(__file__).resolve().parent
REPO_ROOT = ASSETS_DIR.parents[2]
EXTENSION_ICONS_DIR = REPO_ROOT / "system" / "extension" / "chrome-mv3" / "icons"

RASTER_SIZES = (16, 32, 48, 128, 256, 512)
ICO_SIZES = (16, 32, 48, 256)
EXTENSION_ICON_SIZES = (16, 48, 128)


def _diamond_points(cx: float, cy: float, radius: float) -> list[tuple[float, float]]:
    return [
        (cx, cy - radius),
        (cx + radius, cy),
        (cx, cy + radius),
        (cx - radius, cy),
    ]


def _draw_thick_segment(
    draw: ImageDraw.ImageDraw,
    p1: tuple[float, float],
    p2: tuple[float, float],
    width: float,
    colour: tuple[int, int, int, int],
    *,
    round_caps: bool = True,
) -> None:
    """Draw a high-precision antialiased line segment using a rotated quad."""
    x1, y1 = p1
    x2, y2 = p2
    dx = x2 - x1
    dy = y2 - y1
    length = math.hypot(dx, dy)
    if length == 0.0:
        return
    half = width / 2.0
    nx = -dy / length * half
    ny = dx / length * half
    quad = [
        (x1 + nx, y1 + ny),
        (x2 + nx, y2 + ny),
        (x2 - nx, y2 - ny),
        (x1 - nx, y1 - ny),
    ]
    draw.polygon(quad, fill=colour)
    if round_caps:
        for px, py in (p1, p2):
            draw.ellipse(
                (px - half, py - half, px + half, py + half),
                fill=colour,
            )


def render_signet_png(size: int) -> Image.Image:
    """Render the Signet mark at the target pixel size using supersampling."""
    if size < 16:
        raise ValueError("Icon size must be at least 16 pixels.")

    supersample = 8 if size <= 48 else 4
    canvas_px = size * supersample
    scale = canvas_px / 128.0

    def s(value: float) -> float:
        return value * scale

    image = Image.new("RGBA", (canvas_px, canvas_px), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    compact_16 = size <= 16
    medium_32 = 16 < size <= 32

    if compact_16:
        tile_inset = 2.0
        tile_radius = 26.0
        tile_border = 5.5
        env_x0, env_y0, env_x1, env_y1 = 18.0, 30.0, 110.0, 98.0
        env_radius = 6.0
        env_stroke = 8.8
        flap_inset_x = 5.0
        flap_inset_y = 5.0
        flap_apex_y = 68.0
        flap_stroke = 8.0
        draw_lower_creases = False
        crease_stroke = 0.0
        seal_cy = 68.0
        knockout_r = 24.5
        seal_r = 20.0
        aperture_r = 6.2
    elif medium_32:
        tile_inset = 3.0
        tile_radius = 26.0
        tile_border = 3.0
        env_x0, env_y0, env_x1, env_y1 = 21.0, 33.0, 107.0, 95.0
        env_radius = 6.0
        env_stroke = 5.4
        flap_inset_x = 3.6
        flap_inset_y = 3.6
        flap_apex_y = 66.5
        flap_stroke = 5.0
        draw_lower_creases = True
        crease_stroke = 2.6
        seal_cy = 66.0
        knockout_r = 20.5
        seal_r = 16.5
        aperture_r = 5.4
    else:
        tile_inset = 4.0
        tile_radius = 26.0
        tile_border = 2.0
        env_x0, env_y0, env_x1, env_y1 = 22.0, 34.0, 106.0, 94.0
        env_radius = 6.0
        env_stroke = 4.4
        flap_inset_x = 3.2
        flap_inset_y = 3.2
        flap_apex_y = 66.5
        flap_stroke = 4.2
        draw_lower_creases = True
        crease_stroke = 2.4
        seal_cy = 66.0
        knockout_r = 19.5
        seal_r = 15.5
        aperture_r = 5.2

    # 1. Warm obsidian rounded-square tile with crisp hairline border
    draw.rounded_rectangle(
        (s(tile_inset), s(tile_inset), s(128.0 - tile_inset), s(128.0 - tile_inset)),
        radius=s(tile_radius),
        fill=OBSIDIAN_RGBA,
        outline=BORDER_RGBA,
        width=max(1, round(s(tile_border))),
    )

    # 2. Envelope interior layer clipped cleanly inside the envelope bounds
    env_layer = Image.new("RGBA", (canvas_px, canvas_px), (0, 0, 0, 0))
    env_draw = ImageDraw.Draw(env_layer)
    env_draw.rounded_rectangle(
        (s(env_x0), s(env_y0), s(env_x1), s(env_y1)),
        radius=s(env_radius),
        fill=SURFACE_RGBA,
    )

    # Subtle lower diagonal envelope folds (omitted at 16px for clarity)
    if draw_lower_creases:
        _draw_thick_segment(
            env_draw,
            (s(env_x0 + 3.0), s(env_y1 - 3.0)),
            (s(50.0), s(69.5)),
            s(crease_stroke),
            STONE_CREASE_RGBA,
            round_caps=False,
        )
        _draw_thick_segment(
            env_draw,
            (s(env_x1 - 3.0), s(env_y1 - 3.0)),
            (s(78.0), s(69.5)),
            s(crease_stroke),
            STONE_CREASE_RGBA,
            round_caps=False,
        )

    # Crisp upper V-flap lines meeting at apex
    _draw_thick_segment(
        env_draw,
        (s(env_x0 + flap_inset_x), s(env_y0 + flap_inset_y)),
        (s(64.0), s(flap_apex_y)),
        s(flap_stroke),
        ALABASTER_RGBA,
        round_caps=True,
    )
    _draw_thick_segment(
        env_draw,
        (s(env_x1 - flap_inset_x), s(env_y0 + flap_inset_y)),
        (s(64.0), s(flap_apex_y)),
        s(flap_stroke),
        ALABASTER_RGBA,
        round_caps=True,
    )

    # Clip internal fold strokes cleanly to the rounded envelope silhouette
    env_mask = Image.new("L", (canvas_px, canvas_px), 0)
    mask_draw = ImageDraw.Draw(env_mask)
    mask_draw.rounded_rectangle(
        (s(env_x0), s(env_y0), s(env_x1), s(env_y1)),
        radius=s(env_radius),
        fill=255,
    )
    image.paste(env_layer, (0, 0), env_mask)

    # 3. Alabaster envelope outer frame drawn on top for seamless corners
    draw.rounded_rectangle(
        (s(env_x0), s(env_y0), s(env_x1), s(env_y1)),
        radius=s(env_radius),
        outline=ALABASTER_RGBA,
        width=max(1, round(s(env_stroke))),
    )

    # 4. Obsidian knockout halo separating flap lines from the signet seal
    draw.polygon(
        _diamond_points(s(64.0), s(seal_cy), s(knockout_r)),
        fill=SURFACE_RGBA,
    )

    # 5. Hermes Orange diamond signet seal with precision dark aperture
    draw.polygon(
        _diamond_points(s(64.0), s(seal_cy), s(seal_r)),
        fill=HERMES_ORANGE_RGBA,
    )
    draw.polygon(
        _diamond_points(s(64.0), s(seal_cy), s(aperture_r)),
        fill=OBSIDIAN_RGBA,
    )

    return image.resize((size, size), Image.Resampling.LANCZOS)


def build_mark_svg() -> str:
    """Return the standalone Signet mark SVG (viewBox 0 0 128 128)."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" '
        'width="128" height="128" role="img" aria-label="Signet mark">\n'
        "  <defs>\n"
        '    <clipPath id="signet-env-clip">\n'
        '      <rect x="22" y="34" width="84" height="60" rx="6"/>\n'
        "    </clipPath>\n"
        "  </defs>\n"
        f'  <rect x="4" y="4" width="120" height="120" rx="26" fill="{OBSIDIAN_HEX}" '
        f'stroke="{BORDER_HEX}" stroke-width="2"/>\n'
        '  <g clip-path="url(#signet-env-clip)">\n'
        f'    <rect x="22" y="34" width="84" height="60" rx="6" fill="{SURFACE_HEX}"/>\n'
        f'    <path d="M 25 91 L 50 69.5 M 103 91 L 78 69.5" fill="none" '
        f'stroke="{STONE_CREASE_HEX}" stroke-width="2.4"/>\n'
        f'    <path d="M 25.2 37.2 L 64 66.5 L 102.8 37.2" fill="none" '
        f'stroke="{ALABASTER_HEX}" stroke-width="4.2" stroke-linecap="round" '
        'stroke-linejoin="round"/>\n'
        "  </g>\n"
        f'  <rect x="22" y="34" width="84" height="60" rx="6" fill="none" '
        f'stroke="{ALABASTER_HEX}" stroke-width="4.4" stroke-linejoin="round"/>\n'
        f'  <polygon points="64,46.5 83.5,66 64,85.5 44.5,66" fill="{SURFACE_HEX}"/>\n'
        f'  <polygon points="64,50.5 79.5,66 64,81.5 48.5,66" fill="{HERMES_ORANGE_HEX}"/>\n'
        f'  <polygon points="64,60.8 69.2,66 64,71.2 58.8,66" fill="{OBSIDIAN_HEX}"/>\n'
        "</svg>\n"
    )


def build_lockup_svg() -> str:
    """Return the Signet horizontal mark and wordmark SVG."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 96" '
        'width="320" height="96" role="img" aria-label="Signet">\n'
        "  <defs>\n"
        '    <clipPath id="signet-lockup-env-clip">\n'
        '      <rect x="22" y="34" width="84" height="60" rx="6"/>\n'
        "    </clipPath>\n"
        "  </defs>\n"
        '  <g transform="translate(8 8) scale(0.625)">\n'
        f'    <rect x="4" y="4" width="120" height="120" rx="26" fill="{OBSIDIAN_HEX}" '
        f'stroke="{BORDER_HEX}" stroke-width="2"/>\n'
        '    <g clip-path="url(#signet-lockup-env-clip)">\n'
        f'      <rect x="22" y="34" width="84" height="60" rx="6" fill="{SURFACE_HEX}"/>\n'
        f'      <path d="M 25 91 L 50 69.5 M 103 91 L 78 69.5" fill="none" '
        f'stroke="{STONE_CREASE_HEX}" stroke-width="2.4"/>\n'
        f'      <path d="M 25.2 37.2 L 64 66.5 L 102.8 37.2" fill="none" '
        f'stroke="{ALABASTER_HEX}" stroke-width="4.2" stroke-linecap="round" '
        'stroke-linejoin="round"/>\n'
        "    </g>\n"
        f'    <rect x="22" y="34" width="84" height="60" rx="6" fill="none" '
        f'stroke="{ALABASTER_HEX}" stroke-width="4.4" stroke-linejoin="round"/>\n'
        f'    <polygon points="64,46.5 83.5,66 64,85.5 44.5,66" fill="{SURFACE_HEX}"/>\n'
        f'    <polygon points="64,50.5 79.5,66 64,81.5 48.5,66" fill="{HERMES_ORANGE_HEX}"/>\n'
        f'    <polygon points="64,60.8 69.2,66 64,71.2 58.8,66" fill="{OBSIDIAN_HEX}"/>\n'
        "  </g>\n"
        f'  <text x="108" y="64" fill="{ALABASTER_HEX}" '
        "font-family=\"'Segoe UI', 'Helvetica Neue', Arial, sans-serif\" "
        'font-size="46" font-weight="600" letter-spacing="-1.2">Signet</text>\n'
        "</svg>\n"
    )


def generate_all(
    assets_dir: Path = ASSETS_DIR,
    extension_icons_dir: Path = EXTENSION_ICONS_DIR,
) -> list[Path]:
    """Write all Signet vector, PNG, tray, ICO, and extension icon assets."""
    assets_dir.mkdir(parents=True, exist_ok=True)
    extension_icons_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    mark_svg_path = assets_dir / "signet-mark.svg"
    mark_svg_path.write_text(build_mark_svg(), encoding="utf-8")
    written.append(mark_svg_path)

    lockup_svg_path = assets_dir / "signet-lockup.svg"
    lockup_svg_path.write_text(build_lockup_svg(), encoding="utf-8")
    written.append(lockup_svg_path)

    rendered: dict[int, Image.Image] = {}
    for size in RASTER_SIZES:
        img = render_signet_png(size)
        rendered[size] = img
        png_path = assets_dir / f"signet-{size}.png"
        img.save(png_path, format="PNG", optimize=True)
        written.append(png_path)

    tray_path = assets_dir / "tray-icon.png"
    rendered[32].save(tray_path, format="PNG", optimize=True)
    written.append(tray_path)

    ico_path = assets_dir / "signet.ico"
    rendered[256].save(
        ico_path,
        format="ICO",
        sizes=[(sz, sz) for sz in ICO_SIZES],
        append_images=[rendered[16], rendered[32], rendered[48]],
    )
    written.append(ico_path)

    for size in EXTENSION_ICON_SIZES:
        ext_icon_path = extension_icons_dir / f"icon{size}.png"
        rendered[size].save(ext_icon_path, format="PNG", optimize=True)
        written.append(ext_icon_path)

    return written


def main() -> int:
    paths = generate_all()
    for path in paths:
        print(f"Generated: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
