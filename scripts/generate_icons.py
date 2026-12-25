#!/usr/bin/env python3
"""Generate the Site Intel & Security Inspector icons (16/48/128) programmatically.

Design: a geometric shield with a radar sweep and a detected blip, on a
transparent background. Rendered at 8x and downsampled with LANCZOS for
crisp edges at small sizes.
"""
from pathlib import Path
import math
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "src" / "icons"
SIZES = (16, 48, 128)
SS = 8  # supersampling factor


def shield_polygon(cx, top, w, h):
    """Return points of a flat-top shield with a pointed bottom."""
    left = cx - w / 2
    right = cx + w / 2
    shoulder = top + h * 0.58
    pts = [
        (left, top),
        (right, top),
        (right, shoulder),
        (cx + w * 0.30, top + h * 0.84),
        (cx, top + h),
        (cx - w * 0.30, top + h * 0.84),
        (left, shoulder),
    ]
    return pts


def render(size):
    S = size * SS
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    pad = S * 0.04
    cx = S / 2
    top = pad
    w = S - 2 * pad
    h = S - 2 * pad

    # Outer shield (deep navy) with a slightly lighter inner shield for a rim.
    outer = shield_polygon(cx, top, w, h)
    d.polygon(outer, fill=(15, 27, 45, 255))

    rim = S * 0.055
    inner = shield_polygon(cx, top + rim, w - 2 * rim, h - 2 * rim * 1.05)
    d.polygon(inner, fill=(22, 78, 99, 255))

    # Radar rings centered slightly above the shield middle.
    rcx, rcy = cx, top + h * 0.46
    ring_color = (94, 234, 212, 230)
    lw = max(1, int(S * 0.028))
    for frac in (0.30, 0.19):
        r = w * frac
        d.ellipse([rcx - r, rcy - r, rcx + r, rcy + r], outline=ring_color, width=lw)

    # Radar sweep wedge (from center towards upper right).
    sweep = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    sd = ImageDraw.Draw(sweep)
    r = w * 0.30
    sd.pieslice([rcx - r, rcy - r, rcx + r, rcy + r], start=-80, end=-25, fill=(45, 212, 191, 150))
    img.alpha_composite(sweep)
    d = ImageDraw.Draw(img)

    # Sweep leading edge line.
    ang = math.radians(-80)
    d.line([(rcx, rcy), (rcx + r * math.cos(ang), rcy + r * math.sin(ang))], fill=(204, 251, 241, 255), width=lw)

    # Center dot and a detected blip.
    dot = S * 0.035
    d.ellipse([rcx - dot, rcy - dot, rcx + dot, rcy + dot], fill=(240, 253, 250, 255))
    bang = math.radians(-50)
    br = r * 0.66
    bx, by = rcx + br * math.cos(bang), rcy + br * math.sin(bang)
    blip = S * 0.045
    d.ellipse([bx - blip, by - blip, bx + blip, by + blip], fill=(250, 204, 21, 255))

    return img.resize((size, size), Image.LANCZOS)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for s in SIZES:
        render(s).save(OUT / f"icon-{s}.png", optimize=True)
        print(f"wrote {OUT / f'icon-{s}.png'}")


if __name__ == "__main__":
    main()
