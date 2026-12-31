#!/usr/bin/env python3
"""Draw the three line icons of the keeper's mail (needs Pillow).

    python scripts/make_keeper_mail_icons.py

PNG, because mail apps do not show SVG. The files are committed; the keeper
itself needs no Pillow.
"""

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).parents[1] / "src/scitex_security/secret/_mail_icons"
INK = "#1a2a40"
SIZE, SCALE = 96, 8
W = 5 * SCALE  # line width


def _s(*xy):
    return [v * SCALE for v in xy]


def agent(d):
    d.rounded_rectangle(_s(16, 32, 80, 80), 10 * SCALE, outline=INK, width=W)
    d.line(_s(48, 32, 48, 18), fill=INK, width=W)
    d.ellipse(_s(42, 8, 54, 20), fill=INK)
    d.ellipse(_s(31, 47, 41, 57), fill=INK)
    d.ellipse(_s(55, 47, 65, 57), fill=INK)
    d.line(_s(36, 68, 60, 68), fill=INK, width=W)


def key(d):
    d.ellipse(_s(8, 30, 44, 66), outline=INK, width=W)
    d.line(_s(43, 48, 88, 48), fill=INK, width=W)
    d.line(_s(84, 48, 84, 64), fill=INK, width=W)
    d.line(_s(70, 48, 70, 60), fill=INK, width=W)


def clock(d):
    d.ellipse(_s(12, 12, 84, 84), outline=INK, width=W)
    d.line(_s(48, 26, 48, 50), fill=INK, width=W)
    d.line(_s(47, 49, 64, 60), fill=INK, width=W)


if __name__ == "__main__":
    for draw in (agent, key, clock):
        image = Image.new("RGBA", (SIZE * SCALE,) * 2, (255, 255, 255, 0))
        draw(ImageDraw.Draw(image))
        small = image.resize((SIZE, SIZE), Image.LANCZOS)
        small.save(OUT / f"{draw.__name__}.png", optimize=True)
