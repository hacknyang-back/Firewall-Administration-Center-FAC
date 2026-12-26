#!/usr/bin/env python3
"""Make the Aegis pictures of FAC from docs/brand/aegis-card.webp, the picture in Aegis's card on the HackNyang home page.

usage: python3 scripts/brand_crop.py        needs Pillow (system python3-pil is enough; not a runtime dependency of FAC)
  frontend/img/aegis-176.png   the card: Aegis with the shield in a red ring, for the menu, empty screens and the Easy Center
  frontend/img/aegis-352.png   the same, large: the sign-in page and the About page
  frontend/img/aegis-32.png, aegis-tab-64.png   the same picture, closer to the face, for the browser tab
  docs/brand/aegis.png         the card of the README
The ring has the measures of the home page (css/site.css, .ring). Where the picture comes from: docs/brand/PROVENANCE.md.
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
RING, INK = "#f2545b", "#3b2519"        # --c of .c-aegis and --ink of the home page
FACE = (44, -8, 264, 212)               # the whole head with both ears, centred, inside a circle (the 8 px above the picture lie under the ring)
BIG = 1408                              # work size: every picture below is a downscale of it


def disc(margin):
    m = Image.new("L", (BIG, BIG), 0)
    ImageDraw.Draw(m).ellipse((margin, margin, BIG - 1 - margin, BIG - 1 - margin), fill=255)
    return m


def card(picture, ink=2.5 / 124, ring=.045):
    """The picture in a ring; ink and ring are widths as a share of the whole."""
    ink, edge = BIG * ink, BIG * (ink + ring)
    side = round(BIG - 2 * edge)
    c = Image.new("RGBA", (BIG, BIG), RING)
    c.paste(picture.resize((side, side), Image.LANCZOS), (round(edge), round(edge)), disc(edge).crop((round(edge), round(edge), round(edge) + side, round(edge) + side)))
    out = Image.new("RGBA", (BIG, BIG), INK)
    out.paste(c, (0, 0), disc(ink))
    out.putalpha(disc(0))
    return out


def main() -> None:
    picture = Image.open(ROOT / "docs/brand/aegis-card.webp").convert("RGB")
    whole, tab = card(picture), card(picture.crop(FACE), ink=0, ring=.06)
    img = ROOT / "frontend/img"
    for im, size, path in ((whole, 176, img / "aegis-176.png"), (whole, 352, img / "aegis-352.png"),
                           (tab, 64, img / "aegis-tab-64.png"), (tab, 32, img / "aegis-32.png"),
                           (whole, 352, ROOT / "docs/brand/aegis.png")):
        im.resize((size, size), Image.LANCZOS).save(path, optimize=True)
        print(path.relative_to(ROOT), size)


if __name__ == "__main__":
    main()
