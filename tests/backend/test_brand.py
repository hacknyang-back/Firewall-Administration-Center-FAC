"""The official brand (docs/brand/FAC_Prompt_Official_Reference.png): one mascot, one product name."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SVG = (ROOT / "frontend/img/hacknyang-cat.svg").read_text()
FILES = ["frontend/img/hacknyang-cat.svg", "docs/screenshots/readme/aegis.svg"]


def test_one_mascot_everywhere():
    assert (ROOT / FILES[1]).read_text() == SVG
    # the inline edu mascot (animated) draws the same head, shield and ears as the file
    dom = (ROOT / "frontend/js/edu/dom.js").read_text()
    head = re.search(r"CAT_HEAD = '([^']+)'", dom).group(1)
    assert head in SVG
    for d in re.findall(r"d: '(M[^']+)'", dom):
        assert d in SVG, d


def test_old_orange_cat_is_gone():
    for p in ("frontend/js/edu/dom.js", "frontend/img/hacknyang-cat.svg", "docs/screenshots/readme/aegis.svg"):
        t = (ROOT / p).read_text()
        assert "#E87532" not in t and "#7A4A2E" not in t and "#D7263D" not in t, p
    assert not (ROOT / "frontend/img/hacknyang-logo-reference.jpg").exists()
    assert (ROOT / "docs/brand/FAC_Prompt_Official_Reference.png").exists()


def test_product_name_in_pages():
    for p in ("frontend/index.html", "frontend/trust.html"):
        assert "<title>HackNyang FAC Aegis" in (ROOT / p).read_text(), p
    assert (ROOT / "frontend/js/strings.js").read_text().count("'app.name': 'HackNyang FAC Aegis'") == 2  # ko and en
    for p in ("frontend/js/app.js", "frontend/js/trust-public.js"):
        assert "HackNyang FAC Aegis" in (ROOT / p).read_text(), p
