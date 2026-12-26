"""The mascot (docs/brand/aegis-card.webp, the picture in Aegis's card on the HackNyang home page) and one product name."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PICTURES = ["frontend/img/aegis-176.png", "frontend/img/aegis-352.png", "frontend/img/aegis-32.png",
            "frontend/img/aegis-tab-64.png", "docs/brand/aegis.png", "docs/brand/aegis-card.webp"]


def test_one_mascot_everywhere():
    for p in PICTURES:
        assert (ROOT / p).stat().st_size > 0, p
    for f in [*(ROOT / "frontend").glob("*.html"), *(ROOT / "frontend/js").rglob("*.js"), ROOT / "README.md"]:
        for ref in re.findall(r"(?:img|docs/brand)/[\w.-]+\.(?:png|webp|svg|jpg)", f.read_text()):
            ref = ref if ref.startswith("docs/") else "frontend/" + ref
            assert (ROOT / ref).exists(), f"{f.name}: {ref}"


def test_old_robot_cat_is_gone():
    for p in ("frontend/img/hacknyang-cat.svg", "frontend/img/hacknyang-logo-reference.jpg",
              "docs/screenshots/readme/aegis.svg", "docs/brand/FAC_Prompt_Official_Reference.png"):
        assert not (ROOT / p).exists(), p
    for f in (ROOT / "frontend/js").rglob("*.js"):
        assert "hacknyang-cat" not in f.read_text() and "CAT_HEAD" not in f.read_text(), f.name


def test_product_name_in_pages():
    for p in ("frontend/index.html", "frontend/trust.html"):
        assert "<title>HackNyang FAC Aegis" in (ROOT / p).read_text(), p
    assert (ROOT / "frontend/js/strings.js").read_text().count("'app.name': 'HackNyang FAC Aegis'") == 2  # ko and en
    for p in ("frontend/js/app.js", "frontend/js/trust-public.js"):
        assert "HackNyang FAC Aegis" in (ROOT / p).read_text(), p
