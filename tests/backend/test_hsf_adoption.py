"""HackNyang Shared Foundation in FAC: the vendored copy is unchanged, the brand file stays in its five slots,
and only the GUI files are compressed (never an API answer: it can carry the session token)."""
import hashlib
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fac.app import create_app

ROOT = Path(__file__).resolve().parents[2]
HN = ROOT / "frontend" / "hn"
SKINS = "hn/dist/skins/{}.css css/skins/{}.css"


def test_vendored_foundation_is_unchanged():
    lock = json.loads((HN / "hn-foundation.lock.json").read_text())
    assert lock["package"] == "hacknyang-shared-foundation" and lock["version"] == "1.3.0"
    for rel, digest in lock["files"].items():
        assert hashlib.sha256((HN / rel).read_bytes()).hexdigest() == digest, f"{rel} was edited: change css/fac-hsf.css instead"
    assert not (HN / "fonts").exists()            # FAC serves its own copies of the two fonts (--no-fonts)


def test_brand_file_sets_only_the_brand_slots():
    css = re.sub(r"/\*.*?\*/", "", (ROOT / "frontend/css/fac.brand.css").read_text(), flags=re.S)
    names = set(re.findall(r"--([\w-]+)\s*:", css))
    assert names == {"hn-brand", "hn-brand-strong", "hn-brand-soft", "hn-brand-text", "hn-brand-ring"}


def test_index_loads_the_foundation_where_hsf_says():
    """HSF INTEGRATION: only the small boot script stops the first paint, the foundation is at the end of the body (no defer: the
    console is drawn by script), and both have the same data- attributes or the two would disagree about the mode."""
    html = (ROOT / "frontend/index.html").read_text()
    order = [html.index(x) for x in ('src="hn/dist/hn-boot.js"', 'href="hn/dist/hn-foundation.css"', 'href="css/fac.brand.css"',
                                      'href="css/app.css"', 'href="css/fac-hsf.css"', "</head>", 'id="app"', 'src="hn/dist/hn-foundation.js"', 'src="js/app.js"')]
    assert order == sorted(order)
    tags = re.findall(r"<script[^>]*hn/dist/[^>]*>", html)
    assert len(tags) == 2 and not any("defer" in t or "async" in t for t in tags)
    own = [set(re.findall(r'data-hn-(?!auto)[\w-]+="[^"]*"', t)) for t in tags]
    assert own[0] == own[1] == {'data-hn-prefix="fac"', 'data-hn-design="classic"', f'data-hn-skins="{SKINS}"'}


@pytest.mark.parametrize("name", ["arena", "dense"])
def test_the_chosen_design_is_served_within_the_csp(tmp_path, monkeypatch, name):
    """Both files of a design (HSF's and FAC's own) come from FAC itself as CSS. FAC's file holds only rules for its design, so nobody
    who did not choose it sees a difference, and nothing in it loads from elsewhere."""
    monkeypatch.setenv("FAC_AUTH", "off")
    c = TestClient(create_app(tmp_path))
    for path in SKINS.replace("{}", name).split():
        r = c.get("/" + path)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/css") and r.headers["x-content-type-options"] == "nosniff"
        assert "style-src 'self'" in r.headers["content-security-policy"]
    assert f"--hn-skin: {name};" in c.get(f"/hn/dist/skins/{name}.css").text      # what HSF looks for before it switches
    css = re.sub(r"/\*.*?\*/", "", (ROOT / f"frontend/css/skins/{name}.css").read_text(), flags=re.S)
    assert "url(" not in css and "@import" not in css and css.count("{") == css.count("}")
    depth, start, heads = 0, 0, []
    for i, ch in enumerate(css):          # the selector of every outermost rule, inside @media too
        if ch == "{":
            head = css[start:i].strip()
            if head.startswith("@"):
                start = i + 1
                continue
            if depth == 0:
                heads.append(head)
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            if depth == 0:
                start = i + 1
    assert heads and all(x.startswith(f':root[data-skin="{name}"]') for x in heads), heads


def test_only_gui_files_are_compressed(tmp_path, monkeypatch):
    monkeypatch.setenv("FAC_AUTH", "off")
    c = TestClient(create_app(tmp_path))
    gz = {"Accept-Encoding": "gzip"}
    r = c.get("/js/app.js", headers=gz)
    assert r.status_code == 200 and r.headers.get("content-encoding") == "gzip"
    assert r.headers["cache-control"] == "no-cache" and "content-security-policy" in r.headers
    r = c.get("/hn/dist/hn-foundation.css", headers=gz)
    assert r.headers.get("content-encoding") == "gzip"
    r = c.get("/fonts/PretendardVariable.woff2", headers=gz)
    assert r.status_code == 200 and "content-encoding" not in r.headers      # already compressed
    for path in ("/api/session", "/api/me", "/api/config"):
        r = c.get(path, headers=gz)
        assert "content-encoding" not in r.headers, path
    r = c.post("/api/login", json={"username": "admin", "password": "x" * 12}, headers={**gz, "X-FAC-Request": "1"})
    assert "content-encoding" not in r.headers


def test_the_first_screen_announces_every_module_it_needs():
    """A module that is missing in the list costs one more round trip, one too many is fetched for nothing."""
    front, found, todo = ROOT / "frontend", set(), ["js/app.js"]
    while todo:
        name = todo.pop()
        if name in found:
            continue
        found.add(name)
        for m in re.finditer(r"""^\s*(?:import|export)\b[^'"();]*?['"](\.[^'"]+)['"]""", (front / name).read_text(), re.M):
            todo.append(((front / name).parent / m[1]).resolve().relative_to(front).as_posix())
    assert sorted(re.findall(r'rel="modulepreload" href="([^"]+)"', (front / "index.html").read_text())) == sorted(found)
