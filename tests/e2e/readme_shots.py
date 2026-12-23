"""README screenshots (not a pytest file) from a running FAC whose Practice Lab is up and has had traffic. Needs Pillow.

    python tests/e2e/readme_shots.py http://127.0.0.1:8080 docs/screenshots/readme

The server runs with FAC_AUTH=off. Only the Lab is touched: one policy is edited, applied to the Lab, rolled back and
restored, and one Easy Center exercise runs. hero.webp keeps its left side; its panel gets the new dashboard.
"""
from __future__ import annotations

import base64
import io
import json
import os
import sys
import threading
import urllib.request
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

QUALITY = 76


def req(base: str, method: str, path: str, body=None):
    r = urllib.request.Request(base + "/api" + path, method=method, data=None if body is None else json.dumps(body).encode(),
                               headers={"X-FAC-Request": "1", "Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(r, timeout=60).read() or b"null")


def traffic(base: str) -> None:
    for _ in range(8):
        req(base, "POST", "/lab/http", {"ip": "203.0.113.60", "host": "www.example.com"})
    req(base, "POST", "/lab/http", {"src": "fac-wan", "ip": "203.0.113.1"})
    req(base, "POST", "/lab/http", {"src": "fac-wan", "ip": "203.0.113.1", "user_agent": "sqlmap/1.7"})
    req(base, "POST", "/lab/http", {"ip": "172.16.10.10", "port": 8080})


def flow(base: str, seconds: int) -> None:
    """A download from the LAN that is still running while the picture is taken."""
    threading.Thread(target=req, args=(base, "POST", "/lab/bulk", {"src": "fac-lan", "ip": "203.0.113.60", "seconds": seconds}), daemon=True).start()


def main(base: str, out: Path) -> None:
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("FAC_CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"])

        def page(theme="light", height=900):
            ctx = b.new_context(viewport={"width": 1440, "height": height}, device_scale_factor=2)
            ctx.add_init_script(f"localStorage.setItem('fac.lang','ko');localStorage.setItem('fac.theme','{theme}');"
                                "localStorage.setItem('fac.design','classic');localStorage.setItem('fac.target','lab')")
            return ctx.new_page()

        def save(pg, name):
            pg.mouse.move(1439, 1)
            Image.open(io.BytesIO(pg.screenshot())).convert("RGB").save(out / f"{name}.webp", quality=QUALITY, method=6)
            print(name, (out / f"{name}.webp").stat().st_size)

        light, dark = page(), page("dark", 1000)
        for pg, route, name in ((light, "dashboard", "dashboard"), (light, "policies", "policies"), (light, "nat", "nat"),
                                (light, "sessions", "sessions"), (light, "simulator", "simulator"), (light, "easy", "easy"),
                                (light, "learn", "learn"), (dark, "threats", "threats"), (dark, "topology", "topology")):
            if name in ("dashboard", "sessions", "topology"):
                traffic(base)
            pg.set_viewport_size({"width": 1440, "height": 1000 if name == "threats" else 900})
            pg.goto(f"{base}/#/{route}")
            pg.wait_for_timeout(2500)
            if name == "sessions":
                pg.get_by_role("button", name="존 쌍").first.click()
            if name == "simulator":   # the quarantine of the earlier attack would drop the packet and contradict the prediction
                for x in req(base, "GET", "/security/blocks?target=lab")["active"]:
                    req(base, "DELETE", f"/security/blocks/{x['ip']}?target=lab")
                pg.get_by_role("button", name="Internet → Web (DNAT)").first.click()
                pg.get_by_role("button", name="실제 패킷 보내기").first.click()
                pg.locator("[data-testid='sim-real']:not(.busy)").wait_for(timeout=30000)
                pg.wait_for_timeout(2500)
            if name in ("dashboard", "topology"):
                flow(base, 8)
                pg.wait_for_timeout(6000)
            pg.wait_for_timeout(1200)
            save(pg, name)
        light.goto(f"{base}/trust.html")
        light.wait_for_timeout(1500)
        save(light, "trust")

        # apply dialog and countdown: policy 20 changes in the Lab, is rolled back and restored
        before = req(base, "GET", "/config")
        cfg = json.loads(json.dumps(before))
        next(x for x in cfg["policies"] if x["id"] == 20)["log"] = True
        req(base, "PUT", "/config", cfg)
        try:
            light.goto("about:blank")
            light.goto(f"{base}/#/policies")
            light.locator(".vbtn.primary").first.click()
            light.wait_for_selector("[role=dialog]")
            light.wait_for_timeout(4000)
            save(light, "apply")
            light.locator("[role=dialog] .btn.primary").last.click()
            light.wait_for_selector(".banner.pending", timeout=60000)
            light.wait_for_timeout(1500)
            save(light, "confirm")
        finally:
            req(base, "POST", "/rollback", {})
            req(base, "PUT", "/config", before)

        edu = page()
        edu.goto(f"{base}/#/easy/ids-detect")
        edu.wait_for_selector(".edu-step")
        steps = edu.locator(".edu-step")
        for i in range(steps.count()):
            st = steps.nth(i)
            if st.locator(".edu-guess button").count():
                st.locator(".edu-guess button").first.click()
            st.locator(".edu-step-actions button").first.click()
            st.locator(".edu-verdict:not([hidden]), .edu-error").first.wait_for(timeout=150000)
            if st.locator("pre").count() and "timestamp" in st.inner_text():
                st.locator(".edu-guess").scroll_into_view_if_needed()
                edu.evaluate("(e) => { const m = e.closest('main') || document.scrollingElement; m.scrollBy(0, e.getBoundingClientRect().top - 190); }",
                             st.locator(".edu-guess").element_handle())
                edu.wait_for_timeout(1500)
                save(edu, "practice-lab")
        edu.wait_for_timeout(3000)

        def data(f):
            return "data:image/webp;base64," + base64.b64encode((out / f).read_bytes()).decode()
        hero = b.new_page(viewport={"width": 1600, "height": 560})
        w = Image.open(out / "hero.webp").size[0]
        hero.set_content(f"""<body style="margin:0;background:url({data('hero.webp')}) 0 0/1600px 560px">
          <div style="position:absolute;left:740px;top:0;width:860px;height:554px;background:#0A0F16"></div>
          <div style="position:absolute;left:770px;top:56px;width:969px;height:606px;border:2px solid #C4303A;border-radius:14px;overflow:hidden;
            background:url({data('dashboard.webp')}) 0 0/969px 606px"></div>
          <div style="position:absolute;left:0;top:554px;width:1600px;height:6px;background:#B3202F"></div></body>""")
        hero.wait_for_timeout(500)
        print("hero from", w)
        Image.open(io.BytesIO(hero.screenshot(clip={"x": 0, "y": 0, "width": 1600, "height": 560}))).convert("RGB").save(out / "hero.webp", quality=84, method=6)
        b.close()


if __name__ == "__main__":
    main(sys.argv[1].rstrip("/"), Path(sys.argv[2]))
