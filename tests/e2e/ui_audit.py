"""UI audit (not a pytest file): every route x ko/en x light/dark x viewport in the Classic look, and in Ember, Arena and Dense
for ko-light and en-dark (HackNyang Shared Foundation: the looks share one DOM, so the content is the same), then the
states that only appear after an action: drawers, the apply dialog, the Lab as target and a server that does not answer.

Reports console errors, failed API calls, horizontally clipped text, low-contrast
text (WCAG 2.x ratio < 4.5 for normal / 3.0 for large text) and
horizontal overflow of the window or of <main>. Usage:
    python tests/e2e/ui_audit.py http://127.0.0.1:8090 out_dir [--quick] [--design classic|ember|arena|dense]
Exits with 1 when anything was found. FAC_CHROME selects the browser.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROUTES = ["dashboard", "interfaces", "zones", "routes", "topology", "lab", "policies", "addresses", "services", "nat",
          "sessions", "traffic", "fwlog", "audit", "reports", "threats", "ids", "appctrl", "dns", "vpn", "qos",
          "simulator", "capture", "cli", "ruleset", "configuration", "engines", "admin", "about", "easy", "learn", "boarding", "trust"]
VIEWPORTS = {"desktop": (1440, 900), "laptop": (1024, 768), "mobile": (390, 844)}
# name -> (route, target, button to press, the server stops answering afterwards)
STATES = {
    "drawer-policy": ("policies", "host", "[data-testid='add-policy']", False),
    "drawer-address": ("addresses", "host", "[data-testid='add-addresses']", False),
    "apply-dialog": ("policies", "lab", ".vbtn.primary", False),
    "lab-dashboard": ("dashboard", "lab", None, False),
    "lab-sessions": ("sessions", "lab", None, False),
    "offline-dashboard": ("dashboard", "host", None, True),
    "offline-sessions": ("sessions", "host", None, True),
}

PROBE = r"""() => {
  // any colour the browser knows (the Dense look uses oklch) as rgb: paint it and read the pixel back
  const cx = Object.assign(document.createElement('canvas'), { width: 1, height: 1 }).getContext('2d', { willReadFrequently: true });
  const rgb = (c) => { if (c.startsWith('rgb')) return c.match(/[\d.]+/g).map(Number); cx.clearRect(0, 0, 1, 1); cx.fillStyle = c; cx.fillRect(0, 0, 1, 1); const d = cx.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const lum = (c) => { const [r,g,b,a] = rgb(c);
    if (a === 0) return null;
    const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126*f(r) + 0.7152*f(g) + 0.0722*f(b); };
  const bgOf = (el) => { for (let e = el; e; e = e.parentElement) { const c = getComputedStyle(e).backgroundColor;
    if ((rgb(c)[3] ?? 1) > 0.5) return c; } return 'rgb(255,255,255)'; };
  const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && Number(s.opacity) > 0.2; };
  const label = (el) => (el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).slice(0,2).join('.') : '') + ' "' + (el.innerText || '').trim().slice(0, 40) + '"');
  const out = { clipped: [], contrast: [], overflowX: Math.max(document.documentElement.scrollWidth - window.innerWidth, ...[...document.querySelectorAll('main')].map((m) => m.scrollWidth - m.clientWidth)) };
  for (const el of document.querySelectorAll('body *')) {
    // screen-reader-only text (FAC .sr-only, HSF .hn-sr and the Ember rail's 1 px clipped labels) is not drawn
    const srOnly = (e) => { for (; e && e !== document.body; e = e.parentElement) { const r = e.getBoundingClientRect();
      if (r.width <= 1 && r.height <= 1 && getComputedStyle(e).overflow !== 'visible' || getComputedStyle(e).clipPath === 'inset(50%)') return true; } return false; };
    if (!vis(el) || el.closest('svg,.sr-only,.hn-sr') || srOnly(el)) continue;
    const s = getComputedStyle(el);
    const ownText = [...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim());
    if (ownText && s.textOverflow !== 'ellipsis' && (s.overflow === 'hidden' || s.overflowX === 'hidden')
        && el.scrollWidth > el.clientWidth + 2) out.clipped.push(label(el));
    if (ownText && !el.closest('[disabled],.disabled,[aria-disabled=true]')) {
      const L1 = lum(s.color), L2 = lum(bgOf(el)); if (L1 == null || L2 == null) continue;
      const ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
      const size = parseFloat(s.fontSize), bold = Number(s.fontWeight) >= 700;
      const need = (size >= 24 || (bold && size >= 18.66)) ? 3 : 4.5;
      if (ratio < need) out.contrast.push(label(el) + ' ' + ratio.toFixed(2));
    }
  }
  out.clipped = [...new Set(out.clipped)].slice(0, 15); out.contrast = [...new Set(out.contrast)].slice(0, 15);
  return out;
}"""


def main(base: str, out: Path, quick: bool, only: str | None = None) -> int:
    out.mkdir(parents=True, exist_ok=True)
    report = []
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("FAC_CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"])
        combos = [("classic", l, th, vp) for l in ("ko", "en") for th in ("light", "dark") for vp in VIEWPORTS]
        combos += [(d, l, th, vp) for d in ("ember", "arena", "dense") for l, th in (("ko", "light"), ("en", "dark")) for vp in VIEWPORTS]
        if quick:
            combos = [("classic", "ko", "light", "desktop"), ("classic", "en", "dark", "mobile"), ("ember", "ko", "dark", "desktop"), ("arena", "ko", "dark", "desktop"), ("dense", "ko", "light", "desktop")]
        combos = [c for c in combos if not only or c[0] == only]
        for design, lang, theme, vp in combos:
            ctx = b.new_context(viewport=dict(zip(("width", "height"), VIEWPORTS[vp])), ignore_https_errors=True)
            ctx.add_init_script(f"localStorage.setItem('fac.lang','{lang}');localStorage.setItem('fac.theme','{theme}');localStorage.setItem('fac.design','{design}')")
            pg = ctx.new_page()
            errs: list[str] = []
            pg.on("console", lambda m: m.type == "error" and errs.append(m.text[:200]))
            pg.on("pageerror", lambda e: errs.append("pageerror " + str(e)[:200]))
            pg.on("response", lambda r: r.status >= 400 and "/api/" in r.url and errs.append(f"{r.status} {r.url}"))
            for r in ROUTES:
                errs.clear()
                pg.goto(f"{base}/#/{r}")
                pg.wait_for_timeout(1200)
                res = pg.evaluate(PROBE)
                res.update(route=r, design=design, lang=lang, theme=theme, vp=vp, errors=list(errs))
                if vp != "laptop":
                    pg.screenshot(path=str(out / f"{r}-{design}-{lang}-{theme}-{vp}.png"), full_page=False)
                report.append(res)
            for name, (route, target, press, offline) in STATES.items():
                pg.evaluate("(t) => localStorage.setItem('fac.target', t)", target)
                pg.goto("about:blank")  # a full load: the target is read at start
                errs.clear()
                pg.goto(f"{base}/#/{route}")
                pg.wait_for_timeout(1500)
                if offline:
                    ctx.route("**/api/**", lambda x: x.abort())
                    pg.wait_for_timeout(12000)
                    errs.clear()  # the browser reports every refused request
                if press:
                    pg.locator(press).first.click()
                    pg.wait_for_selector("[role=dialog]")
                    pg.wait_for_timeout(600)
                res = pg.evaluate(PROBE)
                res.update(route=name, design=design, lang=lang, theme=theme, vp=vp, errors=list(errs))
                pg.screenshot(path=str(out / f"{name}-{design}-{lang}-{theme}-{vp}.png"), full_page=False)
                report.append(res)
                ctx.unroute("**/api/**")
            ctx.close()
        b.close()
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1))
    bad = [x for x in report if x["errors"] or x["clipped"] or x["contrast"] or x["overflowX"] > 2]
    for x in bad:
        print(f"{x['route']:14} {x['design']:7} {x['lang']} {x['theme']:5} {x['vp']:7} ovX={x['overflowX']} err={x['errors'][:2]} "
              f"clip={x['clipped'][:3]} contrast={x['contrast'][:3]}")
    print(f"{len(report)} views, {len(bad)} with findings")
    return 1 if bad else 0


if __name__ == "__main__":
    only = sys.argv[sys.argv.index("--design") + 1] if "--design" in sys.argv else None
    sys.exit(main(sys.argv[1], Path(sys.argv[2]), "--quick" in sys.argv, only))
