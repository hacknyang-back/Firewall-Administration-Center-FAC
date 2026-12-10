"""UI audit (not a pytest file): every route x ko/en x light/dark x viewport.

Reports console errors, failed API calls, horizontally clipped text, low-contrast
text (WCAG 2.x ratio < 4.5 for normal / 3.0 for large text) and page-level
horizontal overflow. Usage:
    python tests/e2e/ui_audit.py http://127.0.0.1:8090 out_dir [--quick]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROUTES = ["dashboard", "interfaces", "zones", "routes", "topology", "lab", "policies", "addresses", "services", "nat",
          "sessions", "traffic", "fwlog", "audit", "reports", "threats", "ids", "appctrl", "dns", "vpn", "qos",
          "simulator", "capture", "cli", "ruleset", "configuration", "engines", "admin", "about", "easy", "learn", "boarding", "trust"]
VIEWPORTS = {"desktop": (1440, 900), "laptop": (1024, 768), "mobile": (390, 844)}

PROBE = r"""() => {
  const lum = (c) => { const m = c.match(/[\d.]+/g); if (!m) return null; const [r,g,b,a] = m.map(Number);
    if (a === 0) return null;
    const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126*f(r) + 0.7152*f(g) + 0.0722*f(b); };
  const bgOf = (el) => { for (let e = el; e; e = e.parentElement) { const c = getComputedStyle(e).backgroundColor;
    const m = c.match(/[\d.]+/g); if (m && (m.length < 4 || Number(m[3]) > 0.5)) return c; } return 'rgb(255,255,255)'; };
  const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && Number(s.opacity) > 0.2; };
  const label = (el) => (el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).slice(0,2).join('.') : '') + ' "' + (el.innerText || '').trim().slice(0, 40) + '"');
  const out = { clipped: [], contrast: [], overflowX: document.documentElement.scrollWidth - window.innerWidth };
  for (const el of document.querySelectorAll('#app *')) {
    if (!vis(el) || el.closest('svg,.sr-only') || el.classList.contains('sr-only')) continue;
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


def main(base: str, out: Path, quick: bool) -> int:
    out.mkdir(parents=True, exist_ok=True)
    report = []
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        combos = [(l, th, vp) for l in ("ko", "en") for th in ("light", "dark") for vp in VIEWPORTS]
        if quick:
            combos = [("ko", "light", "desktop"), ("en", "dark", "mobile")]
        for lang, theme, vp in combos:
            ctx = b.new_context(viewport=dict(zip(("width", "height"), VIEWPORTS[vp])), ignore_https_errors=True)
            ctx.add_init_script(f"localStorage.setItem('fac.lang','{lang}');localStorage.setItem('fac.theme','{theme}')")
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
                res.update(route=r, lang=lang, theme=theme, vp=vp, errors=list(errs))
                if vp != "laptop":
                    pg.screenshot(path=str(out / f"{r}-{lang}-{theme}-{vp}.png"), full_page=False)
                report.append(res)
            ctx.close()
        b.close()
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1))
    bad = [x for x in report if x["errors"] or x["clipped"] or x["contrast"] or x["overflowX"] > 2]
    for x in bad:
        print(f"{x['route']:14} {x['lang']} {x['theme']:5} {x['vp']:7} ovX={x['overflowX']} err={x['errors'][:2]} "
              f"clip={x['clipped'][:3]} contrast={x['contrast'][:3]}")
    print(f"{len(report)} views, {len(bad)} with findings")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], Path(sys.argv[2]), "--quick" in sys.argv))
