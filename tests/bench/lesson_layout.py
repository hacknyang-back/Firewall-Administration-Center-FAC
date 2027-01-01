"""Review the classroom at projector and split-screen widths, including text zoom and print.

Ordinary account only. The output directory must be private. Screens contain synthetic Lab data.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

from classroom import Trial, start, sync_playwright

MEASURE = """() => {
  const visible = e => e.getBoundingClientRect().width && !e.closest('details:not([open]) > :not(summary)');
  const els = Array.from(document.querySelectorAll('.cr-board *')).filter(visible);
  const overflow = els.filter(e => e.getBoundingClientRect().right > innerWidth+2 ||
    (e.scrollWidth > e.clientWidth+3 && ['block','grid','flex'].includes(getComputedStyle(e).display)))
    .map(e => e.className || e.tagName);
  const luma = c => c.slice(0,3).map(n => n/255).map(v=>v<=0.04045?v/12.92:((v+0.055)/1.055)**2.4)
    .reduce((v,k,i)=>v+k*[0.2126,0.7152,0.0722][i],0);
  const color = c => (c.match(/[.0-9]+/g)||[]).map(Number);
  const ratios=[];
  for (const e of els.filter(x=>x.closest('.ac-col') && x.innerText.trim())) {
    let a=e, bg;
    while(a) {
      const c=color(getComputedStyle(a).backgroundColor);
      if(c.length===3 || c[3]===1) {bg=c;break;}
      a=a.parentElement;
    }
    const fg=color(getComputedStyle(e).color);
    if (bg && fg.length===3) {
      const [x,y]=[luma(bg),luma(fg)].sort((x,y)=>x-y);
      ratios.push((y+.05)/(x+.05));
    }
  }
  return {overflow:[...new Set(overflow)], contrast:ratios.length ? Math.min(...ratios) : null,
          wide:document.documentElement.scrollWidth - innerWidth};
}"""


def run(out):
    proc = start()
    try:
        with sync_playwright() as pw, (out / "layout.jsonl").open("x") as log:
            b = pw.chromium.launch(executable_path=os.environ["FAC_CHROME"])
            p = b.new_page(reduced_motion="reduce")
            errors = []
            p.on("pageerror", lambda e: errors.append(str(e)))
            p.on("requestfailed", lambda r: print("failed",r.url.split("/")[-1][:60],r.failure))
            p.on("response", lambda r: print("status",r.status,r.url.split("/")[-1][:60]) if r.status >= 400 else None)
            p.on("console", lambda m: print("console", m.text[:110]) if m.type == "error" else None)
            t = Trial(p, proc)
            t.probe("open")
            t.cmd("block")
            t.refresh()
            t.probe("again")
            t.probe(success=False)
            p.locator(".cr-trace").evaluate("e => e.scrollIntoView({block:'center'})")
            p.screenshot(path=out / "comparison.png")
            for lang in ["ko", "en"]:
                for look in ["classic", "ember", "dense", "arena"]:
                    for theme in ["light", "dark"]:
                        p.evaluate("""([l,d,t])=>{localStorage.setItem('fac.lang',l);
                          localStorage.setItem('fac.design',d);localStorage.setItem('fac.theme',t)}""",
                                   [lang, look, theme])
                        p.set_viewport_size(dict(width=1366, height=768))
                        p.reload()
                        try:
                            p.locator(".cr-trace").wait_for(timeout=12000)
                        except Exception:
                            print(lang, look, theme, errors, p.locator("body").inner_text()[:350])
                            raise
                        assert p.locator(".ac").get_attribute("lang") == lang
                        assert p.locator("html").get_attribute("data-theme") == theme
                        p.locator(".cr-board .ac-row button").first.focus()
                        p.keyboard.press("Tab")
                        assert p.evaluate("document.activeElement.tagName") == "SUMMARY"
                        p.keyboard.press("Enter")
                        assert p.locator(".cr-state details").first.evaluate("e=>e.open")
                        p.keyboard.press("Enter")
                        for width, height in [(1366, 768), (1920, 1080), (683, 768)]:
                            for zoom in [100, 125, 150, 200]:
                                # CSS viewport equivalent to browser zoom. Physical display is not measured.
                                p.set_viewport_size(dict(width=round(width * 100 / zoom), height=round(height * 100 / zoom)))
                                p.evaluate("document.fonts.ready")
                                if look == "classic" and width == 1366 and zoom == 100 and theme == "light":
                                    p.screenshot(path=out / (lang + ".png"))
                                p.evaluate("""(s)=>{const e=document.querySelector('.cr-trace .ac-col:last-child');
                                  if(!e.querySelector('span')) {const t=document.createElement('span');t.textContent=s;e.append(t)}}""",
                                           ("아직확인하지못한응답경로" if lang == "ko" else "unverifiedReturnPath") * 6)
                                print(json.dumps(dict(lang=lang, look=look, theme=theme, width=width,
                                                      zoom=zoom, **p.evaluate(MEASURE))), file=log, flush=True)
            assert not errors, errors
            p.goto(t.url.split("/#")[0] + "/student.html")
            p.pdf(path=out / "student.pdf", format="A4", prefer_css_page_size=True, display_header_footer=False)
            b.close()
    finally:
        proc.stdin.close()
        proc.wait(10)
        assert proc.returncode == 0
    text = subprocess.check_output(["pdftotext", str(out / "student.pdf"), "-"]).decode()
    text = "".join(c for c in text if c == "\f" or not c.isspace())
    assert text.count("\f") == 1 and "3분" in text
    assert not any(s in text for s in ["127.0.", "192.168.", "모범", "강사", "정답"])
    rows = [json.loads(s) for s in (out / "layout.jsonl").read_text().splitlines()]
    bad = [x for x in rows if x["overflow"] or x["wide"] > 0 or (x["contrast"] or 0) < 4.5]
    print(len(rows), "measured", len(bad), "require review", bad[:2])
    assert not bad


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    directory.mkdir(mode=0o700)
    run(directory)
