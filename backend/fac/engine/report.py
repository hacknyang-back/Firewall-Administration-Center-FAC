"""Traffic & threat reports (MON-06): JSON summary, printable HTML, CSV.

The HTML report is self-contained (inline CSS + inline SVG charts, no
scripts, no external assets) so it can be printed / saved as PDF from any
browser or attached to an e-mail. Strings exist in ko and en.
"""
from __future__ import annotations

import csv
import html
import io
import time

from .analytics import AnalyticsDB, auto_step

BRAND = "#E87532"
ALERT_KINDS = ["alert"]


def summary(db: AnalyticsDB, target: str, since: float, until: float, n: int = 10) -> dict:
    step = auto_step(since, until, 96)
    # totals counted once (WAN interfaces, see analytics.throughput_totals); data
    # recorded before v0.2.0-qa only has the per-interface metrics
    has_tp = db.stat(target, "throughput.rx_bps", since, until).get("samples")
    m_rx, m_tx = ("throughput.rx_bps", "throughput.tx_bps") if has_tp else ("if.rx_bps", "if.tx_bps")
    rx = db.series(target, m_rx, since, until, step)
    tx = db.series(target, m_tx, since, until, step)
    sess = db.series(target, "sessions", since, until, step)
    talkers_bytes = db.stat(target, "talker.src", since, until)["sum"]
    sev = {str(x["key"]): x["count"] for x in db.event_counts(target, since, until, "severity", ALERT_KINDS, 100)}
    blocks = db.events(target, kinds=["block"], since_ts=since, until_ts=until, limit=20)
    rxs = db.stat(target, m_rx, since, until)
    txs = db.stat(target, m_tx, since, until)
    ss = db.stat(target, "sessions", since, until)
    return {
        "target": target, "since": since, "until": until, "generated": time.time(), "step": step,
        "totals": {
            "bytes": talkers_bytes, "rx_bps_avg": rxs["avg"], "rx_bps_peak": rxs["max"], "tx_bps_avg": txs["avg"],
            "tx_bps_peak": txs["max"], "sessions_avg": ss["avg"], "sessions_peak": ss["max"], "samples": ss["samples"],
            "alerts": sum(sev.values()), "blocks": db.event_count(target, since, ["block"], until_ts=until),
            "app_hits": db.event_count(target, since, ["app"], until_ts=until),
            "policy_hits": db.stat(target, "policy.hits", since, until)["sum"],
        },
        "alerts_by_severity": sev,
        "series": {"rx_bps": rx, "tx_bps": tx, "sessions": sess,
                   "alerts": db.event_series(target, since, until, step, ALERT_KINDS),
                   "blocks": db.event_series(target, since, until, step, ["block"])},
        "top": {
            "src": db.top(target, "talker.src", since, until, n),
            "dst": db.top(target, "talker.dst", since, until, n),
            "services": db.top(target, "service", since, until, n),
            "apps": db.top(target, "app", since, until, n),
            "policies": db.top(target, "policy.hits", since, until, n),
            "interfaces": db.top(target, "if.rx_bps", since, until, n),
            "signatures": db.event_counts(target, since, until, "signature", ALERT_KINDS, n),
            "attackers": db.event_counts(target, since, until, "src", ALERT_KINDS, n),
            "categories": db.event_counts(target, since, until, "category", ALERT_KINDS, n),
            "app_alerts": db.event_counts(target, since, until, "app", ["app"], n),
            "blocked": db.event_counts(target, since, until, "src", ["block"], n),
        },
        "recent_blocks": blocks,
    }


# ------------------------------------------------------------------ formatting

def fmt_bytes(n: float) -> str:
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"


def fmt_bps(n: float) -> str:
    n = float(n or 0)
    for u in ("bps", "Kbps", "Mbps", "Gbps"):
        if abs(n) < 1000 or u == "Gbps":
            return f"{n:.0f} {u}" if u == "bps" else f"{n:.1f} {u}"
        n /= 1000
    return f"{n:.1f} Gbps"


STR = {
    "ko": {"title": "트래픽 · 위협 보고서", "target": "대상", "period": "기간", "generated": "생성",
           "kpi_bytes": "전송량", "kpi_rx": "평균 수신", "kpi_tx": "평균 송신", "kpi_sess": "최대 세션",
           "kpi_alerts": "IDS 경보", "kpi_blocks": "자동/수동 차단", "kpi_pol": "정책 적중(패킷)",
           "traffic": "인터페이스 처리량", "threats": "경보와 차단 추이", "top_src": "상위 송신 호스트",
           "top_dst": "상위 목적지", "top_svc": "상위 서비스", "top_apps": "상위 애플리케이션",
           "top_pol": "정책 적중 순위", "top_sig": "상위 탐지 시그니처", "top_att": "상위 공격 출발지",
           "blocks": "최근 차단", "sev": "심각도별 경보", "key": "항목", "value": "값", "count": "건수",
           "none": "데이터 없음", "rx": "수신", "tx": "송신", "alerts": "경보", "blk": "차단",
           "footer": "HackNyang FAC가 생성한 보고서입니다. 수치는 샘플링 간격 기준의 근사치입니다.",
           "ip": "주소", "reason": "사유", "time": "시각", "high": "높음", "med": "중간", "low": "낮음"},
    "en": {"title": "Traffic & Threat Report", "target": "Target", "period": "Period", "generated": "Generated",
           "kpi_bytes": "Traffic volume", "kpi_rx": "Avg receive", "kpi_tx": "Avg transmit", "kpi_sess": "Peak sessions",
           "kpi_alerts": "IDS alerts", "kpi_blocks": "Blocks (auto/manual)", "kpi_pol": "Policy hits (packets)",
           "traffic": "Interface throughput", "threats": "Alerts and blocks over time", "top_src": "Top talkers (source)",
           "top_dst": "Top destinations", "top_svc": "Top services", "top_apps": "Top applications",
           "top_pol": "Policy hit ranking", "top_sig": "Top signatures", "top_att": "Top attack sources",
           "blocks": "Recent blocks", "sev": "Alerts by severity", "key": "Item", "value": "Value", "count": "Count",
           "none": "No data", "rx": "Receive", "tx": "Transmit", "alerts": "Alerts", "blk": "Blocks",
           "footer": "Generated by HackNyang FAC. Figures are approximations at the sampling interval.",
           "ip": "Address", "reason": "Reason", "time": "Time", "high": "High", "med": "Medium", "low": "Low"},
}


def _e(s) -> str:
    return html.escape(str(s if s is not None else "–"))


def _svg_lines(series: list[tuple[str, list[dict], str]], w: int = 720, h: int = 160, fmt=fmt_bps,
               span: tuple[float, float] | None = None, min_max: float = 1) -> str:
    pts_all = [p for _, s, _ in series for p in s]
    if not pts_all:
        return '<div class="empty">–</div>'
    t0 = span[0] if span else min(p["t"] for p in pts_all)
    t1 = span[1] if span else max(p["t"] for p in pts_all)
    t1 = max(t1, t0 + 1)
    vmax = max(max((p["v"] or 0) for p in pts_all), min_max)
    pad_l, pad_b = 64, 22
    iw, ih = w - pad_l - 8, h - pad_b - 8

    def xy(p):
        x = pad_l + (p["t"] - t0) / max(1, t1 - t0) * iw
        y = 8 + ih - (p["v"] or 0) / vmax * ih
        return f"{x:.1f},{y:.1f}"

    parts = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" xmlns="http://www.w3.org/2000/svg">']
    for i in range(5):
        y = 8 + ih * i / 4
        parts.append(f'<line x1="{pad_l}" x2="{w - 8}" y1="{y:.1f}" y2="{y:.1f}" class="grid"/>')
        parts.append(f'<text x="{pad_l - 6}" y="{y + 4:.1f}" class="ax" text-anchor="end">{_e(fmt(vmax * (4 - i) / 4))}</text>')
    for lbl, t in ((time.strftime("%m-%d %H:%M", time.localtime(t0)), pad_l),
                   (time.strftime("%m-%d %H:%M", time.localtime(t1)), w - 8)):
        parts.append(f'<text x="{t}" y="{h - 4}" class="ax" text-anchor="{"start" if t == pad_l else "end"}">{_e(lbl)}</text>')
    for name, s, color in series:
        if not s:
            continue
        parts.append(f'<polyline fill="none" stroke="{color}" stroke-width="2" points="{" ".join(xy(p) for p in s)}">'
                     f'<title>{_e(name)}</title></polyline>')
        if len(s) <= 24:  # sparse data: show the samples themselves
            for p in s:
                x, y = xy(p).split(",")
                parts.append(f'<circle cx="{x}" cy="{y}" r="2.5" fill="{color}"/>')
    parts.append("</svg>")
    return "".join(parts)


def _bars(rows: list[dict], label: str, value: str, fmt, empty: str) -> str:
    if not rows:
        return f'<p class="empty">{_e(empty)}</p>'
    mx = max((r.get(value) or 0) for r in rows) or 1
    out = ['<table class="bars">']
    for r in rows:
        v = r.get(value) or 0
        out.append(f'<tr><td class="k">{_e(r.get(label))}</td><td class="bar"><span style="width:{max(1, v / mx * 100):.1f}%">'
                   f'</span></td><td class="v">{_e(fmt(v))}</td></tr>')
    out.append("</table>")
    return "".join(out)


def render_html(s: dict, lang: str = "en") -> str:
    L = STR.get(lang, STR["en"])
    t = s["totals"]
    period = (time.strftime("%Y-%m-%d %H:%M", time.localtime(s["since"])) + " – "
              + time.strftime("%Y-%m-%d %H:%M", time.localtime(s["until"])))
    kpis = [(L["kpi_bytes"], fmt_bytes(t["bytes"])), (L["kpi_rx"], fmt_bps(t["rx_bps_avg"])),
            (L["kpi_tx"], fmt_bps(t["tx_bps_avg"])), (L["kpi_sess"], f"{t['sessions_peak']:.0f}"),
            (L["kpi_alerts"], str(t["alerts"])), (L["kpi_blocks"], str(t["blocks"])),
            (L["kpi_pol"], f"{t['policy_hits']:.0f}")]
    cnt = lambda v: f"{v:.0f}"  # noqa: E731
    sev_rows = [{"k": {"1": L["high"], "2": L["med"], "3": L["low"]}.get(k, k), "v": v}
                for k, v in sorted(s["alerts_by_severity"].items())]
    blocks = "".join(f"<tr><td>{_e(time.strftime('%m-%d %H:%M:%S', time.localtime(b['ts'])))}</td><td class=mono>{_e(b['src'])}</td>"
                     f"<td>{_e(b.get('signature'))}</td><td class=mono>{_e(b.get('action'))}</td></tr>"
                     for b in s["recent_blocks"]) or f'<tr><td colspan="4" class="empty">{_e(L["none"])}</td></tr>'
    css = f"""
    :root{{--b:{BRAND};--t:#1d1f24;--m:#5b616e;--l:#e6e8ec;--bg:#fff}}
    *{{box-sizing:border-box}} body{{font:14px/1.45 system-ui,-apple-system,"Segoe UI","Noto Sans KR",sans-serif;color:var(--t);
    background:var(--bg);margin:0;padding:32px;max-width:1040px;margin:auto}}
    header{{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:3px solid var(--b);padding-bottom:12px;margin-bottom:20px}}
    h1{{margin:0;font-size:24px}} h1 small{{display:block;color:var(--b);font-size:12px;letter-spacing:.12em;text-transform:uppercase}}
    .meta{{color:var(--m);font-size:12px;text-align:right}}
    .kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:20px}}
    .kpi{{border:1px solid var(--l);border-left:4px solid var(--b);border-radius:6px;padding:10px 12px}}
    .kpi b{{display:block;font-size:20px}} .kpi span{{color:var(--m);font-size:12px}}
    h2{{font-size:15px;margin:22px 0 8px;padding-left:8px;border-left:3px solid var(--b)}}
    .grid2{{display:grid;grid-template-columns:1fr 1fr;gap:18px}} @media(max-width:760px){{.grid2{{grid-template-columns:1fr}}}}
    svg .grid{{stroke:var(--l)}} svg .ax{{font-size:10px;fill:var(--m)}}
    table{{width:100%;border-collapse:collapse}} td,th{{padding:4px 6px;border-bottom:1px solid var(--l);text-align:left;font-size:12.5px}}
    .bars .k{{width:38%;font-family:ui-monospace,monospace;overflow-wrap:anywhere}} .bars .v{{width:20%;text-align:right;white-space:nowrap}}
    .bars .bar span{{display:block;height:10px;background:var(--b);border-radius:3px;opacity:.85}}
    .mono{{font-family:ui-monospace,monospace}} .empty{{color:var(--m);font-style:italic}}
    .legend span{{display:inline-block;margin-right:14px;font-size:12px}} .legend i{{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px}}
    footer{{margin-top:28px;color:var(--m);font-size:11px;border-top:1px solid var(--l);padding-top:8px}}
    @media print{{body{{padding:0}} .kpi,table,svg{{break-inside:avoid}}}}
    """
    sec = lambda key, body: f'<section><h2>{_e(L[key])}</h2>{body}</section>'  # noqa: E731
    return f"""<!DOCTYPE html>
<html lang="{_e(lang)}"><head><meta charset="utf-8"><title>{_e(L['title'])} – HackNyang FAC</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>{css}</style></head>
<body>
<header><h1><small>HackNyang FAC</small>{_e(L['title'])}</h1>
<div class="meta">{_e(L['target'])}: <b>{_e(s['target'])}</b><br>{_e(L['period'])}: {_e(period)}<br>
{_e(L['generated'])}: {_e(time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(s['generated'])))}</div></header>
<div class="kpis">{''.join(f'<div class="kpi"><b>{_e(v)}</b><span>{_e(k)}</span></div>' for k, v in kpis)}</div>
{sec('traffic', '<div class="legend"><span><i style="background:' + BRAND + '"></i>' + _e(L['rx']) + '</span><span><i style="background:#3b82c4"></i>' + _e(L['tx']) + '</span></div>' + _svg_lines([(L['rx'], s['series']['rx_bps'], BRAND), (L['tx'], s['series']['tx_bps'], '#3b82c4')], span=(s['since'], s['until'])))}
{sec('threats', '<div class="legend"><span><i style="background:#c43b3b"></i>' + _e(L['alerts']) + '</span><span><i style="background:#6b4bc4"></i>' + _e(L['blk']) + '</span></div>' + _svg_lines([(L['alerts'], s['series']['alerts'], '#c43b3b'), (L['blk'], s['series']['blocks'], '#6b4bc4')], h=120, fmt=cnt, span=(s['since'], s['until']), min_max=4))}
<div class="grid2">
{sec('top_src', _bars(s['top']['src'], 'key', 'value', fmt_bytes, L['none']))}
{sec('top_dst', _bars(s['top']['dst'], 'key', 'value', fmt_bytes, L['none']))}
{sec('top_svc', _bars(s['top']['services'], 'key', 'value', fmt_bytes, L['none']))}
{sec('top_apps', _bars(s['top']['apps'], 'key', 'value', fmt_bytes, L['none']))}
{sec('top_pol', _bars(s['top']['policies'], 'key', 'value', cnt, L['none']))}
{sec('sev', _bars(sev_rows, 'k', 'v', cnt, L['none']))}
{sec('top_sig', _bars(s['top']['signatures'], 'key', 'count', cnt, L['none']))}
{sec('top_att', _bars(s['top']['attackers'], 'key', 'count', cnt, L['none']))}
</div>
{sec('blocks', f'<table><tr><th>{_e(L["time"])}</th><th>{_e(L["ip"])}</th><th>{_e(L["reason"])}</th><th>set</th></tr>{blocks}</table>')}
<footer>{_e(L['footer'])}</footer>
</body></html>
"""


def render_csv(s: dict) -> str:
    """Flat CSV: section,key,value[,extra] rows (totals, tops, series)."""
    buf = io.StringIO()
    w = csv.writer(buf)

    def cell(v):   # names come from the network: a spreadsheet must not read one as a formula
        return "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    w.writerow(["section", "key", "value", "extra"])
    w.writerow(["meta", "target", s["target"], ""])
    w.writerow(["meta", "since", time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(s["since"])), ""])
    w.writerow(["meta", "until", time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(s["until"])), ""])
    for k, v in s["totals"].items():
        w.writerow(["total", k, v, ""])
    for k, v in s["alerts_by_severity"].items():
        w.writerow(["alerts_by_severity", k, v, ""])
    for sec, rows in s["top"].items():
        for r in rows:
            w.writerow([f"top_{sec}", cell(r.get("key")), r.get("value", r.get("count")), r.get("peak", r.get("last", ""))])
    for name, pts in s["series"].items():
        for p in pts:
            w.writerow([f"series_{name}", time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(p["t"])), p["v"], ""])
    return buf.getvalue()
