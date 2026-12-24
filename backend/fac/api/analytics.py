"""Traffic analytics + reports API (``/api/analytics/*``, ``/api/reports/*``).

``setup(app)`` starts the background :class:`fac.engine.analytics.Sampler`
(disable with ``FAC_ANALYTICS=off``; interval/retention from the candidate
config ``analytics`` section). See docs/dev-notes/security-engines.md.
"""
from __future__ import annotations

import os
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from ..deps import Ctx, ctx, current_user
from ..engine.apply import live_config
from ..engine import analytics as an
from ..engine import ids, report

router = APIRouter(tags=["analytics"])
Target = Literal["host", "lab"]
TOP = {"src": "talker.src", "dst": "talker.dst", "talkers": "talker.src", "services": "service", "apps": "app",
       "policies": "policy.hits", "interfaces": "if.rx_bps", "protocols": "sessions.proto"}
EVENT_TOP = {"signatures": ("signature", ["alert"]), "attackers": ("src", ["alert"]),
             "categories": ("category", ["alert"]), "blocked": ("src", ["block"]), "app_hits": ("app", ["app"])}


def _sampler(request: Request) -> an.Sampler:
    s = getattr(request.app.state, "analytics_sampler", None)
    if s is None:
        s = request.app.state.analytics_sampler = _make_sampler(request.app)
    return s


def _make_sampler(app) -> an.Sampler:
    st = app.state
    return an.Sampler(st.data_dir, settings_provider=lambda: st.store.candidate().analytics,
                      cfg_provider=lambda t: live_config(st.store, t))


def _range(range_: str, start: Optional[float], end: Optional[float]) -> tuple[float, float]:
    try:
        return an.resolve_period(range_, start, end)
    except ValueError as e:
        raise HTTPException(422, str(e))


@router.get("/api/analytics/status")
def status(request: Request, u: str = Depends(current_user)):
    return _sampler(request).status()


@router.post("/api/analytics/sample")
def sample(request: Request, target: Target = "lab", u: str = Depends(current_user)):
    """Take a sample now (stored when a previous sample exists)."""
    return _sampler(request).sample(target)


@router.get("/api/analytics/live")
def live(request: Request, target: Target = "lab", c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    s = _sampler(request)
    cur = s.live.get(target)
    if not cur or time.time() - cur["time"] > 2 * s.settings().interval_sec + 2:
        cur = s.sample(target)
    db = an.get_db(c.data_dir)
    since = time.time() - 300
    feed = db.events(target, kinds=["alert", "block", "app", "unblock"], limit=10)
    return {**cur, "age": time.time() - cur["time"],
            "alerts_5m": db.event_count(target, since, ["alert"]),
            "blocks_5m": db.event_count(target, since, ["block"]),
            "blocks_active": len(ids.BlockManager(c.data_dir).list(target, history=0)["active"]),
            "recent_events": feed}


@router.get("/api/analytics/timeseries")
def timeseries(metric: str, target: Target = "lab", range: str = "1h", step: Optional[int] = None,
               key: Optional[str] = None, start: Optional[float] = None, end: Optional[float] = None,
               agg: Optional[Literal["avg", "sum", "max"]] = None, c: Ctx = Depends(ctx),
               u: str = Depends(current_user)):
    since, until = _range(range, start, end)
    step = max(1, step or an.auto_step(since, until))
    db = an.get_db(c.data_dir)
    if metric.startswith("events."):
        kind = metric.split(".", 1)[1]
        if kind not in ("alert", "block", "app", "unblock"):
            raise HTTPException(422, "unknown event metric")
        pts = db.event_series(target, since, until, step, [kind])
    else:
        pts = db.series(target, metric, since, until, step, key=key, agg=agg)
    return {"metric": metric, "key": key, "target": target, "since": since, "until": until, "step": step,
            "gauge": an.is_gauge(metric), "points": pts}


@router.get("/api/analytics/top")
def top(kind: str = "talkers", target: Target = "lab", range: str = "1h", n: int = 10,
        start: Optional[float] = None, end: Optional[float] = None, c: Ctx = Depends(ctx),
        u: str = Depends(current_user)):
    since, until = _range(range, start, end)
    db = an.get_db(c.data_dir)
    n = max(1, min(n, 100))
    if kind in TOP:
        return {"kind": kind, "metric": TOP[kind], "items": db.top(target, TOP[kind], since, until, n)}
    if kind in EVENT_TOP:
        f, kinds = EVENT_TOP[kind]
        return {"kind": kind, "items": [{"key": r["key"], "value": r["count"], "last": r["last"]}
                                        for r in db.event_counts(target, since, until, f, kinds, n)]}
    raise HTTPException(422, f"kind must be one of {sorted(TOP) + sorted(EVENT_TOP)}")


@router.get("/api/analytics/events")
def events(target: Target = "lab", since_id: int = 0, limit: int = 50, kinds: str = "alert,block,app,unblock",
           c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    """Threat event feed (alerts + blocks + app hits), newest first. Poll with
    ``since_id=<last_id>`` to get only new events."""
    ids.get_monitor(c.data_dir, target, lambda: live_config(c.store, target)).poll()
    kl = [k for k in kinds.split(",") if k in ("alert", "block", "app", "unblock")]
    ev = an.get_db(c.data_dir).events(target, since_id=since_id, kinds=kl or None, limit=limit)
    return {"events": ev, "last_id": max([e["id"] for e in ev], default=since_id)}


@router.get("/api/analytics/event-buckets")
def event_buckets(start: float, step: float, n: int, target: Target = "lab", c: Ctx = Depends(ctx),
                  u: str = Depends(current_user)):
    """All threat events of ``n`` time slots of ``step`` seconds, counted in the database."""
    if not (1 <= n <= 1000 and 1 <= step <= 7 * 86400 and 0 <= start <= time.time() + 86400):
        raise HTTPException(422, "start, step or n is out of range")
    return {"buckets": an.get_db(c.data_dir).event_buckets(target, start, start + n * step, step, ["alert", "app", "block"])}


# ------------------------------------------------------------------ reports

def _summary(c: Ctx, target: str, period: str, start, end, n: int = 10) -> dict:
    since, until = _range(period, start, end)
    return report.summary(an.get_db(c.data_dir), target, since, until, n)


@router.get("/api/reports/summary")
def report_summary(target: Target = "lab", period: str = "24h", start: Optional[float] = None,
                   end: Optional[float] = None, n: int = 10, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    return {**_summary(c, target, period, start, end, max(3, min(n, 50))), "period": period}


@router.get("/api/reports/{period}.html", response_class=HTMLResponse)
def report_html(period: str, target: Target = "lab", lang: Literal["ko", "en"] = "en",
                start: Optional[float] = None, end: Optional[float] = None, c: Ctx = Depends(ctx),
                u: str = Depends(current_user)):
    s = _summary(c, target, period, start, end)
    return HTMLResponse(report.render_html(s, lang))


@router.get("/api/reports/{period}.csv")
def report_csv(period: str, target: Target = "lab", start: Optional[float] = None, end: Optional[float] = None,
               c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    s = _summary(c, target, period, start, end)
    name = f"fac-report-{target}-{period}-{time.strftime('%Y%m%d-%H%M')}.csv"
    return Response(report.render_csv(s), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def setup(app) -> None:
    app.state.analytics_sampler = s = _make_sampler(app)
    if os.environ.get("FAC_ANALYTICS", "on") == "off":
        return
    # started with the server (not when a TestClient merely builds the app)
    app.router.on_startup.append(s.start)
    app.router.on_shutdown.append(s.stop)
