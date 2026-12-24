# Admin console UI v2: developer notes

The admin console (`frontend/`, without `js/edu/**` and `css/edu.css`) is plain ES modules.
There is no build step, no npm, no CDN and no web fonts. Pages are built with `h()` from
`js/core.js`. Charts and visuals are hand-written SVG.

## Visual system

- **Identity.** Firewall Orange `--fac-orange` (#E87532) is the primary action colour, and the silver robot cat with a dark visor and a red shield is the
  logo (`img/hacknyang-cat.svg`, drawn after `docs/brand/FAC_Prompt_Official_Reference.png`; the
  inline Easy Center copy in `edu/dom.js` must stay equal, `test_brand.py` checks it). Only the FAC letters of the
  logo text use `--brand-red`. The visor is also the design motif: a **scope** is a dark instrument panel, `.scope` from `scope(title, body, opts)` in
  `components/ui.js`. It always renders dark, in both themes, and holds the live visuals:
  topology, threat stream, translation map and pipeline. Its title starts with the `>_` prompt.
  Plain data such as tables and forms lives on ordinary `.panel` surfaces.
- **Tokens** (`css/tokens.css`). Every v1 variable name is kept, because edu.css depends on them. New tokens:
  - `--border-strong`
  - `--shadow-1/2/3`
  - `--dur-1/2/3` and `--ease`
  - `--scope-*`, the scope surface, lines and text
  - `--z-*`, zone colours
  - `--cat-1..8`, categorical series colours

  Light and dark each get their own values. Dark is not an automatic inversion.
- **Type scale.** 11 / 12 / 13 (body) / 14 / 16 / 22 (page title), with KPI numbers at 22.
  Text uses the system UI stack; tuples, commands and IPs use the system monospace stack.
  Table rows are 34px.
- **Elevation.** Panels use shadow-1, drawers and the command palette use shadow-3, and
  scopes have no shadow because they sit inset.
- **LEDs.** `.led.ok|warn|bad|off` always appear next to a text label, so meaning is never
  carried by colour alone. `.live-dot` marks pages that update live.
- **Icons.** All icons are in `components/icons.js` (`ICONS`). They are 24-grid, 1.75 stroke,
  round caps, and drawn for HackNyang; no vendor icon sets are used.
- **Motion.**
  - Particles on topology links, the stage-by-stage pipeline rail, the NAT field morph, and the
    inspection-flow token.
  - Everything stops under `prefers-reduced-motion`: final states are shown at once and the
    static rates stay visible.
  - Particles also pause while the tab is hidden.

### Palette validation

The palettes were checked with the dataviz validator, which tests the lightness band,
chroma floor, CVD ΔE between adjacent colours, the normal-vision floor and contrast. The
light surface is `#FFFFFF` and the dark scope is `#0F1620`.

| Role | Light | Dark | Notes |
|---|---|---|---|
| WAN | `#257DE0` | `#338CED` | |
| LAN | `#00A487` | `#00A888` | |
| DMZ | `#D69300` | `#D28E05` | |
| VPN | `#6A4CE2` | `#9887EF` | Close to WAN under CVD, so VPN links are also **dashed** (secondary encoding). |
| GUEST / MGMT / custom | pink / slate / grey | | Rare zones. |
| `--cat-1..8` | reference categorical order | | Assigned in fixed order with `catColor(i)`. A 9th group goes into "Other" via `foldOther`. |

Status colours (`--allow`, `--deny`, `--warn`, `--nat`) are reserved for verdicts and are
never used as series colours.

## Components (`frontend/js/components/`)

Each file starts with a usage block. Summary:

| Module | Exports | Purpose |
|---|---|---|
| `live.js` | `live.subscribe(name, fn, {every})`, `history`, `counterHistory`, `pushThroughput`, `totalSeries` | One shared poller per source (`throughput` 2s, `sessions` 4s, `counters` 5s), aware of the target. Unsubscribing the last listener stops it. **The exported `history` shadows `window.history` in the importing module, so call `window.history.replaceState`.** |
| `netmodel.js` | `zoneModel`, `sessionPair`, `aggregatePairs`, `appOf`, `groupBy`, `zoneColor`, `inCidr` | Pure helpers that map interfaces, IPs and conntrack entries onto zones and services. An IP outside every connected subnet is placed in WAN. The destination zone is taken from `reply.src`, which is the real server after DNAT. |
| `charts.js` | `lineChart`, `sparkline`, `barList`, `donut`, `stackedBars`, `heatmap`, `gauge`, `foldOther`, `catColor` | SVG charts with one y-axis, 2px lines and a hover layer on every chart. A legend appears when there are 2 or more series. |
| `kpi.js` | `kpiStrip(items)` returns `{el, set(id, patch)}` | The headline row. A status shows as an LED plus text. A cell with `href` is a drill-down link. |
| `topology.js` | `createTopology({compact,onSelect})` returns `{el, update, destroy}`; `mountLiveTopology(ctx, opts)` | Live zone map; details in the next section. |
| `pipeline.js` | `createPipeline({policies,onStage})`, `compareProbe(sim, probe)`, `inspectionFlow()` | Netfilter stage rail plus the policy ladder (match, skip with reason, not evaluated), with real-probe overlay and mismatch flags. Also the IDS/IPS mini pipeline. |
| `natviz.js` | `natViz({before,after,stage,rule,labels,compact})`, `tupleViz(session)`, `natRuleExample(rule, resolve)`, `diffFields` | Packet header before and after NAT, with the rewritten fields morphing in the NAT colour. |
| `eventfeed.js` | `eventFeed({max,onSelect,filters})`, `collectEvents(api, tg)`, `registerEventSource`, `SOURCES`, `eventsFromFwlog`, `eventsFromIds` | One security event stream across all engines. |
| `engines.js` | `saveSection`, `poller`, `engineBar`, `capBadge`, `rangePicker`, `applyHint`, `nsCmd`, `kvGrid`, `miniH`, `ago`, `relTime`, `labState` | Shared parts of the engine pages: LED status bar under the page head, capability badges (LED + text, crossed out when missing), candidate save with the validate/apply hint, visibility-aware pollers. |
| `idsflow.js` | `idsFlow({onStage})` returns `{el, update(pipeline, {nfqueue, configuredMode})}` | Six-stage IDS/IPS process (capture → decode → detect → alert → respond → enforce) from `/api/security/ids/pipeline`, plus the IDS-copy vs IPS-inline diagram. The inline card is greyed out with a "verify on VMware" note when the NFQUEUE capability probe fails. |
| `secviews.js` | `openThreatEvent(ev, {onChange})`, `quarantinePanel(ctx)`, `blockIp`, `unblockIp` | Event drawer ("why did this happen", flow tuple with conntrack NAT before/after, EVE fields, rule link, block/unblock) and the quarantine list (fac_block4/6, fac_cut4/6 + app sets, kernel counters). |
| `netplan.js` | `netPlanPanel(ctx, {kind})` returns `{el, reload, verify}` | Interfaces/Routing: `POST /api/net/plan` diff (add/del ops with the exact `ip` command and why) and `POST /api/net/verify` checks. Re-compares after every apply/confirm/rollback. |
| `applyflow.js` | `validateNow`, `applyDialog`, `confirmNow`, `rollbackNow`, `extendNow`, `countdownModal`, `engineResults(engines)`, `stepTimeline(steps)` | v0.2 apply flow: the apply dialog validates first and lists every engine (nftables, network, appctl, vpn, dns, ips, qos) with errors/warnings; the apply result is a per-engine step timeline (ms, commands); the countdown has +60 s (`POST /api/confirm/extend`, also in the pending banner); rollback (manual or the automatic one after the timeout, detected from `last_event`) shows per-engine restore results. |
| `ui.js` | adds `scope()`, `pageHead(..., {live, meta})` | Building blocks. |
| `icons.js` | adds threat, report, pulse, bolt, firewall, inspect and others | Icon set. |

### Topology

- WAN zones are on the left, the firewall node in the centre (with cat ears and the `>_`
  visor), and other zones are stacked on the right.
- In the lab, the "Internet sites" (`/api/lab/sites`) form a column beyond WAN.
- Each interface link has two lanes, into and out of the firewall. Link width is log-scaled to
  the bit rate, and particle density and speed follow the rate.
- Session counts are conntrack entries aggregated per zone.
- `onSelect` returns one of:
  - `{type:'zone', zone}`
  - `{type:'link', iface, zone}`
  - `{type:'site', site}`
  - `{type:'firewall'}`

  The pages use it to open `#/sessions?zone=…`.

### Event shape (eventfeed)

```js
{ time, kind: 'alert'|'block'|'dns_block'|'app_block', severity: 1|2|3, src, dst, title, detail,
  engine?, proto?, ref? }
```

Sources (`SOURCES` in eventfeed.js, merged and de-duplicated by key):
`/api/logs/firewall` (drop/reject → `block`), `/api/security/alerts?kind=all&since_id=` (incremental:
Suricata alerts + app hits), `/api/analytics/events?kinds=block,unblock` (active-response quarantines)
and `/api/dns/queries?status=blocked` (→ `dns_block`). Kernel log lines are global to the machine, so a
lab firewall log can show drops of other namespaces (see backend notes).

## Engine pages (v0.2)

Every engine page has: LED status bar (`engineBar`), ko/en strings, light/dark, empty / error /
not-installed states, a CLI disclosure with the real commands (`nsCmd` adds `ip netns exec fac-fw`
in the lab), deep links in the hash (`?tab=`, `?period=`, `?q=`, `?peer=`), and saves into the
candidate followed by the validate → apply hint.

| Page | Data | Notes |
|---|---|---|
| Threat center | security alerts (since_id), blocks, analytics events, DNS blocks, `/api/analytics/timeseries events.*`, `/api/analytics/top`, `/api/security/ids/pipeline`, `/api/security/capability` | severity heat strip, top attackers/signatures, drawer with block/unblock, quarantine panel, lab attack buttons. NFQUEUE shown only from the capability probe. |
| IDS/IPS | `/api/security/status|capability|ids/*|rules*` | start/stop/reload, mode (IPS falls back to IDS when NFQUEUE is missing; `configured.effective_mode`), interfaces/HOME_NET, active response, rules browser with per-SID enable/disable/drop/block and suricata-update, custom rule editor with a client-side check, config + log viewer. |
| App control & traffic | `/api/security/apps*`, `/api/analytics/top?kind=apps|app_hits`, timeseries | catalogue by category with own SVG glyphs, allow/monitor/block + zone + schedule, custom apps, traffic by app/category, nDPI capture report. |
| DNS filter | `/api/dns/*` | status, categories, custom lists + import, block mode, redirect/DoT, live query log, stats, domain test in the lab. |
| VPN | `/api/vpn/*` | server settings + key rotation, peers with live handshake/rx/tx, add peer → one-time client config modal (copy + download; the private key is never stored), tunnel map, lab road-warrior steps. |
| QoS | `/api/qos/status|stats|capabilities|plan`, `/api/lab/bulk` | live class meters from `tc -s class show` (bar = rate, solid tick = guaranteed, dashed = ceiling, drops/overlimits), capability badges marking the leaf qdisc / classifier really used, allocation bar incl. default class 1:99, class editor (services, addresses, DSCP match/re-mark), ingress via IFB, plan for detected vs full kernel, lab bulk download measured vs the configured ceiling of the HTTP class. |
| Reports | `/api/reports/summary`, `/api/reports/<period>.html?lang=`, `.csv` | tabs period / snapshot now / print preview (iframe); period picker 1h–30d; KPIs, throughput line, alert/block bars, ten top lists, severity, recent blocks. |
| Interfaces, Routing | `/api/net/plan`, `/api/net/verify` | change preview + verify panel under the managed lists (see netplan.js). |
| Dashboard | + `/api/security/status`, `/api/dns/status|stats`, `/api/vpn/status`, `/api/qos/status`, `/api/security/apps/stats` | engine mini-status row (IDS/DNS/VPN/QoS/App), app-traffic donut (Suricata bytes per app, falls back to the port-based service donut), inspection mini-flow labelled "AF_PACKET copy" unless the engine really runs inline (`effective_mode == 'ips'`). |

## Pages

| Page | Contents |
|---|---|
| Dashboard | KPI strip, then a 12-column grid: topology (c-8) and threat stream (c-4), throughput (c-6), zone-pair heatmap (c-3), service donut (c-3), top policies (c-5), protocol and state (c-3), system (c-4). |
| Topology | Full layout, pair heatmap, pair table, interface table with sparklines. |
| Sessions | Filters in the URL (`q, proto, state, zone, pair, app, nat, group`), kept in sync with `replaceState` so drawers stay open. Group cards. A detail drawer with a NAT tuple view, kill, and "Replay in simulator" (`#/simulator?src=&dst=&proto=&dport=`). |
| Simulator | "Predict" (`/api/simulate`) and "Send real packet" (`/api/lab/probe`). The latter is only enabled when the target is lab and the lab is up. |
| NAT | Translation-map scope with one natViz per enabled rule, and natViz in the rule form preview. |
| Threat Center, IDS/IPS, App control & traffic, Reports, DNS filter, VPN, QoS | See "Engine pages (v0.2)". |
| Navigation | Ctrl+K opens the command palette. |

## Tests and screenshots

- `tests/e2e/test_gui_smoke.py` checks that every route renders.
- `tests/e2e/test_gui_viz.py` uses a real lab with prefix `gv` and covers:
  - topology particles and zone drill-down
  - simulator real-probe overlay
  - session drawer and URL filters
  - NAT map
  - dashboard components
  - command palette
  - every route × light/dark × ko/en, checking for console errors and leaked i18n keys
- `tests/e2e/test_gui_engines.py` builds a lab with prefix `ge`, turns on Suricata, dnsmasq, app
  control, WireGuard (road-warrior peer), HTB QoS and analytics, applies to the lab only, generates
  attack/DNS/bulk traffic and covers: Threat center real feed + drawer, QoS live classes / caps /
  plan / bulk test (measured ≤ configured ceiling), Reports KPIs = API totals + printable HTML,
  route plan → apply (per-engine validation, step timeline, +60 s extends the deadline, rollback
  removes the kernel route), dashboard engine status, and the engine pages × light/dark × ko/en
  with zero console errors, no error state and no leaked i18n keys.
- Chrome is at `/usr/bin/google-chrome`. Tests skip when it or Playwright is missing.
- Screenshots in `docs/screenshots/v2-*.png` are taken at 1440×900, plus one at 1024. Lab
  traffic is generated while they are captured.

## v0.2.1 (VMware 22.04 UI audit)

- `tests/e2e/ui_audit.py <base> <out>`: every route × ko/en × light/dark × 1440/1024/390 px; reports
  console/API errors, clipped text, WCAG contrast and horizontal overflow (run against `run.sh --dev`).
- Orange **text** uses `--accent-ink` (light: `--fac-orange-700`, 5.6:1 on white; dark and inside
  `.scope`/`.sidebar`: brand orange). `--accent` stays for fills/borders; text on orange fills is `#111`.
- ≤ 900 px: the sidebar is a drawer (`.nav-toggle` in the top bar, `body.nav-open`, Esc / navigation closes).
- Interfaces configured in a zone but absent on the target: `.tag.missing` (zones) and
  `.tp-link/.tp-port/.tp-if.missing` (topology), with the label "대상에 없음 / not on target".

## UI refresh (2026-12-09)

- Fonts are bundled in `frontend/fonts/` (Pretendard Variable, JetBrains Mono Latin subset, OFL 1.1); `@font-face` lives in `css/tokens.css`.
- Shell: collapsible nav groups (`fac.navClosed`), icon rail (`body.nav-rail`, `fac.navRail`), top bar split into `.tb-ops` (target + visor) and `.tb-prefs` (lang, theme, logout); two rows at <= 640 px.
- `dataTable` pages tables that have a footer (`pageSize`, default 50). `update()` keeps the page; search/sort/`setFilter` reset it.
- `pageHead(..., { live: true })` renders a labelled `.live-badge` next to (not inside) the `<h1>`.
- `[hidden]` is forced to `display: none` globally: component classes with `display` used to override it.
- <= 760 px: `.page .grid`, `.split`, `.qclass` collapse to one column even when the page set columns inline.
- Before/after captures and verification: `docs/ui/README.md`.
- Polling must not steal focus or replace unchanged parts: `keepFocus` (`ui.js`), banner/visor re-render only when their key changes.
- A value that could not be read is shown as "–"/unknown, never as 0; `live.js` raises `fac:stale` for the banner.

## HackNyang Shared Foundation (since v0.4.3; 1.3.0 since v0.5.0)

The console runs inside the shared frame of **HackNyang Shared Foundation 1.3.0** (HSF, Apache-2.0, release asset checked against its SHA-256).
HSF's own documents are the rules: `ADOPTION`, `STABILITY`, `PERFORMANCE`, `DESIGN`, `ADAPTER`, `VERIFICATION` in the HSF repository.

| Where | What |
| --- | --- |
| `frontend/hn/` | Vendored with `tools/vendor.py --fonts none` (FAC serves the same Pretendard file and a smaller JetBrains Mono). **Never edit**: `hn-foundation.lock.json` holds the hashes, `tests/backend/test_hsf_adoption.py` checks them. Update = run the new HSF `vendor.py` on the same folder |
| `frontend/index.html` | `hn-boot.js` in `<head>`: stored layout and brightness before the first paint. `hn-foundation.js` (`data-hn-auto`) at the end of the body, before the module, without `defer` (HSF INTEGRATION §2, a console drawn by script). Both tags carry the same `data-hn-prefix="fac" data-hn-design="classic" data-hn-skins="hn/dist/skins/{}.css css/skins/{}.css"`. Keys `fac.theme` (unchanged) and `fac.design`. A browser that never chose gets Classic and fetches no look file |
| `css/skins/arena.css`, `css/skins/dense.css` | FAC's own parts in these two looks, mostly the dashboard layout. Only the chosen look is fetched (HSF's file, then FAC's). Looks only: same DOM, nothing hidden, no motion, no `url()`. Every rule starts with `:root[data-skin="arena"]` or `"dense"`, so nobody else's screen changes (`test_hsf_adoption.py`). Arena sits on the Ember frame, Dense on the Classic frame: `data-design` stays `ember`/`classic`, `data-skin` names the look |
| `css/fac.brand.css` | The five `--hn-brand*` slots, from FAC's existing values. Light `--hn-brand` is orange-600 `#D0611F` because `#E87532` is 2.78:1 on the light panels (marks need 3:1). `check_contrast.py` passes in all four looks |
| `css/fac-hsf.css` | FAC's variables as aliases of `--hn-*` (surfaces, text, lines, radius, fonts, shadows, state colours), so every page follows the look and the brightness. Firewall colours (NAT, IPS, reject, zones, categories, the dark scope) stay FAC's. Also the layout of FAC's own top-bar parts and banners |
| `js/app.js` | `HN.createShell(root, facAdapter(main, topParts()))`. FAC keeps the router (`shell.setActive(page)` from `route()`, no `routing` option), the target switch and commit visor (`actions`), the palette (`search`, Ctrl+K), the safety banners (pinned at the top of `<main>`) |
| `js/core.js` | `getTheme`/`setTheme` delegate to `HN`; `onThemeChange` listeners hear `hn:theme` |

Rules that came with it:
- **Timers**: `ctx.every(ms, fn)` for page polling (HSF `every`: only while the tab is shown, never over a read that is still running; shown again, values older than their interval are read one timer after another, 100 ms apart, in the order in which the timers were started; younger ones when they are due). `live.js`, the apply-status poll and the confirm countdown use it too. The server keeps the confirm deadline and the automatic rollback, so a hidden tab needs no poll.
- **Return to the tab**: the apply status is read first and on every return (`startPolling()` runs before `buildShell()` in `boot()`, with its own `onShow`). `api.get` lets one page run at most four reads at once and all pages together five (`inTurn` in `api.js`); the browser has six connections per server over HTTP/1.1, so page reads that hang leave one for the status, a confirm or a rollback (`urgent` reads are not counted: a hanging `/config` takes one more). A timer may therefore start several reads without causing a burst. `leavePage()` gives the next page its own turns, and what the page that was left still had waiting comes after them; its reads are not cancelled, because a save may be waiting for one. `urgent: true` is for what must not wait: the apply status, the login, the configuration, the apply dialog. Limit: when reads of two pages in a row hang (five in all), the page after them waits until these end after 30 s. The 30 s count from the call, so a page whose reads all hang says so after 30 s as a whole, also for those that were never sent; when other reads of the page were answered meanwhile (a slow server), a read that had to wait gets the whole 30 s from its turn.
- **Failures**: `api.get` stops waiting after 30 s; `ApiError.kind` is `network | timeout | auth | denied | server | request` and `errorState()` titles say which. A page that keeps old values after a failed read reports it with `stale(name, lastGoodTime)` from `components/live.js` (the shell shows the notice) and clears it on success and on leaving the page.
- **Extend < confirm < rollback** (`action` in `applyflow.js`): a second click on the same action gets the first answer. A stronger action never waits for a weaker one: a "+60 s" without an answer is given up silently when a confirm or a rollback is clicked, and a rollback does not wait for a confirm. A weaker one waits for a stronger one. Each request names the change that was pending when it was clicked, and the server takes one at a time and refuses what arrives for a change that is no longer pending, so the order of arrival is safe. An extension without an answer ends after 10 s and says that it is not certain; confirm, rollback and apply have no limit in the browser (a rollback may take long, and the server finishes it anyway). `applyDialog` returns the open dialog instead of opening a second one, and the lock is released however the dialog closes (Esc, outside click). `btn()` already disables its own button while it runs.
- **The countdown dialog** belongs to one change and one login: when the pending change becomes another one, its text and time follow (`p.id` in `applyflow.js`); `renderLogin()` calls `closeCountdown()`.
- **Narrow screens** (`fac-hsf.css`, end of `app.css` and `engines.css`): no page may be wider than 320 px in either language; a wide table scrolls inside `.table-wrap`. The top bar has two rows at most and nothing outside the window: 1180 px the state is a word less (still read aloud), 960 px one language button and no prompt, 600 px no Validate button (the apply dialog always validates), 480 px the short label on Confirm and the number of a KPI on its own row. The apply state and the page name are never hidden. A row of buttons in a panel head needs `.tools`, a row of controls `.row.wrap`.
- **`h()`** (`core.js` and `edu/dom.js`) drops a text value for `on*` and script addresses in `href`, the same rule as `HN.h`. Pass handlers as functions.
- **Motion**: no repeating animation in the frame or on live pages (the "live" dot and the unapplied-changes dot are steady). The topology particles read each lane's shape once (48 points) and draw at most 30 times a second; with no traffic the loop stops (measured 60 → 2 frames/s, the 2 come from data refreshes).
- **Static files**: the GUI mount is wrapped in `GZipMiddleware`; `/api` never is (it carries the session token: BREACH). `no-cache` stays (upgrades must not mix old and new modules).
- **What must come first in every look**: the pending change with its countdown, a rollback or block warning, the apply state in the top bar and the risk cells of the dashboard. A look may move and resize panels, never fold these away. The Dense dashboard fills the window (1181 px and wider) and a list longer than its cell scrolls inside the cell; a window that is too low scrolls as a whole.
- **Variables inside the dark frame of Dense**: the top bar, menu and status bar redefine `--hn-*`, but FAC's aliases were resolved on `<html>`. Whatever FAC draws in the top bar gets its aliases again in `css/skins/dense.css`.
- **Known deviation from HSF DESIGN rule 2**: FAC's primary buttons keep Firewall Orange (FAC brand, ADOPTION §4 "바꾸지 않는 것").
- **Tests**: `tests/e2e/test_hsf_shell.py` (adapter, four looks in both brightnesses, same DOM on switch, pending-change controls in every look x 390/1440 px, every page at 320 px in both languages, the top bar on phones, hidden tab, failure titles, leak by detached-node count), `tests/backend/test_hsf_adoption.py`, `tests/e2e/ui_audit.py --design classic|ember|arena|dense`, `tests/e2e/perf_compare.py` (before/after on one machine).
