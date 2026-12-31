# Education area (v0.2.0): Easy Center + Learning Center

Owner: education work stream. Status: v0.7.0: 19 course units, 31 labs and 23 lessons (section 0 is the course; the rest was written for v0.2.0). Every lab runs end to end against the real
Practice Lab (`tests/e2e/test_edu_labs.py`, opt-in). Content is ko+en and every reference comes from an
official host (`tests/test_content.py`).

The education area relies only on the shell contract `ctx = {api, target, t, lang, h, navigate, toast, params}`
and `/js/api.js`. It reads `css/tokens.css` variables and never edits them. There is no build step, CDN or
external font.

## 0. Firewall Academy (v0.7.0)

`#/academy` (index) and `#/academy/NN` (19 units). Design: `docs/education/MASTER_CURRICULUM.md`.

```
academy.js            index, unit page, large view (takes the place of the page inside <main>, so the confirm banner stays visible)
academy-widgets.js    unit 15: compare() (prediction first, then simulator | real packet | evidence; "send it again" runs in the Lab), score()
academy-policy.js     units 05/06: order table, swap, ask the simulator;  academy-plan.js  units 14, 16, 19: tables to fill in (nothing is sent)
content/academy/index.js      PARTS, UNITS (lessons, labs, terms of every unit; every lesson and lab belongs to one, tested)
content/academy/uNN.js        the text of a unit, { ko, en }
content/academy/evidence/NN.json   measured results, written only by tests/academy/evidence.py
content/academy/commands.js   one line per command and the options that stand in it
content/labs-academy.js       the lab two-tables (backend: engine/other_table.py, three fixed tables, Lab only)
```

- **Results are never typed.** `tests/academy/exNN.py` has the examples. `FAC_RUN=tests/academy/evidence.py tests/agent/run_rootless.sh build NN`
  runs and stores them, `check` runs them again and compares exit codes and facts. It does not compare the text of an output: a number that a page
  quotes and that must stay belongs into the facts of the example.
- `keep` of a run is what the page shows **and** what the example may judge.
- **The order of the forward chain** is data (`FORWARD_ORDER`, lessons.js); `test_content.py` compares it with the compiled rules.
- `k.withTempConfig` runs one at a time in a tab and first removes a table left by two-tables.
- A unit is at most 3.5 screens at 1440x900 in both languages (`test_academy.py`). More goes into a fold.
- Words: short, no metaphors. Stored result, live result, example for teaching and "not run" are told apart in words, not only in colour.

## 1. Layout

```
frontend/js/edu/
  easy.js            Easy Center: mission map (#/easy), sandbox (#/easy/sandbox), lab runner (#/easy/<id>)
  learning.js        Learning Center: index, lesson page (diagram, widgets, try-it-live, quiz), glossary
  kit.js             makeKit(ctx, {labId, topo, vars}): every real API call the labs make (see section 2)
  steps.js           step builders shared by all labs (section 3)
  topology.js        SVG topology: nodes, Internet "site" chips, path highlight, packet animation
  diagram.js         lesson diagram player: frames, state-table panel, scrubber, keyboard
  widgets.js         subnet calculator, tcpdump/log line reader (v0.1)
  widgets2.js        lpmGame, tokenBucket (+HTB), helloBuilder (ClientHello hex), sigMatch (IDS/IPS),
                     cryptoKey (WireGuard AllowedIPs), appId (port/DNS/SNI/DPI); pure helpers exported for tests
  pcap.js            readPcap (linktypes 1/101/113/276, IPv4), tlsSni, dnsQuestion, hexRows
  progress.js        localStorage progress: per-lab steps + predictions, XP, levels, badges, pending snapshots
  dom.js             h(), L(), rich(), store, cat()
  content/
    labs.js          CORE_LABS (v0.1, upgraded) + LAB_TRACKS + ORDER, merges labs-app.js and labs-ops.js
    labs-app.js      dns-policy, http-vhost, ip-vs-name, tls-sni, egress-c2
    labs-ops.js      dmz-least-priv, shadow-hunt, udp-state, bulk-baseline, find-the-rule, broken-office
    lessons.js       15 v0.1 lessons; imports lessons-v2.js and appends/upgrades
    lessons-v2.js    6 new lessons (tracks app, defense) + UPGRADES (state tables, widgets, extra live buttons)
    glossary.js      69 terms (each links to a lesson)
    ui.js            UI strings
    references.json  generated: `cd frontend/js/edu/content && node export-references.mjs > references.json`
frontend/css/edu.css  all edu styles (scoped under .edu)
frontend/edu-dev.html standalone harness: /edu-dev.html?lang=en&theme=dark#/easy
```

## 2. kit.js primitives

Every lab-changing call uses `target: 'lab'`. Nothing in `frontend/js/edu` uses `target: 'host'`, and a test
enforces this (`test_lab_safety_no_host_target`).

| Primitive | What it does |
|---|---|
| `k.prepare()` | builds the lab if it is down, snapshots the candidate config, loads the baseline when the candidate differs (`baselineOk`), applies |
| `k.snapshot()` / `k.restore()` / `k.hasSnapshot()` | candidate config snapshot in `localStorage fac.edu.snap.<labId>`; the finale and "Restore all" call `restore` |
| `k.cfg.addPolicy(pol, position)` … `delPolicy`, `patchPolicy`, `movePolicy`, `addAddress`, `addService`, `addNat`, `delNat`, `setNat` | CRUD on `/api/config/*`, automatically tagged `comment/description: 'edu lab'`; idempotent (replaces the same id/name) |
| `k.change(fn)` | `fn(k.cfg)` then apply |
| `k.withTempConfig(mutate, fn)` | snapshot → mutate → apply → `fn()` → **always** restores the exact previous candidate and re-applies (used by the Learning Center "temp" live buttons) |
| `k.probe(src, proto, dst, port)`, `k.http(src, ip, {host, path, ua, port})`, `k.dns(src, name, server)`, `k.tls(src, ip, sni, port)`, `k.bulk(src, ip, seconds)`, `k.run(tool, args)` | lab traffic tools; they return one normalised result `{tool, ok, reached, error, ms, reply, hits, rule, ct, command, http/dns/tls/bulk}` and animate the topology |
| `k.watchCounters(keys, {during, seconds, interval})` | polls `/api/counters` while traffic runs → `{series, result}` (sparkline view) |
| `k.captureWhile(iface, filter, fn)` | `/api/capture` in fac-fw while `fn()` runs, downloads the pcap, parses it with `readPcap` |
| `k.simulate(body)`, `k.compile()`, `k.counters()`, `k.sessions()`, `k.fwlog(limit)`, `k.endpoint(method, path, body)` | read-only helpers |
| `k.track(fn)` | records the CLI commands the server ran during `fn()` (shown as "commands the server actually ran") |
| `k.view.*` | `result`, `tuple`, `sim`, `evaluated`, `rules`, `compare`, `series`, `hex`, `logs`, `applied`, `json`, `notes`, `chip` |

`decisive(hits)` picks the rule that decided a packet (policies first, then `*-default`, ignoring `fac:log:*`,
`fac:nat:*` and `fac:sys:est`).

## 3. Step builders (steps.js): how to add a lab

```js
import { prepStep, cleanupStep, toolStep, configStep, ok, no, has } from '../steps.js';

export const MY_LAB = {
  id: 'my-lab', track: 'app', minutes: 8, level: 2,
  title: { ko: '…', en: '…' },
  story: { ko: '…', en: '…' },                       // briefing
  goal: { ko: '…', en: '…' },
  objectives: { ko: ['…', '…', '…'], en: ['…', '…', '…'] },
  lessons: ['tls-sni'],                              // at least one; refs come through the lesson
  path: { nodes: ['fac-lan', 'fac-wan'], sites: ['chat'] },   // topology highlight
  steps: [
    prepStep,
    toolStep({
      title: {…}, body: {…}, label: {…},
      guess: { q: {…}, options: [{…}, {…}], answer: 0 },        // "predict before you run" (run stays locked)
      tool: 'tls', args: { src: 'fac-lan', dst: '203.0.113.63', sni: 'chat.meowtalk.example' },
      verify: (p) => (p.ok ? ok({…}) : no({…}, {…})),           // auto-verify (+ hint)
      explain: {…},
    }),
    configStep({ change: (c) => c.addPolicy({ id: 7, … }, 0), highlight: /fac:pol:7/, verify: … }),
    cleanupStep,                                     // verifies no 'edu lab' leftovers and no snapshot
  ],
};
```

Other builders: `probeStep`, `endpointStep`, `simStep`, `watchStep`, `compareStep`, `showStep`. A step can also
have `interactive(kit, t)`, which returns a DOM node (for example the broken-office fix checklist).
Then add the lab to `ORDER` in `labs.js`, regenerate `references.json` and add it to `LABS` in
`tests/e2e/test_edu_labs.py`.

### Phase 2: engine labs (`content/labs-sec.js`, `engines.js`, `viz.js`, `live2.js`)

Nine labs in two tracks run the real v0.2 engines on the Practice Lab:
`secsvc` = ids-detect, active-response, c2-callback, dns-filter, app-control, vpn-road, qos-shaping;
`opsafe` = safe-rollback, threat-report. Each starts with `prepStep` (snapshot) and ends with `cleanupStep`.

- **`k.eng` (engines.js)** wraps `/api/security/*`, `/api/dns/*`, `/api/vpn/lab/road/*`, `/api/qos/*`, `/api/apply` +
  `/api/confirm[/extend]`, `/api/reports/*`. `k.eng.setSection(name, fn)` edits one candidate section; `capability()`
  reports which engine binaries exist so a step can say "not installed" instead of failing.
- **Engine state restore**: `baseline()` records the quarantine set, Suricata running/mode and the road client
  when the snapshot is taken. `k.restore()` calls `preRestore()` (roll back a pending `edu*` confirm-apply,
  disconnect the road client), puts the candidate back and applies, then `postRestore()` (release quarantine
  entries the lab added, start/stop Suricata back to the baseline). The baseline lives in `localStorage`
  under `fac.edu.eng.<labId>`.
- **Visualisations (viz.js)**: `trace()` (pinned stages + moving token, used for the IPS pipeline, active-response
  loop, DNS decision path, WireGuard handshake), `eveCard()`, `ruleMatch()`, `htbBars()` (live tc class stats),
  `countdown()` (commit-confirmed ring), `blockTable()`, `tunnel()`. All honour reduced motion.
- `FAC_RULES` in engines.js is a copy of `backend/fac/content/suricata/fac-local.rules`; `tests/test_content.py`
  checks the copy matches.
- Sandbox: three switches (IDS + active response, DNS filter, StreamCat block) apply real config to the lab after
  a snapshot; leaving `#/easy/sandbox` or "Restore engines" restores config and engine state.

## 4. Lessons

Lesson schema: `id, track, minutes, title, summary, sections[{h,p}], diagram, widget|widgets[], live[], quiz[3], refs[], labs[], terms[]`.

- **Diagram**: `{w, h, boxes, lines, frames[{pkt, hl, ok, deny, subs, cap, table}], table: {title, cols}}`. When
  `table` is set, each frame may carry `{rows, hl, ok, deny, changed: [[r, c]], note}`, rendered under the stage.
  The player supports ←/→, Home/End, Space, a range scrubber, and honours reduced motion.
- **Widgets**: `subnet, tcpdump, logline, lpm, bucket, hello, sig, cryptokey, appid` (registry `WIDGETS` in learning.js).
- **Live kinds**: `probe, simulate, compile, services, sessions, routes, counters, capture, ids, fwlog,
  http, dns, tls, bulk, sni-capture, temp-dns-block, temp-c2-block`. The `temp-*` kinds use `withTempConfig`.
- **Engine live kinds** (live2.js, `ENGINE_LIVE_KINDS`): `ids-live, ar-live, eve-events, dns-filter-live, vpn-live,
  qos-live, app-live, c2-live, quarantine-live, apply-status, rollback-live`. Every kind that changes the lab runs in
  `k.withTempConfig`, which also restores engine state. Used by ids-ips, eve, dns, vpn, qos, app-id, threat-intel,
  segmentation and change-mgmt. New lessons (lessons-v3.js): `eve` (Reading Suricata EVE events) and
  `change-mgmt` (commit-confirmed and rollback); `upgradeV3()` adds the live buttons to the older lessons.

## 5. Tests

| Test | Covers |
|---|---|
| `tests/test_content.py` | ko/en titles, official-host refs, 3 quizzes with valid answers, lab/lesson schema (track, objectives, path, story), widget and live kinds, no `target: 'host'`, glossary uniqueness/links, references.json freshness |
| `tests/e2e/test_edu_smoke.py` | every lab/lesson in ko+en without console errors, mission map ports, sandbox keyboard, prediction gate, widgets (LPM, ClientHello/ECH, state table, IDS/IPS), real shell routes; `FAC_EDU_LAB=1` adds first-ping end to end |
| `tests/e2e/test_edu_labs.py` | `FAC_EDU_LAB=1` (root): all 21 core labs end to end through the UI, then checks that the admin configuration did not change, that a dead server does not count as a block, that the log step fails without logging, and that no snapshot and no `edu lab` policy/NAT is left |
| `tests/e2e/test_edu_seclabs.py` | `FAC_EDU_LAB=1` (root): the 9 engine labs end to end, the 12 engine live buttons in lessons and the sandbox engine switches. After each: no `edu lab` policy/NAT, no lab IP in the quarantine set, no pending confirm-apply, road client down, no snapshot keys. Skips a lab whose engine binary (suricata, dnsmasq, wg) is missing. `FAC_EDU_SHOTS=<dir>` saves a screenshot per lab/button |

Run the lab tests with an isolated prefix:
`FAC_EDU_LAB=1 FAC_LAB_PREFIX=edu python3 -m pytest -q tests/e2e/test_edu_labs.py`
`FAC_EDU_LAB=1 FAC_LAB_PREFIX=edu2 python3 -m pytest -q tests/e2e/test_edu_seclabs.py`

Last run (2026-12-05): test_content 187 passed; test_edu_labs + test_edu_smoke 30 passed; test_edu_seclabs 22 passed
(9 labs, 12 live buttons, 1 sandbox).

Rule for a step that expects a block: use `blocked(p, rule)` from `steps.js` (the connection failed **and** the blocking
rule counted it). A failure alone also happens when the server is down. Labs run on the practice draft through `eduApi`.

## 6. Known backend issues (reported, not fixed here)

1. `POST /api/lab/dns` without `server` queries the LAN gateway 192.168.10.1, where nothing listens unless the DNS
   filter runs, so it times out. Suggested fix: in the lab DNS endpoint, default `server` to `203.0.113.50`
   (the lab authoritative server) when the DNS filter engine is not serving on the firewall.
2. The tool result `command` field shows `ip netns exec fac-lan …` even with `FAC_LAB_PREFIX=edu`. Suggested fix:
   build the string with `runner.labns(src)` (the prefixed namespace name).
3. `/api/*` GET responses have no `Cache-Control`. Chrome reused a cached `/api/cli/history?limit=1`, which
   broke "commands the server ran". The edu code now adds a cache-buster. Suggested fix: middleware that sets
   `Cache-Control: no-store` on `/api/` responses.
4. `GET /api/lab` lists more server pids than the three lab hosts, which a strict "3/3 servers" check
   misread. Edu now checks `alive === all.length`.
5. `GET /api/cli/history` is ordered by completion, but `ts` is the start time. A long command (`tcpdump` during
   a capture) finishes after a later short one, so "newest first" is not "largest ts first". Edu now takes the
   max `ts` over 20 entries. Suggested fix: add `ts_end`, or sort by `ts`.
6. DNS filter stats (`engine/dnsfilter.py`, the query-log parser around line 598) classify past `blocked` records
   against the **current** allowlist, so after a name is allowlisted its earlier blocks show as category `custom`
   (seen in the dns-filter lab: `by_category {"custom": 1}` for `ads.tracker.example`). Suggested fix:
   `c = classify(r["name"], idx, set())` for records whose status is already `blocked` (the log already proves
   the block; the allowlist must not re-judge it).
