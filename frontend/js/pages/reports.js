// Reports: period reports from the analytics engine (/api/reports/summary: KPIs, throughput and event series,
// top talkers/services/apps/policies/interfaces/signatures/attackers, recent blocks) with printable HTML
// (/api/reports/<period>.html?lang=) and CSV, plus the live "snapshot now" built from kernel data.
// Tabs: #/reports?tab=period|snapshot|print&period=1h|6h|24h|7d|30d
import { h, t, registerStrings, getLang } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, btn, chip, fmtNum, fmtBytes, fmtBps, fmtCompact, fmtTime, fmtDuration, errorState, loading, callout, empty, cliBox } from '../components/ui.js';
import { barList, donut, foldOther, catColor, lineChart, stackedBars } from '../components/charts.js';
import { kpiStrip } from '../components/kpi.js';
import { rangePicker, miniH } from '../components/engines.js';
import { collectEvents, KINDS, KIND_COLOR } from '../components/eventfeed.js';
import { zoneModel, aggregatePairs, appOf, groupBy } from '../components/netmodel.js';

registerStrings('ko', {
  'rep.desc': '분석 엔진이 모은 기간별 트래픽·보안 보고서와 지금 이 순간의 스냅샷입니다. 인쇄용 HTML·CSV로 내보낼 수 있습니다.',
  'rep.title': 'HackNyang FAC Aegis 상태 보고서', 'rep.generated': '{time} 생성 · 대상 {target}', 'rep.print': '인쇄 / PDF', 'rep.json': 'JSON 저장', 'rep.regen': '다시 만들기',
  'rep.summary': '요약', 'rep.traffic': '인터페이스별 누적 트래픽', 'rep.policies': '정책 적중', 'rep.pairs': '존 간 세션', 'rep.apps': '서비스별 세션', 'rep.events': '보안 이벤트',
  'rep.config': '구성 상태', 'rep.server': '기간 보고서 (분석 엔진)', 'rep.serverNone': '분석 엔진 보고서가 아직 없습니다. 지금 보이는 보고서는 실시간 스냅샷입니다.',
  'rep.ruleset': '룰셋', 'rep.rx': '수신', 'rep.tx': '송신', 'rep.kTraffic': '누적 트래픽', 'rep.kSessions': '활성 세션', 'rep.kEvents': '보안 이벤트', 'rep.kPolicies': '정책', 'rep.kUptime': '가동 시간',
  'rep.tPeriod': '기간 보고서', 'rep.tSnap': '지금 스냅샷', 'rep.tPrint': '인쇄용 미리보기', 'rep.pdesc': '분석 엔진이 {step}초 간격으로 모은 표본으로 만든 보고서입니다. 기간: {from} – {to}',
  'rep.html': '인쇄용 HTML 열기', 'rep.csv': 'CSV 내려받기', 'rep.kBytes': '전송량', 'rep.kRx': '최대 수신', 'rep.kSess': '평균 세션', 'rep.kAlerts': 'IDS 경보', 'rep.kBlocks': '차단', 'rep.kApp': '앱 적중', 'rep.kPol': '정책 적중',
  'rep.peak': '최대 {v}', 'rep.tp': '처리량', 'rep.tpSub': '수신·송신 평균', 'rep.ev': '보안 이벤트', 'rep.evSub': '표본 구간마다', 'rep.alerts': '경보', 'rep.blocks': '차단',
  'rep.src': '상위 출발지', 'rep.dst': '상위 목적지', 'rep.svc': '상위 서비스', 'rep.app': '상위 앱', 'rep.pol': '정책·규칙 적중(패킷)', 'rep.if': '인터페이스 평균 수신', 'rep.sig': '상위 시그니처', 'rep.att': '상위 공격자',
  'rep.cat': '경보 분류', 'rep.blk': '차단된 주소', 'rep.recent': '최근 차단', 'rep.sev': '심각도별 경보', 'rep.noData': '이 기간에 표본이 없습니다', 'rep.noDataText': '분석 엔진이 켜져 있으면 {s}초마다 표본을 저장합니다. 잠시 뒤 다시 보거나 기간을 늘리세요.',
  'rep.engineOff': '분석 엔진이 꺼져 있습니다', 'rep.samples': '표본 {n}개', 'rep.none': '없음', 'rep.time': '시각', 'rep.reason': '사유',
});
registerStrings('en', {
  'rep.desc': 'Traffic and security reports for a period, built by the analytics engine, plus a snapshot of right now. Export as printable HTML or CSV.',
  'rep.title': 'HackNyang FAC Aegis status report', 'rep.generated': 'generated {time} · target {target}', 'rep.print': 'Print / PDF', 'rep.json': 'Save JSON', 'rep.regen': 'Regenerate',
  'rep.summary': 'Summary', 'rep.traffic': 'Cumulative traffic per interface', 'rep.policies': 'Policy hits', 'rep.pairs': 'Sessions by zone pair', 'rep.apps': 'Sessions by service', 'rep.events': 'Security events',
  'rep.config': 'Configuration', 'rep.server': 'Period reports (analytics engine)', 'rep.serverNone': 'No analytics-engine report yet. The report shown is a live snapshot.',
  'rep.ruleset': 'Ruleset', 'rep.rx': 'RX', 'rep.tx': 'TX', 'rep.kTraffic': 'Traffic (cumulative)', 'rep.kSessions': 'Active sessions', 'rep.kEvents': 'Security events', 'rep.kPolicies': 'Policies', 'rep.kUptime': 'Uptime',
  'rep.tPeriod': 'Period report', 'rep.tSnap': 'Snapshot now', 'rep.tPrint': 'Print preview', 'rep.pdesc': 'Built from analytics samples taken every {step} s. Period: {from} – {to}',
  'rep.html': 'Open printable HTML', 'rep.csv': 'Download CSV', 'rep.kBytes': 'Traffic', 'rep.kRx': 'Peak receive', 'rep.kSess': 'Avg sessions', 'rep.kAlerts': 'IDS alerts', 'rep.kBlocks': 'Blocks', 'rep.kApp': 'App hits', 'rep.kPol': 'Policy hits',
  'rep.peak': 'peak {v}', 'rep.tp': 'Throughput', 'rep.tpSub': 'receive and transmit, average', 'rep.ev': 'Security events', 'rep.evSub': 'per sample bucket', 'rep.alerts': 'alerts', 'rep.blocks': 'blocks',
  'rep.src': 'Top sources', 'rep.dst': 'Top destinations', 'rep.svc': 'Top services', 'rep.app': 'Top apps', 'rep.pol': 'Policy / rule hits (packets)', 'rep.if': 'Interface average receive', 'rep.sig': 'Top signatures', 'rep.att': 'Top attackers',
  'rep.cat': 'Alert categories', 'rep.blk': 'Blocked addresses', 'rep.recent': 'Recent blocks', 'rep.sev': 'Alerts by severity', 'rep.noData': 'No samples in this period', 'rep.noDataText': 'With the analytics engine on, a sample is stored every {s} s. Look again shortly or pick a longer period.',
  'rep.engineOff': 'The analytics engine is off', 'rep.samples': '{n} samples', 'rep.none': 'none', 'rep.time': 'Time', 'rep.reason': 'Reason',
});

async function renderSnapshot(el, ctx, tg) {
  let data = null;
  const sheet = h('div', loading());
  el.append(h('div.row', { style: { justifyContent: 'flex-end', gap: '8px', marginBottom: '12px' } },
    btn(t('rep.regen'), { icon: 'refresh', onclick: () => build() }),
    btn(t('rep.json'), { icon: 'download', onclick: () => saveJson() }),
    btn(t('rep.print'), { kind: 'primary', icon: 'print', onclick: () => window.print() })), sheet);

  function saveJson() {
    if (!data) return;
    const a = h('a', { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })), download: `fac-report-${tg}-${Date.now()}.json` });
    document.body.append(a); a.click(); a.remove();
  }

  async function build() {
    sheet.replaceChildren(loading());
    let d, cfg, tp, ses, ifaces, lab = null, sites = [];
    try {
      [d, cfg, tp, ses, ifaces] = await Promise.all([api.get('/dashboard?target=' + tg), api.get('/config'), api.get('/throughput?target=' + tg),
        api.get('/sessions?target=' + tg), api.get('/interfaces?target=' + tg).catch(() => [])]);
      if (tg === 'lab') { lab = await api.get('/lab').catch(() => null); sites = (await api.get('/lab/sites').catch(() => ({ sites: [] }))).sites || []; }
    } catch (e) { sheet.replaceChildren(errorState(e, build)); return; }
    if (!ctx.isCurrent()) return;
    const evs = await collectEvents(api, tg);
    const zm = zoneModel(cfg, ifaces, lab);
    const totals = Object.entries(tp.totals || {}).filter(([n]) => n !== 'lo').map(([n, v]) => ({ n, rx: v.rx_bytes, tx: v.tx_bytes }));
    const pairs = aggregatePairs(ses.sessions, zm);
    const apps = groupBy(ses.sessions, (s) => appOf(s, sites).app);
    const now = Date.now() / 1000;
    data = { generated: now, target: tg, system: d.system, sessions: ses.count, policy_hits: d.policy_hits, default_drops: d.default_drops, totals, zone_pairs: pairs,
      services: apps.map((a) => ({ service: a.key, sessions: a.n, bytes: a.bytes })), events: KINDS.map((k) => ({ kind: k, count: evs.filter((e) => e.kind === k).length })) };

    const sumBytes = totals.reduce((a, x) => a + x.rx + x.tx, 0);
    const k = kpiStrip([
      { id: 'tr', label: t('rep.kTraffic'), value: fmtBytes(sumBytes) }, { id: 'ss', label: t('rep.kSessions'), value: fmtNum(ses.count) },
      { id: 'ev', label: t('rep.kEvents'), value: fmtNum(evs.length) }, { id: 'pol', label: t('rep.kPolicies'), value: `${cfg.policies.filter((p) => p.enabled).length} / ${cfg.policies.length}` },
      { id: 'up', label: t('rep.kUptime'), value: fmtDuration(d.system.uptime_sec) }]);
    const maxIf = Math.max(1, ...totals.map((x) => x.rx + x.tx));
    const appDonut = donut({ size: 128, thickness: 16, format: fmtNum, items: foldOther(apps.map((a) => ({ label: a.key, value: a.n })), 6, 'Other').map((x, i) => ({ ...x, color: x.other ? 'var(--text-3)' : catColor(i) })) });
    sheet.replaceChildren(h('article.report-sheet',
      h('h2', t('rep.title')), h('p.faint', { style: { margin: 0 } }, t('rep.generated', { time: fmtTime(now), target: t('target.' + tg) }) + ` · ${d.system.hostname} · ${d.system.kernel}`),
      h('h3', t('rep.summary')), k.el,
      h('div.grid.c2',
        h('section', h('h3', t('rep.traffic')), barList(totals.sort((a, b) => b.rx + b.tx - a.rx - a.tx).map((x) => {
          const z = zm.zoneOfIf(x.n);
          return { label: `${x.n}${z ? ' · ' + z.name : ''}`, value: x.rx + x.tx, color: z?.color || 'var(--text-3)', title: `${t('rep.rx')} ${fmtBytes(x.rx)} · ${t('rep.tx')} ${fmtBytes(x.tx)}` };
        }), { format: fmtBytes, max: maxIf })),
        h('section', h('h3', t('rep.policies')), barList(d.policy_hits.slice().sort((a, b) => b.packets - a.packets).map((p) => ({ sub: '#' + p.id, label: p.name, value: p.packets,
          color: p.action === 'accept' ? 'var(--ok)' : 'var(--deny)' })), { format: fmtNum }))),
      h('div.grid.c2',
        h('section', h('h3', t('rep.pairs')), pairs.length ? h('table.tbl', h('thead', h('tr', h('th', t('rep.pairs')), h('th.num', t('page.sessions')), h('th.num', t('common.bytes')))),
          h('tbody', pairs.map((p) => h('tr', h('td', p.key), h('td.num', fmtNum(p.sessions)), h('td.num', fmtBytes(p.bytes)))))) : h('p.faint', '–')),
        h('section', h('h3', t('rep.apps')), appDonut.el)),
      h('div.grid.c2',
        h('section', h('h3', t('rep.events')), barList(KINDS.map((kk) => ({ label: t('ev.' + kk), value: evs.filter((e) => e.kind === kk).length, color: KIND_COLOR[kk] })), { format: fmtNum })),
        h('section', h('h3', t('rep.config')), h('dl.kv',
          h('dt', t('page.zones')), h('dd', cfg.zones.map((z) => z.name).join(', ')), h('dt', t('page.policies')), h('dd', String(cfg.policies.length)),
          h('dt', 'NAT'), h('dd', String(cfg.nat.length)), h('dt', t('rep.ruleset')), h('dd', d.ruleset_loaded ? chip('loaded', 'ok') : chip('not loaded', 'bad')),
          h('dt', 'IDS'), h('dd', d.ids.running ? chip('running', 'ok') : chip(d.ids.installed ? 'stopped' : 'not installed', 'plain'))))),
      ));
  }

  await build();
}

/* ================================================================== page */
const PERIODS = ['1h', '6h', '24h', '7d', '30d'];
export async function renderReports(el, ctx) {
  const tg = target.get();
  let tab = ['period', 'snapshot', 'print'].includes(ctx.query.get('tab')) ? ctx.query.get('tab') : 'period';
  let period = PERIODS.includes(ctx.query.get('period')) ? ctx.query.get('period') : '24h';
  const tabsEl = h('div.subtabs', { role: 'tablist' }), body = h('div');
  const url = (kind) => `/reports/${period}.${kind}?target=${tg}${kind === 'html' ? '&lang=' + getLang() : ''}`;
  const actions = h('div.row.wrap', { style: { gap: '8px' } });
  const picker = rangePicker(period, (p) => { period = p; sync(); show(); }, { ranges: PERIODS });
  const save = (kind) => api.download(url(kind), kind === 'csv' ? `fac-report-${tg}-${period}.csv` : null);
  function paintActions() {
    put(actions, picker,
      btn(t('rep.html'), { attrs: { 'data-rep': 'html' }, onclick: () => save('html') }),
      btn(t('rep.csv'), { attrs: { 'data-rep': 'csv' }, onclick: () => save('csv') }));
  }
  const sync = () => { window.history.replaceState(null, '', `#/reports?tab=${tab}&period=${period}`); paintActions(); };
  el.append(pageHead(t('page.reports'), t('rep.desc'), [actions]), tabsEl, body);
  function paintTabs() {
    put(tabsEl, [['period', 'rep.tPeriod'], ['snapshot', 'rep.tSnap'], ['print', 'rep.tPrint']].map(([k, l]) => h('button', { type: 'button', role: 'tab', 'aria-selected': String(k === tab), dataset: { tab: k },
      onclick: () => { tab = k; sync(); paintTabs(); show(); } }, t(l))));
  }
  let gen = 0;
  function show() {
    const my = ++gen;
    const sub = { ...ctx, isCurrent: () => ctx.isCurrent() && gen === my };
    body.replaceChildren();
    picker.style.display = tab === 'snapshot' ? 'none' : '';
    if (tab === 'snapshot') return renderSnapshot(body, sub, tg);
    if (tab === 'print') return api.get(url('html')).then((html) => { if (sub.isCurrent()) body.append(h('iframe.rep-frame', { srcdoc: html, title: t('rep.tPrint') })); },
      (e) => body.append(errorState(e, show)));
    return renderPeriod(body, sub, tg, period);
  }
  paintTabs(); paintActions(); show();
}

const put = (el, ...k) => el.replaceChildren(...k.flat().filter((x) => x != null && x !== false));
const clock = (x, span) => new Date(x * 1000).toLocaleString([], span > 86400 ? { month: 'numeric', day: 'numeric', hour: '2-digit' } : { hour: '2-digit', minute: '2-digit' });

async function renderPeriod(el, ctx, tg, period) {
  el.append(loading());
  let s, an;
  try { [s, an] = await Promise.all([api.get(`/reports/summary?target=${tg}&period=${period}&n=10`), api.get('/analytics/status').catch(() => null)]); }
  catch (e) { el.replaceChildren(errorState(e)); return; }
  if (!ctx.isCurrent()) return;
  const T = s.totals || {};
  const span = s.until - s.since;
  const kpis = kpiStrip([
    { id: 'bytes', label: t('rep.kBytes'), value: fmtBytes(T.bytes || 0), note: t('rep.samples', { n: fmtNum(T.samples || 0) }), color: 'var(--cat-1)', spark: (s.series.rx_bps || []).map((p) => p.v) },
    { id: 'rx', label: t('rep.kRx'), value: fmtBps(T.rx_bps_peak || 0), note: `avg ${fmtBps(T.rx_bps_avg || 0)}` },
    { id: 'sess', label: t('rep.kSess'), value: fmtNum(Math.round(T.sessions_avg || 0)), note: t('rep.peak', { v: fmtNum(T.sessions_peak || 0) }), href: '#/sessions' },
    { id: 'alerts', label: t('rep.kAlerts'), value: fmtNum(T.alerts || 0), status: T.alerts ? 'bad' : 'ok', href: '#/threats', color: 'var(--ips)', spark: (s.series.alerts || []).map((p) => p.v) },
    { id: 'blocks', label: t('rep.kBlocks'), value: fmtNum(T.blocks || 0), status: T.blocks ? 'warn' : null, href: '#/threats' },
    { id: 'app', label: t('rep.kApp'), value: fmtNum(T.app_hits || 0), href: '#/appctrl' },
    { id: 'pol', label: t('rep.kPol'), value: fmtCompact(T.policy_hits || 0), href: '#/policies' }]);
  kpis.el.classList.add('rep-kpis');
  const noData = !T.samples;
  const top = s.top || {};
  const tp = lineChart({ height: 200, yFormat: fmtBps, xFormat: (x) => clock(x, span), ariaLabel: t('rep.tp'), minMax: 8000, window: 100000,
    series: [{ name: t('rep.rx'), color: 'var(--cat-1)', values: (s.series.rx_bps || []).map((p) => ({ x: p.t, y: p.v })) },
      { name: t('rep.tx'), color: 'var(--cat-2)', values: (s.series.tx_bps || []).map((p) => ({ x: p.t, y: p.v })) }] });
  ctx.onCleanup?.(() => tp.destroy());
  const times = [...new Set([...(s.series.alerts || []), ...(s.series.blocks || [])].map((p) => p.t))].sort((a, b) => a - b);
  const av = Object.fromEntries((s.series.alerts || []).map((p) => [p.t, p.v])), bv = Object.fromEntries((s.series.blocks || []).map((p) => [p.t, p.v]));
  const evKeys = [{ key: 'a', name: t('rep.alerts'), color: 'var(--ips)' }, { key: 'b', name: t('rep.blocks'), color: 'var(--deny)' }];
  const ev = stackedBars({ height: 200, format: fmtNum, ariaLabel: t('rep.ev'), keys: evKeys, xLabelEvery: Math.max(1, Math.ceil(times.length / 6)),
    buckets: times.map((x) => ({ label: clock(x, span), parts: { a: av[x] || 0, b: bv[x] || 0 } })) });
  const legend = (items) => h('div.legend', { style: { marginTop: '6px' } }, items.map(([n, c]) => h('span', h('i', { style: { background: c } }), n)));
  const tl = (list, { fmt = fmtBytes, color = 'var(--cat-1)', href, count = false } = {}) => (list && list.length
    ? barList(list.map((x) => ({ label: x.key, value: count ? x.value ?? x.count : x.value, color, href: href ? href(x.key) : null,
      title: `${x.key}: ${fmt(count ? x.value ?? x.count : x.value)}${x.last ? ' · ' + fmtTime(x.last) : ''}${x.peak ? ' · peak ' + fmt(x.peak) : ''}` })), { format: fmt })
    : h('p.faint.sm', { style: { margin: 0 } }, t('rep.none')));
  const cnt = (l) => (l || []).map((x) => ({ ...x, value: x.count ?? x.value }));
  const sev = s.alerts_by_severity || {};
  const sevMax = Math.max(1, ...Object.values(sev));
  const sec = (title, b, sub) => panel(title, b, { sub });
  el.replaceChildren(h('div.stack', { style: { gap: '16px' }, dataset: { period } },
    h('p.faint.sm', { style: { margin: 0 } }, t('rep.pdesc', { step: s.step, from: fmtTime(s.since), to: fmtTime(s.until) }), an && !an.enabled ? h('span', { style: { color: 'var(--warn-ink)', marginLeft: '8px' } }, '▲ ' + t('rep.engineOff')) : null),
    kpis.el,
    noData ? empty(t('rep.noData'), t('rep.noDataText', { s: an?.interval_sec || 10 }), null, { small: true }) : null,
    h('div.grid.c2',
      sec(t('rep.tp'), h('div', tp.el, legend([[t('rep.rx'), 'var(--cat-1)'], [t('rep.tx'), 'var(--cat-2)']])), t('rep.tpSub')),
      sec(t('rep.ev'), h('div', ev.el, legend(evKeys.map((k) => [k.name, k.color]))), t('rep.evSub'))),
    h('div.grid', { style: { gridTemplateColumns: 'repeat(3, minmax(0,1fr))', gap: '16px' } },
      sec(t('rep.src'), tl(top.src, { href: (k) => '#/sessions?q=' + encodeURIComponent(k) })),
      sec(t('rep.dst'), tl(top.dst, { color: 'var(--cat-3)' })),
      sec(t('rep.svc'), tl(top.services, { color: 'var(--cat-4)' })),
      sec(t('rep.app'), tl(top.apps, { color: 'var(--cat-7)', href: () => '#/appctrl' })),
      sec(t('rep.pol'), tl(top.policies, { fmt: fmtCompact, color: 'var(--ok)', href: () => '#/policies' })),
      sec(t('rep.if'), tl(top.interfaces, { fmt: fmtBps, color: 'var(--cat-1)' }))),
    h('div.grid', { style: { gridTemplateColumns: 'repeat(3, minmax(0,1fr))', gap: '16px' } },
      sec(t('rep.sig'), tl(cnt(top.signatures), { fmt: fmtNum, color: 'var(--ips)', href: () => '#/ids' })),
      sec(t('rep.att'), tl(cnt(top.attackers), { fmt: fmtNum, color: 'var(--deny)', href: (k) => '#/threats?q=' + encodeURIComponent(k) })),
      sec(t('rep.sev'), h('div.stack', { style: { gap: '10px' } }, barList([1, 2, 3].map((n) => ({ label: t('ev.sev' + n), value: sev[n] || 0, color: n === 1 ? 'var(--deny)' : n === 2 ? 'var(--warn)' : 'var(--info)' })), { format: fmtNum, max: sevMax }),
        miniH(t('rep.cat')), tl(cnt(top.categories), { fmt: fmtNum, color: 'var(--text-3)' })))),
    panel(t('rep.recent'), (s.recent_blocks || []).length ? h('div.table-wrap', h('table.tbl', h('thead', h('tr', h('th', t('rep.time')), h('th', 'IP'), h('th', t('rep.reason')), h('th', 'SID'), h('th', t('rep.sig')))),
      h('tbody', s.recent_blocks.slice(0, 12).map((b) => h('tr', h('td.mono', fmtTime(b.ts)), h('td.mono', b.src || b.dst || '–'), h('td', b.data?.reason || b.action || '–'), h('td.mono', b.sid ?? '–'), h('td', b.signature || '–'))))))
      : h('p.faint.sm', { style: { margin: 0 } }, t('rep.none')), { flush: false }),
    cliBox([`curl -sk -H 'X-FAC-Session: TOKEN' 'https://127.0.0.1:8443/api/reports/summary?target=${tg}&period=${period}'`, `curl -sk -H 'X-FAC-Session: TOKEN' -o report.html 'https://127.0.0.1:8443/api/reports/${period}.html?target=${tg}&lang=${getLang()}'`,
      `sqlite3 ${'$FAC_DATA_DIR'}/analytics.db 'select kind,count(*) from events group by kind'`])));
}
