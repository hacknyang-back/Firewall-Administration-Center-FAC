// Threat Center v0.2: one place for every security engine. Real event sources (Suricata alerts, app hits,
// active-response quarantines, DNS blocks, firewall drops) come from components/eventfeed.js; the live
// IDS/IPS process visual reads /api/security/ids/pipeline; aggregates come from the analytics store.
// Deep links: #/threats?ip=1.2.3.4 (filter), #/threats?id=12 (open event), #/threats?range=6h.
import { h, t, registerStrings, navigate, toast } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, scope, fmtNum, btn, callout, cliBox, empty, errorState } from '../components/ui.js';
import { barList, heatStrip } from '../components/charts.js';
import { kpiStrip } from '../components/kpi.js';
import { eventFeed, collectEvents, eventFromRow, KIND_COLOR, fmtClock, hostOf, sameAddr } from '../components/eventfeed.js';
import { idsFlow } from '../components/idsflow.js';
import { openThreatEvent, quarantinePanel } from '../components/secviews.js';
import { engineBar, poller, rangePicker, nsCmd, ago } from '../components/engines.js';

registerStrings('ko', {
  'th.desc': 'Suricata 경보, 능동 대응 격리, 앱 탐지, DNS 차단, 방화벽 차단을 한 흐름으로 봅니다. 이벤트를 누르면 원인과 플로우, 차단/해제 버튼이 열립니다.',
  'th.kAlerts': 'IDS 경보', 'th.kCrit': '심각 {n}건', 'th.kQuar': '격리 중', 'th.kApp': '앱 탐지', 'th.kDns': 'DNS 차단', 'th.kFw': '방화벽 차단', 'th.kTop': '최다 공격자',
  'th.pipeline': 'IDS/IPS 처리 과정', 'th.pipelineSub': '수집 → 디코드 → 탐지 → 경보 → 대응 → 차단 · 실시간 카운터', 'th.timeline': '심각도 타임라인', 'th.timelineSub': '{range} · 이벤트 저장소',
  'th.stream': '이벤트 스트림', 'th.topAttackers': '상위 공격자', 'th.topSig': '상위 시그니처', 'th.topCat': '상위 분류', 'th.none': '기간 내 기록이 없습니다',
  'th.sev1': '심각', 'th.sev2': '높음', 'th.sev3': '보통', 'th.rowBlock': '격리', 'th.rowApp': '앱 탐지', 'th.filterIp': '{ip} 관련 이벤트만 표시 중', 'th.clear': '필터 해제',
  'th.engSuricata': 'Suricata', 'th.engAr': '능동 대응', 'th.engApp': '앱 제어', 'th.engDns': 'DNS 필터', 'th.engStore': '이벤트 저장소',
  'th.notInstalled': 'Suricata가 설치되어 있지 않습니다', 'th.notInstalledText': 'IDS/IPS 처리 과정은 엔진이 있어야 보입니다. 설치: sudo ./install.sh --with-suricata (또는 apt install suricata).',
  'th.noEngine': 'IDS 엔진이 꺼져 있습니다', 'th.noEngineText': 'IDS/IPS 화면에서 엔진을 켜고 적용하면 실제 트래픽 검사 결과가 여기에 쌓입니다.', 'th.openIds': 'IDS/IPS 열기',
  'th.labTry': '실습 랩에서 공격 트래픽 만들기', 'th.attack': 'sqlmap 공격', 'th.c2': 'C2 접속(TLS SNI)', 'th.malware': '악성 사이트 방문', 'th.adsDns': '광고 도메인 조회', 'th.sent': '전송했습니다. 몇 초 안에 경보가 나타납니다.',
  'th.queue': '큐', 'th.queueOn': 'NFQUEUE', 'th.queueOff': 'NFQUEUE 없음', 'th.rules': '규칙 {n}개', 'th.running': '실행 중', 'th.stopped': '중지', 'th.blocksN': '{n}개 격리',
});
registerStrings('en', {
  'th.desc': 'Suricata alerts, active-response quarantines, app hits, DNS blocks and firewall drops in one stream. Select an event for its cause, flow and a block/unblock button.',
  'th.kAlerts': 'IDS alerts', 'th.kCrit': '{n} critical', 'th.kQuar': 'Quarantined', 'th.kApp': 'App hits', 'th.kDns': 'DNS blocks', 'th.kFw': 'Firewall drops', 'th.kTop': 'Top attacker',
  'th.pipeline': 'IDS/IPS process', 'th.pipelineSub': 'capture → decode → detect → alert → respond → enforce · live counters', 'th.timeline': 'Severity timeline', 'th.timelineSub': '{range} · event store',
  'th.stream': 'Event stream', 'th.topAttackers': 'Top attackers', 'th.topSig': 'Top signatures', 'th.topCat': 'Top categories', 'th.none': 'Nothing recorded in this period',
  'th.sev1': 'Critical', 'th.sev2': 'High', 'th.sev3': 'Medium', 'th.rowBlock': 'Quarantine', 'th.rowApp': 'App hit', 'th.filterIp': 'Showing events for {ip} only', 'th.clear': 'Clear filter',
  'th.engSuricata': 'Suricata', 'th.engAr': 'Active response', 'th.engApp': 'App control', 'th.engDns': 'DNS filter', 'th.engStore': 'Event store',
  'th.notInstalled': 'Suricata is not installed', 'th.notInstalledText': 'The IDS/IPS process needs the engine. Install: sudo ./install.sh --with-suricata (or apt install suricata).',
  'th.noEngine': 'The IDS engine is off', 'th.noEngineText': 'Turn it on in IDS/IPS and apply; real inspection results then show up here.', 'th.openIds': 'Open IDS/IPS',
  'th.labTry': 'Generate attack traffic in the Practice Lab', 'th.attack': 'sqlmap attack', 'th.c2': 'C2 connect (TLS SNI)', 'th.malware': 'Visit malware site', 'th.adsDns': 'Look up ad domain', 'th.sent': 'Sent. The alert shows up within a few seconds.',
  'th.queue': 'Queue', 'th.queueOn': 'NFQUEUE', 'th.queueOff': 'no NFQUEUE', 'th.rules': '{n} rules', 'th.running': 'running', 'th.stopped': 'stopped', 'th.blocksN': '{n} quarantined',
});

const RANGE_SEC = { '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800 };

export async function renderThreats(el, ctx) {
  const tg = target.get();
  let range = ctx.query.get('range') || '1h';
  let ipFilter = ctx.query.get('ip') || '';
  const rp = rangePicker(range, (r) => { range = r; setQuery(); loadAgg(); loadEvents(); });
  el.append(pageHead(t('page.threats'), t('th.desc'), [rp, btn(t('common.refresh'), { icon: 'refresh', onclick: () => { loadAll(); } })], { live: true }));

  const bar = h('div');
  const kpis = kpiStrip([
    { id: 'alerts', label: t('th.kAlerts'), color: 'var(--ips)', href: '#/ids' },
    { id: 'quar', label: t('th.kQuar') },
    { id: 'app', label: t('th.kApp'), href: '#/appctrl' },
    { id: 'dns', label: t('th.kDns'), href: '#/dns' },
    { id: 'fw', label: t('th.kFw'), href: '#/fwlog' },
    { id: 'top', label: t('th.kTop') }]);
  const flow = idsFlow({ onStage: (id) => navigate('#/ids' + (id === 'detect' ? '?tab=rules' : '')) });
  ctx.onCleanup(() => flow.destroy());
  const flowBox = h('div', flow.el);
  const strip = heatStrip({ format: fmtNum, ariaLabel: t('th.timeline'), onCell: () => {} });
  const feed = eventFeed({ max: 150, onSelect: (e) => openThreatEvent(e, { onChange: () => { loadEvents(); quar.reload(); } }) });
  const quar = quarantinePanel(ctx, { onChange: () => loadEvents() });
  const topA = h('div'), topS = h('div'), topC = h('div');
  const filterNote = h('div');
  const timelineSub = h('span');
  const labBox = h('div');

  el.append(h('div.stack', { style: { gap: '14px' } }, bar, kpis.el,
    h('div.dash',
      h('div.c-12', scope(t('th.pipeline'), flowBox, { sub: t('th.pipelineSub'), cls: 'scope-idsflow', tools: [h('a', { href: '#/ids' }, t('page.ids'))] })),
      h('div.c-8', panel(t('th.timeline'), strip.el, { sub: timelineSub })),
      h('div.c-4', panel(t('sv.qTitle'), quar.el, { sub: t('sv.qSub') })),
      h('div.c-7', scope(t('th.stream'), h('div', filterNote, feed.el), { flush: true, cls: 'th-stream' })),
      h('div.c-5', h('div.stack-tight', panel(t('th.topAttackers'), topA), panel(t('th.topSig'), topS), panel(t('th.topCat'), topC))),
      h('div.c-12', labBox)),
    cliBox([nsCmd('nft list set inet fac fac_block4', tg), nsCmd('nft list set inet fac fac_cut4', tg), `tail -f <data>/suricata/${tg}/log/eve.json | jq 'select(.event_type=="alert")'`,
      `suricatasc -c uptime <data>/suricata/${tg}/run/suricata.socket`, 'journalctl -k --no-pager -o short-iso --grep "FAC:"'])));

  function setQuery() {
    const q = new URLSearchParams();
    if (range !== '1h') q.set('range', range);
    if (ipFilter) q.set('ip', ipFilter);
    window.history.replaceState(null, '', '#/threats' + (q.toString() ? '?' + q : ''));
  }

  /* ---- engine status row + pipeline */
  let cap = null, st = null;
  async function loadEngine() {
    const [c, s, p, dns, an] = await Promise.allSettled([cap ? Promise.resolve(cap) : api.get('/security/capability'), api.get('/security/status?target=' + tg),
      api.get('/security/ids/pipeline?target=' + tg), api.get('/dns/status?target=' + tg), api.get('/analytics/status')]);
    if (!ctx.isCurrent()) return;
    cap = c.status === 'fulfilled' ? c.value : cap;
    st = s.status === 'fulfilled' ? s.value : null;
    const pipe = p.status === 'fulfilled' ? p.value : null;
    const ds = dns.status === 'fulfilled' ? dns.value : null;
    const as = an.status === 'fulfilled' ? an.value : null;
    const conf = st?.configured || {};
    bar.replaceChildren(engineBar([
      { label: t('th.engSuricata'), state: !st?.installed ? 'off' : st.running ? 'ok' : conf.enabled ? 'bad' : 'off',
        text: !st?.installed ? t('common.notInstalled') : st.running ? `${(st.mode || '').toUpperCase()} · ${t('th.rules', { n: st.rules_loaded ?? '–' })}` : t('th.stopped') },
      { label: t('th.queue'), state: cap?.nfqueue?.available ? 'ok' : 'warn', text: cap?.nfqueue?.available ? t('th.queueOn') : t('th.queueOff'), title: cap?.nfqueue?.detail },
      { label: t('th.engAr'), state: conf.active_response?.enabled ? 'ok' : 'off', text: t('th.blocksN', { n: st?.blocks_active ?? 0 }) },
      { label: t('th.engApp'), state: st?.app_control?.enabled ? 'ok' : 'off', text: st?.app_control ? `${st.app_control.rules} rules` : '–' },
      { label: t('th.engDns'), state: ds?.running ? 'ok' : ds?.enabled ? 'bad' : 'off', text: ds ? (ds.running ? t('th.running') : t('th.stopped')) : '–' },
      { label: t('th.engStore'), state: as?.running ? 'ok' : 'warn', text: as ? ago(as.last?.[tg]) : '–' }]));
    kpis.set('quar', { value: fmtNum(st?.blocks_active ?? 0), status: st?.blocks_active ? 'warn' : 'ok' });
    if (!st || st.installed === false) {
      flowBox.replaceChildren(empty(t('th.notInstalled'), t('th.notInstalledText'), null, { small: true }));
    } else if (!st.running && !conf.enabled) {
      flowBox.replaceChildren(empty(t('th.noEngine'), t('th.noEngineText'), btn(t('th.openIds'), { kind: 'primary', onclick: () => navigate('#/ids') }), { small: true }));
    } else {
      if (!flowBox.contains(flow.el)) flowBox.replaceChildren(flow.el);
      flow.update(pipe, { nfqueue: cap?.nfqueue, configuredMode: conf.mode });
    }
  }

  /* ---- events (feed + KPIs of the sources without a store) */
  async function loadEvents() {
    let evs;
    try { evs = await collectEvents(api, tg); } catch (e) { return; }
    if (!ctx.isCurrent()) return;
    const since = Date.now() / 1000 - RANGE_SEC[range];
    const inRange = evs.filter((e) => (e.time || 0) >= since);
    const shown = ipFilter ? evs.filter((e) => [e.src, e.dst, e.flow?.src, e.flow?.dst].some((x) => x && sameAddr(hostOf(x)) === sameAddr(ipFilter))) : evs;
    shown.failed = evs.failed; shown.missed = evs.missed;
    feed.update(shown);
    filterNote.replaceChildren(ipFilter ? h('div.filter-note', t('th.filterIp', { ip: ipFilter }), h('button.btn.ghost.sm', { type: 'button', onclick: () => { ipFilter = ''; setQuery(); loadEvents(); } }, t('th.clear'))) : '');
    const n = (k) => inRange.filter((e) => e.kind === k).length;
    kpis.set('dns', { value: fmtNum(n('dns_block')) });
    kpis.set('fw', { value: fmtNum(inRange.filter((e) => e.engine === 'nftables').length) });
    // open a deep-linked event once
    const id = ctx.query.get('id');
    if (id && !opened) { const e = evs.find((x) => String(x.id) === id); if (e) { opened = true; openThreatEvent(e, { onChange: loadEvents }); } }
  }
  let opened = false;

  /* ---- aggregates (heat strip + tops) */
  async function loadAgg() {
    const B = { '1h': 120, '6h': 600, '24h': 1800, '7d': 14400 }[range];
    const now = Date.now() / 1000, N = Math.round(RANGE_SEC[range] / B);
    const start = Math.floor(now / B) * B - (N - 1) * B;
    timelineSub.textContent = t('th.timelineSub', { range: t('eng.r' + range) });
    const [ev, a, s, c] = await Promise.allSettled([api.get(`/analytics/event-buckets?target=${tg}&start=${start}&step=${B}&n=${N}`),
      api.get(`/analytics/top?target=${tg}&kind=attackers&range=${range}&n=6`), api.get(`/analytics/top?target=${tg}&kind=signatures&range=${range}&n=6`),
      api.get(`/analytics/top?target=${tg}&kind=categories&range=${range}&n=6`)]);
    if (!ctx.isCurrent()) return;
    // counted by the server over everything that is stored, not over the rows this page happens to hold
    const cells = {}, sum = { alert: 0, app: 0, block: 0 };
    let crit = 0;
    (ev.status === 'fulfilled' ? ev.value.buckets || [] : []).forEach((r) => {
      const k = (r.kind === 'alert' ? 's' + Math.min(3, Math.max(1, r.severity || 3)) : r.kind) + ':' + r.i;
      cells[k] = (cells[k] || 0) + r.n;
      sum[r.kind] += r.n;
      if (r.kind === 'alert' && r.severity === 1) crit += r.n;
    });
    if (ev.status === 'fulfilled') {
      kpis.set('alerts', { value: fmtNum(sum.alert), note: t('th.kCrit', { n: fmtNum(crit) }), status: crit ? 'bad' : sum.alert ? 'warn' : 'ok' });
      kpis.set('app', { value: fmtNum(sum.app) });
    }
    const buckets = Array.from({ length: N }, (_, i) => {
      const ts = start + i * B;
      const lab = range === '7d' ? new Date(ts * 1000).toLocaleDateString([], { month: 'numeric', day: 'numeric' }) + ' ' + fmtClock(ts).slice(0, 2) + 'h' : fmtClock(ts).slice(0, 5);
      return { t: ts, label: lab, title: `${lab} – ${fmtClock(ts + B).slice(0, 5)}` };
    });
    strip.update([
      { key: 's1', label: t('th.sev1'), color: 'var(--deny)' }, { key: 's2', label: t('th.sev2'), color: 'var(--reject)' }, { key: 's3', label: t('th.sev3'), color: 'var(--warn)' },
      { key: 'block', label: t('th.rowBlock'), color: 'var(--ips)' }, { key: 'app', label: t('th.rowApp'), color: 'var(--cat-7)' }], buckets, (k, i) => cells[k + ':' + i] || 0);
    const list = (r, color, href) => {
      const items = r.status === 'fulfilled' ? (r.value.items || []) : [];
      return items.length ? barList(items.map((x) => ({ label: String(x.key), value: x.value, color, href: href ? href(x.key) : null })), { format: fmtNum })
        : h('p.faint', { style: { margin: 0 } }, r.status === 'fulfilled' ? t('th.none') : String(r.reason?.message || ''));
    };
    topA.replaceChildren(list(a, 'var(--deny)', (k) => '#/threats?ip=' + encodeURIComponent(k)));
    topS.replaceChildren(list(s, 'var(--ips)', null));
    topC.replaceChildren(list(c, 'var(--cat-1)', null));
    const top = a.status === 'fulfilled' ? a.value.items?.[0] : null;
    kpis.set('top', { value: top ? top.key : '–', note: top ? `${fmtNum(top.value)} ${t('th.kAlerts')}` : '', href: top ? '#/threats?ip=' + encodeURIComponent(top.key) : null });
  }

  /* ---- lab attack buttons */
  if (tg === 'lab') {
    const send = (path, body) => async () => { await api.post(path, body); feedToast(); setTimeout(() => loadAll(), 2500); };
    const feedToast = () => toast(t('th.sent'), 'info');
    labBox.replaceChildren(callout('info', 'lab', h('div.row.wrap', { style: { gap: '8px', alignItems: 'center' } }, h('strong', t('th.labTry')), h('span.grow'),
      btn(t('th.attack'), { sm: true, icon: 'bolt', onclick: send('/lab/http', { src: 'fac-wan', ip: '203.0.113.1', user_agent: 'sqlmap/1.7' }) }),
      btn(t('th.malware'), { sm: true, icon: 'globe', onclick: send('/lab/http', { ip: '203.0.113.66', host: 'malware.badcat.example' }) }),
      btn(t('th.c2'), { sm: true, icon: 'lock', onclick: send('/lab/tls', { ip: '203.0.113.66', sni: 'c2.badcat.example' }) }),
      btn(t('th.adsDns'), { sm: true, icon: 'dns', onclick: send('/lab/dns', { name: 'ads.tracker.example' }) }))));
  }

  function loadAll() { loadEngine(); loadEvents(); loadAgg(); quar.reload(); }
  poller(ctx, loadEngine, 4000);
  poller(ctx, loadEvents, 5000);
  poller(ctx, loadAgg, 15000);
  ctx.every(8000, () => quar.reload());
}

export { eventFromRow, KIND_COLOR };
