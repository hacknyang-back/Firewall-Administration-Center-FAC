// Monitor: conntrack sessions, per-interface traffic, firewall log, audit log.
import { h, t, registerStrings, toast, navigate } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, chip, actionChip, fmtNum, fmtBytes, fmtBps, fmtTime, btn, iconBtn, errorState, empty, callout, cliBox, errMsg, loading } from '../components/ui.js';
import { dataTable } from '../components/table.js';
import { lineChart } from '../components/charts.js';
import { confirmDialog, openDrawer } from '../components/overlay.js';
import { icon } from '../components/icons.js';
import { live } from '../components/live.js';
import { endpoint } from '../components/eventfeed.js';
import { zoneModel, sessionPair, appOf, groupBy } from '../components/netmodel.js';
import { tupleViz } from '../components/natviz.js';
import { catColor } from '../components/charts.js';
import { toggle, select } from '../components/form.js';
import { tq } from '../state.js';
import { pushThroughput, history } from './dashboard.js';

registerStrings('ko', {
  'ses.desc': '커널 conntrack 테이블입니다. 원래 방향(orig)과 응답 방향(reply) 튜플이 다르면 NAT가 적용된 세션입니다.',
  'ses.proto': '프로토콜', 'ses.state': '상태', 'ses.orig': '원래 방향 (orig)', 'ses.reply': '응답 방향 (reply)', 'ses.nat': 'NAT', 'ses.ttl': 'TTL',
  'ses.flags': '플래그', 'ses.kill': '세션 끊기', 'ses.killed': '세션을 삭제했습니다', 'ses.killConfirm': '{s} 세션을 conntrack에서 삭제할까요? 연결이 끊어질 수 있습니다.',
  'ses.filterNat': 'NAT 세션만', 'ses.allProto': '모든 프로토콜', 'ses.empty': '추적 중인 세션이 없습니다', 'ses.emptyText': '실습 랩에서 연결 테스트를 실행하면 세션이 생깁니다.',
  'ses.source': '출처: {s}', 'ses.unavailable': '커널 연결 추적 테이블을 읽지 못했습니다. 아래 원인을 해결하면 세션이 표시됩니다.', 'ses.zones': '존', 'ses.app': '서비스', 'ses.groupBy': '묶어 보기', 'ses.g.none': '없음', 'ses.g.pair': '존 쌍', 'ses.g.app': '서비스', 'ses.g.state': '상태', 'ses.g.proto': '프로토콜',
  'ses.f.zone': '존', 'ses.f.pair': '존 쌍', 'ses.f.app': '서비스', 'ses.f.state': '상태', 'ses.count': '{total}개 중 {n}개', 'ses.capped': '상위 {n}개만 표시', 'ses.searchPh': 'IP, 포트, 서비스 검색',
  'ses.detail': '세션 상세', 'ses.natView': '주소 변환 전후 (conntrack orig / reply)', 'ses.site': '사이트', 'ses.simulate': '시뮬레이터로 재현', 'ses.natHelp': 'reply 방향의 목적지가 원래 출발지와 다르면 SNAT, reply 출발지가 원래 목적지와 다르면 DNAT입니다.',
  'tr.desc': '인터페이스별 실시간 처리량입니다. /proc/net/dev 카운터 차이로 계산하며 2초마다 갱신합니다.', 'tr.pps': '패킷/초', 'tr.rate': '처리량',
  'tr.totals': '누적 카운터', 'tr.rxNow': '현재 수신', 'tr.txNow': '현재 송신', 'tr.waiting': '샘플을 모으는 중…',
  'log.desc': '정책의 로그 옵션과 기본 차단으로 기록된 커널 로그(FAC: 접두사)입니다.', 'log.rule': '룰', 'log.action': '동작', 'log.in': '입력', 'log.out': '출력', 'log.len': '길이',
  'log.empty': '기록된 방화벽 로그가 없습니다', 'log.emptyText': '정책 편집에서 "로그 남기기"를 켜거나, 기본 차단에 걸리는 트래픽을 보내 보세요. 네임스페이스 커널 로그는 호스트 로그에 함께 기록됩니다.',
  'log.unavailable': '커널 로그를 읽을 수 없습니다', 'log.source': '출처: {s}',
  'audit.desc': 'FAC에서 수행한 모든 관리 작업 기록입니다(로그인, 변경, 적용, 롤백).', 'audit.action': '작업', 'audit.detail': '상세', 'audit.result': '결과',
  'audit.ok': '성공', 'audit.fail': '실패', 'audit.empty': '감사 기록이 없습니다',
});
registerStrings('en', {
  'ses.desc': 'The kernel conntrack table. When the original (orig) and reply tuples differ, the session is NATed.',
  'ses.proto': 'Proto', 'ses.state': 'State', 'ses.orig': 'Original (orig)', 'ses.reply': 'Reply', 'ses.nat': 'NAT', 'ses.ttl': 'TTL',
  'ses.flags': 'Flags', 'ses.kill': 'Kill session', 'ses.killed': 'Session deleted', 'ses.killConfirm': 'Delete the {s} session from conntrack? The connection may drop.',
  'ses.filterNat': 'NAT sessions only', 'ses.allProto': 'All protocols', 'ses.empty': 'No tracked sessions', 'ses.emptyText': 'Run a connection test in the Practice Lab to create some.',
  'ses.source': 'source: {s}', 'ses.unavailable': 'The kernel connection-tracking table could not be read. Fix the cause below and sessions will appear.', 'ses.zones': 'Zones', 'ses.app': 'Service', 'ses.groupBy': 'Group by', 'ses.g.none': 'None', 'ses.g.pair': 'Zone pair', 'ses.g.app': 'Service', 'ses.g.state': 'State', 'ses.g.proto': 'Protocol',
  'ses.f.zone': 'zone', 'ses.f.pair': 'zone pair', 'ses.f.app': 'service', 'ses.f.state': 'state', 'ses.count': '{n} of {total}', 'ses.capped': 'showing the top {n}', 'ses.searchPh': 'Search IP, port, service',
  'ses.detail': 'Session detail', 'ses.natView': 'Before / after translation (conntrack orig / reply)', 'ses.site': 'Site', 'ses.simulate': 'Replay in simulator', 'ses.natHelp': 'If the reply destination differs from the original source it is SNAT; if the reply source differs from the original destination it is DNAT.',
  'tr.desc': 'Live per-interface throughput, computed from /proc/net/dev deltas every 2 seconds.', 'tr.pps': 'packets/s', 'tr.rate': 'Rate',
  'tr.totals': 'Cumulative counters', 'tr.rxNow': 'RX now', 'tr.txNow': 'TX now', 'tr.waiting': 'Collecting samples…',
  'log.desc': 'Kernel log entries with the FAC: prefix, written by policies with logging on and by the default drop.', 'log.rule': 'Rule', 'log.action': 'Action', 'log.in': 'In', 'log.out': 'Out', 'log.len': 'Len',
  'log.empty': 'No firewall log entries', 'log.emptyText': 'Turn on "Log matches" in a policy, or send traffic that hits the default drop. Namespace kernel logs go to the host log.',
  'log.unavailable': 'The kernel log is not readable', 'log.source': 'source: {s}',
  'audit.desc': 'Every administrative action taken in FAC: sign-ins, changes, applies, rollbacks.', 'audit.action': 'Action', 'audit.detail': 'Detail', 'audit.result': 'Result',
  'audit.ok': 'OK', 'audit.fail': 'Failed', 'audit.empty': 'No audit entries',
});

const nsp = () => (target.get() === 'lab' ? 'ip netns exec fac-fw ' : '');
const ep = (ip, port, chg) => h('span', { style: chg ? { color: 'var(--nat-ink)', background: 'var(--nat-soft)', borderRadius: '3px', padding: '0 3px', fontWeight: 600 } : null }, `${ip}${port ? ':' + port : ''}`);
const tuple = (o, chgSrc, chgDst) => h('span.mono', { style: { fontSize: '12px', whiteSpace: 'nowrap' } }, ep(o.src, o.sport, chgSrc), h('span.faint', ' → '), ep(o.dst, o.dport, chgDst));

function autoRefresh(ctx, fn, ms, label) {
  const tg = toggle(label || t('common.autoRefresh'), true);
  ctx.every(ms, () => (tg.getValue() ? fn() : undefined));
  return tg;
}

/* ------------------------------------------------------------------ sessions (explorer) */
const GROUPS = ['none', 'pair', 'app', 'state', 'proto'];
export async function renderSessions(el, ctx) {
  const tg = target.get();
  el.append(pageHead(t('page.sessions'), t('ses.desc'), [], { live: true }));
  const wrap = h('div', loading());
  el.append(wrap);
  const q0 = ctx.query || new URLSearchParams();
  const f = { q: q0.get('q') || '', proto: q0.get('proto') || '', state: q0.get('state') || '', zone: q0.get('zone') || '', pair: q0.get('pair') || '',
    app: q0.get('app') || '', nat: q0.get('nat') === '1', group: GROUPS.includes(q0.get('group')) ? q0.get('group') : (q0.get('pair') || q0.get('zone') ? 'none' : 'pair') };
  let cfg, ifaces = [], lab = null, sites = [];
  try {
    [cfg, ifaces, lab] = await Promise.all([api.get('/config'), api.get('/interfaces' + tq()).catch(() => []), tg === 'lab' ? api.get('/lab').catch(() => null) : null]);
    if (tg === 'lab') sites = (await api.get('/lab/sites').catch(() => ({ sites: [] }))).sites || [];
  } catch (e) { wrap.replaceChildren(errorState(e, () => ctx.rerender())); return; }
  const zm = zoneModel(cfg, ifaces, lab);
  const zcol = (name) => zm.zones.find((z) => z.name === name)?.color || (name === 'FW' ? 'var(--fac-orange)' : 'var(--text-3)');
  const enrich = (s) => { const p = sessionPair(s, zm); const a = appOf(s, sites); return Object.assign(s, { _from: p.from, _to: p.to, _pair: p.from + '→' + p.to, _app: a.app, _site: a.site, _cat: a.category }); };

  if (!ctx.isCurrent() || target.get() !== tg) return;
  function syncUrl() {
    const p = new URLSearchParams();
    Object.entries(f).forEach(([k, v]) => { if (v && !(k === 'group' && v === 'pair')) p.set(k, v === true ? '1' : v); });
    const hs = '#/sessions' + (p.toString() ? '?' + p : '');
    if (location.hash !== hs) window.history.replaceState(null, '', hs);
  }
  const match = (r) => (!f.q || `${r.proto} ${r.state} ${r.orig.src} ${r.orig.dst} ${r.orig.sport} ${r.orig.dport} ${r.reply.src} ${r.reply.dst} ${r._app} ${r._site || ''}`.toLowerCase().includes(f.q.toLowerCase()))
    && (!f.proto || r.proto === f.proto) && (!f.state || r.state === f.state) && (!f.nat || r.snat || r.dnat)
    && (!f.zone || r._from === f.zone || r._to === f.zone) && (!f.pair || r._pair === f.pair) && (!f.app || r._app === f.app);

  /* toolbar */
  const search = h('input.input.sm', { type: 'search', value: f.q, placeholder: t('ses.searchPh'), 'aria-label': t('common.search'), oninput: (e) => { f.q = e.target.value; refresh(); } });
  const protoSeg = h('div.seg', { role: 'group', 'aria-label': t('ses.proto') }, [['', t('common.any')], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP']].map(([v, l]) =>
    h('button', { type: 'button', 'aria-pressed': String(f.proto === v), dataset: { proto: v || 'any' }, onclick: (e) => { f.proto = v; protoSeg.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b === e.currentTarget))); refresh(); } }, l)));
  const natTg = toggle(t('ses.filterNat'), f.nat);
  natTg.input.addEventListener('change', () => { f.nat = natTg.getValue(); refresh(); });
  const groupSeg = h('div.seg', { role: 'group', 'aria-label': t('ses.groupBy') }, GROUPS.map((g) =>
    h('button', { type: 'button', 'aria-pressed': String(f.group === g), dataset: { group: g }, onclick: (e) => { f.group = g; groupSeg.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b === e.currentTarget))); refresh(); } }, t('ses.g.' + g))));
  const liveTg = toggle(t('common.autoRefresh'), true);
  const chips = h('div.sx-chips');
  const groupsBox = h('div.sx-groups');
  const countNote = h('span.faint', { style: { fontSize: '12px' } });

  const table = dataTable({
    rows: [], emptyTitle: t('ses.empty'), emptyText: t('ses.emptyText'), caption: t('page.sessions'), sortKey: 'bytes', sortDir: -1,
    rowAttrs: (r) => ({ class: 'clickable', tabindex: 0, onclick: (e) => { if (!e.target.closest('button')) openDetail(r); },
      onkeydown: (e) => { if (e.key === 'Enter') openDetail(r); } }),
    columns: [
      { key: '_pair', label: t('ses.zones'), render: (r) => h('span.zpair', h('i.zdot', { style: { background: zcol(r._from) } }), r._from, h('span.faint', '→'), h('i.zdot', { style: { background: zcol(r._to) } }), r._to) },
      { key: 'proto', label: t('ses.proto'), render: (r) => h('strong', r.proto.toUpperCase()) },
      { key: '_app', label: t('ses.app'), render: (r) => h('span.svc', { title: r._site || '' }, h('b', r._app), r._site ? h('span.faint', r._site) : null) },
      { key: 'state', label: t('ses.state'), render: (r) => (r.state ? chip(r.state, r.state === 'ESTABLISHED' ? 'ok' : r.unreplied ? 'warn' : 'plain') : h('span.faint', '–')) },
      { key: 'orig', label: t('ses.orig'), sort: (r) => r.orig.src, render: (r) => tuple(r.orig) },
      { key: 'reply', label: t('ses.reply'), sort: (r) => r.reply.src, render: (r) => tuple(r.reply, r.reply.src !== r.orig.dst, r.reply.dst !== r.orig.src) },
      { key: 'nat', label: t('ses.nat'), sort: (r) => (r.snat ? 1 : 0) + (r.dnat ? 2 : 0), render: (r) => h('div.row', { style: { gap: '4px' } }, r.snat ? h('span.chip.nat', 'SNAT') : null, r.dnat ? h('span.chip.nat', 'DNAT') : null, !r.snat && !r.dnat ? h('span.faint', '–') : null) },
      { key: 'packets', label: t('common.packets'), num: true, render: (r) => fmtNum(r.packets) },
      { key: 'bytes', label: t('common.bytes'), num: true, render: (r) => fmtBytes(r.bytes) },
      { key: 'ttl', label: t('ses.ttl'), num: true },
      { key: 'kill', label: h('span.sr-only', t('ses.kill')), action: true, sort: false, render: (r) => iconBtn('kill', t('ses.kill'), () => kill(r)) },
    ],
  });
  let all = [], total = 0;
  function paintChips() {
    const act = [['zone', f.zone], ['pair', f.pair], ['app', f.app], ['state', f.state]].filter(([, v]) => v);
    chips.replaceChildren(...act.map(([k, v]) => h('span.sx-chip', { dataset: { filter: k } }, h('span.faint', t('ses.f.' + k)), h('strong', v),
      h('button', { type: 'button', 'aria-label': t('common.remove'), onclick: () => { f[k] = ''; refresh(); } }, '×'))));
  }
  function paintGroups(list) {
    if (f.group === 'none') { groupsBox.replaceChildren(); groupsBox.style.display = 'none'; return; }
    groupsBox.style.display = '';
    const key = { pair: (r) => r._pair, app: (r) => r._app, state: (r) => r.state || '–', proto: (r) => r.proto.toUpperCase() }[f.group];
    const fk = { pair: 'pair', app: 'app', state: 'state', proto: 'proto' }[f.group];
    const gs = groupBy(list, key);
    const max = Math.max(1, ...gs.map((g) => g.n));
    groupsBox.replaceChildren(...gs.slice(0, 12).map((g, i) => {
      const val = f.group === 'proto' ? g.key.toLowerCase() : g.key;
      const on = f[fk] === val;
      const color = f.group === 'pair' ? zcol(g.key.split('→')[0]) : catColor(i);
      return h('button.sx-group', { type: 'button', 'aria-pressed': String(on), dataset: { group: g.key }, onclick: () => { f[fk] = on ? '' : val; if (fk === 'proto') protoSeg.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String((b.dataset.proto === 'any' ? '' : b.dataset.proto) === f.proto))); refresh(); } },
        h('b', g.key), h('span.n', fmtNum(g.n)), h('span.s', fmtBytes(g.bytes)), h('span.bar', h('i', { style: { width: (g.n / max) * 100 + '%', background: color } })));
    }));
  }
  function refresh(userAction = true) {
    if (userAction) syncUrl();
    paintChips();
    const list = all.filter(match);
    // group cards ignore their own dimension's filter, so the other groups stay visible
    const gk = f.group === 'none' ? null : f.group;
    const saved = gk ? f[gk] : null;
    if (gk) f[gk] = '';
    const base = saved ? all.filter(match) : list;
    if (gk) f[gk] = saved;
    paintGroups(base);
    table.update(list);
    countNote.textContent = t('ses.count', { n: fmtNum(list.length), total: fmtNum(total) }) + (total > all.length ? ' · ' + t('ses.capped', { n: fmtNum(all.length) }) : '');
  }
  const srcNote = h('span.faint', { style: { fontSize: '12px' } });
  const srcErr = h('div.sx-err');
  function ingest(d) {
    all = (d.sessions || []).map(enrich);
    total = d.count ?? all.length;
    srcNote.textContent = t('ses.source', { s: d.source || '?' });
    // a failed kernel read is not "no sessions": say so instead of showing an empty table
    srcErr.replaceChildren(...(d.error ? [callout('warn', 'alert', h('p', h('strong', t('ses.unavailable'))), h('p.mono', d.error))] : []));
    table.el.hidden = !!d.error && !all.length;
    refresh(false);
  }
  // Subscription already makes the initial request. A late result may never
  // change the hash of a different page or repopulate a new target.
  let manual = false;
  function load() {
    manual = true;
    live.refresh('sessions');
  }
  ctx.onCleanup(live.subscribe('sessions', (d) => {
    if (!ctx.isCurrent() || target.get() !== tg) return;
    if (manual || (liveTg.getValue() && !document.querySelector('.drawer'))) ingest(d);
    manual = false;
  }));
  const cli = h('div', cliBox([nsp() + 'conntrack -L -o extended']));

  function openDetail(r) {
    const body = h('div.stack', { style: { gap: '14px' } },
      h('div.row.wrap', h('span.zpair', h('i.zdot', { style: { background: zcol(r._from) } }), h('strong', r._from), h('span.faint', '→'), h('i.zdot', { style: { background: zcol(r._to) } }), h('strong', r._to)),
        chip(r.proto.toUpperCase(), 'plain'), r.state ? chip(r.state, r.state === 'ESTABLISHED' ? 'ok' : 'plain') : null, r.snat ? h('span.chip.nat', 'SNAT') : null, r.dnat ? h('span.chip.nat', 'DNAT') : null),
      h('div', h('div.mini-h', t('ses.natView')), tupleViz(r)),
      h('div.ses-meta', [[t('common.packets'), fmtNum(r.packets)], [t('common.bytes'), fmtBytes(r.bytes)], [t('ses.ttl'), r.ttl + 's'], [t('ses.app'), r._app]].map(([k, v]) => h('div', h('div.k', k), h('div.v', v)))),
      h('dl.kv', h('dt', t('ses.orig')), h('dd', tuple(r.orig)), h('dt', t('ses.reply')), h('dd', tuple(r.reply)), h('dt', t('ses.flags')), h('dd', (r.flags || []).join(' ') || '–'),
        r._site ? [h('dt', t('ses.site')), h('dd', `${r._site} (${r._cat})`)] : null, h('dt', 'mark'), h('dd.mono', String(r.mark ?? 0))),
      callout('', 'nat', h('p', t('ses.natHelp'))),
      cliBox([nsp() + `conntrack -L -p ${r.proto} -s ${r.orig.src} -d ${r.orig.dst}${r.orig.dport ? ' --dport ' + r.orig.dport : ''} -o extended`]));
    const d = openDrawer({ title: t('ses.detail'), body, width: 'min(640px, 96vw)', footer: [
      btn(t('ses.simulate'), { icon: 'sim', onclick: () => { d.close(); navigate(`#/simulator?src=${r.orig.src}&dst=${r.orig.dst}&proto=${r.proto}&dport=${r.orig.dport || ''}`); } }),
      h('span.grow'),
      btn(t('ses.kill'), { kind: 'danger', icon: 'kill', onclick: async () => { if (await kill(r)) d.close(); } })] });
  }
  async function kill(r) {
    const s = `${r.proto} ${r.orig.src} → ${r.orig.dst}`;
    if (!(await confirmDialog({ title: t('ses.kill'), text: t('ses.killConfirm', { s }), confirmLabel: t('ses.kill'), danger: true }))) return false;
    try {
      const res = await api.post('/sessions/kill', { target: target.get(), proto: r.proto, src: r.orig.src, dst: r.orig.dst, sport: r.orig.sport, dport: r.orig.dport });
      toast(res.ok === false ? (res.error || t('err.unknown')) : t('ses.killed'), res.ok === false ? 'error' : 'ok');
      cli.replaceChildren(cliBox([res.command || nsp() + `conntrack -D -p ${r.proto} -s ${r.orig.src} -d ${r.orig.dst}`, nsp() + 'conntrack -L -o extended'], { open: true }));
      load();
      return res.ok !== false;
    } catch (e) { toast(errMsg(e), 'error'); return false; }
  }
  wrap.replaceChildren(h('div.stack', { style: { gap: '14px' } },
    h('div.panel',
      h('div.sx-bar', h('div.search', icon('search'), search), protoSeg, natTg, h('span.grow'), h('span.faint', { style: { fontSize: '12px' } }, t('ses.groupBy')), groupSeg),
      h('div.sx-bar', chips, h('span.grow'), countNote, srcNote, liveTg, btn(t('common.refresh'), { icon: 'refresh', sm: true, onclick: () => load() })),
      srcErr, groupsBox, table.el),
    cli));
}

/* ------------------------------------------------------------------ traffic */
export async function renderTraffic(el, ctx) {
  const tg = target.get();
  el.append(pageHead(t('page.traffic'), t('tr.desc')));
  const grid = h('div.grid.c2');
  const totalsWrap = h('div');
  el.append(grid, h('div', { style: { height: '16px' } }), totalsWrap, h('div', { style: { height: '16px' } }), cliBox([nsp() + 'cat /proc/net/dev']));
  const charts = {};
  const hhmmss = (x) => new Date(x * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const totals = dataTable({ rows: [], footer: false, caption: t('tr.totals'), columns: [
    { key: 'name', label: t('common.interface'), cls: 'mono', render: (r) => h('strong', r.name) },
    { key: 'rx_bytes', label: 'RX ' + t('common.bytes'), num: true, render: (r) => fmtBytes(r.rx_bytes) }, { key: 'rx_packets', label: 'RX ' + t('common.packets'), num: true, render: (r) => fmtNum(r.rx_packets) },
    { key: 'tx_bytes', label: 'TX ' + t('common.bytes'), num: true, render: (r) => fmtBytes(r.tx_bytes) }, { key: 'tx_packets', label: 'TX ' + t('common.packets'), num: true, render: (r) => fmtNum(r.tx_packets) },
    { key: 'err', label: 'err', num: true, render: (r) => r.rx_errors + r.tx_errors }, { key: 'drop', label: 'drop', num: true, render: (r) => r.rx_dropped + r.tx_dropped },
  ] });
  totalsWrap.append(panel(t('tr.totals'), totals.el, { flush: true }));
  async function poll() {
    let d;
    try { d = await api.get('/throughput' + tq()); } catch (e) { grid.replaceChildren(errorState(e, poll)); return; }
    if (!ctx.isCurrent()) return;
    pushThroughput(tg, d);
    const store = history[tg];
    for (const [ifn, arr] of Object.entries(store)) {
      if (!charts[ifn]) {
        const ch = lineChart({ height: 170, minMax: 8000, yFormat: fmtBps, xFormat: hhmmss, ariaLabel: ifn, emptyText: t('tr.waiting') });
        ctx.onCleanup(() => ch.destroy());
        const now = h('span.faint', { style: { fontSize: '12px' } });
        charts[ifn] = { ch, now };
        grid.append(panel(ifn, h('div', ch.el, h('div.legend', { style: { marginTop: '6px' } },
          h('span', h('i.line', { style: { background: 'var(--series-1)' } }), 'RX'), h('span', h('i.line', { style: { background: 'var(--series-2)' } }), 'TX'))),
        { tools: [now] }));
      }
      const last = arr.at(-1) || {};
      const r = d.rates[ifn] || {};
      charts[ifn].now.textContent = `↓ ${fmtBps(last.rx)} · ↑ ${fmtBps(last.tx)} · ${Math.round((r.rx_pps || 0) + (r.tx_pps || 0))} ${t('tr.pps')}`;
      charts[ifn].ch.update([{ name: 'RX', color: 'var(--series-1)', values: arr.map((p) => ({ x: p.x, y: p.rx })) }, { name: 'TX', color: 'var(--series-2)', values: arr.map((p) => ({ x: p.x, y: p.tx })) }]);
    }
    totals.update(Object.entries(d.totals).map(([name, v]) => ({ name, ...v })));
  }
  await poll();
  ctx.every(2000, poll);
}

/* ------------------------------------------------------------------ firewall log */
export async function renderFwlog(el, ctx) {
  el.append(pageHead(t('page.fwlog'), t('log.desc')));
  const wrap = h('div', loading());
  const srcNote = h('span.faint', { style: { fontSize: '12px' } });
  el.append(wrap);
  const table = dataTable({
    search: true, rows: [], emptyTitle: t('log.empty'), emptyText: t('log.emptyText'), caption: t('page.fwlog'),
    toolbar: [h('span.grow'), srcNote, autoRefresh(ctx, () => load(), 5000), btn(t('common.refresh'), { icon: 'refresh', sm: true, onclick: () => load() })],
    columns: [
      { key: 'time', label: t('common.time'), render: (r) => h('span.mono', { style: { fontSize: '12px' } }, r.time || '–') },
      { key: 'action', label: t('log.action'), render: (r) => actionChip(r.action) },
      { key: 'rule', label: t('log.rule'), render: (r) => (r.policy_id ? h('a', { href: '#/policies' }, `#${r.policy_id}`) : h('span.tag', r.rule)) },
      { key: 'in', label: t('log.in'), cls: 'mono' }, { key: 'out', label: t('log.out'), cls: 'mono' },
      { key: 'proto', label: t('common.protocol') },
      { key: 'src', label: t('common.source'), cls: 'mono', render: (r) => endpoint(r.src, r.spt) },
      { key: 'dst', label: t('common.destination'), cls: 'mono', render: (r) => endpoint(r.dst, r.dpt) },
      { key: 'len', label: t('log.len'), num: true },
    ],
  });
  async function load() {
    try {
      const d = await api.get('/logs/firewall?limit=500&target=' + target.get());
      srcNote.textContent = d.source ? t('log.source', { s: d.source }) : '';
      table.update(d.entries);
      wrap.replaceChildren(h('div.stack', { style: { gap: '14px' } },
        d.error ? callout('warn', 'alert', h('p', h('strong', t('log.unavailable'))), h('p', d.error)) : null,
        h('div.panel', table.el), cliBox(['journalctl -k --no-pager -o short-iso --grep "FAC:"', 'dmesg --time-format iso | grep FAC:'])));
    } catch (e) { wrap.replaceChildren(errorState(e, load)); }
  }
  await load();
}

/* ------------------------------------------------------------------ audit */
export async function renderAudit(el, ctx) {
  el.append(pageHead(t('page.audit'), t('audit.desc')));
  const wrap = h('div', loading());
  el.append(wrap);
  const table = dataTable({
    search: true, rows: [], emptyTitle: t('audit.empty'), caption: t('page.audit'),
    toolbar: [h('span.grow'), btn(t('common.refresh'), { icon: 'refresh', sm: true, onclick: () => load() })],
    columns: [
      { key: 'time', label: t('common.time'), render: (r) => h('span.mono', { style: { fontSize: '12px' } }, fmtTime(r.time)) },
      { key: 'user', label: t('common.user') },
      { key: 'action', label: t('audit.action'), render: (r) => h('span.tag', r.action) },
      { key: 'detail', label: t('audit.detail'), render: (r) => h('span', { style: { overflowWrap: 'anywhere' } }, r.detail || '–',
        r.meta ? h('div.faint.mono', { style: { fontSize: '11.5px' } }, [r.meta.provider, r.meta.session, r.meta.approval].filter(Boolean).join(' · ')) : null) },
      { key: 'ok', label: t('audit.result'), render: (r) => (r.ok ? chip(t('audit.ok'), 'ok') : chip(t('audit.fail'), 'bad')) },
    ],
  });
  async function load() {
    try { table.update(await api.get('/logs/audit?limit=500')); wrap.replaceChildren(h('div.panel', table.el)); } catch (e) { wrap.replaceChildren(errorState(e, load)); }
  }
  await load();
}
