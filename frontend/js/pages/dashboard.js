// Dashboard v2: security operations view. KPI strip, live topology, threat stream + inspection
// pipeline, live throughput, zone-pair matrix, app (service) mix, top policies, system.
import { h, t, registerStrings, navigate } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, scope, chip, fmtNum, fmtCompact, fmtBps, fmtBytes, fmtDuration, errorState, empty, btn, CAT, callout, cliBox } from '../components/ui.js';
import { lineChart, barList, donut, heatmap, gauge, foldOther, catColor } from '../components/charts.js';
import { kpiStrip } from '../components/kpi.js';
import { mountLiveTopology } from '../components/topology.js';
import { eventFeed, collectEvents } from '../components/eventfeed.js';
import { inspectionFlow } from '../components/pipeline.js';
import { live, history, pushThroughput, totalSeries, counterHistory, stale } from '../components/live.js';
import { aggregatePairs, appOf, groupBy } from '../components/netmodel.js';
import { icon } from '../components/icons.js';
import { getApply, onApply } from '../state.js';
import { poller } from '../components/engines.js';
import { validateNow, applyDialog } from '../components/applyflow.js';
const put = (el, ...k) => el.replaceChildren(...k.flat().filter((x) => x != null && x !== false));

export { pushThroughput, history };   // backward compatibility (monitor.js, edu)

registerStrings('ko', {
  'dash.desc': '{target}의 보안 상태를 실시간으로 봅니다. 모든 수치는 커널(nftables, conntrack, /proc) 값입니다.',
  'dash.kThroughput': '현재 처리량', 'dash.kThroughputNote': '전체 인터페이스 수신 합계', 'dash.sessions': '활성 세션', 'dash.natSessions': 'NAT 세션 {n}개',
  'dash.kBlocked': '차단된 패킷', 'dash.kBlockedNote': '기본 차단 {d} · 차단 정책 {p}', 'dash.kThreats': '보안 이벤트', 'dash.kThreatsNote': '최근 1시간 {n}건',
  'dash.policies': '정책', 'dash.kPolicyNote': '사용 {e} / 전체 {n} · NAT {nat}', 'dash.kCommit': '구성 상태', 'dash.kSynced': '동기화됨', 'dash.kDirty': '미적용 변경', 'dash.kPending': '확인 대기',
  'dash.kRuleset': '룰셋 {s}', 'dash.loaded': '로드됨', 'dash.notLoaded': '로드 안 됨',
  'dash.topo': '실시간 토폴로지', 'dash.topoSub': '존별 처리량과 세션', 'dash.threats': '위협 스트림', 'dash.threatsSub': '차단·IDS·DNS·앱 이벤트',
  'dash.throughput': '처리량', 'dash.throughputSub': '2초 간격 · 최근 3분', 'dash.rx': '수신', 'dash.tx': '송신', 'dash.iface': '인터페이스', 'dash.allIfaces': '전체 인터페이스',
  'dash.pairs': '존 간 세션', 'dash.pairsSub': '출발 존 → 실제 목적지 존', 'dash.from': '출발', 'dash.to': '도착', 'dash.apps': '서비스별 세션', 'dash.appsSub': '포트 기반 분류',
  'dash.hits': '정책 적중 상위', 'dash.hitsSub': '첫 매칭 순서 · 누적 패킷', 'dash.noPolicies': '정책이 없습니다', 'dash.noSessions': '추적 중인 세션이 없습니다',
  'dash.byProto': '프로토콜·상태', 'ses.state': '상태', 'dash.system': '시스템', 'dash.ctUse': 'conntrack 사용률', 'dash.hostname': '호스트', 'dash.kernel': '커널', 'dash.uptime': '가동',
  'dash.load': '부하', 'dash.mem': '메모리', 'dash.forward': 'IP 포워딩', 'dash.engines': '엔진',
  'dash.pendingTitle': '적용되지 않은 변경이 있습니다', 'dash.pendingText': '후보 구성이 실행 중인 구성과 다릅니다. 검증한 뒤 적용하세요.',
  'dash.easyText': '시나리오를 고르면 정책·NAT를 자동으로 만들어 줍니다.', 'dash.learnText': '패킷이 방화벽을 지나는 과정을 레슨과 실습으로 배웁니다.',
  'dash.simText': '패킷 하나를 보내 정책 평가를 단계별로 확인합니다.', 'dash.labHint': '실습 랩 대상으로 바꾸면 LAN·DMZ 호스트와 인터넷 사이트까지 토폴로지에 표시됩니다.',
  'dash.openTopo': '토폴로지 전체 보기', 'dash.more': '자세히', 'dash.openThreats': '위협 센터', 'dash.other': '기타',
  'dash.appsTitle': '앱별 트래픽', 'dash.appsSub2': 'Suricata 앱 식별 · 바이트', 'dash.eng': '보안 엔진', 'dash.engSub': '실제 프로세스·커널 상태',
  'dash.mIds': 'IDS/IPS', 'dash.mDns': 'DNS 필터', 'dash.mVpn': 'VPN', 'dash.mQos': 'QoS', 'dash.mApp': '앱 제어', 'dash.mOff': '꺼짐', 'dash.mStopped': '중지',
  'dash.mUnknown': '확인 불가', 'dash.mUnknownS': '상태를 읽지 못했습니다', 'dash.sesPart': '목록은 바이트 상위 {n}개', 'dash.kThreatsPart': '일부 기록을 읽지 못함',
  'dash.firstTitle': '어디서 시작할까요?', 'dash.firstText': '실습 랩은 이 기기 안에 따로 만든 연습용 네트워크라서 무엇을 해도 실제 방화벽에 영향이 없습니다. 위쪽 "적용 대상"에서 언제든 바꿀 수 있습니다.',
  'dash.firstLab': '실습 랩에서 시작', 'dash.firstHost': '이 기기의 방화벽 관리',
  'dash.nicTitle': '존에 연결된 네트워크 카드가 이 기기에 없습니다', 'dash.nicText': '없는 카드: {gone}. 이 기기의 카드: {have}. 존 화면에서 실제 카드로 바꿔야 호스트에 적용할 수 있습니다.',
  'dash.mIdsS': '경보 {a} · 격리 {b}', 'dash.mDnsS': '질의 {q} · 차단 {b}', 'dash.mVpnS': '피어 {c}/{n} 연결', 'dash.mQosS': '{dev} · {n}개 클래스', 'dash.mAppS': '규칙 {n}개 · 앱 {a}개 식별',
});
registerStrings('en', {
  'dash.desc': 'Live security state of {target}. Every number is read from the kernel (nftables, conntrack, /proc).',
  'dash.kThroughput': 'Throughput now', 'dash.kThroughputNote': 'sum of RX on all interfaces', 'dash.sessions': 'Active sessions', 'dash.natSessions': '{n} NAT sessions',
  'dash.kBlocked': 'Blocked packets', 'dash.kBlockedNote': 'default drop {d} · deny policies {p}', 'dash.kThreats': 'Security events', 'dash.kThreatsNote': '{n} in the last hour',
  'dash.policies': 'Policies', 'dash.kPolicyNote': '{e} enabled of {n} · NAT {nat}', 'dash.kCommit': 'Configuration', 'dash.kSynced': 'In sync', 'dash.kDirty': 'Unapplied changes', 'dash.kPending': 'Awaiting confirm',
  'dash.kRuleset': 'ruleset {s}', 'dash.loaded': 'loaded', 'dash.notLoaded': 'not loaded',
  'dash.topo': 'Live topology', 'dash.topoSub': 'throughput and sessions per zone', 'dash.threats': 'Threat stream', 'dash.threatsSub': 'blocks, IDS, DNS and app events',
  'dash.throughput': 'Throughput', 'dash.throughputSub': 'every 2 s · last 3 minutes', 'dash.rx': 'Receive', 'dash.tx': 'Transmit', 'dash.iface': 'Interface', 'dash.allIfaces': 'All interfaces',
  'dash.pairs': 'Sessions by zone pair', 'dash.pairsSub': 'source zone → real destination zone', 'dash.from': 'from', 'dash.to': 'to', 'dash.apps': 'Sessions by service', 'dash.appsSub': 'port-based classification',
  'dash.hits': 'Top policy hits', 'dash.hitsSub': 'first-match order · cumulative packets', 'dash.noPolicies': 'No policies yet', 'dash.noSessions': 'No tracked sessions right now',
  'dash.byProto': 'Protocol & state', 'ses.state': 'State', 'dash.system': 'System', 'dash.ctUse': 'conntrack usage', 'dash.hostname': 'Host', 'dash.kernel': 'Kernel', 'dash.uptime': 'Uptime',
  'dash.load': 'Load', 'dash.mem': 'Memory', 'dash.forward': 'IP forwarding', 'dash.engines': 'Engines',
  'dash.pendingTitle': 'You have unapplied changes', 'dash.pendingText': 'The candidate differs from the running configuration. Validate, then apply.',
  'dash.easyText': 'Pick a scenario and FAC builds the policies and NAT for you.', 'dash.learnText': 'Learn how a packet crosses the firewall, with lessons and labs.',
  'dash.simText': 'Send one packet and watch every policy decision.', 'dash.labHint': 'Switch the target to the Practice Lab to see the LAN and DMZ hosts and the Internet sites in the topology.',
  'dash.openTopo': 'Full topology', 'dash.more': 'Details', 'dash.openThreats': 'Threat center', 'dash.other': 'Other',
  'dash.appsTitle': 'Traffic by application', 'dash.appsSub2': 'Suricata app identification · bytes', 'dash.eng': 'Security engines', 'dash.engSub': 'real process and kernel state',
  'dash.mIds': 'IDS/IPS', 'dash.mDns': 'DNS filter', 'dash.mVpn': 'VPN', 'dash.mQos': 'QoS', 'dash.mApp': 'App control', 'dash.mOff': 'off', 'dash.mStopped': 'stopped',
  'dash.mUnknown': 'unknown', 'dash.mUnknownS': 'could not read the state', 'dash.sesPart': 'list shows the top {n} by bytes', 'dash.kThreatsPart': 'some logs could not be read',
  'dash.firstTitle': 'Where do you want to start?', 'dash.firstText': 'The Practice Lab is a separate network inside this machine: nothing you do there touches the real firewall. You can switch any time with "Target" at the top.',
  'dash.firstLab': 'Start in the Practice Lab', 'dash.firstHost': 'Manage this machine\'s firewall',
  'dash.nicTitle': 'The zones name network cards this machine does not have', 'dash.nicText': 'Missing: {gone}. Cards of this machine: {have}. Assign the real cards on the Zones page before applying to the host.',
  'dash.mIdsS': '{a} alerts · {b} quarantined', 'dash.mDnsS': '{q} queries · {b} blocked', 'dash.mVpnS': '{c}/{n} peers connected', 'dash.mQosS': '{dev} · {n} classes', 'dash.mAppS': '{n} rules · {a} apps seen',
});

const SESS_HIST = { host: [], lab: [] };
const hhmmss = (x) => new Date(x * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

export async function renderDashboard(el, ctx) {
  const tg = target.get();
  const head = pageHead(t('page.dashboard'), t('dash.desc', { target: t('target.' + tg) }), [
    btn(t('common.refresh'), { icon: 'refresh', onclick: () => load() })], { live: true });
  const body = h('div');
  el.append(head, body);

  let d;
  try { d = await api.get('/dashboard?target=' + tg); } catch (e) { put(body, errorState(e, () => ctx.rerender())); return; }
  if (!ctx.isCurrent()) return;
  pushThroughput(tg, d.throughput);
  const cfg = await api.get('/config');

  /* ---- KPI strip */
  const kpis = kpiStrip([
    { id: 'tp', label: t('dash.kThroughput'), note: t('dash.kThroughputNote'), href: '#/traffic', color: 'var(--cat-1)' },
    { id: 'ses', label: t('dash.sessions'), href: '#/sessions', color: 'var(--cat-3)' },
    { id: 'blk', label: t('dash.kBlocked'), unit: t('common.packets'), href: '#/fwlog', color: 'var(--deny)' },
    { id: 'evt', label: t('dash.kThreats'), href: '#/threats', color: 'var(--ips)' },
    { id: 'pol', label: t('dash.policies'), href: '#/policies' },
    { id: 'cfg', label: t('dash.kCommit'), href: '#/configuration' },
  ]);

  /* ---- topology */
  const topoHost = h('div', { style: { minHeight: '300px' } });
  let topoRef = null;
  const topoScope = scope(t('dash.topo'), topoHost, { flush: true, sub: t('dash.topoSub'), tools: [h('a', { href: '#/topology' }, t('dash.openTopo'))] });
  mountLiveTopology(ctx, { compact: true, onSelect: (s) => {
    if (s.type === 'zone' || s.type === 'link') navigate('#/sessions?zone=' + encodeURIComponent(s.zone || s.iface || ''));
    else if (s.type === 'firewall') navigate('#/topology');
  } }).then((topo) => { topoRef = topo; if (ctx.isCurrent()) { put(topoHost, topo.el); paintSessions(); } })
    .catch((e) => put(topoHost, errorState(e)));

  /* ---- threat stream + inspection flow */
  const feed = eventFeed({ max: 14, dense: true, onSelect: () => navigate('#/threats') });
  const insp = inspectionFlow();
  const feedScope = scope(t('dash.threats'), h('div.stack-tight', { style: { gap: 0 } }, insp.el, feed.el), { flush: true, sub: t('dash.threatsSub'),
    tools: [h('a', { href: '#/threats' }, t('dash.openThreats'))], cls: 'dash-feed' });
  async function loadEvents() {
    const evs = await collectEvents(api, tg);
    if (!ctx.isCurrent()) return;
    feed.update(evs);
    const hourAgo = Date.now() / 1000 - 3600;
    kpis.set('evt', { value: fmtNum(evs.length), note: evs.failed.length ? t('dash.kThreatsPart') : t('dash.kThreatsNote', { n: evs.filter((e) => (e.time || 0) > hourAgo).length }), status: evs.failed.length ? 'warn' : evs.some((e) => e.severity === 1) ? 'bad' : evs.length ? 'warn' : 'ok' });
    const ipsPols = cfg.policies.filter((p) => p.ips && p.enabled);
    const qd = ipsPols.reduce((a, p) => a + (lastCounters?.counters?.[`fac:pol:${p.id}`]?.packets || 0), 0);
    insp.update({ queued: fmtCompact(qd), alerts: evs.filter((e) => e.kind === 'alert').length, blocked: evs.filter((e) => e.kind !== 'alert').length,
      passed: d.ids.running ? '–' : fmtCompact(qd), mode: insMode, engine: d.ids.running ? 'running' : d.ids.installed ? 'stopped' : 'missing', last: evs[0] && evs[0].time, lastKind: evs[0]?.kind });
  }

  /* ---- throughput */
  let selIf = '';
  const ifSel = h('select.select.sm', { 'aria-label': t('dash.iface'), style: { width: 'auto' }, onchange: (e) => { selIf = e.target.value; drawTp(); } });
  const tp = lineChart({ height: 200, minMax: 8000, yFormat: fmtBps, xFormat: hhmmss, ariaLabel: t('dash.throughput'), emptyText: t('common.loading') });
  ctx.onCleanup(() => tp.destroy());
  function drawTp() {
    const store = history[tg] || {};
    const names = Object.keys(store);
    if (ifSel.options.length !== names.length + 1) put(ifSel, h('option', { value: '' }, t('dash.allIfaces')), ...names.map((n) => h('option', { value: n, selected: n === selIf }, n)));
    const ser = totalSeries(store, selIf ? [selIf] : names);
    tp.update([{ name: t('dash.rx'), color: 'var(--cat-1)', values: ser.map((p) => ({ x: p.x, y: p.rx })) }, { name: t('dash.tx'), color: 'var(--cat-2)', values: ser.map((p) => ({ x: p.x, y: p.tx })) }]);
    const all = totalSeries(store, names);
    const last = all.at(-1);
    kpis.set('tp', { value: last ? fmtBps(last.rx) : '–', spark: all.slice(-40).map((p) => p.rx) });
  }
  ctx.onCleanup(live.subscribe('throughput', () => drawTp()));

  /* ---- sessions: zone pairs, services, proto/state */
  const pairsHm = heatmap({ format: fmtNum, color: 'var(--cat-1)', rowLabel: t('dash.from'), colLabel: t('dash.to'), ariaLabel: t('dash.pairs'),
    onCell: (r, c) => navigate(`#/sessions?pair=${encodeURIComponent(r + '→' + c)}`) });
  const appsDonut = donut({ size: 132, thickness: 16, format: fmtNum, ariaLabel: t('dash.apps') });
  const appBytes = donut({ size: 132, thickness: 16, format: fmtBytes, ariaLabel: t('dash.appsTitle') });
  let appStats = null;   // /api/security/apps/stats: when Suricata identifies apps, the donut shows bytes per app
  const protoBox = h('div');
  let lastSessions = [], sesTotal = 0;
  let sites = [], sesError = null;
  if (tg === 'lab') api.get('/lab/sites').then((s) => { sites = s.sites || []; }).catch(() => {});
  function paintSessions() {
    const ss = lastSessions;
    const zm = topoRef?.model()?.zm;
    const nat = ss.filter((s) => s.snat || s.dnat).length;
    const hist = SESS_HIST[tg]; hist.push(sesTotal); if (hist.length > 40) hist.shift();
    kpis.set('ses', { value: sesError ? '–' : fmtNum(sesTotal), note: sesError || (sesTotal > ss.length ? t('dash.sesPart', { n: fmtNum(ss.length) }) : t('dash.natSessions', { n: nat })), status: sesError ? 'warn' : null, spark: hist.slice() });
    if (zm) {
      const pairs = aggregatePairs(ss, zm);
      const names = [...new Set([...zm.zones.map((z) => z.name), ...pairs.flatMap((p) => [p.from, p.to])])].filter((x) => x && x !== '?');
      const cols = names.includes('FW') ? names : [...names, 'FW'];
      pairsHm.update(names.filter((n) => n !== 'FW'), cols, (r, c) => pairs.find((p) => p.from === r && p.to === c)?.sessions || 0);
    }
    const apps = groupBy(ss, (s) => appOf(s, sites).app);
    if (!appStats) appsDonut.update(foldOther(apps.map((a, i) => ({ label: a.key, value: a.n })), 6, t('dash.other')).map((x, i) => ({ ...x, color: x.other ? 'var(--text-3)' : catColor(i) })),
      { value: fmtNum(ss.length), label: t('page.sessions') });
    const byProto = groupBy(ss, (s) => s.proto.toUpperCase());
    const byState = groupBy(ss.filter((s) => s.state), (s) => s.state);
    put(protoBox, ss.length ? h('div.stack', { style: { gap: '10px' } },
      h('div', h('div.mini-h', t('common.protocol')), barList(byProto.slice(0, 4).map((p, i) => ({ label: p.key, value: p.n, color: catColor(i), href: '#/sessions?proto=' + p.key.toLowerCase() })), { format: fmtNum })),
      h('div', h('div.mini-h', t('ses.state')), barList(byState.slice(0, 4).map((p) => ({ label: p.key, value: p.n, color: p.key === 'ESTABLISHED' ? 'var(--ok)' : 'var(--text-3)', href: '#/sessions?state=' + p.key })), { format: fmtNum })))
      : empty(t('dash.noSessions'), '', null, { small: true }));
  }
  ctx.onCleanup(live.subscribe('sessions', (s) => { lastSessions = s.sessions || []; sesTotal = s.count ?? lastSessions.length; sesError = s.error || null; paintSessions(); }));

  /* ---- counters: blocked packets */
  let lastCounters = null;
  ctx.onCleanup(live.subscribe('counters', (c) => {
    lastCounters = c;
    const hist = counterHistory[tg] || [];
    const denyPolIds = cfg.policies.filter((p) => p.action !== 'accept').map((p) => `fac:pol:${p.id}`);
    const polDrops = denyPolIds.reduce((a, k) => a + (c.counters?.[k]?.packets || 0), 0);
    const dd = hist.at(-1)?.drops || 0;
    const series = hist.map((x, i) => (i ? Math.max(0, x.drops - hist[i - 1].drops) : 0)).slice(1);
    if (!c.loaded) { kpis.set('blk', { value: '–', note: t('dash.kRuleset', { s: t('dash.notLoaded') }), status: 'warn' }); return; }   // no rules: nothing was counted, which is not "0 blocked"
    kpis.set('blk', { value: fmtCompact(dd + polDrops), note: t('dash.kBlockedNote', { d: fmtCompact(dd), p: fmtCompact(polDrops) }), spark: series.length > 1 ? series : null, status: dd + polDrops ? 'warn' : null });
  }));

  /* ---- top policies + system */
  const hitsBox = h('div');
  const sysBox = h('div');
  const ctGauge = gauge({ size: 128, label: t('dash.ctUse'), format: (v) => Math.round(v * 100) + '%', thresholds: [0.7, 0.9] });
  let engines = [];
  function paintStatic() {
    const maxHit = Math.max(1, ...d.policy_hits.map((p) => p.packets));
    put(hitsBox, d.policy_hits.length ? barList(d.policy_hits.slice().sort((a, b) => b.packets - a.packets).slice(0, 7).map((p) => ({
      sub: '#' + p.id, label: p.name, value: p.packets, href: '#/policies', title: `${p.name} (${t('action.' + p.action)}): ${fmtNum(p.packets)} ${t('common.packets')}, ${fmtBytes(p.bytes)}`,
      color: p.action === 'accept' ? 'var(--ok)' : p.action === 'drop' ? 'var(--deny)' : 'var(--reject)',
    })), { format: fmtCompact, max: maxHit }) : empty(t('dash.noPolicies'), '', btn(t('page.policies'), { onclick: () => navigate('#/policies') }), { small: true }));
    const s = d.system;
    ctGauge.update(s.conntrack_max ? s.conntrack_count / s.conntrack_max : 0, 1);
    const eng = engines.filter((e) => e.group === 'core' || /suricata|dnsmasq|wg|tc/i.test(e.name + e.binary)).slice(0, 6);
    put(sysBox, h('div.row', { style: { alignItems: 'flex-start', gap: '14px' } }, ctGauge.el,
      h('dl.kv', { style: { fontSize: '12.5px', flex: 1 } },
        h('dt', t('dash.hostname')), h('dd.mono', s.hostname), h('dt', t('dash.kernel')), h('dd.mono', s.kernel),
        h('dt', t('dash.uptime')), h('dd', fmtDuration(s.uptime_sec)), h('dt', t('dash.load')), h('dd.mono', (s.load || []).map((x) => x.toFixed(2)).join(' ')),
        h('dt', t('dash.mem')), h('dd', `${fmtBytes((s.mem_total_kb - s.mem_avail_kb) * 1024)} / ${fmtBytes(s.mem_total_kb * 1024)}`),
        h('dt', t('dash.forward')), h('dd', s.ip_forward ? chip('on', 'ok') : chip('off', 'plain')))),
    eng.length ? h('div.eng-leds', eng.map((e) => h('span.eng-led', { title: e.installed ? t('common.installed') : t('common.notInstalled') },
      h('span.led', { class: e.installed ? 'ok' : null }), e.name))) : null);
    const enabled = cfg.policies.filter((p) => p.enabled).length;
    kpis.set('pol', { value: `${enabled}`, unit: `/ ${cfg.policies.length}`, note: t('dash.kPolicyNote', { e: enabled, n: cfg.policies.length, nat: cfg.nat.length }) });
  }
  function paintCommit(st) {
    const bad = st.live && st.live.expected && st.live.state !== 'loaded';   // confirmed, but the kernel does not run it
    const state = st.pending ? 'pending' : st.dirty ? 'dirty' : 'synced';
    kpis.set('cfg', { value: bad && !st.pending ? t('visor.live.' + st.live.state) : state === 'synced' ? t('dash.kSynced') : state === 'dirty' ? t('dash.kDirty') : t('dash.kPending'),
      status: bad ? 'bad' : state === 'synced' ? 'ok' : 'warn', note: t('dash.kRuleset', { s: (st.live ? ['loaded', 'changed'].includes(st.live.state) : d.ruleset_loaded) ? t('dash.loaded') : t('dash.notLoaded') }) + (st.running_revision ? ` · r${st.running_revision}` : '') });
    put(dirtyBox, st.dirty && !st.pending ? callout('warn', 'alert',
      h('div.row', h('div.grow', h('p', h('strong', t('dash.pendingTitle'))), h('p', t('dash.pendingText'))),
        btn(t('visor.validate'), { onclick: () => validateNow() }), btn(t('visor.apply'), { kind: 'primary', onclick: () => applyDialog() }))) : '');
  }
  const dirtyBox = h('div', { style: { marginBottom: '0' } });
  const startBox = h('div');
  if (!localStorage.getItem('fac.target')) put(startBox, callout('info', 'lab', h('div.row.wrap', { dataset: { testid: 'first-choice' } },
    h('div.grow', h('p', h('strong', t('dash.firstTitle'))), h('p', t('dash.firstText'))),
    btn(t('dash.firstLab'), { kind: 'primary', onclick: () => target.set('lab') }), btn(t('dash.firstHost'), { onclick: () => target.set('host') }))));
  // a fresh install names the lab's cards (ens33...): say which cards this machine really has before anything is applied
  const nicBox = h('div');
  if (tg === 'host') api.get('/interfaces?target=host').then((list) => {
    const made = new Set([...list.map((i) => i.name), ...cfg.interfaces.filter((i) => i.vlan_parent).map((i) => i.name), cfg.wireguard.interface]);
    const gone = cfg.zones.flatMap((z) => z.interfaces.filter((i) => !made.has(i)).map((i) => `${z.name}: ${i}`));
    if (gone.length && ctx.isCurrent()) put(nicBox, callout('warn', 'alert', h('div.row.wrap', { dataset: { testid: 'nic-missing' } },
      h('div.grow', h('p', h('strong', t('dash.nicTitle'))), h('p', t('dash.nicText', { gone: gone.join(', '), have: list.map((i) => i.name).filter((n) => n !== 'lo').join(', ') }))),
      btn(t('page.zones'), { kind: 'primary', onclick: () => navigate('#/zones') }))));
  }).catch(() => {});

  const quick = h('div.quick3',
    h('a', { href: '#/easy' }, h('img', { src: CAT, alt: '' }), h('div', h('b', t('page.easy')), h('span', t('dash.easyText')))),
    h('a', { href: '#/learn' }, icon('learn'), h('div', h('b', t('page.learn')), h('span', t('dash.learnText')))),
    h('a', { href: '#/simulator' }, icon('sim'), h('div', h('b', t('page.simulator')), h('span', t('dash.simText')))));

  /* ---- security engine mini-status (IDS, DNS, VPN, QoS, app control) */
  const miniEng = h('div.mini-eng', { style: { gridTemplateColumns: 'repeat(5, minmax(0,1fr))' } });
  const cell = (k, href, ic, title, state, value, sub) => h('a', { href, dataset: { eng: k } },
    h('span.h', h('span.led', { class: state === 'off' ? null : state, 'aria-hidden': 'true' }, state === 'ok' ? '●' : state === 'warn' ? '▲' : state === 'bad' ? '■' : '○'), icon(ic), title),
    h('span.v', value), h('span.s', { title: sub }, sub));
  async function loadEngines() {
    const g = (u) => api.get(u).catch(() => null);
    const [ids, dns, dnsS, vpn, qos, apps] = await Promise.all([g('/security/status?target=' + tg), g('/dns/status?target=' + tg), g('/dns/stats?target=' + tg),
      g('/vpn/status?target=' + tg), g('/qos/status?target=' + tg), g('/security/apps/stats?target=' + tg)]);
    if (!ctx.isCurrent()) return;
    const eff = ids?.configured?.effective_mode || ids?.mode;
    const asked = (r, args) => (r ? cell(...args) : cell(...args.slice(0, 4), 'warn', t('dash.mUnknown'), t('dash.mUnknownS')));   // no answer is not "off"
    insMode = ids?.running ? eff : null;
    const peers = vpn?.peers || [];
    const conn = peers.filter((p) => p.live?.connected).length;
    const qcls = (qos?.applied?.classes || cfg.qos?.classes || []).length;
    const seen = (apps?.apps || []).filter((a) => a.known && (a.bytes || a.flows || a.sessions)).length;
    put(miniEng,
      asked(ids, ['ids', '#/ids', 'ids', t('dash.mIds'), !ids?.installed ? 'bad' : ids.running ? 'ok' : ids.configured?.enabled ? 'warn' : 'off',
        ids?.running ? (eff || 'ids').toUpperCase() : ids?.installed ? t('dash.mStopped') : t('common.notInstalled'),
        t('dash.mIdsS', { a: fmtNum(ids?.engine_stats?.alerts ?? ids?.eve_counts?.alert ?? 0), b: fmtNum(ids?.blocks_active ?? 0) })]),
      asked(dns, ['dns', '#/dns', 'dns', t('dash.mDns'), !dns?.enabled ? 'off' : dns.running ? 'ok' : 'warn', dns?.enabled ? (dns.running ? Math.round((dnsS?.block_ratio || 0) * 100) + '%' : t('dash.mStopped')) : t('dash.mOff'),
        t('dash.mDnsS', { q: fmtNum(dnsS?.queries ?? 0), b: fmtNum(dnsS?.blocked ?? 0) })]),
      asked(vpn, ['vpn', '#/vpn', 'vpn', t('dash.mVpn'), !vpn?.enabled ? 'off' : vpn.up ? (conn ? 'ok' : 'warn') : 'bad', vpn?.enabled ? (vpn.up ? `${conn}/${peers.length}` : 'down') : t('dash.mOff'),
        vpn?.enabled ? `${vpn.interface} · ${vpn.mode || ''} · ` + t('dash.mVpnS', { c: conn, n: peers.length }) : '']),
      asked(qos, ['qos', '#/qos', 'qos', t('dash.mQos'), !cfg.qos?.enabled ? 'off' : qos?.applied ? 'ok' : 'warn', cfg.qos?.enabled ? `${cfg.qos.bandwidth_mbit} Mbit/s` : t('dash.mOff'),
        cfg.qos?.enabled ? t('dash.mQosS', { dev: qos?.applied?.dev || cfg.qos.interface, n: qcls }) + (qos?.applied ? ` · ${qos.applied.leaf}` : '') : '']),
      cell('app', '#/appctrl', 'app', t('dash.mApp'), cfg.app_control?.enabled ? 'ok' : 'off', cfg.app_control?.enabled ? fmtNum(seen) : t('dash.mOff'),
        t('dash.mAppS', { n: (cfg.app_control?.rules || []).length, a: seen })));
    const list = (apps?.apps || []).filter((a) => (a.bytes || 0) > 0);
    if (apps && apps.source !== 'conntrack' && list.length) {
      appStats = apps;
      appBytes.update(foldOther(list.sort((a, b) => b.bytes - a.bytes).map((a) => ({ label: a.name || a.app, value: a.bytes })), 6, t('dash.other'))
        .map((x, i) => ({ ...x, color: x.other ? 'var(--text-3)' : catColor(i) })), { value: fmtBytes(list.reduce((a, x) => a + x.bytes, 0)), label: t('common.bytes') });
      put(appHost, appBytes.el);
      appPanel.querySelector('.panel-head h2')?.replaceChildren(t('dash.appsTitle'));
      appPanel.querySelector('.panel-head .sub')?.replaceChildren(t('dash.appsSub2'));
    }
  }
  let insMode = null;
  const appHost = h('div', appsDonut.el);
  const appPanel = panel(t('dash.apps'), appHost, { sub: t('dash.appsSub'), tools: [h('a', { href: '#/appctrl' }, t('dash.more'))] });
  put(body,
    startBox, nicBox, dirtyBox,
    kpis.el,
    h('div', { style: { margin: '0 0 16px' } }, miniEng),
    h('div.dash',
      h('div.c-8', topoScope),
      h('div.c-4', feedScope),
      h('div.c-6', panel(t('dash.throughput'), h('div', tp.el, h('div.legend', { style: { marginTop: '6px' } },
        h('span', h('i.line', { style: { background: 'var(--cat-1)' } }), t('dash.rx')), h('span', h('i.line', { style: { background: 'var(--cat-2)' } }), t('dash.tx')))),
      { sub: t('dash.throughputSub'), tools: [ifSel] })),
      h('div.c-3', panel(t('dash.pairs'), pairsHm.el, { sub: t('dash.pairsSub') })),
      h('div.c-3', appPanel),
      h('div.c-5', panel(t('dash.hits'), hitsBox, { sub: t('dash.hitsSub'), tools: [h('a', { href: '#/policies' }, t('page.policies'))] })),
      h('div.c-3', panel(t('dash.byProto'), protoBox, { tools: [h('a', { href: '#/sessions' }, t('page.sessions'))] })),
      h('div.c-4', panel(t('dash.system'), sysBox, { tools: [h('a', { href: '#/engines' }, t('dash.engines'))] })),
      tg !== 'lab' ? h('div.c-12', callout('info', 'lab', h('p', t('dash.labHint'), ' ', h('a', { href: '#/lab' }, t('page.lab'))))) : null,
      h('div.c-12', quick),
      h('div.c-12', cliBox([`${tg === 'lab' ? 'ip netns exec fac-fw ' : ''}nft -j list table inet fac`, `${tg === 'lab' ? 'ip netns exec fac-fw ' : ''}conntrack -L -o extended`, `${tg === 'lab' ? 'ip netns exec fac-fw ' : ''}cat /proc/net/dev`]))));


  let lastOk = Date.now();
  async function load() {
    try {
      [d, engines] = await Promise.all([api.get('/dashboard?target=' + tg), api.get('/engines').catch(() => engines)]);
    } catch (e) {
      // the values on screen stay, with the shell's notice that they are from the last good read (never "live" in silence)
      if (ctx.isCurrent() && e.status !== 401) stale('dashboard', lastOk);
      return;
    }
    if (!ctx.isCurrent()) return;
    lastOk = Date.now();
    stale('dashboard', null);
    paintStatic();
    loadEvents();
  }
  paintStatic();
  paintCommit(getApply());
  ctx.onCleanup(onApply(paintCommit));
  drawTp();
  api.get('/engines').then((e) => { engines = e; if (ctx.isCurrent()) paintStatic(); }).catch(() => {});
  poller(ctx, loadEngines, 10000);
  loadEvents();
  ctx.every(10000, load);
  ctx.onCleanup(() => stale('dashboard', null));
}
