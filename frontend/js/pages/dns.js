// DNS filter v0.2 (dnsmasq owned by FAC): live status, statistics, query log, "test a domain" (policy check +
// a real lookup in the Practice Lab), category and custom lists, list import, enforcement (redirect / DoT / DoH),
// generated configuration. All data from /api/dns/*; settings go to the candidate (PUT /api/settings/dns_filter).
// Deep links: #/dns?q=ads (log filter), #/dns?status=blocked, #/dns?tab=policy, #/dns?tab=config
import { h, t, registerStrings, toast, getLang } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, chip, btn, iconBtn, errorState, callout, cliBox, codeBlock, errMsg, loading, empty, fmtNum, fmtTime } from '../components/ui.js';
import { field, input, select, toggle, listInput, multiSelect, textarea } from '../components/form.js';
import { donut, barList, foldOther, catColor, OTHER_COLOR } from '../components/charts.js';
import { kpiStrip } from '../components/kpi.js';
import { dataTable } from '../components/table.js';
import { engineBar, poller, saveSection, applyHint, nsCmd, miniH, parseSyslogTime, capBadge } from '../components/engines.js';
import { getConfig } from '../state.js';
import { icon } from '../components/icons.js';

registerStrings('ko', {
  'dns.desc': 'FAC가 관리하는 dnsmasq가 내부 클라이언트의 DNS 질의에 답하고, 차단 목록에 있는 도메인은 NXDOMAIN(또는 0.0.0.0)으로 응답합니다. 외부 DNS 우회(53 리다이렉트, DoT/DoH 차단)도 막습니다.',
  'dns.tOverview': '현황·질의 로그', 'dns.tPolicy': '차단 정책', 'dns.tConfig': '생성된 설정',
  'dns.engine': 'dnsmasq', 'dns.listen': '수신 인터페이스', 'dns.upstreamL': '상위 DNS', 'dns.entries': '차단 항목', 'dns.redirect': '53 리다이렉트', 'dns.dot': 'DoT 차단', 'dns.doh': 'DoH 주소',
  'dns.kQueries': '질의', 'dns.kBlocked': '차단', 'dns.kRatio': '차단 비율', 'dns.kCached': '캐시 응답', 'dns.kClients': '클라이언트', 'dns.kTop': '최다 차단 도메인',
  'dns.ratio': '차단 비율', 'dns.allowed': '허용', 'dns.blockedL': '차단', 'dns.cachedL': '캐시', 'dns.topBlocked': '상위 차단 도메인', 'dns.topClients': '상위 클라이언트', 'dns.byCat': '분류별 차단', 'dns.topQueried': '상위 질의',
  'dns.log': '질의 로그', 'dns.logSub': 'dnsmasq log-queries=extra · 실시간', 'dns.all': '전체', 'dns.stBlocked': '차단', 'dns.stAllowed': '허용', 'dns.stForwarded': '전달', 'dns.stCached': '캐시', 'dns.stLocal': '로컬', 'dns.stPending': '대기',
  'dns.client': '클라이언트', 'dns.type': '유형', 'dns.name': '도메인', 'dns.status': '결과', 'dns.answer': '응답', 'dns.rule': '규칙/분류', 'dns.noLog': '질의가 없습니다', 'dns.noLogText': '실습 랩 LAN 클라이언트에서 아래 "도메인 테스트"로 질의를 보내 보세요.',
  'dns.test': '도메인 테스트', 'dns.testSub': '정책 확인 + 실습 랩에서 실제 조회', 'dns.from': '보내는 호스트', 'dns.check': '확인', 'dns.policySays': '정책 판단(후보 구성)', 'dns.realSays': '실제 resolver 응답',
  'dns.willBlock': '차단됨', 'dns.willAllow': '허용됨', 'dns.byRule': '규칙 {rule} · 분류 {cat}', 'dns.allowedBy': '허용 목록: {rule}', 'dns.noRule': '일치하는 차단 규칙 없음', 'dns.labOnly': '실제 조회는 실습 랩 대상에서만 가능합니다.',
  'dns.ruleHits': '커널 규칙 적중', 'dns.ms': '{ms} ms',
  'dns.settings': '필터 설정', 'dns.enabled': 'DNS 필터 사용', 'dns.mode': '차단 응답', 'dns.modeNx': 'NXDOMAIN (존재하지 않음)', 'dns.modeNull': '0.0.0.0 / ::', 'dns.forceRedirect': '내부 클라이언트의 모든 DNS(53)를 FAC로 강제',
  'dns.blockDot': 'DoT(853) 차단', 'dns.safeSearch': '세이프서치 강제(Google/Bing/YouTube/DDG)', 'dns.logQueries': '질의 기록', 'dns.cache': '캐시 크기', 'dns.zones': '적용 존', 'dns.zonesHint': '비우면 LAN/DMZ/GUEST/MGMT 전체',
  'dns.upstream': '상위 DNS 서버', 'dns.upstreamHint': '한 줄에 하나 (ip 또는 ip#port)', 'dns.dohIps': 'DoH 서버 주소(tcp/443 차단)', 'dns.cats': '차단 분류', 'dns.catsSub': '내장 목록 · 켜고 끄면 후보 구성에 반영',
  'dns.blocked': '차단 도메인', 'dns.blockedHint': '한 줄에 하나 · 하위 도메인 포함', 'dns.allowList': '허용 도메인(예외)', 'dns.allowHint': '차단 분류 안에서도 이 도메인은 허용됩니다',
  'dns.lists': '가져온 목록', 'dns.import': '목록 가져오기', 'dns.listName': '이름', 'dns.listCat': '분류', 'dns.srcUrl': 'URL', 'dns.srcPath': '서버 경로', 'dns.srcPaste': '붙여넣기', 'dns.importBtn': '가져오기',
  'dns.httpList': 'http 주소에서 받은 목록입니다. 중간에서 누가 바꿨을 수 있으니 https 주소를 쓰세요.', 'dns.imported': '{name}: 도메인 {n}개 (거부 {r})', 'dns.noLists': '가져온 목록이 없습니다', 'dns.noListsText': 'hosts, AdBlock(||d^), dnsmasq, 도메인 목록 형식을 URL·경로·붙여넣기로 가져올 수 있습니다.',
  'dns.saved': 'DNS 필터 설정을 후보 구성에 저장했습니다', 'dns.preview': 'dnsmasq.conf', 'dns.blHead': 'blocklist.conf (앞부분)', 'dns.warnings': '경고',
  'dns.notInstalled': 'dnsmasq가 설치되어 있지 않습니다', 'dns.notInstalledText': '설치: sudo apt install dnsmasq-base (FAC가 자체 인스턴스를 실행합니다).', 'dns.off': 'DNS 필터가 꺼져 있습니다', 'dns.offText': '"차단 정책" 탭에서 켜고 적용하세요.',
  'dns.count': '{n}개', 'dns.entriesN': '{n}개 항목',
});
registerStrings('en', {
  'dns.desc': 'A dnsmasq instance owned by FAC answers DNS for inside clients and replies NXDOMAIN (or 0.0.0.0) for blocked domains. It also stops DNS bypass (port-53 redirect, DoT/DoH blocking).',
  'dns.tOverview': 'Status & query log', 'dns.tPolicy': 'Block policy', 'dns.tConfig': 'Generated config',
  'dns.engine': 'dnsmasq', 'dns.listen': 'Listening on', 'dns.upstreamL': 'Upstream', 'dns.entries': 'Block entries', 'dns.redirect': 'Port-53 redirect', 'dns.dot': 'DoT block', 'dns.doh': 'DoH addresses',
  'dns.kQueries': 'Queries', 'dns.kBlocked': 'Blocked', 'dns.kRatio': 'Block ratio', 'dns.kCached': 'Cache answers', 'dns.kClients': 'Clients', 'dns.kTop': 'Most blocked domain',
  'dns.ratio': 'Block ratio', 'dns.allowed': 'allowed', 'dns.blockedL': 'blocked', 'dns.cachedL': 'cached', 'dns.topBlocked': 'Top blocked domains', 'dns.topClients': 'Top clients', 'dns.byCat': 'Blocked by category', 'dns.topQueried': 'Top queried',
  'dns.log': 'Query log', 'dns.logSub': 'dnsmasq log-queries=extra · live', 'dns.all': 'All', 'dns.stBlocked': 'blocked', 'dns.stAllowed': 'allowed', 'dns.stForwarded': 'forwarded', 'dns.stCached': 'cached', 'dns.stLocal': 'local', 'dns.stPending': 'pending',
  'dns.client': 'Client', 'dns.type': 'Type', 'dns.name': 'Domain', 'dns.status': 'Result', 'dns.answer': 'Answer', 'dns.rule': 'Rule / category', 'dns.noLog': 'No queries yet', 'dns.noLogText': 'Send one from the Practice Lab LAN client with "Test a domain" below.',
  'dns.test': 'Test a domain', 'dns.testSub': 'policy check + a real lookup in the Practice Lab', 'dns.from': 'From host', 'dns.check': 'Check', 'dns.policySays': 'Policy decision (candidate)', 'dns.realSays': 'Real resolver answer',
  'dns.willBlock': 'blocked', 'dns.willAllow': 'allowed', 'dns.byRule': 'rule {rule} · category {cat}', 'dns.allowedBy': 'allow list: {rule}', 'dns.noRule': 'no block rule matches', 'dns.labOnly': 'The real lookup works on the Practice Lab target only.',
  'dns.ruleHits': 'Kernel rule hits', 'dns.ms': '{ms} ms',
  'dns.settings': 'Filter settings', 'dns.enabled': 'Enable DNS filter', 'dns.mode': 'Block answer', 'dns.modeNx': 'NXDOMAIN (does not exist)', 'dns.modeNull': '0.0.0.0 / ::', 'dns.forceRedirect': 'Force every inside DNS query (53) to FAC',
  'dns.blockDot': 'Block DoT (853)', 'dns.safeSearch': 'Enforce safe search (Google/Bing/YouTube/DDG)', 'dns.logQueries': 'Log queries', 'dns.cache': 'Cache size', 'dns.zones': 'Zones', 'dns.zonesHint': 'empty = every LAN/DMZ/GUEST/MGMT zone',
  'dns.upstream': 'Upstream DNS servers', 'dns.upstreamHint': 'one per line (ip or ip#port)', 'dns.dohIps': 'DoH server addresses (tcp/443 blocked)', 'dns.cats': 'Block categories', 'dns.catsSub': 'bundled lists · toggling writes the candidate',
  'dns.blocked': 'Blocked domains', 'dns.blockedHint': 'one per line · includes sub-domains', 'dns.allowList': 'Allowed domains (exceptions)', 'dns.allowHint': 'allowed even inside a blocked category',
  'dns.lists': 'Imported lists', 'dns.import': 'Import a list', 'dns.listName': 'Name', 'dns.listCat': 'Category', 'dns.srcUrl': 'URL', 'dns.srcPath': 'Server path', 'dns.srcPaste': 'Paste', 'dns.importBtn': 'Import',
  'dns.httpList': 'This list came from an http address: anyone on the way could have changed it. Use an https address.', 'dns.imported': '{name}: {n} domains ({r} rejected)', 'dns.noLists': 'No imported lists', 'dns.noListsText': 'Import hosts, AdBlock (||d^), dnsmasq or plain domain lists from a URL, a server path or pasted text.',
  'dns.saved': 'DNS filter settings saved to the candidate', 'dns.preview': 'dnsmasq.conf', 'dns.blHead': 'blocklist.conf (head)', 'dns.warnings': 'Warnings',
  'dns.notInstalled': 'dnsmasq is not installed', 'dns.notInstalledText': 'Install: sudo apt install dnsmasq-base (FAC runs its own instance).', 'dns.off': 'The DNS filter is off', 'dns.offText': 'Turn it on in "Block policy" and apply.',
  'dns.count': '{n}', 'dns.entriesN': '{n} entries',
});

const STATUS_KIND = { blocked: 'blocked', allowed: 'allowed', forwarded: 'forwarded', cached: 'cached', local: 'local', pending: 'pending' };
const STATUSES = ['', 'blocked', 'allowed', 'forwarded', 'cached'];
const stLabel = (s) => t('dns.st' + s[0].toUpperCase() + s.slice(1));

export async function renderDns(el, ctx) {
  const tg = target.get();
  let tab = ['overview', 'policy', 'config'].includes(ctx.query.get('tab')) ? ctx.query.get('tab') : 'overview';
  el.append(pageHead(t('page.dns'), t('dns.desc'), [], { live: true }));
  const bar = h('div'), notice = h('div'), tabsEl = h('div.subtabs', { role: 'tablist' }), body = h('div');
  el.append(h('div.stack', { style: { gap: '14px' } }, bar, notice, h('div', tabsEl, body)));

  async function loadStatus() {
    let s;
    try { s = await api.get('/dns/status?target=' + tg); } catch (e) { bar.replaceChildren(errorState(e)); return; }
    if (!ctx.isCurrent()) return;
    const en = s.enforcement || {};
    bar.replaceChildren(engineBar([
      { label: t('dns.engine'), state: !s.installed ? 'bad' : s.running ? 'ok' : s.needed ? 'bad' : 'off', text: !s.installed ? t('common.notInstalled') : s.running ? `${t('common.running')} · ${s.mode}` : t('common.stopped') },
      { label: t('dns.listen'), state: s.listen_interfaces?.length ? 'ok' : 'off', text: (s.listen_interfaces || []).join(' ') || '–' },
      { label: t('dns.upstreamL'), state: 'off', text: (s.upstream || []).join(' ') || '–' },
      { label: t('dns.entries'), state: s.blocked_entries ? 'ok' : 'off', text: fmtNum(s.blocked_entries ?? 0) },
      { label: t('dns.redirect'), state: en.redirect ? 'ok' : 'off', text: en.redirect ? 'on' : 'off' },
      { label: t('dns.dot'), state: en.block_dot ? 'ok' : 'off', text: en.block_dot ? 'on' : 'off' },
      { label: t('dns.doh'), state: en.doh_ips ? 'ok' : 'off', text: String(en.doh_ips ?? 0) }]));
    notice.replaceChildren(!s.installed ? callout('warn', 'alert', h('p', h('strong', t('dns.notInstalled'))), h('p', t('dns.notInstalledText')))
      : !s.enabled && !s.running ? callout('info', 'dns', h('p', h('strong', t('dns.off'))), h('p', t('dns.offText'))) : '');
  }
  poller(ctx, loadStatus, 6000);

  function paintTabs() {
    tabsEl.replaceChildren(...[['overview', 'dns.tOverview'], ['policy', 'dns.tPolicy'], ['config', 'dns.tConfig']].map(([k, l]) => h('button', { type: 'button', role: 'tab', 'aria-selected': String(k === tab), dataset: { tab: k },
      onclick: () => { tab = k; window.history.replaceState(null, '', '#/dns?tab=' + k); paintTabs(); show(); } }, t(l))));
  }
  let off = null;
  function show() {
    if (off) { off(); off = null; }
    const cur = tab;
    const sub = { ...ctx, isCurrent: () => ctx.isCurrent() && tab === cur, onCleanup: (f) => { const p = off; off = () => { p && p(); f(); }; } };
    body.replaceChildren(loading());
    ({ overview: overviewTab, policy: policyTab, config: configTab })[tab](body, sub, tg);
  }
  ctx.onCleanup(() => off && off());
  paintTabs(); show();
}

/* ------------------------------------------------------------------ overview */
function overviewTab(box, ctx, tg) {
  const kpis = kpiStrip([{ id: 'q', label: t('dns.kQueries') }, { id: 'b', label: t('dns.kBlocked'), color: 'var(--deny)' }, { id: 'r', label: t('dns.kRatio') },
    { id: 'c', label: t('dns.kCached') }, { id: 'cl', label: t('dns.kClients') }, { id: 'top', label: t('dns.kTop') }]);
  const ratio = h('div.dns-ratio'), topB = h('div'), topC = h('div'), topQ = h('div');
  const catD = donut({ size: 140, thickness: 16, format: fmtNum, ariaLabel: t('dns.byCat') });
  let status = ctx.query.get('status') || '', q = ctx.query.get('q') || '';
  const seg = h('div.seg', { role: 'group', 'aria-label': t('dns.status') });
  const paintSeg = () => seg.replaceChildren(...STATUSES.map((s) => h('button', { type: 'button', 'aria-pressed': String(s === status), dataset: { status: s || 'all' }, onclick: () => { status = s; paintSeg(); loadLog(); } }, s ? stLabel(s) : t('dns.all'))));
  paintSeg();
  const search = h('input.input', { type: 'search', value: q, placeholder: t('dns.name'), 'aria-label': t('dns.name') });
  let deb; search.addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => { q = search.value.trim(); loadLog(); }, 250); });
  const log = dataTable({ rows: [], caption: t('dns.log'), emptyTitle: t('dns.noLog'), emptyText: t('dns.noLogText'),
    columns: [
      { key: 'time', label: t('common.time'), sort: (r) => r._t, render: (r) => h('span.mono', { style: { fontSize: '12px' } }, fmtTime(r._t).slice(11)) },
      { key: 'client', label: t('dns.client'), cls: 'mono' }, { key: 'type', label: t('dns.type'), cls: 'mono' },
      { key: 'name', label: t('dns.name'), render: (r) => h('strong.mono', { style: { fontSize: '12.5px' } }, r.name) },
      { key: 'status', label: t('dns.status'), render: (r) => h('span.qstatus', { class: STATUS_KIND[r.status] || null }, stLabel(r.status || 'pending')) },
      { key: 'answer', label: t('dns.answer'), cls: 'mono', render: (r) => h('span', { style: { fontSize: '12px' } }, r.answer || '–') },
      { key: 'rule', label: t('dns.rule'), render: (r) => (r.category ? h('span', chip(r.category, 'plain'), ' ', h('span.mono.faint', { style: { fontSize: '11.5px' } }, r.rule || '')) : h('span.faint', r.upstream ? '→ ' + r.upstream : '–')) }] });
  const test = testPanel(tg, () => { loadLog(); loadStats(); });
  box.replaceChildren(h('div.stack', { style: { gap: '14px' } }, kpis.el,
    h('div.dash',
      h('div.c-3', panel(t('dns.ratio'), ratio)),
      h('div.c-3', panel(t('dns.topBlocked'), topB)),
      h('div.c-3', panel(t('dns.byCat'), catD.el)),
      h('div.c-3', panel(t('dns.topClients'), h('div.stack', { style: { gap: '10px' } }, topC, h('div', miniH(t('dns.topQueried')), topQ)))),
      h('div.c-8', panel(t('dns.log'), h('div.stack', { style: { gap: '10px' } }, h('div.toolbar', seg, h('div.search', icon('search'), search)), log.el), { sub: t('dns.logSub') })),
      h('div.c-4', test)),
    cliBox([nsCmd(`dnsmasq --test -C <data>/dns/${tg}/dnsmasq.conf`, tg), `tail -f <data>/dns/${tg}/dnsmasq.log`, nsCmd('nft list chain inet fac prerouting | grep fac:dns', tg),
      (tg === 'lab' ? 'ip netns exec fac-lan ' : '') + 'dig @192.168.10.1 ads.tracker.example'])));

  async function loadStats() {
    let s;
    try { s = await api.get('/dns/stats?target=' + tg); } catch { return; }
    if (!ctx.isCurrent()) return;
    const allowed = Math.max(0, (s.allowed || 0)), blocked = s.blocked || 0, cached = s.cached || 0, total = Math.max(1, s.queries || 0);
    kpis.set('q', { value: fmtNum(s.queries) }); kpis.set('b', { value: fmtNum(blocked), status: blocked ? 'warn' : null });
    kpis.set('r', { value: ((s.block_ratio || 0) * 100).toFixed(1), unit: '%' }); kpis.set('c', { value: fmtNum(cached) });
    kpis.set('cl', { value: fmtNum((s.top_clients || []).length) });
    kpis.set('top', { value: s.top_blocked?.[0]?.name || '–', note: s.top_blocked?.[0] ? `${s.top_blocked[0].count}×` : '' });
    ratio.replaceChildren(h('div.big', ((s.block_ratio || 0) * 100).toFixed(1) + '%'),
      h('div.bar', { role: 'img', 'aria-label': `${t('dns.blockedL')} ${blocked}, ${t('dns.allowed')} ${allowed}` },
        blocked ? h('i', { style: { flex: blocked + ' 0 0', background: 'var(--deny)' } }) : null, allowed ? h('i', { style: { flex: allowed + ' 0 0', background: 'var(--ok)' } }) : null,
        cached ? h('i', { style: { flex: cached + ' 0 0', background: 'var(--info)' } }) : null),
      h('div.legend', h('span', h('i', { style: { background: 'var(--deny)' } }), `${t('dns.blockedL')} ${fmtNum(blocked)}`), h('span', h('i', { style: { background: 'var(--ok)' } }), `${t('dns.allowed')} ${fmtNum(allowed)}`),
        h('span', h('i', { style: { background: 'var(--info)' } }), `${t('dns.cachedL')} ${fmtNum(cached)}`)),
      h('div.faint', { style: { fontSize: '12px' } }, `${fmtNum(s.queries)} ${t('dns.kQueries')} · ${Object.entries(s.by_type || {}).map(([k, v]) => k + ' ' + v).join(' · ')}`));
    const bl = (items, color, key = 'name') => (items?.length ? barList(items.slice(0, 6).map((x) => ({ label: x[key], value: x.count, color, href: key === 'name' ? '#/dns?q=' + encodeURIComponent(x.name) : null })), { format: fmtNum }) : h('p.faint', { style: { margin: 0 } }, '–'));
    topB.replaceChildren(bl(s.top_blocked, 'var(--deny)'));
    topC.replaceChildren(bl(s.top_clients, 'var(--cat-1)', 'client'));
    topQ.replaceChildren(bl((s.top_queried || []).slice(0, 4), 'var(--cat-3)'));
    const cats = Object.entries(s.by_category || {}).map(([k, v]) => ({ label: k, value: v }));
    catD.update(foldOther(cats, 6, 'other').map((x, i) => ({ ...x, color: x.other ? OTHER_COLOR : catColor(i) })), { value: fmtNum(blocked), label: t('dns.kBlocked') });
  }
  async function loadLog() {
    const p = new URLSearchParams({ target: tg, limit: 300 });
    if (status) p.set('status', status); if (q) p.set('q', q);
    let rows;
    try { rows = await api.get('/dns/queries?' + p); } catch { return; }
    if (!ctx.isCurrent()) return;
    log.update((Array.isArray(rows) ? rows : rows.queries || []).map((r) => ({ ...r, _t: parseSyslogTime(r.time) })));
    const qs = new URLSearchParams(); if (status) qs.set('status', status); if (q) qs.set('q', q);
    window.history.replaceState(null, '', '#/dns' + (qs.toString() ? '?' + qs : ''));
  }
  poller(ctx, loadStats, 5000);
  poller(ctx, loadLog, 4000);
}

function testPanel(tg, after) {
  const name = input('ads.tracker.example', { class: 'input mono', 'aria-label': t('dns.name') });
  const from = select([['fac-lan', 'LAN client 192.168.10.10'], ['fac-dmz', 'DMZ server 172.16.10.10']], 'fac-lan', { 'aria-label': t('dns.from') });
  const out = h('div.dtest-res');
  const cmd = h('div');
  const go = btn(t('dns.check'), { kind: 'primary', icon: 'search', onclick: async () => {
    const n = name.getValue();
    const [chk, real] = await Promise.allSettled([api.post('/dns/check', { name: n }), tg === 'lab' ? api.post('/dns/test', { target: tg, name: n, src: from.value }) : Promise.reject(new Error(t('dns.labOnly')))]);
    const c = chk.status === 'fulfilled' ? chk.value : null;
    const r = real.status === 'fulfilled' ? real.value : null;
    const res = r?.result || {};
    out.replaceChildren(
      h('div.dtest-card', { dataset: { k: 'policy' } }, h('h4', t('dns.policySays')),
        c ? h('div.v', { style: { color: c.blocked ? 'var(--deny-ink)' : 'var(--ok-ink)' } }, c.blocked ? t('dns.willBlock') : t('dns.willAllow')) : h('div.faint', errMsg(chk.reason)),
        c ? h('div.faint', { style: { fontSize: '12px', marginTop: '4px' } }, c.blocked ? t('dns.byRule', { rule: c.rule || '–', cat: c.category || '–' }) : c.allowed_by ? t('dns.allowedBy', { rule: c.allowed_by }) : t('dns.noRule')) : null),
      h('div.dtest-card', { dataset: { k: 'real' } }, h('h4', t('dns.realSays')),
        r ? h('div.v', { style: { color: res.blocked ? 'var(--deny-ink)' : res.ok ? 'var(--ok-ink)' : 'var(--warn-ink)' } }, res.rcode || (res.ok ? 'OK' : 'FAIL')) : h('div.faint', { style: { fontSize: '12px' } }, errMsg(real.reason)),
        r ? h('div.mono', { style: { fontSize: '12px', marginTop: '4px' } }, (res.answers || []).join(' ') || res.error || '–', res.ms != null ? h('span.faint', ' · ' + t('dns.ms', { ms: res.ms })) : null) : null));
    cmd.replaceChildren(r ? h('div.stack', { style: { gap: '6px' } }, (r.rule_hits || []).length ? h('div', miniH(t('dns.ruleHits')), h('div.capb-row', r.rule_hits.map((x) => h('span.capb.ok', h('span.capb-i', String(x.packets)), x.rule)))) : null,
      cliBox([r.command].filter(Boolean), { open: true })) : '');
    after && after();
  } });
  return panel(t('dns.test'), h('div.dtest', field(t('dns.name'), name), field(t('dns.from'), from), h('div.row', h('span.grow'), go), out, cmd), { sub: t('dns.testSub') });
}

/* ------------------------------------------------------------------ policy */
async function policyTab(box, ctx, tg) {
  let cfg, cats = [], lists = [];
  try { [cfg, cats, lists] = await Promise.all([getConfig(true), api.get('/dns/categories'), api.get('/dns/lists').catch(() => [])]); } catch (e) { box.replaceChildren(errorState(e)); return; }
  const d = cfg.dns_filter;
  const ko = getLang() === 'ko';
  const c = {
    enabled: toggle(t('dns.enabled'), d.enabled), block_mode: select([['nxdomain', t('dns.modeNx')], ['null', t('dns.modeNull')]], d.block_mode),
    force_redirect: toggle(t('dns.forceRedirect'), d.force_redirect), block_dot: toggle(t('dns.blockDot'), d.block_dot), safe_search: toggle(t('dns.safeSearch'), d.safe_search),
    log_queries: toggle(t('dns.logQueries'), d.log_queries), cache_size: input(d.cache_size, { type: 'number', min: 0, max: 100000 }),
    zones: multiSelect(cfg.zones.map((z) => ({ value: z.name, desc: z.role })), d.zones, { any: false, label: t('dns.zones') }),
    upstream: listInput(d.upstream, { rows: 2, class: 'textarea mono' }), doh_block_ips: listInput(d.doh_block_ips, { rows: 2, class: 'textarea mono', placeholder: '1.1.1.1' }),
    blocked_domains: listInput(d.blocked_domains, { rows: 6, class: 'textarea mono', placeholder: 'ads.example.com' }), allowed_domains: listInput(d.allowed_domains, { rows: 4, class: 'textarea mono' }),
  };
  let selCats = new Set(d.categories);
  const catBox = h('div.dns-cats');
  const paintCats = () => catBox.replaceChildren(...cats.map((x) => {
    const tg2 = toggle('', selCats.has(x.id), { 'aria-label': x.title });
    tg2.input.addEventListener('change', () => { if (tg2.getValue()) selCats.add(x.id); else selCats.delete(x.id); paintCats(); });
    return h('div.dns-cat', { class: selCats.has(x.id) ? 'on' : null, dataset: { cat: x.id }, title: x.source }, tg2, h('b', ko ? x.title_ko || x.title : x.title), h('span.cnt', t('dns.entriesN', { n: fmtNum(x.count) })), h('small', x.description));
  }));
  paintCats();
  const hint = h('div');
  const collect = () => ({ enabled: c.enabled.getValue(), block_mode: c.block_mode.value, force_redirect: c.force_redirect.getValue(), block_dot: c.block_dot.getValue(), safe_search: c.safe_search.getValue(),
    log_queries: c.log_queries.getValue(), cache_size: c.cache_size.getValue() ?? 10000, zones: c.zones.getValue(), upstream: c.upstream.getValue(), doh_block_ips: c.doh_block_ips.getValue(),
    blocked_domains: c.blocked_domains.getValue(), allowed_domains: c.allowed_domains.getValue(), categories: cats.map((x) => x.id).filter((id) => selCats.has(id)) });
  const save = btn(t('common.save'), { kind: 'primary', onclick: async () => {
    // on top of what is saved now: a list imported since this page was opened stays in
    try { await saveSection('dns_filter', { ...(await getConfig(true)).dns_filter, ...collect() }); toast(t('dns.saved'), 'ok'); hint.replaceChildren(applyHint()); } catch (e) { toast(errMsg(e), 'error'); }
  } });
  const listsBox = h('div');
  function paintLists() {
    listsBox.replaceChildren(lists.length ? dataTable({ rows: lists, columns: [
      { key: 'name', label: t('dns.listName'), render: (r) => h('div', h('strong.mono', r.name), r.warning ? h('div', { style: { fontSize: '12px', color: 'var(--warn-ink)' } }, t('dns.httpList')) : null) }, { key: 'category', label: t('dns.listCat') },
      { key: 'count', label: t('dns.entries'), num: true, render: (r) => fmtNum(r.count) }, { key: 'rejected', label: '✕', num: true },
      { key: 'source', label: t('common.source'), render: (r) => h('span.mono.faint', { style: { fontSize: '12px' } }, String(r.source || '').slice(0, 48)) },
      { key: 'time', label: t('common.time'), render: (r) => fmtTime(r.time) },
      { key: 'x', label: '', action: true, render: (r) => iconBtn('trash', t('common.remove'), async () => { await api.del('/dns/lists/' + encodeURIComponent(r.name)); lists = await api.get('/dns/lists'); paintLists(); hint.replaceChildren(applyHint()); }) }] }).el
      : empty(t('dns.noLists'), t('dns.noListsText'), null, { small: true }));
  }
  paintLists();
  // import form
  const lname = input('', { class: 'input mono', placeholder: 'school' }), lcat = input('custom', { class: 'input mono' });
  let srcKind = 'url';
  const srcSeg = h('div.seg', { role: 'group' });
  const url = input('', { class: 'input mono', placeholder: 'https://…/hosts.txt' }), path = input('', { class: 'input mono', placeholder: '/var/lib/fac/dns/import/list.txt' }),
    paste = textarea('', { class: 'textarea mono', rows: 4, placeholder: '||ads.example^\n0.0.0.0 tracker.example' });
  const srcBox = h('div');
  const paintSrc = () => { srcSeg.replaceChildren(...[['url', 'dns.srcUrl'], ['path', 'dns.srcPath'], ['paste', 'dns.srcPaste']].map(([k, l]) => h('button', { type: 'button', 'aria-pressed': String(k === srcKind), onclick: () => { srcKind = k; paintSrc(); } }, t(l)))); srcBox.replaceChildren(srcKind === 'url' ? url : srcKind === 'path' ? path : paste); };
  paintSrc();
  const imp = btn(t('dns.importBtn'), { kind: 'primary', icon: 'download', onclick: async () => {
    const body = { name: lname.getValue(), category: lcat.getValue() || 'custom', enable: true };
    if (srcKind === 'url') body.url = url.getValue(); else if (srcKind === 'path') body.path = path.getValue(); else body.content = paste.value;
    const r = await api.post('/dns/lists', body);
    toast(t('dns.imported', { name: r.name, n: fmtNum(r.count), r: fmtNum(r.rejected || 0) }), 'ok');
    if (r.warning) toast(t('dns.httpList'), 'warn');
    lists = await api.get('/dns/lists'); paintLists(); hint.replaceChildren(applyHint());
  } });
  box.replaceChildren(h('div.stack', { style: { gap: '14px' } }, hint,
    h('div.dash',
      h('div.c-7', h('div.stack-tight',
        panel(t('dns.cats'), catBox, { sub: t('dns.catsSub') }),
        h('div.split', panel(t('dns.blocked'), field('', c.blocked_domains, { hint: t('dns.blockedHint') })), panel(t('dns.allowList'), field('', c.allowed_domains, { hint: t('dns.allowHint') }))),
        panel(t('dns.lists'), h('div.stack', { style: { gap: '12px' } }, listsBox,
          h('div', miniH(t('dns.import')), h('div.form-grid', field(t('dns.listName'), lname), field(t('dns.listCat'), lcat), h('div.full', srcSeg), h('div.full', srcBox), h('div.full.row', h('span.grow'), imp))))))),
      h('div.c-5', panel(t('dns.settings'), h('div.stack', { style: { gap: '10px' } }, c.enabled, field(t('dns.mode'), c.block_mode), c.force_redirect, c.block_dot, c.safe_search, c.log_queries,
        field(t('dns.zones'), c.zones, { hint: t('dns.zonesHint') }), field(t('dns.upstream'), c.upstream, { hint: t('dns.upstreamHint') }), field(t('dns.dohIps'), c.doh_block_ips), field(t('dns.cache'), c.cache_size),
        h('div.row', h('span.faint', { style: { fontSize: '12px' } }, t('common.unsaved')), h('span.grow'), save))))),
    cliBox(['PUT /api/settings/dns_filter', 'POST /api/apply {"target":"' + tg + '"}', nsCmd('nft list set inet fac fac_doh4', tg)])));
}

/* ------------------------------------------------------------------ config */
async function configTab(box, ctx, tg) {
  let p;
  try { p = await api.get('/dns/preview?target=' + tg); } catch (e) { box.replaceChildren(errorState(e)); return; }
  box.replaceChildren(h('div.stack', { style: { gap: '14px' } },
    (p.warnings || []).length ? callout('warn', 'alert', h('p', h('strong', t('dns.warnings'))), ...p.warnings.map((w) => h('p', w))) : null,
    h('div.split', panel(t('dns.preview'), codeBlock(p.conf || '', { lang: 'ini', lines: true, maxHeight: '520px' }), { sub: `<data>/dns/${tg}/dnsmasq.conf` }),
      panel(t('dns.blHead'), codeBlock((p.blocklist_head || []).join('\n'), { lang: 'ini', maxHeight: '520px' }), { sub: t('dns.entriesN', { n: fmtNum(p.blocked_entries) }) }))));
}
