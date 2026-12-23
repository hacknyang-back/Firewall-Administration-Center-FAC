// Application control & app traffic v0.2.
//   Traffic tab: what applications cross the firewall (Suricata flow/app-layer events, conntrack fallback,
//                analytics samples), proportional strip + per-app drill-down, nDPI capture report.
//   Control tab: catalogue by category (own glyphs), per-app action allow/monitor/block with zone/source scope
//                and schedule, rule order. PUT /api/security/apps/rules writes the candidate.
//   Custom apps: app_control.custom_apps (domains / ports / addresses).
// Deep links: #/appctrl?tab=control&app=streamcat (opens the rule editor), #/appctrl?app=lab_web (drill-down).
import { h, t, registerStrings, toast } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, scope, chip, fmtNum, fmtBytes, btn, iconBtn, errorState, empty, callout, cliBox, loading, errMsg } from '../components/ui.js';
import { donut, barList, stackedBars, foldOther, catColor, OTHER_COLOR } from '../components/charts.js';
import { kpiStrip } from '../components/kpi.js';
import { dataTable } from '../components/table.js';
import { field, input, select, toggle, listInput } from '../components/form.js';
import { openDrawer } from '../components/overlay.js';
import { openThreatEvent } from '../components/secviews.js';
import { eventFromRow } from '../components/eventfeed.js';
import { engineBar, poller, saveSection, applyHint, nsCmd, miniH, rangePicker } from '../components/engines.js';
import { getConfig } from '../state.js';
import { icon } from '../components/icons.js';

registerStrings('ko', {
  'app.desc': '애플리케이션을 식별(Suricata TLS SNI·HTTP Host·DNS, 주소·포트, DNS 학습)하고 앱별로 허용·감시·차단합니다. 차단은 nft 세트와 app_control 체인으로 커널에서 집행됩니다.',
  'app.tTraffic': '앱 트래픽', 'app.tControl': '앱 제어', 'app.tCustom': '사용자 앱',
  'app.kApps': '식별된 앱', 'app.kBytes': '바이트', 'app.kFlows': '플로우', 'app.kHits': '앱 규칙 적중', 'app.kBlocked': '차단 집행 패킷', 'app.kTop': '가장 많은 앱',
  'app.byApp': '앱별 트래픽', 'app.byAppSub': '바이트 · {src}', 'app.byCat': '분류별 트래픽', 'app.overTime': '시간대별 앱 트래픽', 'app.overTimeSub': '분석 엔진 샘플(conntrack 바이트 증가량)',
  'app.table': '애플리케이션', 'app.app': '앱', 'app.cat': '분류', 'app.action': '동작', 'app.clients': '클라이언트', 'app.hits': '탐지', 'app.names': '이름(SNI/Host/DNS)', 'app.risk': '위험도',
  'app.empty': '아직 관찰된 애플리케이션 트래픽이 없습니다', 'app.genHint': '실습 랩의 트래픽 생성기(웹·영상·메신저·악성 사이트)로 트래픽을 만들어 보세요.', 'app.unknown': '미분류',
  'app.ndpi': 'nDPI 캡처 보고서', 'app.ndpiSub': 'tcpdump N초 → ndpiReader', 'app.ndpiRun': '캡처하고 분석', 'app.ndpiIface': '인터페이스', 'app.ndpiSec': '초', 'app.ndpiProto': '프로토콜', 'app.ndpiHosts': '호스트', 'app.ndpiNone': '이 시간 동안 캡처된 플로우가 없습니다',
  'app.settings': '앱 제어 설정', 'app.enabled': '앱 제어 사용', 'app.quic': 'QUIC(UDP/443) 차단 → TLS로 되돌려 SNI 식별', 'app.dnsLearn': 'DNS 학습(dnsmasq nftset)', 'app.learnTo': '학습 주소 유지(초)',
  'app.ruleGone': '이 규칙이 그 사이에 바뀌었습니다. 창을 닫고 다시 열어 주세요.', 'app.catalog': '앱 카탈로그', 'app.catalogSub': '카드를 눌러 동작·범위·시간을 정합니다', 'app.rules': '규칙 순서', 'app.rulesSub': '위에서부터 평가 (첫 일치)', 'app.noRules': '앱 규칙이 없습니다', 'app.noRulesText': '카탈로그에서 앱을 골라 허용·감시·차단을 정하세요.',
  'app.actNone': '규칙 없음', 'app.actAllow': '허용', 'app.actMonitor': '감시', 'app.actBlock': '차단',
  'app.scope': '적용 범위', 'app.srcZone': '출발 존', 'app.src': '출발지(주소 객체 또는 CIDR)', 'app.sched': '시간 제한', 'app.schedOn': '이 시간에만 적용', 'app.start': '시작', 'app.end': '끝', 'app.comment': '메모',
  'app.days': '요일', 'app.always': '항상', 'app.saveRule': '규칙 저장', 'app.removeRule': '규칙 삭제', 'app.ruleSaved': '{app}: 후보 구성에 저장했습니다', 'app.how': '식별 방법',
  'app.domains': '도메인', 'app.ports': '포트', 'app.addrs': '주소', 'app.proto': 'app-layer', 'app.layers': '집행 계층',
  'app.layerAddr': '정적 주소·전용 포트 → nft 세트', 'app.layerDns': 'DNS 학습 → app_<id>_4 세트', 'app.layerSni': 'Suricata SNI/Host → 그 연결만 차단 (DNS로 확인된 서버는 세트에 추가)',
  'app.drill': '앱 상세', 'app.drillTraffic': '트래픽', 'app.drillEvents': '최근 탐지·차단', 'app.drillNoEvents': '이 앱의 탐지 기록이 없습니다', 'app.openRule': '이 앱의 규칙 편집',
  'app.custom': '사용자 앱', 'app.customSub': 'app_control.custom_apps', 'app.addCustom': '사용자 앱 추가', 'app.customId': 'ID (영문 소문자)', 'app.customSaved': '사용자 앱을 저장했습니다',
  'app.noCustom': '사용자 앱이 없습니다', 'app.noCustomText': '사내 서비스처럼 카탈로그에 없는 앱을 도메인·포트·주소로 정의하세요.', 'app.tcp': 'TCP 포트', 'app.udp': 'UDP 포트',
  'app.engOn': '켜짐', 'app.engOff': '꺼짐', 'app.engRules': '규칙', 'app.engSource': '통계 출처', 'app.engQuic': 'QUIC 차단', 'app.engDns': 'DNS 학습', 'app.other': '기타',
  'app.mon': '월', 'app.tue': '화', 'app.wed': '수', 'app.thu': '목', 'app.fri': '금', 'app.sat': '토', 'app.sun': '일', 'app.labApps': '실습 랩 앱', 'app.genVideo': '영상 사이트 접속', 'app.genChat': '메신저 접속', 'app.controlled': '제어 중인 앱', 'app.ctlLine': '탐지 {hits} · 차단 집행 {pk} 패킷 · {bytes}', 'app.sent': '전송했습니다. 몇 초 뒤 통계에 반영됩니다.',
});
registerStrings('en', {
  'app.desc': 'Identify applications (Suricata TLS SNI / HTTP Host / DNS, addresses and ports, DNS learning) and allow, monitor or block them per app. Blocking is enforced in the kernel by nft sets and the app_control chain.',
  'app.tTraffic': 'App traffic', 'app.tControl': 'App control', 'app.tCustom': 'Custom apps',
  'app.kApps': 'Apps identified', 'app.kBytes': 'Bytes', 'app.kFlows': 'Flows', 'app.kHits': 'App rule hits', 'app.kBlocked': 'Packets blocked', 'app.kTop': 'Top app',
  'app.byApp': 'Traffic by application', 'app.byAppSub': 'bytes · {src}', 'app.byCat': 'Traffic by category', 'app.overTime': 'App traffic over time', 'app.overTimeSub': 'analytics samples (conntrack byte deltas)',
  'app.table': 'Applications', 'app.app': 'App', 'app.cat': 'Category', 'app.action': 'Action', 'app.clients': 'Clients', 'app.hits': 'Hits', 'app.names': 'Names (SNI/Host/DNS)', 'app.risk': 'Risk',
  'app.empty': 'No application traffic observed yet', 'app.genHint': 'Use the Practice Lab traffic generator (web, video, messenger, malware site) to create some.', 'app.unknown': 'unclassified',
  'app.ndpi': 'nDPI capture report', 'app.ndpiSub': 'tcpdump N s → ndpiReader', 'app.ndpiRun': 'Capture and analyse', 'app.ndpiIface': 'Interface', 'app.ndpiSec': 'seconds', 'app.ndpiProto': 'Protocol', 'app.ndpiHosts': 'Hosts', 'app.ndpiNone': 'No flows were captured in that time',
  'app.settings': 'App control settings', 'app.enabled': 'Enable app control', 'app.quic': 'Block QUIC (UDP/443) → fall back to TLS so SNI identifies the app', 'app.dnsLearn': 'DNS learning (dnsmasq nftset)', 'app.learnTo': 'Keep learned addresses (s)',
  'app.ruleGone': 'This rule was changed in the meantime. Close the panel and open it again.', 'app.catalog': 'App catalogue', 'app.catalogSub': 'select a card to set action, scope and schedule', 'app.rules': 'Rule order', 'app.rulesSub': 'evaluated top-down (first match)', 'app.noRules': 'No app rules yet', 'app.noRulesText': 'Pick an app in the catalogue and allow, monitor or block it.',
  'app.actNone': 'No rule', 'app.actAllow': 'Allow', 'app.actMonitor': 'Monitor', 'app.actBlock': 'Block',
  'app.scope': 'Scope', 'app.srcZone': 'Source zone', 'app.src': 'Source (address objects or CIDRs)', 'app.sched': 'Schedule', 'app.schedOn': 'Only during these hours', 'app.start': 'Start', 'app.end': 'End', 'app.comment': 'Comment',
  'app.days': 'Days', 'app.always': 'always', 'app.saveRule': 'Save rule', 'app.removeRule': 'Remove rule', 'app.ruleSaved': '{app}: saved to the candidate', 'app.how': 'How it is identified',
  'app.domains': 'Domains', 'app.ports': 'Ports', 'app.addrs': 'Addresses', 'app.proto': 'app-layer', 'app.layers': 'Enforcement layers',
  'app.layerAddr': 'static addresses / exclusive ports → nft set', 'app.layerDns': 'DNS learning → app_<id>_4 set', 'app.layerSni': 'Suricata SNI/Host → only that connection is blocked (a server confirmed by DNS joins the set)',
  'app.drill': 'App detail', 'app.drillTraffic': 'Traffic', 'app.drillEvents': 'Recent hits and blocks', 'app.drillNoEvents': 'No hits recorded for this app', 'app.openRule': 'Edit this app\'s rule',
  'app.custom': 'Custom apps', 'app.customSub': 'app_control.custom_apps', 'app.addCustom': 'Add custom app', 'app.customId': 'ID (lowercase)', 'app.customSaved': 'Custom apps saved',
  'app.noCustom': 'No custom apps', 'app.noCustomText': 'Define apps that are not in the catalogue, such as an intranet service, by domains, ports and addresses.', 'app.tcp': 'TCP ports', 'app.udp': 'UDP ports',
  'app.engOn': 'on', 'app.engOff': 'off', 'app.engRules': 'Rules', 'app.engSource': 'Stats source', 'app.engQuic': 'QUIC block', 'app.engDns': 'DNS learning', 'app.other': 'Other',
  'app.mon': 'Mon', 'app.tue': 'Tue', 'app.wed': 'Wed', 'app.thu': 'Thu', 'app.fri': 'Fri', 'app.sat': 'Sat', 'app.sun': 'Sun', 'app.labApps': 'Practice Lab apps', 'app.genVideo': 'Open video site', 'app.genChat': 'Open messenger', 'app.controlled': 'Controlled apps', 'app.ctlLine': '{hits} hits · {pk} packets enforced · {bytes}', 'app.sent': 'Sent. It shows up in the statistics within seconds.',
});

/* Category glyphs: drawn for HackNyang (24 grid, 1.8 stroke), not brand logos. */
const GLYPH = {
  web: 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3.2 3 3.2 15 0 18M12 3c-3.2 3-3.2 15 0 18',
  video: 'M3 6h18v12H3zM10 9.2v5.6l4.8-2.8z',
  social: 'M8 11a3 3 0 100-6 3 3 0 000 6zM2.5 20c0-3 2.5-5 5.5-5s5.5 2 5.5 5M16 11a3 3 0 100-6M17.5 15.2c2.3.4 4 2.2 4 4.8',
  messenger: 'M4 5h16v11H10l-5 4v-4H4zM8 9.5h8M8 12.5h5',
  p2p: 'M6 4a2 2 0 110 4 2 2 0 010-4zM18 4a2 2 0 110 4 2 2 0 010-4zM12 16a2 2 0 110 4 2 2 0 010-4zM8 6h8M7 8l4 8M17 8l-4 8',
  gaming: 'M7 8h10a4.5 4.5 0 014.5 4.5v.5a3 3 0 01-5.2 2l-1.8-2h-5l-1.8 2a3 3 0 01-5.2-2v-.5A4.5 4.5 0 017 8zM7.5 10.5v4M5.5 12.5h4M15.5 11.5h.01M17.5 13.5h.01',
  'remote-access': 'M3 4h18v12H3zM8 20h8M12 16v4M9 11l3-3 3 3M12 8v5',
  'vpn-proxy': 'M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6zM9 12h6v4H9zM10.2 12v-1.8a1.8 1.8 0 013.6 0V12',
  update: 'M19.5 13a7.5 7.5 0 01-13.6 4M4.5 11a7.5 7.5 0 0113.6-4M18 3.5v3.8h-3.8M6 20.5v-3.8h3.8',
  ads: 'M3 10v4h4l7 4V6l-7 4zM17.5 9a4 4 0 010 6M20 7a7 7 0 010 10',
  malware: 'M8.5 9a3.5 3.5 0 017 0v5a3.5 3.5 0 01-7 0zM12 10v7M4 12.5h4.5M15.5 12.5H20M5 7l3.5 2M19 7l-3.5 2M5 18.5l3.5-2M19 18.5l-3.5-2M10 5.5L9 3.5M14 5.5l1-2',
  'file-sharing': 'M3 6h6l2 2h10v11H3zM12 11v5.5M9.5 13.5L12 11l2.5 2.5',
  email: 'M3 6h18v12H3zM3 6.5l9 6.5 9-6.5',
  custom: 'M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 12l8-4.5M12 12v9M12 12L4 7.5',
  unknown: 'M12 3a9 9 0 100 18 9 9 0 000-18zM9.5 9.5a2.5 2.5 0 114 2c-.9.6-1.5 1.1-1.5 2.2M12 17h.01',
};
export function appGlyph(cat) {
  return h('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' },
    h('path', { d: GLYPH[cat] || GLYPH.unknown }));
}
const ACT_KIND = { allow: 'ok', monitor: 'info', block: 'drop' };
const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
function fmtDays(ds = []) {
  const idx = ds.map((d) => DAYS.indexOf(d)).filter((i) => i >= 0).sort((a, b) => a - b);
  if (idx.length > 2 && idx.every((v, i) => !i || v === idx[i - 1] + 1)) return t('app.' + DAYS[idx[0]]) + '–' + t('app.' + DAYS[idx.at(-1)]);
  return idx.map((i) => t('app.' + DAYS[i])).join(' ');
}
const STEP = { '1h': 120, '6h': 900, '24h': 1800, '7d': 14400 };
const RANGE = { '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800 };
const riskBars = (r) => h('span.risk', { class: 'r' + (r || 0), title: t('app.risk') + ' ' + (r || 0) + '/3' }, h('i'), h('i'), h('i'));

export async function renderAppctrl(el, ctx) {
  const tg = target.get();
  let tab = ['traffic', 'control', 'custom'].includes(ctx.query.get('tab')) ? ctx.query.get('tab') : (ctx.query.get('tab') === null && ctx.query.get('edit') ? 'control' : 'traffic');
  el.append(pageHead(t('page.appctrl'), t('app.desc'), [], { live: true }));
  const bar = h('div'), tabsEl = h('div.subtabs', { role: 'tablist' }), body = h('div');
  el.append(h('div.stack', { style: { gap: '14px' } }, bar, h('div', tabsEl, body)));
  let cat = null;
  async function loadCat() {
    cat = await api.get('/security/apps');
    return cat;
  }
  try { await loadCat(); } catch (e) { body.replaceChildren(errorState(e, () => ctx.rerender())); return; }
  if (!ctx.isCurrent()) return;
  const byId = () => Object.fromEntries(cat.apps.map((a) => [a.id, a]));

  let lastStats = null;
  function paintBar() {
    const s = cat.settings || {};
    bar.replaceChildren(engineBar([
      { label: t('page.appctrl'), state: s.enabled ? 'ok' : 'off', text: s.enabled ? t('app.engOn') : t('app.engOff') },
      { label: t('app.engRules'), state: cat.rules.length ? 'ok' : 'off', text: String(cat.rules.length) },
      { label: t('app.engDns'), state: s.dns_learning ? 'ok' : 'off', text: s.dns_learning ? t('app.engOn') : t('app.engOff') },
      { label: t('app.engQuic'), state: s.block_quic ? 'ok' : 'off', text: s.block_quic ? t('app.engOn') : t('app.engOff') },
      { label: t('app.engSource'), state: lastStats ? 'ok' : 'off', text: lastStats ? `${lastStats.source}${lastStats.events != null ? ' · ' + fmtNum(lastStats.events) + ' ev' : ''}` : '–' }]));
  }
  paintBar();

  function paintTabs() {
    tabsEl.replaceChildren(...[['traffic', 'app.tTraffic'], ['control', 'app.tControl'], ['custom', 'app.tCustom']].map(([k, l]) => h('button', { type: 'button', role: 'tab', 'aria-selected': String(k === tab), dataset: { tab: k },
      onclick: () => { tab = k; window.history.replaceState(null, '', '#/appctrl?tab=' + k); paintTabs(); show(); } }, t(l))));
  }
  let tabOff = null;
  function show() {
    if (tabOff) { tabOff(); tabOff = null; }
    const cur = tab;
    const sub = { ...ctx, isCurrent: () => ctx.isCurrent() && tab === cur, onCleanup: (f) => { const p = tabOff; tabOff = () => { p && p(); f(); }; } };
    body.replaceChildren(loading());
    if (tab === 'traffic') trafficTab(body, sub);
    else if (tab === 'control') controlTab(body, sub);
    else customTab(body, sub);
  }
  ctx.onCleanup(() => tabOff && tabOff());

  /* ================================================================ traffic */
  function trafficTab(box, sctx) {
    const kpis = kpiStrip([{ id: 'apps', label: t('app.kApps') }, { id: 'bytes', label: t('app.kBytes') }, { id: 'flows', label: t('app.kFlows') },
      { id: 'hits', label: t('app.kHits'), href: '#/threats' }, { id: 'blk', label: t('app.kBlocked') }, { id: 'top', label: t('app.kTop') }]);
    const strip = h('div'), stripSub = h('span');
    const catDonut = donut({ size: 150, thickness: 18, format: fmtBytes, ariaLabel: t('app.byCat') });
    const appBars = h('div');
    let range = '1h';
    const tl = stackedBars({ height: 190, format: fmtBytes, keys: [], ariaLabel: t('app.overTime') });
    sctx.onCleanup(() => tl.destroy());
    const tlLegend = h('div.legend', { style: { marginTop: '6px' } });
    const rp = rangePicker(range, (r) => { range = r; loadSeries(); });
    const table = dataTable({ rows: [], search: true, caption: t('app.table'), sortKey: 'bytes', sortDir: -1, emptyTitle: t('app.empty'), emptyText: t('app.genHint'),
      rowAttrs: (r) => ({ class: 'clickable', onclick: () => drill(r) }),
      columns: [
        { key: 'name', label: t('app.app'), render: (r) => h('div.row', { style: { gap: '8px' } }, h('span.ag-s', appGlyph(r.category)), h('div.rule-msg', h('strong', r.name || r.app), h('small.mono', r.app))) },
        { key: 'category', label: t('app.cat'), render: (r) => chip(cat.categories[r.category] || r.category, r.category === 'malware' ? 'drop' : 'plain') },
        { key: 'action', label: t('app.action'), render: (r) => (r.action ? chip(t('app.act' + r.action[0].toUpperCase() + r.action.slice(1)), ACT_KIND[r.action]) : h('span.faint', '–')) },
        { key: 'flows', label: t('app.kFlows'), num: true, render: (r) => fmtNum(r.flows ?? r.sessions) },
        { key: 'bytes', label: t('common.bytes'), num: true, render: (r) => fmtBytes(r.bytes) },
        { key: 'clients', label: t('app.clients'), num: true },
        { key: 'hits', label: t('app.hits'), num: true, render: (r) => (r.hits ? h('b', fmtNum(r.hits)) : '0') },
        { key: 'names', label: t('app.names'), sort: false, text: (r) => (r.names || []).join(' '), render: (r) => h('span.mono.faint', { style: { fontSize: '12px' } }, (r.names || []).slice(0, 2).join(', ') || '–') }] });
    const ndpiBox = h('div');
    box.replaceChildren(h('div.stack', { style: { gap: '14px' } }, kpis.el,
      h('div.dash',
        h('div.c-8', panel(t('app.byApp'), h('div.stack', { style: { gap: '14px' } }, strip, appBars), { sub: stripSub })),
        h('div.c-4', panel(t('app.byCat'), catDonut.el)),
        h('div.c-12', panel(t('app.overTime'), h('div', tl.el, tlLegend), { sub: t('app.overTimeSub'), tools: [rp] })),
        h('div.c-8', panel(t('app.table'), table.el, { flush: true })),
        h('div.c-4', h('div.stack-tight', ndpiBox, tg === 'lab' ? labGen() : null))),
      cliBox([nsCmd('nft list chain inet fac app_control', tg), nsCmd('nft list set inet fac app_streamcat_4', tg), nsCmd('nft list set inet fac app_streamcat_c4', tg), `jq 'select(.event_type=="tls")|.tls.sni' <data>/suricata/${tg}/log/eve.json`])));
    ndpiPanel(ndpiBox);
    let topIds = [];
    async function loadStats() {
      let s;
      try { s = await api.get('/security/apps/stats?target=' + tg); } catch (e) { box.replaceChildren(errorState(e, () => show())); return; }
      if (!sctx.isCurrent()) return;
      lastStats = s; paintBar();
      const apps = (s.apps || []).map((a) => ({ ...a, name: a.name || byId()[a.app]?.name || a.app, category: a.category || byId()[a.app]?.category || 'unknown' }));
      table.update(apps);
      stripSub.textContent = t('app.byAppSub', { src: s.source });
      const withBytes = apps.filter((a) => a.bytes > 0).sort((a, b) => b.bytes - a.bytes);
      const folded = foldOther(withBytes.map((a) => ({ label: a.name, value: a.bytes, app: a })), 7, t('app.other')).map((x, i) => ({ ...x, color: x.other ? OTHER_COLOR : catColor(i) }));
      const total = folded.reduce((a, b) => a + b.value, 0);
      strip.replaceChildren(total ? h('div', h('div.pbar', { role: 'img', 'aria-label': t('app.byApp') }, folded.map((x) => h('div', { style: { flex: `${Math.max(x.value / total, 0.012)} 0 0`, background: x.color }, title: `${x.label}: ${fmtBytes(x.value)} (${Math.round((x.value / total) * 100)}%)`,
        tabindex: x.app ? 0 : null, role: x.app ? 'button' : null, onclick: x.app ? () => drill(x.app) : null, onkeydown: x.app ? (e) => { if (e.key === 'Enter') drill(x.app); } : null },
      x.value / total > 0.08 ? h('span', x.label) : null))),
      h('div.pbar-legend', folded.map((x) => h('span', h('i', { style: { background: x.color } }), x.label, h('b', x.value / total < 0.01 ? '<1%' : Math.round((x.value / total) * 100) + '%')))))
        : empty(t('app.empty'), t('app.genHint'), null, { small: true }));
      const ctl = apps.filter((a) => a.action).sort((a, b) => (b.hits || 0) - (a.hits || 0));
      appBars.replaceChildren(ctl.length ? h('div', miniH(t('app.controlled')), h('div.alist', ctl.map((a) => {
        const pk = s.counters?.[a.app]?.packets || 0;
        return h('button.al-row', { type: 'button', onclick: () => drill(a) }, h('span.ag-s', appGlyph(a.category)),
          h('span.al-main', h('b', a.name), h('span.faint', { style: { fontSize: '11.5px' } }, t('app.ctlLine', { hits: fmtNum(a.hits || 0), pk: fmtNum(pk), bytes: fmtBytes(a.bytes) }))),
          chip(t('app.act' + a.action[0].toUpperCase() + a.action.slice(1)), ACT_KIND[a.action]));
      }))) : '');
      const cats = (s.categories || []).filter((c) => c.bytes > 0).map((c) => ({ label: cat.categories[c.category] || c.category, value: c.bytes }));
      catDonut.update(foldOther(cats, 6, t('app.other')).map((x, i) => ({ ...x, color: x.other ? OTHER_COLOR : catColor(i) })), { value: fmtBytes(cats.reduce((a, b) => a + b.value, 0)), label: t('app.kBytes') });
      const hits = (s.alerts_1h || []).reduce((a, b) => a + b.count, 0);
      const blk = Object.entries(s.counters || {}).filter(([k]) => k !== 'jump').reduce((a, [, v]) => a + (v.packets || 0), 0);
      kpis.set('apps', { value: fmtNum(apps.filter((a) => a.known).length), note: `+${apps.filter((a) => !a.known).length} ${t('app.unknown')}` });
      kpis.set('bytes', { value: fmtBytes(apps.reduce((a, b) => a + (b.bytes || 0), 0)) });
      kpis.set('flows', { value: fmtNum(apps.reduce((a, b) => a + (b.flows ?? b.sessions ?? 0), 0)) });
      kpis.set('hits', { value: fmtNum(hits), note: '1h' });
      kpis.set('blk', { value: fmtNum(blk), status: blk ? 'warn' : null, note: 'fac:app:*' });
      kpis.set('top', { value: withBytes[0]?.name || '–', note: withBytes[0] ? fmtBytes(withBytes[0].bytes) : '' });
      const ids = withBytes.filter((a) => a.known).slice(0, 4).map((a) => a.app);
      if (ids.join() !== topIds.join()) { topIds = ids; loadSeries(); }
      const want = ctx.query.get('app');
      if (want && !drilled) { const a = apps.find((x) => x.app === want); if (a) { drilled = true; drill(a); } }
    }
    let drilled = false;
    async function loadSeries() {
      if (!topIds.length) { tl.update([]); tlLegend.replaceChildren(); return; }
      const res = await Promise.all(topIds.map((id) => api.get(`/analytics/timeseries?metric=app&key=${encodeURIComponent(id)}&target=${tg}&range=${range}&step=${STEP[range]}`).catch(() => ({ points: [] }))));
      if (!sctx.isCurrent()) return;
      const step = STEP[range], now = Date.now() / 1000, N = Math.round(RANGE[range] / step);
      const start = Math.floor(now / step) * step - (N - 1) * step;
      const keys = topIds.map((id, i) => ({ key: id, name: byId()[id]?.name || id, color: catColor(i) }));
      const fmt = (x) => new Date(x * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const buckets = Array.from({ length: N }, (_, i) => ({ label: fmt(start + i * step), title: fmt(start + i * step) + '–' + fmt(start + (i + 1) * step), parts: {} }));
      res.forEach((r, i) => (r.points || []).forEach((p) => { const b = Math.floor((p.t - start) / step); if (b >= 0 && b < N) buckets[b].parts[topIds[i]] = (buckets[b].parts[topIds[i]] || 0) + p.v; }));
      tl.update(buckets, keys);
      tlLegend.replaceChildren(...keys.map((k) => h('span', h('i', { style: { background: k.color } }), k.name)));
    }
    poller(sctx, loadStats, 6000);
  }

  function labGen() {
    const go = (path, body) => async () => { await api.post(path, body); toast(t('app.sent'), 'info'); };
    return panel(t('app.labApps'), h('div.stack', { style: { gap: '8px' } },
      h('p.muted', { style: { margin: 0, fontSize: '12.5px' } }, t('app.genHint')),
      h('div.row.wrap', { style: { gap: '6px' } },
        btn(t('app.genVideo'), { sm: true, icon: 'play', onclick: go('/lab/tls', { ip: '203.0.113.62', sni: 'video.streamcat.example' }) }),
        btn(t('app.genChat'), { sm: true, icon: 'app', onclick: go('/lab/http', { ip: '203.0.113.63', host: 'chat.meowtalk.example' }) }),
        btn('www.example.com', { sm: true, icon: 'globe', onclick: go('/lab/http', { ip: '203.0.113.60', host: 'www.example.com' }) }))));
  }

  async function ndpiPanel(box) {
    let ifs = [];
    try { ifs = (await api.get('/interfaces?target=' + tg)).map((i) => i.name).filter((n) => n !== 'lo'); } catch { /* optional */ }
    const ifSel = select(ifs.map((n) => [n, n]), ifs.includes('ens34') ? 'ens34' : ifs[0], { class: 'select sm', 'aria-label': t('app.ndpiIface') });
    const sec = input(8, { type: 'number', min: 2, max: 60, class: 'input sm', style: { width: '64px', flex: 'none' }, 'aria-label': t('app.ndpiSec') });
    const out = h('div');
    box.replaceChildren(panel(t('app.ndpi'), h('div.stack', { style: { gap: '10px' } },
      h('div.row.wrap', { style: { gap: '6px' } }, ifSel, sec, h('span.faint', t('app.ndpiSec')), h('span.grow'),
        btn(t('app.ndpiRun'), { sm: true, kind: 'primary', icon: 'capture', onclick: async () => {
          const r = await api.post('/security/apps/ndpi', { target: tg, iface: ifSel.value, seconds: sec.getValue() || 8 });
          out.replaceChildren(!r.ok ? callout('warn', 'alert', h('p', r.error || 'nDPI failed'))
            : (r.protocols || []).length ? h('div', h('div.faint', { style: { fontSize: '12px', marginBottom: '6px' } }, `${r.flows} flows · ${r.interface} · ${r.seconds}s`),
              barList(r.protocols.map((p, i) => ({ label: p.protocol, value: p.bytes, sub: `${p.flows}×`, color: catColor(i % 8), title: (p.hosts || []).join(', ') })), { format: fmtBytes }))
              : h('p.faint', t('app.ndpiNone')));
        } })), out), { sub: t('app.ndpiSub') }));
  }

  /* ---------------------------------------------------------------- drill-down drawer */
  async function drill(a) {
    const def = byId()[a.app] || {};
    const evBox = h('div', loading(2));
    const rule = cat.rules.find((r) => r.app === a.app);
    const d = openDrawer({ title: a.name || a.app, width: '540px', body: h('div.stack', { style: { gap: '14px' } },
      h('div.row', { style: { gap: '10px' } }, h('span.ag-l', appGlyph(a.category)), h('div', h('strong', a.name || a.app), h('div.faint', { style: { fontSize: '12px' } }, `${cat.categories[a.category] || a.category} · ${a.app}`)),
        h('span.grow'), riskBars(a.risk ?? def.risk), rule ? chip(t('app.act' + rule.action[0].toUpperCase() + rule.action.slice(1)), ACT_KIND[rule.action]) : null),
      h('section', miniH(t('app.drillTraffic')), h('dl.kv', h('dt', t('common.bytes')), h('dd', fmtBytes(a.bytes)), h('dt', t('app.kFlows')), h('dd', fmtNum(a.flows ?? a.sessions ?? 0)),
        h('dt', t('common.packets')), h('dd', fmtNum(a.packets ?? 0)), h('dt', t('app.clients')), h('dd', fmtNum(a.clients ?? 0)), h('dt', t('app.hits')), h('dd', fmtNum(a.hits ?? 0)),
        h('dt', t('app.names')), h('dd.mono', { style: { fontSize: '12px' } }, (a.names || []).join(', ') || '–'))),
      def.id ? h('section', miniH(t('app.how')), howList(def)) : null,
      h('section', miniH(t('app.drillEvents')), evBox),
      h('div.row', btn(t('app.openRule'), { kind: 'primary', icon: 'edit', onclick: () => { d.close(); tab = 'control'; paintTabs(); show(); setTimeout(() => ruleEditor(def.id ? def : { id: a.app, name: a.name, category: a.category }), 50); } }),
        h('a.btn', { href: '#/sessions?app=' + encodeURIComponent(a.app) }, t('page.sessions')))) });
    try {
      const ev = await api.get(`/analytics/events?target=${tg}&kinds=app,block,alert&limit=500`);
      const mine = (ev.events || []).filter((r) => r.app === a.app).slice(0, 12);
      evBox.replaceChildren(mine.length ? h('div.alist', mine.map((r) => h('button.al-row', { type: 'button', onclick: () => openThreatEvent(eventFromRow(r)) },
        h('span.sev', { class: r.kind === 'block' ? 's1' : 's3' }, r.kind === 'block' ? '■' : '●'),
        h('span.al-main', h('b', r.signature || r.kind), h('span.mono', `${r.src || ''} → ${r.dst || r.action || ''}`)), h('span.al-side', h('time', new Date(r.ts * 1000).toLocaleTimeString()))))) : h('p.faint', { style: { margin: 0 } }, t('app.drillNoEvents')));
    } catch (e) { evBox.replaceChildren(h('p.faint', errMsg(e))); }
  }
  function howList(def) {
    return h('dl.kv', { style: { fontSize: '12.5px' } },
      def.domains?.length ? [h('dt', t('app.domains')), h('dd.mono', def.domains.join(', '))] : null,
      def.tcp_ports?.length || def.udp_ports?.length ? [h('dt', t('app.ports')), h('dd.mono', [...(def.tcp_ports || []).map((p) => 'tcp/' + p), ...(def.udp_ports || []).map((p) => 'udp/' + p)].join(', '))] : null,
      def.ips?.length ? [h('dt', t('app.addrs')), h('dd.mono', def.ips.join(', '))] : null,
      def.app_proto ? [h('dt', t('app.proto')), h('dd.mono', def.app_proto)] : null,
      h('dt', t('app.layers')), h('dd', h('ul.steps', { style: { margin: 0 } }, def.ips?.length || def.port_exclusive ? h('li', t('app.layerAddr')) : null,
        def.domains?.length ? h('li', t('app.layerDns')) : null, def.domains?.length || def.app_proto ? h('li', t('app.layerSni')) : null)));
  }

  /* ================================================================ control */
  let cfgZones = [];
  async function controlTab(box, sctx) {
    const cfg = await getConfig(true);
    cfgZones = cfg.zones.map((z) => z.name);
    const s = cat.settings;
    const c = { enabled: toggle(t('app.enabled'), s.enabled), block_quic: toggle(t('app.quic'), s.block_quic), dns_learning: toggle(t('app.dnsLearn'), s.dns_learning),
      learned_timeout_sec: input(s.learned_timeout_sec, { type: 'number', min: 60, max: 604800 }) };
    const hint = h('div');
    const saveSettings = btn(t('common.save'), { kind: 'primary', sm: true, onclick: async () => {
      const cur = (await getConfig(true)).app_control;
      await saveSection('app_control', { ...cur, enabled: c.enabled.getValue(), block_quic: c.block_quic.getValue(), dns_learning: c.dns_learning.getValue(), learned_timeout_sec: c.learned_timeout_sec.getValue() || 3600 });
      await loadCat(); paintBar(); hint.replaceChildren(applyHint());
    } });
    const grid = h('div.appcat');
    const rulesBox = h('div');
    const filter = h('input.input', { type: 'search', placeholder: t('common.search'), 'aria-label': t('common.search') });
    filter.addEventListener('input', () => paintGrid());
    function paintGrid() {
      const q = filter.value.trim().toLowerCase();
      const groups = Object.keys(cat.categories).map((k) => [k, cat.apps.filter((a) => a.category === k && (!q || (a.name + ' ' + a.id + ' ' + (a.domains || []).join(' ')).toLowerCase().includes(q)))]).filter(([, l]) => l.length);
      grid.replaceChildren(...groups.map(([k, list]) => h('section.appcat-group', { dataset: { cat: k } }, h('h3', appGlyphSmall(k), cat.categories[k], h('span.n', String(list.length))),
        h('div.appgrid', list.map((a) => {
          const r = cat.rules.find((x) => x.app === a.id);
          const act = r && r.enabled !== false ? r.action : null;
          return h('button.appcard', { type: 'button', class: act ? 'act-' + act : null, dataset: { app: a.id }, onclick: () => ruleEditor(a), style: { '--ac': a.risk >= 3 ? 'var(--deny)' : 'var(--text-2)' } },
            h('span.ag', appGlyph(a.category)), h('span.an', a.name), h('span.ad', h('span', (a.domains || [])[0] || (a.tcp_ports || []).map((p) => 'tcp/' + p)[0] || (a.app_proto || '–')), ' ', riskBars(a.risk)),
            act ? h('span.aact', chip(t('app.act' + act[0].toUpperCase() + act.slice(1)), ACT_KIND[act])) : (a.lab ? h('span.aact', chip('lab', 'brand')) : null));
        })))));
    }
    function paintRules() {
      rulesBox.replaceChildren(cat.rules.length ? h('div.alist', cat.rules.map((r, i) => {
        const a = byId()[r.app] || { name: r.app, category: 'custom' };
        return h('div.al-row', { style: { cursor: 'default' } },
          h('span.ag-s', appGlyph(a.category)),
          h('span.al-main', h('b', a.name), h('span.faint', { style: { fontSize: '11.5px' } }, [r.src_zone !== 'any' ? r.src_zone : null, (r.src || []).filter((x) => x !== 'any').join(','), r.schedule ? `${fmtDays(r.schedule.days)} ${r.schedule.start}–${r.schedule.end}` : null, r.comment].filter(Boolean).join(' · ') || t('app.always'))),
          h('span.row', { style: { gap: '2px' } }, chip(t('app.act' + r.action[0].toUpperCase() + r.action.slice(1)), r.enabled === false ? 'plain' : ACT_KIND[r.action]),
            iconBtn('up', '↑', () => move(i, -1)), iconBtn('down', '↓', () => move(i, 1)), iconBtn('edit', t('common.edit'), () => ruleEditor(a.id ? a : { id: r.app, name: r.app, category: 'custom' }, r))));
      })) : empty(t('app.noRules'), t('app.noRulesText'), null, { small: true }));
    }
    async function move(i, d) {
      const j = i + d;
      if (j < 0 || j >= cat.rules.length) return;
      const rules = cat.rules.slice(); [rules[i], rules[j]] = [rules[j], rules[i]];
      await putRules(rules);
    }
    paintGrid(); paintRules();
    refreshControl = () => { paintGrid(); paintRules(); };
    box.replaceChildren(h('div.dash',
      h('div.c-8', panel(t('app.catalog'), h('div.stack', { style: { gap: '12px' } }, h('div.search', icon('search'), filter), grid), { sub: t('app.catalogSub') })),
      h('div.c-4', h('div.stack-tight',
        panel(t('app.settings'), h('div.stack', { style: { gap: '10px' } }, c.enabled, c.dns_learning, c.block_quic, field(t('app.learnTo'), c.learned_timeout_sec), hint, h('div.row', h('span.grow'), saveSettings))),
        panel(t('app.rules'), h('div', ruleHint, rulesBox), { sub: t('app.rulesSub'), flush: true }),
        cliBox([nsCmd('nft list chain inet fac app_control', tg), 'GET /api/security/apps/dnsmasq'])))));
    const want = ctx.query.get('app');
    if (want && byId()[want] && tab === 'control') ruleEditor(byId()[want]);
  }
  let refreshControl = () => {};
  const ruleHint = h('div', { style: { padding: '0 14px' } });
  async function putRules(rules) {
    const r = await api.put('/security/apps/rules', { enabled: cat.settings.enabled, rules });
    await loadCat();
    paintBar(); refreshControl();
    ruleHint.replaceChildren(h('div', { style: { padding: '10px 0' } }, applyHint()));
    return r;
  }

  /** ``rule``: the one picked in the list. An application can have several (other zones, other hours): only that one changes. */
  function ruleEditor(a, rule = cat.rules.find((r) => r.app === a.id)) {
    const cur = rule || null;
    const same = JSON.stringify(cur);
    /** The rules as they are saved now, and where this one is: the list may have changed since the form was opened. */
    const fresh = async () => {
      await loadCat();
      const rules = cat.rules.slice();
      const i = cur ? rules.findIndex((r) => JSON.stringify(r) === same) : -1;
      if (cur && i < 0) throw new Error(t('app.ruleGone'));
      return [rules, i];
    };
    let action = cur ? cur.action : 'none';
    const seg = h('div.act-seg', { role: 'group', 'aria-label': t('app.action') });
    const paintSeg = () => seg.replaceChildren(...[['none', 'app.actNone'], ['allow', 'app.actAllow'], ['monitor', 'app.actMonitor'], ['block', 'app.actBlock']].map(([v, l]) =>
      h('button', { type: 'button', 'aria-pressed': String(v === action), dataset: { a: v }, onclick: () => { action = v; paintSeg(); } }, t(l))));
    paintSeg();
    const zone = select([['any', t('common.any')], ...cfgZones.map((z) => [z, z])], cur?.src_zone || 'any');
    const src = listInput((cur?.src || ['any']).filter((x) => x !== 'any'), { rows: 2, class: 'textarea mono', placeholder: '192.168.10.0/24' });
    const sch = cur?.schedule;
    const schedOn = toggle(t('app.schedOn'), !!sch);
    const days = h('div.days', DAYS.map((d) => h('label', h('input', { type: 'checkbox', value: d, checked: sch ? (sch.days || []).includes(d) : ['mon', 'tue', 'wed', 'thu', 'fri'].includes(d) }), t('app.' + d))));
    const start = input(sch?.start || '09:00', { type: 'time', class: 'input sm' }), end = input(sch?.end || '18:00', { type: 'time', class: 'input sm' });
    const schedBar = h('div');
    const paintSched = () => {
      const m = (s) => { const [hh, mm] = (s || '0:0').split(':').map(Number); return (hh * 60 + mm) / 1440 * 100; };
      const s0 = m(start.value), s1 = m(end.value);
      const segs = s1 >= s0 ? [[s0, s1]] : [[s0, 100], [0, s1]];
      schedBar.replaceChildren(h('div.sched-bar', { style: { opacity: schedOn.getValue() ? 1 : 0.4 } }, segs.map(([x, y]) => h('i', { style: { left: x + '%', width: (y - x) + '%' } }))), h('div.sched-ticks', ['00', '06', '12', '18', '24'].map((x) => h('span', x))));
    };
    [start, end].forEach((x) => x.addEventListener('input', paintSched)); schedOn.input.addEventListener('change', paintSched); paintSched();
    const comment = input(cur?.comment || '');
    const enabled = toggle(t('common.enabled'), cur ? cur.enabled !== false : true);
    const dr = openDrawer({ title: a.name || a.id, width: '520px', body: h('div.stack', { style: { gap: '14px' } },
      h('div.row', { style: { gap: '10px' } }, h('span.ag-l', appGlyph(a.category)), h('div', h('strong', a.name || a.id), h('div.faint', { style: { fontSize: '12px' } }, `${cat.categories[a.category] || a.category} · ${a.id}`)), h('span.grow'), riskBars(a.risk)),
      a.description ? h('p.muted', { style: { margin: 0, fontSize: '12.5px' } }, a.description) : null,
      field(t('app.action'), seg),
      h('div.form-section', t('app.scope')), h('div.form-grid', field(t('app.srcZone'), zone), field(t('app.src'), src)),
      h('div.form-section', t('app.sched')), schedOn, field(t('app.days'), days), h('div.row', { style: { gap: '8px' } }, field(t('app.start'), start), field(t('app.end'), end)), schedBar,
      field(t('app.comment'), comment), enabled,
      a.domains || a.ips ? h('section', miniH(t('app.how')), howList(a)) : null),
    footer: [cur ? btn(t('app.removeRule'), { kind: 'danger', icon: 'trash', onclick: async () => {
      try { const [rules, i] = await fresh(); rules.splice(i, 1); await putRules(rules); dr.close(); toast(t('app.ruleSaved', { app: a.name || a.id }), 'ok'); } catch (e) { toast(errMsg(e), 'error'); }
    } }) : null,
      h('span.grow'), btn(t('common.cancel'), { onclick: () => dr.close() }),
      btn(t('app.saveRule'), { kind: 'primary', onclick: async () => {
        try {
          const [rules, i] = await fresh();
          const dsel = [...days.querySelectorAll('input:checked')].map((x) => x.value);
          const rule = { app: a.id, action, enabled: enabled.getValue(), src_zone: zone.value, src: src.getValue().length ? src.getValue() : ['any'],
            schedule: schedOn.getValue() ? { days: dsel, start: start.value || '00:00', end: end.value || '23:59' } : null, comment: comment.getValue() };
          if (action === 'none') { if (i >= 0) rules.splice(i, 1); } else if (i >= 0) rules[i] = rule; else rules.push(rule);
          await putRules(rules); dr.close(); toast(t('app.ruleSaved', { app: a.name || a.id }), 'ok'); } catch (e) { toast(errMsg(e), 'error'); }
      } })].filter(Boolean) });
  }

  /* ================================================================ custom apps */
  async function customTab(box, sctx) {
    const cfg = await getConfig(true);
    let list = (cfg.app_control.custom_apps || []).map((x) => ({ ...x }));
    const wrap = h('div');
    const hint = h('div');
    const save = async () => {
      const cur = (await getConfig(true)).app_control;
      await saveSection('app_control', { ...cur, custom_apps: list });
      await loadCat(); toast(t('app.customSaved'), 'ok'); hint.replaceChildren(applyHint()); paint();
    };
    function form(it) {
      const c = { id: input(it?.id, { class: 'input mono', pattern: '[a-z][a-z0-9_]*', required: true }), name: input(it?.name), category: select(Object.entries(cat.categories), it?.category || 'custom'),
        domains: listInput(it?.domains, { rows: 2, class: 'textarea mono', placeholder: 'corp.example' }), tcp_ports: input((it?.tcp_ports || []).join(', '), { class: 'input mono', placeholder: '8443' }),
        udp_ports: input((it?.udp_ports || []).join(', '), { class: 'input mono' }), ips: listInput(it?.ips, { rows: 2, class: 'textarea mono', placeholder: '10.9.0.0/16' }) };
      const split = (v) => v.split(/[,\s]+/).filter(Boolean);
      const dr = openDrawer({ title: it ? it.id : t('app.addCustom'), body: h('div.form-grid', field(t('app.customId'), c.id), field(t('common.name'), c.name), field(t('app.cat'), c.category),
        field(t('app.domains'), c.domains, { full: true }), field(t('app.tcp'), c.tcp_ports), field(t('app.udp'), c.udp_ports), field(t('app.addrs'), c.ips, { full: true })),
      footer: [h('span.grow'), btn(t('common.cancel'), { onclick: () => dr.close() }), btn(t('common.save'), { kind: 'primary', onclick: async () => {
        const v = { id: c.id.getValue(), name: c.name.getValue(), category: c.category.value, domains: c.domains.getValue(), tcp_ports: split(c.tcp_ports.getValue()), udp_ports: split(c.udp_ports.getValue()), ips: c.ips.getValue() };
        const i = list.findIndex((x) => x.id === (it?.id || v.id));
        if (i >= 0) list[i] = v; else list.push(v);
        try { await save(); dr.close(); } catch (e) { toast(errMsg(e), 'error'); list = (await getConfig(true)).app_control.custom_apps || []; }
      } })] });
    }
    function paint() {
      wrap.replaceChildren(list.length ? dataTable({ rows: list, columns: [
        { key: 'id', label: 'ID', render: (r) => h('div.row', { style: { gap: '8px' } }, h('span.ag-s', appGlyph(r.category)), h('strong.mono', r.id)) },
        { key: 'name', label: t('common.name') }, { key: 'category', label: t('app.cat'), render: (r) => cat.categories[r.category] || r.category },
        { key: 'domains', label: t('app.domains'), render: (r) => h('span.mono', (r.domains || []).join(', ') || '–') },
        { key: 'ports', label: t('app.ports'), render: (r) => h('span.mono', [...(r.tcp_ports || []).map((p) => 'tcp/' + p), ...(r.udp_ports || []).map((p) => 'udp/' + p)].join(', ') || '–') },
        { key: 'ips', label: t('app.addrs'), render: (r) => h('span.mono', (r.ips || []).join(', ') || '–') },
        { key: 'act', label: '', action: true, render: (r) => h('div.row', { style: { gap: '2px' } }, iconBtn('edit', t('common.edit'), () => form(r)), iconBtn('trash', t('common.remove'), async () => { list = list.filter((x) => x.id !== r.id); await save(); })) }] }).el
        : empty(t('app.noCustom'), t('app.noCustomText'), btn(t('app.addCustom'), { kind: 'primary', icon: 'plus', onclick: () => form(null) }), { small: true }));
    }
    paint();
    box.replaceChildren(panel(t('app.custom'), h('div.stack', { style: { gap: '10px' } }, hint, wrap), { sub: t('app.customSub'), flush: false,
      tools: [btn(t('app.addCustom'), { sm: true, icon: 'plus', onclick: () => form(null) })] }));
  }

  paintTabs();
  show();
}

function appGlyphSmall(cat) { return h('span.ag-s', appGlyph(cat)); }
