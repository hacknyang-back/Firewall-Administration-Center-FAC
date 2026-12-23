// IDS/IPS (Suricata) v0.2: engine status & capability, start/stop/reload, mode switch (honest about
// NFQUEUE), interfaces/home_net, active response, rules browser with per-SID actions, suricata-update,
// custom rules editor with validation, generated config + logs. All data from /api/security/*.
// Deep links: #/ids?tab=rules&sid=9000001&q=sqlmap&source=fac-local, #/ids?tab=custom, #/ids?tab=config
import { h, t, registerStrings, navigate, toast } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, scope, chip, fmtNum, fmtTime, btn, callout, cliBox, codeBlock, loading, errorState, empty, errMsg, fmtDuration } from '../components/ui.js';
import { dataTable } from '../components/table.js';
import { field, input, select, toggle, listInput, multiSelect, textarea } from '../components/form.js';
import { idsFlow } from '../components/idsflow.js';
import { openThreatEvent } from '../components/secviews.js';
import { eventFromRow, endpoint } from '../components/eventfeed.js';
import { engineBar, capBadge, poller, saveSection, applyHint, nsCmd, miniH } from '../components/engines.js';
import { getConfig } from '../state.js';
import { icon } from '../components/icons.js';
import { validateNow } from '../components/applyflow.js';

registerStrings('ko', {
  'ids.desc': 'Suricata로 트래픽을 검사합니다. IDS는 복사본을 보고 능동 대응으로 공격자를 격리하며, 커널이 NFQUEUE를 지원하면 IPS 정책의 연결을 인라인으로 검사해 drop 규칙에 걸린 패킷을 직접 버립니다.',
  'ids.tOverview': '개요', 'ids.tRules': '규칙', 'ids.tCustom': '사용자 규칙', 'ids.tConfig': '설정 파일·로그',
  'ids.start': '시작', 'ids.stop': '중지', 'ids.reload': '규칙 다시 읽기', 'ids.started': 'Suricata를 시작했습니다 ({mode})', 'ids.stoppedMsg': 'Suricata를 중지했습니다', 'ids.reloaded': '규칙을 다시 읽었습니다: {n}개 로드',
  'ids.installed': '설치', 'ids.process': '프로세스', 'ids.mode': '모드', 'ids.rulesLoaded': '규칙', 'ids.uptime': '가동', 'ids.eveCounts': 'EVE 이벤트', 'ids.via': '실행 방식',
  'ids.notInstalled': 'Suricata가 설치되어 있지 않습니다', 'ids.notInstalledText': '설치하면 이 화면에서 바로 시작할 수 있습니다: sudo ./install.sh --with-suricata 또는 sudo bash backend/fac/content/install/security-engines.sh',
  'ids.settings': '엔진 설정', 'ids.settingsSub': '후보 구성 · 적용하면 suricata.yaml을 다시 만들고 검증(suricata -T) 후 반영', 'ids.enabled': 'IDS/IPS 사용',
  'ids.modeIds': 'IDS (복사본 + 능동 대응)', 'ids.modeIps': 'IPS (NFQUEUE 인라인)', 'ids.modeIpsNa': 'NFQUEUE가 없어 IPS로 설정해도 IDS로 동작합니다 (컴파일 경고, 적용은 실패하지 않음).',
  'ids.ifaces': '감시 인터페이스', 'ids.ifacesHint': '비우면 내부 존(LAN/DMZ/VPN…) 인터페이스 전체', 'ids.homeNet': 'HOME_NET', 'ids.homeNetHint': '비우면 RFC1918 사설 대역',
  'ids.scope': '인라인 범위', 'ids.scopePol': 'IPS를 켠 정책만', 'ids.scopeAll': '전달되는 모든 트래픽', 'ids.etOpen': 'ET Open 규칙 포함(내려받은 경우)', 'ids.dist': '배포판 기본 규칙 포함(/etc/suricata/rules)',
  'ids.ar': '능동 대응', 'ids.arEnabled': '능동 대응 사용', 'ids.arMeta': '규칙의 fac_action block 메타데이터 따르기', 'ids.arSev': '심각도 임계값', 'ids.arSevOff': '사용 안 함', 'ids.arSevN': '심각도 {n} 이하 차단',
  'ids.arCats': '차단할 분류', 'ids.arSids': '차단할 SID', 'ids.arTimeout': '격리 시간(초, 0 = 해제할 때까지)', 'ids.arTarget': '차단 대상', 'ids.arAuto': '자동(공격자 쪽)', 'ids.arSrc': '출발지', 'ids.arDst': '목적지', 'ids.arNever': '차단하지 않을 대역',
  'ids.saved': 'IDS/IPS 설정을 후보 구성에 저장했습니다', 'ids.recent': '최근 경보', 'ids.noAlerts': '경보가 없습니다', 'ids.noAlertsText': '실습 랩의 공격 트래픽 버튼(위협 센터)이나 /api/lab/http로 sqlmap 요청을 보내 보세요.',
  'ids.sev': '심각도', 'ids.sig': '시그니처', 'ids.action': '조치', 'ids.flow': '플로우',
  'ids.rules': '규칙 탐색', 'ids.search': 'SID, 메시지, classtype 검색', 'ids.allSources': '전체', 'ids.onlyEnabled': '사용 중인 규칙만', 'ids.ruleState': '상태', 'ids.ruleAct': '이 규칙의 처리',
  'ids.actOff': '끄기', 'ids.actAlert': '경보', 'ids.actBlock': '경보+격리', 'ids.actDrop': '드롭(IPS)', 'ids.actDropHint': 'IPS 모드에서는 drop, IDS 모드에서는 능동 대응 격리',
  'ids.ruleChanged': 'SID {sid}: 후보 구성에 반영했습니다', 'ids.more': '더 보기 ({n}개 남음)', 'ids.total': '{n}개 규칙',
  'ids.update': '규칙 업데이트 (suricata-update)', 'ids.updateRun': '지금 업데이트', 'ids.updateLast': '마지막 실행', 'ids.updateNever': '아직 실행하지 않음', 'ids.updateOk': '업데이트 완료: 규칙 {n}개', 'ids.updateFail': '업데이트가 일부 실패했습니다',
  'ids.updateNote': 'ET Open을 내려받습니다(인터넷 필요, 수 분). 끝나면 적용 또는 "규칙 다시 읽기"로 반영합니다.', 'ids.etDownloaded': 'ET Open 내려받음', 'ids.etMissing': '내려받지 않음',
  'ids.custom': '사용자 규칙', 'ids.customSub': '한 줄에 규칙 하나 · SID는 9100000 이후 권장', 'ids.customHint': 'action proto src port -> dst port (msg:"…"; …; sid:N; rev:1;)',
  'ids.check': '검사', 'ids.saveRules': '후보 구성에 저장', 'ids.validateServer': '엔진으로 검증(suricata -T)', 'ids.customOk': '형식 검사 통과: 규칙 {n}개', 'ids.tpl': '예시 넣기',
  'ids.errLine': '{n}번째 줄: {msg}', 'ids.eAction': '알 수 없는 action (alert/drop/reject/pass)', 'ids.eSid': 'sid:N; 가 없습니다', 'ids.eParen': '괄호가 맞지 않습니다', 'ids.eDupSid': 'SID {sid}가 중복됩니다', 'ids.eMsg': 'msg 옵션을 권장합니다',
  'ids.serverOk': 'Suricata가 규칙을 받아들였습니다', 'ids.serverFail': 'Suricata 검증 실패',
  'ids.yaml': 'suricata.yaml (FAC 생성)', 'ids.ruleFiles': '규칙 파일', 'ids.log': 'suricata.log (끝부분)', 'ids.unit': 'systemd 유닛 (호스트 대상)', 'ids.paths': '경로',
  'ids.pipe': 'IDS/IPS 처리 과정', 'ids.pipeSub': '수집 → 디코드 → 탐지 → 경보 → 대응 → 차단 · 실시간 카운터',
  'ids.capability': '기능 확인', 'ids.nfq': 'NFQUEUE (인라인 IPS)', 'ids.tools': '도구',
});
registerStrings('en', {
  'ids.desc': 'Suricata inspects traffic. IDS mode watches a copy and quarantines attackers with active response; when the kernel supports NFQUEUE, IPS mode inspects connections of IPS policies inline and drops packets matching drop rules.',
  'ids.tOverview': 'Overview', 'ids.tRules': 'Rules', 'ids.tCustom': 'Custom rules', 'ids.tConfig': 'Config & logs',
  'ids.start': 'Start', 'ids.stop': 'Stop', 'ids.reload': 'Reload rules', 'ids.started': 'Suricata started ({mode})', 'ids.stoppedMsg': 'Suricata stopped', 'ids.reloaded': 'Rules reloaded: {n} loaded',
  'ids.installed': 'Installed', 'ids.process': 'Process', 'ids.mode': 'Mode', 'ids.rulesLoaded': 'Rules', 'ids.uptime': 'Uptime', 'ids.eveCounts': 'EVE events', 'ids.via': 'Supervised by',
  'ids.notInstalled': 'Suricata is not installed', 'ids.notInstalledText': 'Once installed you can start it from here: sudo ./install.sh --with-suricata or sudo bash backend/fac/content/install/security-engines.sh',
  'ids.settings': 'Engine settings', 'ids.settingsSub': 'candidate · apply rebuilds suricata.yaml, checks it with suricata -T, then switches', 'ids.enabled': 'Enable IDS/IPS',
  'ids.modeIds': 'IDS (copy + active response)', 'ids.modeIps': 'IPS (NFQUEUE inline)', 'ids.modeIpsNa': 'No NFQUEUE here: IPS falls back to IDS (compile warning; the apply does not fail).',
  'ids.ifaces': 'Monitored interfaces', 'ids.ifacesHint': 'empty = every internal zone interface (LAN/DMZ/VPN…)', 'ids.homeNet': 'HOME_NET', 'ids.homeNetHint': 'empty = RFC1918 private ranges',
  'ids.scope': 'Inline scope', 'ids.scopePol': 'policies with IPS on', 'ids.scopeAll': 'all forwarded traffic', 'ids.etOpen': 'Include ET Open (when downloaded)', 'ids.dist': 'Include distribution rules (/etc/suricata/rules)',
  'ids.ar': 'Active response', 'ids.arEnabled': 'Enable active response', 'ids.arMeta': 'Follow fac_action block rule metadata', 'ids.arSev': 'Severity threshold', 'ids.arSevOff': 'off', 'ids.arSevN': 'block severity ≤ {n}',
  'ids.arCats': 'Block categories', 'ids.arSids': 'Block SIDs', 'ids.arTimeout': 'Quarantine (s, 0 = until removed)', 'ids.arTarget': 'Block whom', 'ids.arAuto': 'auto (attacker side)', 'ids.arSrc': 'source', 'ids.arDst': 'destination', 'ids.arNever': 'Never block',
  'ids.saved': 'IDS/IPS settings saved to the candidate', 'ids.recent': 'Recent alerts', 'ids.noAlerts': 'No alerts yet', 'ids.noAlertsText': 'Use the Practice Lab attack buttons (Threat Center) or send a sqlmap request with /api/lab/http.',
  'ids.sev': 'Severity', 'ids.sig': 'Signature', 'ids.action': 'Action', 'ids.flow': 'Flow',
  'ids.rules': 'Rule browser', 'ids.search': 'Search SID, message, classtype', 'ids.allSources': 'All', 'ids.onlyEnabled': 'Enabled rules only', 'ids.ruleState': 'State', 'ids.ruleAct': 'Handling',
  'ids.actOff': 'Off', 'ids.actAlert': 'Alert', 'ids.actBlock': 'Alert+block', 'ids.actDrop': 'Drop (IPS)', 'ids.actDropHint': 'drop in IPS mode, active-response block in IDS mode',
  'ids.ruleChanged': 'SID {sid}: saved to the candidate', 'ids.more': 'Show more ({n} left)', 'ids.total': '{n} rules',
  'ids.update': 'Rule update (suricata-update)', 'ids.updateRun': 'Update now', 'ids.updateLast': 'Last run', 'ids.updateNever': 'not run yet', 'ids.updateOk': 'Update finished: {n} rules', 'ids.updateFail': 'The update partly failed',
  'ids.updateNote': 'Downloads ET Open (needs Internet, takes minutes). Afterwards apply or "Reload rules" to load it.', 'ids.etDownloaded': 'ET Open downloaded', 'ids.etMissing': 'not downloaded',
  'ids.custom': 'Custom rules', 'ids.customSub': 'one rule per line · SIDs from 9100000 recommended', 'ids.customHint': 'action proto src port -> dst port (msg:"…"; …; sid:N; rev:1;)',
  'ids.check': 'Check', 'ids.saveRules': 'Save to candidate', 'ids.validateServer': 'Validate with the engine (suricata -T)', 'ids.customOk': 'Syntax check passed: {n} rule(s)', 'ids.tpl': 'Insert example',
  'ids.errLine': 'line {n}: {msg}', 'ids.eAction': 'unknown action (alert/drop/reject/pass)', 'ids.eSid': 'missing sid:N;', 'ids.eParen': 'unbalanced parentheses', 'ids.eDupSid': 'duplicate SID {sid}', 'ids.eMsg': 'a msg option is recommended',
  'ids.serverOk': 'Suricata accepted the rules', 'ids.serverFail': 'Suricata validation failed',
  'ids.yaml': 'suricata.yaml (generated by FAC)', 'ids.ruleFiles': 'Rule files', 'ids.log': 'suricata.log (tail)', 'ids.unit': 'systemd unit (host target)', 'ids.paths': 'Paths',
  'ids.pipe': 'IDS/IPS process', 'ids.pipeSub': 'capture → decode → detect → alert → respond → enforce · live counters',
  'ids.capability': 'Capability', 'ids.nfq': 'NFQUEUE (inline IPS)', 'ids.tools': 'Tools',
});

const TABS = ['overview', 'rules', 'custom', 'config'];
const TAB_LABEL = { overview: 'ids.tOverview', rules: 'ids.tRules', custom: 'ids.tCustom', config: 'ids.tConfig' };

export async function renderIds(el, ctx) {
  const tg = target.get();
  let tab = TABS.includes(ctx.query.get('tab')) ? ctx.query.get('tab') : (ctx.query.get('sid') ? 'rules' : 'overview');
  const startB = btn(t('ids.start'), { icon: 'play', kind: 'primary', onclick: () => engineCmd('start') });
  const stopB = btn(t('ids.stop'), { icon: 'pause', onclick: () => engineCmd('stop') });
  const reloadB = btn(t('ids.reload'), { icon: 'refresh', onclick: () => engineCmd('reload') });
  el.append(pageHead(t('page.ids'), t('ids.desc'), [startB, stopB, reloadB, btn(t('page.threats'), { icon: 'threat', kind: 'ghost', onclick: () => navigate('#/threats') })], { live: true }));
  const bar = h('div'), notice = h('div');
  const tabsEl = h('div.subtabs', { role: 'tablist' });
  const body = h('div');
  el.append(h('div.stack', { style: { gap: '14px' } }, bar, notice, h('div', tabsEl, body)));

  let cap = null, st = null;
  async function loadStatus() {
    const [c, s] = await Promise.allSettled([cap ? Promise.resolve(cap) : api.get('/security/capability'), api.get('/security/status?target=' + tg)]);
    if (!ctx.isCurrent()) return;
    if (c.status === 'fulfilled') cap = c.value;
    if (s.status === 'rejected') { bar.replaceChildren(errorState(s.reason, loadStatus)); return; }
    st = s.value;
    const conf = st.configured || {};
    const es = st.engine_stats || {};
    bar.replaceChildren(engineBar([
      { label: t('ids.installed'), state: st.installed ? 'ok' : 'bad', text: st.installed ? 'Suricata ' + (st.version || '') : t('common.notInstalled') },
      { label: t('ids.process'), state: st.running ? 'ok' : conf.enabled ? 'bad' : 'off', text: st.running ? t('common.running') : t('common.stopped'), k: 'proc' },
      { label: t('ids.mode'), state: conf.effective_mode === 'off' || !st.running ? 'off' : conf.mode !== conf.effective_mode ? 'warn' : 'ok',
        text: (st.mode || conf.effective_mode || 'off').toUpperCase() + (conf.mode === 'ips' && conf.effective_mode !== 'ips' ? ' ← IPS' : '') },
      { label: t('ids.rulesLoaded'), state: st.rules_failed ? 'warn' : st.rules_loaded ? 'ok' : 'off', text: st.rules_loaded != null ? `${fmtNum(st.rules_loaded)}${st.rules_failed ? ' / ✕' + st.rules_failed : ''}` : '–' },
      { label: t('ids.uptime'), state: st.running ? 'ok' : 'off', text: st.uptime != null ? fmtDuration(st.uptime) : '–' },
      { label: t('ids.via'), state: 'off', text: st.via || '–' },
      { label: 'NFQUEUE', state: cap?.nfqueue?.available ? 'ok' : 'warn', text: cap?.nfqueue?.available ? t('eng.available') : t('eng.missing'), title: cap?.nfqueue?.detail }]));
    startB.disabled = !st.installed || st.running;
    stopB.disabled = !st.running;
    reloadB.disabled = !st.running;
    notice.replaceChildren(!st.installed ? callout('warn', 'alert', h('p', h('strong', t('ids.notInstalled'))), h('p', t('ids.notInstalledText'))) : '');
    if (onStatus) onStatus(st);
  }
  let onStatus = null;

  async function engineCmd(kind) {
    if (kind === 'start') { const r = await api.post('/security/ids/start', { target: tg }); toast(t('ids.started', { mode: r.mode }), 'ok'); }
    else if (kind === 'stop') { await api.post('/security/ids/stop', { target: tg }); toast(t('ids.stoppedMsg'), 'ok'); }
    else { const r = await api.post('/security/ids/reload', { target: tg }); toast(t('ids.reloaded', { n: r.ruleset?.[0]?.rules_loaded ?? '?' }), 'ok'); }
    await loadStatus();
  }

  function paintTabs() {
    tabsEl.replaceChildren(...TABS.map((k) => h('button', { type: 'button', role: 'tab', 'aria-selected': String(k === tab), dataset: { tab: k },
      onclick: () => { tab = k; const q = new URLSearchParams(ctx.query); q.set('tab', k); q.delete('sid'); window.history.replaceState(null, '', '#/ids?' + q); paintTabs(); showTab(); } }, t(TAB_LABEL[k]))));
  }
  let tabCleanup = null;
  function showTab() {
    if (tabCleanup) { tabCleanup(); tabCleanup = null; }
    onStatus = null;
    body.replaceChildren(loading());
    const sub = { ...ctx, isCurrent: () => ctx.isCurrent() && tabNow === tab, onCleanup: (f) => { const prev = tabCleanup; tabCleanup = () => { prev && prev(); f(); }; } };
    const tabNow = tab;
    ({ overview: overviewTab, rules: rulesTab, custom: customTab, config: configTab })[tab](body, sub, { tg, getStatus: () => st, getCap: () => cap, setOnStatus: (f) => { onStatus = f; if (st) f(st); } });
  }
  ctx.onCleanup(() => tabCleanup && tabCleanup());
  paintTabs();
  poller(ctx, loadStatus, 5000);
  showTab();
}

/* ------------------------------------------------------------------ overview */
async function overviewTab(box, ctx, { tg, getCap, setOnStatus }) {
  const flow = idsFlow({ onStage: (id) => { if (id === 'detect') document.querySelector('.subtabs [data-tab="rules"]')?.click(); else navigate('#/threats'); } });
  ctx.onCleanup(() => flow.destroy());
  const flowBox = h('div', flow.el);
  const settings = h('div', loading());
  const alertsBox = h('div.alist');
  const alerts = { el: alertsBox, update(rows) {
    alertsBox.replaceChildren(...(rows.length ? rows.slice(0, 14).map((r) => h('button.al-row', { type: 'button', onclick: () => openThreatEvent(eventFromRow(r)) },
      h('span.sev', { class: 's' + Math.min(3, Math.max(1, r.severity || 3)) }, String(r.severity ?? '–')),
      h('span.al-main', h('b', r.signature), h('span.mono', `${endpoint(r.src, r.sport)} → ${endpoint(r.dst, r.dport)}`)),
      h('span.al-side', h('time', fmtTime(r.ts).slice(11)), h('span.faint', 'sid ' + r.sid)))) : [empty(t('ids.noAlerts'), t('ids.noAlertsText'), null, { small: true })]));
  } };
  box.replaceChildren(h('div.stack', { style: { gap: '14px' } },
    scope(t('ids.pipe'), flowBox, { sub: t('ids.pipeSub'), cls: 'scope-idsflow' }),
    h('div.dash', h('div.c-7', settings), h('div.c-5', panel(t('ids.recent'), alerts.el, { flush: true, tools: [h('a', { href: '#/threats' }, t('page.threats'))] }))),
    cliBox([nsCmd(`suricata -T -c <data>/suricata/${tg}/suricata.yaml`, tg), `suricatasc -c ruleset-stats <data>/suricata/${tg}/run/suricata.socket`,
      `suricatasc -c reload-rules <data>/suricata/${tg}/run/suricata.socket`, nsCmd('nft list chain inet fac ips', tg)])));
  setOnStatus((st) => {
    if (!st.installed) flowBox.replaceChildren(empty(t('ids.notInstalled'), t('ids.notInstalledText'), null, { small: true }));
  });
  poller(ctx, async () => {
    const [p, a] = await Promise.allSettled([api.get('/security/ids/pipeline?target=' + tg), api.get(`/security/alerts?target=${tg}&kind=alert&limit=60`)]);
    if (!ctx.isCurrent()) return;
    const conf = (await getConfig()).ips;
    if (p.status === 'fulfilled') flow.update(p.value, { nfqueue: getCap()?.nfqueue, configuredMode: conf.mode });
    if (a.status === 'fulfilled') alerts.update(a.value.alerts || []);
  }, 4000);
  settingsForm(settings, ctx, { tg, getCap });
}

async function settingsForm(box, ctx, { tg, getCap }) {
  let cfg, ifaces = [];
  try { [cfg, ifaces] = await Promise.all([getConfig(true), api.get('/interfaces?target=' + tg).catch(() => [])]); } catch (e) { box.replaceChildren(errorState(e)); return; }
  const ips = cfg.ips, ar = ips.active_response;
  const nfqOk = !!getCap()?.nfqueue?.available;
  const ifNames = [...new Set([...ifaces.map((i) => i.name).filter((n) => n !== 'lo'), ...ips.interfaces])];
  const c = {
    enabled: toggle(t('ids.enabled'), ips.enabled),
    mode: select([['ids', t('ids.modeIds')], ['ips', t('ids.modeIps')]], ips.mode),
    interfaces: multiSelect(ifNames.map((n) => ({ value: n, desc: cfg.zones.find((z) => z.interfaces.includes(n))?.name || '' })), ips.interfaces, { any: false, label: t('ids.ifaces') }),
    home_net: listInput(ips.home_net, { rows: 2, placeholder: '192.168.0.0/16', class: 'textarea mono' }),
    inline_scope: select([['policies', t('ids.scopePol')], ['all', t('ids.scopeAll')]], ips.inline_scope),
    et_open: toggle(t('ids.etOpen'), ips.et_open), distribution_rules: toggle(t('ids.dist'), ips.distribution_rules),
    ar_enabled: toggle(t('ids.arEnabled'), ar.enabled), rule_metadata: toggle(t('ids.arMeta'), ar.rule_metadata),
    severity_threshold: select([[0, t('ids.arSevOff')], [1, t('ids.arSevN', { n: 1 })], [2, t('ids.arSevN', { n: 2 })], [3, t('ids.arSevN', { n: 3 })]], ar.severity_threshold),
    categories: listInput(ar.categories, { rows: 2, placeholder: 'Web Application Attack' }), sids: listInput(ar.sids.map(String), { rows: 2, placeholder: '9000002', class: 'textarea mono' }),
    block_timeout_sec: input(ar.block_timeout_sec, { type: 'number', min: 0, max: 2592000 }),
    target: select([['auto', t('ids.arAuto')], ['src', t('ids.arSrc')], ['dst', t('ids.arDst')]], ar.target),
    never_block: listInput(ar.never_block, { rows: 2, placeholder: '192.168.10.0/24', class: 'textarea mono' }),
  };
  const modeNote = h('div.hint');
  const paintMode = () => modeNote.replaceChildren(c.mode.value === 'ips' && !nfqOk ? h('span', { style: { color: 'var(--warn-ink)' } }, t('ids.modeIpsNa')) : '');
  c.mode.addEventListener('change', paintMode); paintMode();
  const hint = h('div');
  const save = btn(t('common.save'), { kind: 'primary', onclick: async () => {
    const now = (await getConfig(true)).ips;   // rules switched on or off since this form was opened stay as they are
    const body = { ...now, enabled: c.enabled.getValue(), mode: c.mode.getValue(), interfaces: c.interfaces.getValue(), home_net: c.home_net.getValue(), inline_scope: c.inline_scope.getValue(),
      et_open: c.et_open.getValue(), distribution_rules: c.distribution_rules.getValue(),
      active_response: { ...now.active_response, enabled: c.ar_enabled.getValue(), rule_metadata: c.rule_metadata.getValue(), severity_threshold: Number(c.severity_threshold.getValue()),
        categories: c.categories.getValue(), sids: c.sids.getValue().map(Number).filter((n) => n > 0), block_timeout_sec: c.block_timeout_sec.getValue() ?? 3600,
        target: c.target.getValue(), never_block: c.never_block.getValue() } };
    try { await saveSection('ips', body); toast(t('ids.saved'), 'ok'); hint.replaceChildren(applyHint()); } catch (e) { toast(errMsg(e), 'error'); }
  } });
  const caps = getCap();
  box.replaceChildren(panel(t('ids.settings'), h('div.stack', { style: { gap: '12px' } },
    c.enabled,
    h('div.form-grid', field(t('ids.mode'), c.mode), field(t('ids.scope'), c.inline_scope), h('div.full', modeNote),
      field(t('ids.ifaces'), c.interfaces, { hint: t('ids.ifacesHint') }), field(t('ids.homeNet'), c.home_net, { hint: t('ids.homeNetHint') }),
      h('div.full.row.wrap', { style: { gap: '18px' } }, c.et_open, c.distribution_rules)),
    h('div.form-section', t('ids.ar')),
    h('div.row.wrap', { style: { gap: '18px' } }, c.ar_enabled, c.rule_metadata),
    h('div.form-grid', field(t('ids.arSev'), c.severity_threshold), field(t('ids.arTarget'), c.target), field(t('ids.arTimeout'), c.block_timeout_sec),
      field(t('ids.arSids'), c.sids), field(t('ids.arCats'), c.categories), field(t('ids.arNever'), c.never_block)),
    caps ? h('div', miniH(t('ids.capability')), h('div.capb-row', capBadge(!!caps.suricata?.installed, 'suricata ' + (caps.suricata?.version || '')), capBadge(!!caps.nfqueue?.available, t('ids.nfq'), caps.nfqueue?.detail),
      ...Object.entries(caps.tools || {}).map(([k, v]) => capBadge(!!v, k)))) : null,
    hint, h('div.row', h('span.faint', { style: { fontSize: '12px' } }, t('common.unsaved')), h('span.grow'), save)), { sub: t('ids.settingsSub') }));
}

/* ------------------------------------------------------------------ rules */
async function rulesTab(box, ctx, { tg }) {
  let q = ctx.query.get('q') || (ctx.query.get('sid') || ''), source = ctx.query.get('source') || '', onlyOn = false, offset = 0, rows = [], total = 0;
  const PAGE = 200;
  const search = h('input.input', { type: 'search', placeholder: t('ids.search'), value: q, 'aria-label': t('ids.search') });
  const chips = h('div.src-chips');
  const onT = toggle(t('ids.onlyEnabled'), false);
  const count = h('span.faint', { style: { fontSize: '12px' } });
  const more = h('div');
  const cfgP = getConfig(true);
  const table = dataTable({ rows: [], caption: t('ids.rules'), emptyTitle: t('table.empty'),
    columns: [
      { key: 'sid', label: 'SID', cls: 'mono', render: (r) => h('span', { style: { fontSize: '12px' } }, String(r.sid)) },
      { key: 'msg', label: t('ids.sig'), render: (r) => h('div.rule-msg', h('strong', r.msg), h('small', [r.classtype, r.proto, r.metadata?.fac_lab ? 'lab:' + r.metadata.fac_lab : null, r.target ? 'target:' + r.target : null].filter(Boolean).join(' · '))) },
      { key: 'source', label: t('common.source'), render: (r) => chip(r.source, r.source.startsWith('fac') ? 'brand' : 'plain') },
      { key: 'action', label: t('ids.action'), render: (r) => chip(r.action, r.action === 'drop' || r.action === 'reject' ? 'drop' : 'plain') },
      { key: 'state', label: t('ids.ruleAct'), sort: false, render: (r) => ruleActs(r) }] });
  function ruleActs(r) {
    const cur = !r.enabled ? 'off' : r.drop ? 'drop' : r.block ? 'block' : 'alert';
    const seg = h('div.rule-acts', { role: 'group', 'aria-label': `SID ${r.sid}` });
    const opts = [['off', t('ids.actOff'), { enabled: false }], ['alert', t('ids.actAlert'), { enabled: true, block: false, drop: false }],
      ['block', t('ids.actBlock'), { enabled: true, block: true, drop: false }], ['drop', t('ids.actDrop'), { enabled: true, drop: true }]];
    opts.forEach(([v, l, body]) => seg.append(h('button', { type: 'button', 'aria-pressed': String(v === cur), dataset: { v }, title: v === 'drop' ? t('ids.actDropHint') : null,
      onclick: async () => {
        try {
          const res = await api.post('/security/rules/' + r.sid, body);
          Object.assign(r, res.rule || {});
          toast(t('ids.ruleChanged', { sid: r.sid }), 'ok');
          seg.replaceWith(ruleActs(r));
          hint.replaceChildren(applyHint());
        } catch (e) { toast(errMsg(e), 'error'); }
      } }, l)));
    return seg;
  }
  const hint = h('div');
  async function load(reset = true) {
    if (reset) { offset = 0; rows = []; }
    const p = new URLSearchParams({ limit: PAGE, offset });
    if (q) { if (/^\d{5,}$/.test(q)) p.set('sid', q); else p.set('q', q); }
    if (source) p.set('source', source);
    if (onlyOn) p.set('enabled', 'true');
    let d;
    try { d = await api.get('/security/rules?' + p); } catch (e) { box.replaceChildren(errorState(e, () => load())); return; }
    if (!ctx.isCurrent()) return;
    rows = rows.concat(d.rules || []); total = d.total || rows.length;
    table.update(rows);
    count.textContent = t('ids.total', { n: fmtNum(total) });
    const allN = Object.values(d.sources || {}).reduce((a, b) => a + b, 0);
    chips.replaceChildren(...[['', t('ids.allSources'), allN], ...Object.entries(d.sources || {}).map(([k, n]) => [k, k, n])].map(([k, l, n]) =>
      h('button.src-chip', { type: 'button', 'aria-pressed': String(k === source), dataset: { source: k || 'all' }, onclick: () => { source = k; sync(); load(); } }, l, h('b', fmtNum(n)))));
    more.replaceChildren(rows.length < total ? btn(t('ids.more', { n: fmtNum(total - rows.length) }), { onclick: () => { offset = rows.length; return load(false); } }) : '');
  }
  function sync() {
    const p = new URLSearchParams({ tab: 'rules' });
    if (q) p.set('q', q); if (source) p.set('source', source);
    window.history.replaceState(null, '', '#/ids?' + p);
  }
  let deb;
  search.addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => { q = search.value.trim(); sync(); load(); }, 250); });
  onT.input.addEventListener('change', () => { onlyOn = onT.getValue(); load(); });

  const upd = h('div', loading(2));
  async function loadUpdate() {
    let u;
    try { u = await api.get('/security/rules/update'); } catch (e) { upd.replaceChildren(errorState(e)); return; }
    const last = u.last || {};
    const out = h('div');
    upd.replaceChildren(h('div.stack', { style: { gap: '10px' } },
      h('p.muted', { style: { margin: 0, fontSize: '12.5px' } }, t('ids.updateNote')),
      h('dl.kv', h('dt', t('ids.updateLast')), h('dd', last.time ? fmtTime(last.time) : t('ids.updateNever')),
        h('dt', 'ET Open'), h('dd', last.et_open_downloaded ? chip(t('ids.etDownloaded'), 'ok') : chip(t('ids.etMissing'), 'warn')),
        h('dt', t('ids.rulesLoaded')), h('dd', last.rules_total != null ? `${fmtNum(last.rules_total)} (${fmtNum(last.rules_enabled ?? 0)} on)` : '–'),
        h('dt', 'file'), h('dd.mono', { style: { fontSize: '12px' } }, u.rules_file || '–')),
      (last.errors || []).length ? h('div.editor-errs', last.errors.slice(0, 4).map((e) => h('div', e))) : null,
      h('div.row', btn(t('ids.updateRun'), { icon: 'download', kind: 'primary', disabled: !u.available, onclick: async () => {
        const r = await api.post('/security/rules/update', {});
        toast(r.ok ? t('ids.updateOk', { n: fmtNum(r.rules_total) }) : t('ids.updateFail'), r.ok ? 'ok' : 'warn');
        await loadUpdate();
        if (r.output) out.replaceChildren(codeBlock(r.output, { lang: 'sh', maxHeight: '220px' }));
      } }), h('span.grow')), out));
  }
  const cfg = await cfgP;
  box.replaceChildren(h('div.dash',
    h('div.c-9', panel(t('ids.rules'), h('div.stack', { style: { gap: '10px' } },
      h('div.toolbar', h('div.search', icon('search'), search), onT, count), chips, hint, table.el, more), { sub: t('ids.actDropHint') })),
    h('div.c-3', h('div.stack-tight', panel(t('ids.update'), upd),
      callout('', 'info', h('p', `IDS/IPS mode: ${cfg.ips.mode.toUpperCase()}`), h('p', t('ids.actDropHint'))),
      cliBox(['suricata-update -D <data>/suricata/update/data -o <data>/suricata/update/rules --no-test --no-reload', `grep -c '^alert' <data>/suricata/${tg}/rules/*.rules`])))));
  await load();
  loadUpdate();
}

/* ------------------------------------------------------------------ custom rules */
const ACTIONS = ['alert', 'drop', 'reject', 'rejectsrc', 'rejectdst', 'rejectboth', 'pass', 'config'];
export function checkRules(text) {
  const errs = [], warns = [], sids = new Map(), rules = [];
  text.split('\n').forEach((raw, i) => {
    const r = raw.trim();
    if (!r || r.startsWith('#')) return;
    const n = i + 1;
    if (!ACTIONS.includes(r.split(/\s+/)[0])) errs.push(t('ids.errLine', { n, msg: t('ids.eAction') }));
    const m = /\bsid\s*:\s*(\d+)\s*;/.exec(r);
    if (!m) errs.push(t('ids.errLine', { n, msg: t('ids.eSid') }));
    else if (sids.has(m[1])) errs.push(t('ids.errLine', { n, msg: t('ids.eDupSid', { sid: m[1] }) })); else sids.set(m[1], n);
    if ((r.match(/\(/g) || []).length !== (r.match(/\)/g) || []).length) errs.push(t('ids.errLine', { n, msg: t('ids.eParen') }));
    if (!/\bmsg\s*:/.test(r)) warns.push(t('ids.errLine', { n, msg: t('ids.eMsg') }));
    rules.push(r);
  });
  return { errs, warns, rules };
}

async function customTab(box, ctx, { tg }) {
  const cfg = await getConfig(true);
  const ed = textarea(cfg.ips.custom_rules.join('\n'), { class: 'textarea mono', rows: 12, spellcheck: 'false', 'aria-label': t('ids.custom') });
  const res = h('div');
  const tpl = 'alert http any any -> $HOME_NET any (msg:"FAC custom: admin path probe"; flow:established,to_server; http.uri; content:"/admin"; nocase; classtype:web-application-attack; sid:9100001; rev:1; metadata:fac_action block;)';
  const check = () => {
    const r = checkRules(ed.value);
    res.replaceChildren(r.errs.length ? h('div.editor-errs', r.errs.map((e) => h('div', e))) : callout('ok', 'check', h('p', t('ids.customOk', { n: r.rules.length }))),
      r.warns.length ? h('div.faint', { style: { fontSize: '12px', marginTop: '6px' } }, r.warns.join(' · ')) : null);
    return r;
  };
  const engineRes = h('div');
  box.replaceChildren(h('div.split',
    panel(t('ids.custom'), h('div.stack', { style: { gap: '10px' } },
      h('div.faint', { style: { fontSize: '12px' } }, t('ids.customHint')), ed, res,
      h('div.row.wrap', { style: { gap: '8px' } },
        btn(t('ids.tpl'), { sm: true, icon: 'plus', onclick: () => { ed.value = (ed.value.trim() ? ed.value.trim() + '\n' : '') + tpl; check(); } }),
        btn(t('ids.check'), { sm: true, icon: 'check', onclick: () => check() }), h('span.grow'),
        btn(t('ids.saveRules'), { kind: 'primary', onclick: async () => {
          const r = check();
          if (r.errs.length) return;
          const c = await getConfig(true);
          await saveSection('ips', { ...c.ips, custom_rules: r.rules });
          toast(t('ids.saved'), 'ok');
          engineRes.replaceChildren(applyHint());
        } }),
        btn(t('ids.validateServer'), { icon: 'inspect', onclick: async () => {
          const v = await api.post('/validate', { target: tg });
          const ipsE = (v.engines || []).find((e) => e.name === 'ips') || { ok: v.ok, errors: v.errors, warnings: [] };
          engineRes.replaceChildren(ipsE.ok ? callout('ok', 'check', h('p', t('ids.serverOk')), ...(ipsE.warnings || []).map((w) => h('p.faint', w)))
            : h('div', h('div.mini-h', t('ids.serverFail')), h('div.editor-errs', (ipsE.errors || []).map((e) => h('div', e)))));
        } })),
      engineRes), { sub: t('ids.customSub') }),
    panel(t('ids.ruleFiles'), h('div.stack', { style: { gap: '10px' } },
      h('p.muted', { style: { margin: 0, fontSize: '12.5px' } }, 'fac-custom.rules → ' + `<data>/suricata/${tg}/rules/`),
      cliBox([nsCmd(`suricata -T -c <data>/suricata/${tg}/suricata.yaml -S <data>/suricata/${tg}/rules/fac-custom.rules`, tg)], { open: true })))));
  ed.addEventListener('input', () => { clearTimeout(ed._t); ed._t = setTimeout(check, 400); });
  check();
}

/* ------------------------------------------------------------------ config & logs */
async function configTab(box, ctx, { tg }) {
  let c;
  try { c = await api.get('/security/ids/config?target=' + tg); } catch (e) { box.replaceChildren(errorState(e, () => configTab(box, ctx, { tg }))); return; }
  box.replaceChildren(h('div.stack', { style: { gap: '14px' } },
    h('div.split',
      panel(t('ids.ruleFiles'), dataTable({ rows: c.rule_files || [], columns: [{ key: 'name', label: t('common.name'), cls: 'mono' }, { key: 'rules', label: t('ids.rulesLoaded'), num: true }, { key: 'disabled', label: t('common.disabled'), num: true }] }).el, { flush: true }),
      panel(t('ids.paths'), h('dl.kv', Object.entries(c.paths || {}).flatMap(([k, v]) => [h('dt', k), h('dd.mono', { style: { fontSize: '12px' } }, String(v))])))),
    panel(t('ids.log'), codeBlock(c.log || '', { lang: 'sh', maxHeight: '300px' })),
    panel(t('ids.yaml'), codeBlock(c.yaml || '', { lang: 'ini', lines: true, maxHeight: '420px' })),
    c.systemd_unit ? panel(t('ids.unit'), codeBlock(c.systemd_unit, { lang: 'ini' })) : null));
}
