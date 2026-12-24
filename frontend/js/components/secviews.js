/* Security views shared by Threat Center, IDS/IPS, App control and the dashboard.
 *
 *   openThreatEvent(event, { onChange })   event detail drawer: "why" explanation, flow tuple (conntrack match with NAT
 *                                          before/after), EVE fields, rule link, one-click block / unblock.
 *   quarantinePanel(ctx, { compact })      active blocks (fac_block4/6, fac_cut4/6 + app sets) with unblock, manual block form,
 *                                          nft set counters. Returns { el, reload }.
 *   blockIp(ip, opts) / unblockIp(ip, set, client) REST wrappers (POST /api/security/blocks, DELETE /api/security/blocks/{ip}).
 */
import { h, t, registerStrings, navigate, toast } from '../core.js';
import { api, target } from '../api.js';
import { chip, btn, fmtTime, fmtNum, empty, errMsg, cliBox, panel, iconBtn } from './ui.js';
import { openDrawer } from './overlay.js';
import { natViz, tupleViz } from './natviz.js';
import { input, select } from './form.js';
import { sevLabel, KIND_COLOR, hostOf, sameAddr, pairOf } from './eventfeed.js';
import { relTime, nsCmd } from './engines.js';
import { icon } from './icons.js';
const put = (el, ...k) => el.replaceChildren(...k.flat().filter((x) => x != null && x !== false));

registerStrings('ko', {
  'sv.why': '왜 이 이벤트가 생겼나요?', 'sv.flow': '플로우 튜플', 'sv.eve': 'EVE 필드', 'sv.rule': '규칙', 'sv.openRule': 'IDS/IPS에서 규칙 보기', 'sv.block': '{ip} 차단', 'sv.unblock': '{ip} 차단 해제',
  'sv.blocked': '{ip}를 {sec}초 동안 격리했습니다', 'sv.unblocked': '{ip} 차단을 해제했습니다', 'sv.sessions': '이 주소의 세션', 'sv.simulate': '시뮬레이터에서 재현',
  'sv.ctMatch': '커널 conntrack 항목과 일치: 클라이언트가 보낸 주소와 서버가 받은 주소', 'sv.ctNone': '이 플로우의 conntrack 항목이 이미 사라졌습니다(종료된 연결). Suricata가 본 튜플만 표시합니다.',
  'sv.idsSaw': 'Suricata가 본 패킷', 'sv.whyAlert': 'Suricata 규칙 {sid}({src})이(가) {iface}에서 {proto} 트래픽의 복사본을 검사하다 일치했습니다: "{msg}".',
  'sv.whyApp': '앱 제어 규칙이 {app} 애플리케이션을 식별했습니다({how}). 이 앱의 동작은 "{action}"입니다.',
  'sv.whyBlockMeta': '규칙에 fac_action block 메타데이터가 있어 능동 대응이 {ip}를 {set}에 넣었습니다({timeout}). 이후 이 주소의 트래픽은 forward 체인 맨 앞에서 버려집니다.',
  'sv.whyBlockApp': '차단 대상 앱이라 서버 주소 {ip}가 {set}에 학습되었습니다. app_control 체인이 이 주소로 가는 연결을 reject 합니다.',
  'sv.whyBlocked': '{ip}는 현재 {set}에 격리되어 있습니다(남은 시간 {left}).', 'sv.whyNoBlock': '이 경보는 차단 조건(메타데이터, SID 목록, 심각도 임계값, 분류)에 해당하지 않아 기록만 했습니다.',
  'sv.whyDns': 'dnsmasq가 {name} 질의에 응답하지 않았습니다({answer}). 차단 목록 {cat}의 규칙 "{rule}"과 일치합니다.',
  'sv.whyFw': '커널 nftables 규칙이 이 패킷을 버렸습니다({title}). 방화벽 로그에서 읽은 기록입니다.',
  'sv.whyUnblock': '{ip}의 격리가 해제되었습니다(사용자: {user}).', 'sv.whyIpsDrop': '인라인 IPS 모드에서 Suricata가 이 패킷을 직접 버렸습니다(action: blocked).',
  'sv.qTitle': '격리된 주소', 'sv.qSub': '주소 전체(fac_block) · PC와 서버의 짝(fac_cut) · 앱 세트', 'sv.qPair': '{client}와 {ip} 사이만 끊음. 다른 PC는 이 서버를 쓸 수 있습니다.', 'sv.qEmpty': '격리된 주소가 없습니다', 'sv.qEmptyText': '능동 대응이 공격자를 차단하거나 직접 주소를 차단하면 여기에 나타납니다.',
  'sv.qManual': '주소 직접 차단', 'sv.qIp': 'IP 주소', 'sv.qTimeout': '기간', 'sv.qPerm': '영구', 'sv.qBlockBtn': '차단', 'sv.qLeft': '남음', 'sv.qCounters': '차단 규칙 카운터',
  'sv.qReason': '사유', 'sv.qSet': '세트', 'sv.qSince': '시작', 'sv.qKernelOnly': '커널에만 있는 항목', 'sv.unknownApp': '알 수 없음', 'sv.notInKernel': '커널 세트에 없음(룰셋 미적용?)',
  'sv.sidUnknown': '–',
});
registerStrings('en', {
  'sv.why': 'Why did this happen?', 'sv.flow': 'Flow tuple', 'sv.eve': 'EVE fields', 'sv.rule': 'Rule', 'sv.openRule': 'Open rule in IDS/IPS', 'sv.block': 'Block {ip}', 'sv.unblock': 'Unblock {ip}',
  'sv.blocked': '{ip} quarantined for {sec} s', 'sv.unblocked': '{ip} unblocked', 'sv.sessions': 'Sessions of this address', 'sv.simulate': 'Replay in simulator',
  'sv.ctMatch': 'Matched a kernel conntrack entry: what the client sent vs. what the server received', 'sv.ctNone': 'The conntrack entry for this flow is gone (connection ended). Showing the tuple Suricata saw.',
  'sv.idsSaw': 'Packet seen by Suricata', 'sv.whyAlert': 'Suricata rule {sid} ({src}) matched while inspecting a copy of {proto} traffic on {iface}: "{msg}".',
  'sv.whyApp': 'An application-control rule identified {app} ({how}). The action configured for this app is "{action}".',
  'sv.whyBlockMeta': 'The rule carries fac_action block metadata, so active response put {ip} into {set} ({timeout}). From then on its traffic is dropped at the top of the forward chain.',
  'sv.whyBlockApp': 'The app is set to block, so the server address {ip} was learned into {set}. The app_control chain rejects connections to it.',
  'sv.whyBlocked': '{ip} is quarantined in {set} right now ({left} left).', 'sv.whyNoBlock': 'This alert matched none of the block conditions (metadata, SID list, severity threshold, category), so it was only recorded.',
  'sv.whyDns': 'dnsmasq refused to resolve {name} ({answer}). It matched rule "{rule}" of block list {cat}.',
  'sv.whyFw': 'A kernel nftables rule dropped this packet ({title}). Read from the firewall log.',
  'sv.whyUnblock': '{ip} was released from quarantine (by {user}).', 'sv.whyIpsDrop': 'In inline IPS mode Suricata dropped this packet itself (action: blocked).',
  'sv.qTitle': 'Quarantined addresses', 'sv.qSub': 'whole address (fac_block) · one PC and one server (fac_cut) · app sets', 'sv.qPair': 'Only {client} is cut off from {ip}. Other PCs can still use this server.', 'sv.qEmpty': 'No quarantined addresses', 'sv.qEmptyText': 'Addresses appear here when active response blocks an attacker, or when you block one yourself.',
  'sv.qManual': 'Block an address', 'sv.qIp': 'IP address', 'sv.qTimeout': 'Duration', 'sv.qPerm': 'permanent', 'sv.qBlockBtn': 'Block', 'sv.qLeft': 'left', 'sv.qCounters': 'Block rule counters',
  'sv.qReason': 'Reason', 'sv.qSet': 'Set', 'sv.qSince': 'Since', 'sv.qKernelOnly': 'Kernel-only entries', 'sv.unknownApp': 'unknown', 'sv.notInKernel': 'not in the kernel set (ruleset not applied?)',
  'sv.sidUnknown': '–',
});

export async function blockIp(ip, { timeout = 3600, reason = 'manual' } = {}) {
  const r = await api.post('/security/blocks', { target: target.get(), ip, timeout, reason });
  toast(t('sv.blocked', { ip, sec: timeout || '∞' }), 'ok');
  return r;
}
/** client: release only the pair of this PC and the server (without it, every entry of the address in the set) */
export async function unblockIp(ip, set, client) {
  const q = [set && 'set=' + encodeURIComponent(set), client && 'client=' + encodeURIComponent(client)].filter(Boolean).map((x) => '&' + x).join('');
  const r = await api.del(`/security/blocks/${encodeURIComponent(ip)}?target=${target.get()}${q}`);
  toast(t('sv.unblocked', { ip: pairOf({ ip, client }) }), 'ok');
  return r;
}


function whyText(e, blocks, rule) {
  const r = e.raw || {};
  const d = r.data || {};
  const parts = [];
  const here = [r.src, r.dst, d.source_ip].map(sameAddr);
  const blk = (ip) => (blocks?.active || []).find((b) => sameAddr(b.ip) === sameAddr(ip) && (!b.client || here.includes(sameAddr(b.client))));
  const left = (b) => (b.expires ? relTime(b.expires - Date.now() / 1000) : t('sv.qPerm'));
  if (e.engine === 'nftables') parts.push(t('sv.whyFw', { title: e.title }));
  else if (e.kind === 'dns_block') parts.push(t('sv.whyDns', { name: r.name, answer: r.answer || 'NXDOMAIN', cat: r.category || '–', rule: r.rule || r.name }));
  else if (e.kind === 'unblock') parts.push(t('sv.whyUnblock', { ip: r.src, user: d.user || 'system' }));
  else if (e.kind === 'block' || e.kind === 'app_block') {
    parts.push(e.kind === 'app_block' ? t('sv.whyBlockApp', { ip: r.src, set: r.action }) : t('sv.whyBlockMeta', { ip: pairOf({ ip: r.src, client: r.dst }), set: r.action, timeout: d.timeout ? d.timeout + 's' : t('sv.qPerm') }));
  } else {
    const how = [d.app_proto, d.host || d.sni || d.rrname].filter(Boolean).join(' ');
    if (e.kind === 'app') parts.push(t('sv.whyApp', { app: r.app || t('sv.unknownApp'), how: how || 'SNI/DNS', action: rule?.appAction || 'monitor' }));
    else parts.push(t('sv.whyAlert', { sid: r.sid || '?', src: rule?.source || 'rules', iface: d.iface || '?', proto: (d.app_proto || r.proto || '').toUpperCase(), msg: r.signature || '' }));
    if (r.action === 'blocked') parts.push(t('sv.whyIpsDrop'));
    const b = blk(r.src) || blk(r.dst) || (d.source_ip && blk(d.source_ip));
    if (b) parts.push(t('sv.whyBlocked', { ip: pairOf(b), set: b.set, left: left(b) }));
    else if (e.kind === 'alert' && d.fac_action !== 'block' && !rule?.block) parts.push(t('sv.whyNoBlock'));
  }
  return parts;
}

function findSession(sessions, f) {
  if (!f || !f.src) return null;
  const s = String(f.sport ?? ''), dp = String(f.dport ?? '');
  return sessions.find((x) => (x.orig.src === f.src && String(x.orig.sport) === s && ((x.orig.dst === f.dst && String(x.orig.dport) === dp) || (x.reply?.src === f.dst && String(x.reply?.sport) === dp))))
    || sessions.find((x) => x.reply?.src === f.src && String(x.reply?.sport) === s && x.reply?.dst === f.dst)
    || null;
}

const EVE_KEYS = ['app_proto', 'host', 'url', 'method', 'user_agent', 'status', 'sni', 'rrname', 'rrtype', 'iface', 'flow_id', 'source_ip', 'target_ip', 'fac_action', 'reason', 'timeout', 'user', 'applied'];

export async function openThreatEvent(e, { onChange } = {}) {
  const tg = target.get();
  const r = e.raw || {};
  const d = r.data || {};
  const src = r.src || hostOf(e.src), dst = r.dst || hostOf(e.dst);
  const whyBox = h('div.why'), flowBox = h('div', h('div.skeleton', { style: { width: '80%' } })), actions = h('div.row.wrap', { style: { gap: '6px' } });
  const sevChip = chip(sevLabel(e.severity), e.severity === 1 ? 'drop' : e.severity === 2 ? 'warn' : 'info');
  const eveRows = e.engine === 'dnsmasq' ? Object.entries(r).filter(([, v]) => v != null && v !== '')
    : EVE_KEYS.filter((k) => d[k] != null && d[k] !== '').map((k) => [k, String(d[k])]);
  const body = h('div.stack', { style: { gap: '14px' } },
    h('div.row.wrap', { style: { gap: '6px' } }, h('span.ev-kind', { style: { '--kc': KIND_COLOR[e.kind] || 'var(--text-3)' } }, t('ev.' + e.kind)), sevChip,
      e.action ? chip(e.action, e.action === 'blocked' || /^fac_(block|cut)|^app_/.test(e.action) ? 'drop' : 'plain') : null, e.engine ? chip(e.engine, 'plain') : null,
      h('span.faint', { style: { marginLeft: 'auto', fontSize: '12px' } }, fmtTime(e.time))),
    h('section', h('div.mini-h', t('sv.why')), whyBox),
    h('section', h('div.mini-h', t('sv.flow')), flowBox),
    r.sid ? h('section', h('div.mini-h', t('sv.rule')), h('div.rule-ref', h('span.mono', `sid:${r.sid}`), h('span', r.signature || ''), h('a', { href: `#/ids?sid=${r.sid}` }, t('sv.openRule')))) : null,
    eveRows.length ? h('section', h('div.mini-h', t('sv.eve')), h('dl.kv.eve', eveRows.flatMap(([k, v]) => [h('dt.mono', k), h('dd.mono', String(v))]))) : null,
    h('section', actions),
    cliBox([nsCmd(`nft list set inet fac fac_block4`, tg), r.sid ? `grep -h 'sid:${r.sid};' <data>/suricata/${tg}/rules/*.rules` : null,
      `jq 'select(.alert.signature_id==${r.sid || 0})' <data>/suricata/${tg}/log/eve.json`].filter(Boolean)));
  const dr = openDrawer({ title: e.title, body, width: '560px' });

  let blocks = null, rule = null, sessions = [];
  const [bR, rR, sR] = await Promise.allSettled([
    api.get('/security/blocks?target=' + tg),
    r.sid ? api.get('/security/rules?sid=' + r.sid) : Promise.resolve(null),
    api.get('/sessions?target=' + tg)]);
  if (bR.status === 'fulfilled') blocks = bR.value;
  if (rR.status === 'fulfilled' && rR.value) rule = rR.value.rules?.[0] || null;
  if (sR.status === 'fulfilled') sessions = sR.value.sessions || [];
  if (e.kind === 'app' && e.app) {
    try { const apps = await api.get('/security/apps'); const a = apps.apps.find((x) => x.id === e.app); if (a) rule = { ...(rule || {}), appAction: a.action || 'monitor' }; } catch { /* optional */ }
  }
  put(whyBox, whyText(e, blocks, rule).map((p) => h('p', p)));

  const f = e.flow && e.flow.src ? e.flow : null;
  const ses = findSession(sessions, f);
  if (ses) put(flowBox, h('p.faint.sm', t('sv.ctMatch')), tupleViz(ses, { compact: true }));
  else if (f) put(flowBox, h('p.faint.sm', t('sv.ctNone')), natViz({ before: f, after: f, compact: true, labels: { before: t('sv.idsSaw'), after: t('sv.idsSaw') } }));
  else put(flowBox, h('div.mono', `${e.src} → ${e.dst}`));

  // actions: block / unblock per side
  const active = blocks?.active || [];
  const ipBtns = [...new Set([src, dst, d.source_ip].filter((x) => x && /^[0-9a-f.:]+$/i.test(x)))].map((ip) => {
    const b = active.filter((x) => sameAddr(x.ip) === sameAddr(ip));
    if (b.length) return btn(t('sv.unblock', { ip }), { sm: true, icon: 'check', onclick: async () => { for (const x of b) await unblockIp(ip, x.set); dr.close(); onChange && onChange(); } });
    return btn(t('sv.block', { ip }), { sm: true, kind: 'danger', icon: 'shield', onclick: async () => { await blockIp(ip); dr.close(); onChange && onChange(); } });
  });
  const f0 = f || {};
  put(actions, ipBtns,
    src ? btn(t('sv.sessions'), { sm: true, icon: 'sessions', onclick: () => { dr.close(); navigate('#/sessions?q=' + encodeURIComponent(src)); } }) : null,
    f0.dst && f0.dport ? btn(t('sv.simulate'), { sm: true, icon: 'sim', onclick: () => { dr.close(); navigate(`#/simulator?src=${encodeURIComponent(f0.src)}&dst=${encodeURIComponent(f0.dst)}&proto=${f0.proto || 'tcp'}&dport=${f0.dport}`); } }) : null);
  return dr;
}

/* ------------------------------------------------------------------ quarantine panel */
export function quarantinePanel(ctx, { compact = false, onChange } = {}) {
  const tg = target.get();
  const list = h('div.qlist');
  const counters = h('div.qcount');
  const ipIn = input('', { class: 'input mono sm', placeholder: '198.51.100.7', 'aria-label': t('sv.qIp') });
  const toSel = select([[600, '10 min'], [3600, '1 h'], [86400, '24 h'], [0, t('sv.qPerm')]], 3600, { class: 'select sm', 'aria-label': t('sv.qTimeout') });
  const form = h('form.qform', { onsubmit: (ev) => { ev.preventDefault(); go.click(); } }, ipIn, toSel);
  const go = btn(t('sv.qBlockBtn'), { sm: true, kind: 'danger', icon: 'shield', onclick: async () => {
    const ip = ipIn.getValue();
    if (!ip) return;
    await blockIp(ip, { timeout: Number(toSel.value) });
    ipIn.value = '';
    await reload(); onChange && onChange();
  } });
  form.append(go);
  async function reload() {
    let b;
    try { b = await api.get('/security/blocks?target=' + tg); } catch (e) { put(list, h('p.faint', errMsg(e))); return; }
    if (!ctx.isCurrent()) return;
    const act = (b.active || []).slice().sort((x, y) => (y.since || 0) - (x.since || 0));
    put(list, act.length ? act.map((x) => {
      const left = x.expires ? x.expires - Date.now() / 1000 : null;
      const frac = x.timeout && left != null ? Math.max(0, Math.min(1, left / x.timeout)) : 1;
      return h('div.qrow', { dataset: { ip: x.ip } },
        h('div.qwho', h('span.qip.mono', x.client ? { title: t('sv.qPair', x) } : {}, pairOf(x)),
        h('span.qmeta', h('span', { class: /^app_/.test(x.set) ? 'qset app' : 'qset' }, x.set), h('span.faint', x.app ? x.app : x.reason), x.in_kernel === false ? h('span.chip.warn', { title: t('sv.notInKernel') }, '!') : null)),
        h('span.qleft', { title: x.expires ? fmtTime(x.expires) : t('sv.qPerm') }, h('i', { style: { width: frac * 100 + '%' } }), h('span', left != null ? relTime(left) : '∞')),
        iconBtn('x', t('sv.unblock', { ip: pairOf(x) }), async () => { await unblockIp(x.ip, x.set, x.client); await reload(); onChange && onChange(); }));
    }) : empty(t('sv.qEmpty'), compact ? '' : t('sv.qEmptyText'), null, { small: true }));
    const cs = Object.entries(b.counters || {});
    put(counters, cs.length ? h('div', h('div.mini-h', t('sv.qCounters')), h('div.qc-row', cs.map(([k, v]) => h('span.qc', { title: `${v.chain} · ${v.rules} rule(s)` }, h('span.mono', k.replace('fac:ips:', '')), h('b', fmtNum(v.packets)))))) : null);
  }
  const el = h('div.quarantine', list, counters, compact ? null : h('div', h('div.mini-h', t('sv.qManual')), form));
  reload();
  return { el, reload };
}
