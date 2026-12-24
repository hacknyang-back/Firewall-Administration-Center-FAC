/* Threat event feed: one stream for every security engine.
 *
 * Event shape (generic, engine-agnostic):
 *   { time: epochSeconds|ISO, kind: 'alert'|'block'|'dns_block'|'app_block', severity: 1|2|3 (1 = critical),
 *     src: '1.2.3.4:5555', dst: '5.6.7.8:80', title: 'ET SCAN ...', detail: 'policy #90 · ens35→ens34',
 *     engine?: 'nftables'|'suricata'|'dnsmasq'|'appctrl', proto?: 'TCP', ref?: '#/policies' }
 *
 * Usage
 *   const feed = eventFeed({ max: 40, onSelect: (ev) => ..., filters: true });
 *   el.append(feed.el); feed.update(events);
 *   const events = await collectEvents(api, target.get());   // all sources merged, newest first
 *
 * v0.2 sources (registered below, target-aware, merged + de-duplicated by `key`):
 *   fwlog     /api/logs/firewall                 kernel log drops            -> kind 'block'  engine 'nftables'
 *   security  /api/security/alerts?kind=all      Suricata alerts + app hits  -> 'alert' | 'app'   (incremental since_id cache)
 *   response  /api/analytics/events?kinds=block,unblock   active response / manual quarantine -> 'block' | 'app_block' | 'unblock'
 *   dns       /api/dns/queries?status=blocked    dnsmasq refused lookups     -> 'dns_block'
 * Falls back to the legacy /api/ids/alerts when /api/security/* is missing. Add more with registerEventSource({id, load}).
 * Extra event fields (v0.2): id, key, sid, app, flow {src,sport,dst,dport,proto}, raw (engine row).
 */
import { h, t, registerStrings } from '../core.js';
import { icon } from './icons.js';
const put = (el, ...k) => el.replaceChildren(...k.flat().filter((x) => x != null && x !== false));

registerStrings('ko', {
  'ev.alert': 'IDS 경보', 'ev.block': '차단', 'ev.dns_block': 'DNS 차단', 'ev.app_block': '앱 차단',
  'ev.all': '전체', 'ev.live': '실시간', 'ev.paused': '일시정지', 'ev.none': '아직 보안 이벤트가 없습니다',
  'ev.noneText': '기본 차단이나 로그가 켜진 차단 정책에 걸린 패킷, IDS 경보가 여기에 실시간으로 쌓입니다.',
  'ev.app': '앱 탐지', 'ev.unblock': '차단 해제', 'ev.unblocked': '차단 해제: {ip}', 'ev.quarantine': '격리: {ip}', 'ev.dnsBlocked': 'DNS 차단: {name}',
  'ev.missed': '경보가 너무 많아 심각하지 않은 {n}건은 목록에서 뺐습니다. 위쪽 개수와 보고서는 전부 센 값입니다.',
  'ev.failed': '읽지 못한 기록이 있습니다: {list}. 목록이 전부가 아닙니다.', 'ev.src.fwlog': '방화벽 로그', 'ev.src.security': 'IDS 경보', 'ev.src.response': '격리 기록', 'ev.src.dns': 'DNS 질의',
  'ev.defaultDrop': '기본 차단', 'ev.policyDrop': '정책 #{id} 차단', 'ev.policyAccept': '정책 #{id} 허용(로그)', 'ev.sev1': '심각', 'ev.sev2': '높음', 'ev.sev3': '보통',
});
registerStrings('en', {
  'ev.alert': 'IDS alert', 'ev.block': 'Block', 'ev.dns_block': 'DNS block', 'ev.app_block': 'App block',
  'ev.all': 'All', 'ev.live': 'Live', 'ev.paused': 'Paused', 'ev.none': 'No security events yet',
  'ev.noneText': 'Packets stopped by the default drop or by logged deny policies, and IDS alerts, stream in here.',
  'ev.app': 'App hit', 'ev.unblock': 'Unblock', 'ev.unblocked': 'Unblocked {ip}', 'ev.quarantine': 'Quarantined {ip}', 'ev.dnsBlocked': 'DNS blocked: {name}',
  'ev.missed': 'Too many alerts: {n} less severe ones are left out of this list. The counts above and the reports include all of them.',
  'ev.failed': 'Could not read: {list}. This list is not complete.', 'ev.src.fwlog': 'firewall log', 'ev.src.security': 'IDS alerts', 'ev.src.response': 'quarantine log', 'ev.src.dns': 'DNS queries',
  'ev.defaultDrop': 'Default drop', 'ev.policyDrop': 'Policy #{id} drop', 'ev.policyAccept': 'Policy #{id} accept (logged)', 'ev.sev1': 'Critical', 'ev.sev2': 'High', 'ev.sev3': 'Medium',
});

export const KINDS = ['alert', 'block', 'app', 'app_block', 'dns_block'];
export const KIND_ICON = { alert: 'ids', block: 'shield', dns_block: 'dns', app_block: 'app', app: 'app', unblock: 'check' };
export const KIND_COLOR = { alert: 'var(--ips)', block: 'var(--deny)', dns_block: 'var(--info)', app_block: 'var(--warn)', app: 'var(--cat-7)', unblock: 'var(--ok)' };

export function toEpoch(v) {
  if (v == null || v === '') return null;
  if (typeof v === 'number') return v > 1e12 ? v / 1000 : v;
  const s = String(v).replace(/,(\d+)/, '.$1');
  const d = Date.parse(s);
  return isNaN(d) ? null : d / 1000;
}
/** "address:port" as text; an IPv6 address gets brackets, or its last group would look like the port. */
export const endpoint = (ip, port) => (!ip ? '–' : !port ? String(ip) : `${String(ip).includes(':') ? `[${ip}]` : ip}:${port}`);
/** The address of such a text. */
export const hostOf = (ep) => { const s = String(ep || ''); return /^\[(.+)\]/.exec(s)?.[1] || (s.split(':').length === 2 ? s.split(':')[0] : s); };
/** One spelling per address, so 2001:DB8:0::5 finds 2001:db8::5. */
/** A block of one PC towards one server (it has a client) or of an address. */
export const pairOf = (b) => (b.client ? `${b.client} ↔ ${b.ip}` : b.ip);
export function sameAddr(ip) {
  const s = String(ip || '').trim();
  if (!s.includes(':')) return s;
  try { return new URL(`http://[${s}]`).hostname.slice(1, -1); } catch { return s; }
}
const ts = (raw) => (raw || '').match(/^\S+/)?.[0];

/** Kernel firewall log (/api/logs/firewall entries) -> events. Accepts with logging stay as low-severity "alert"-free notes and are skipped. */
export function eventsFromFwlog(entries = []) {
  return entries.filter((e) => e.action === 'drop' || e.action === 'reject').map((e) => ({
    time: toEpoch(e.time) ?? toEpoch(ts(e.raw)),
    kind: 'block', severity: e.policy_id ? 2 : 3, engine: 'nftables', proto: e.proto,
    src: endpoint(e.src || '?', e.spt), dst: endpoint(e.dst || '?', e.dpt),
    title: e.policy_id ? t('ev.policyDrop', { id: e.policy_id }) : t('ev.defaultDrop'),
    detail: `${e.proto || ''} ${e.in || '–'} → ${e.out || 'local'}`.trim(), ref: e.policy_id ? '#/policies' : '#/fwlog', raw: e,
  }));
}

/** Suricata EVE alerts (/api/ids/alerts) -> events. */
export function eventsFromIds(alerts = []) {
  return alerts.map((a) => ({
    time: toEpoch(a.time), kind: a.action === 'blocked' ? 'block' : 'alert', severity: a.severity || 3, engine: 'suricata', proto: a.proto,
    src: endpoint(a.src, a.sport), dst: endpoint(a.dst, a.dport),
    title: a.signature || 'alert', detail: [a.category, a.app, a.sid ? 'sid ' + a.sid : ''].filter(Boolean).join(' · '), ref: '#/threats', raw: a,
  }));
}

/** /api/security/alerts or /api/analytics/events row -> event. */
export function eventFromRow(r) {
  const flow = { src: r.src, sport: r.sport, dst: r.dst, dport: r.dport, proto: r.proto };
  const d = r.data || {};
  const base = { id: r.id, key: 'db:' + r.id, time: r.ts, sid: r.sid, app: r.app, flow, raw: r, engine: 'suricata', proto: r.proto,
    src: endpoint(r.src, r.sport), dst: endpoint(r.dst, r.dport), category: r.category, action: r.action };
  if (r.kind === 'block' || r.kind === 'unblock') {
    const unb = r.kind === 'unblock';
    const who = pairOf({ ip: r.src, client: r.dst });
    const appSet = /^app_/.test(r.action || '');
    return { ...base, kind: unb ? 'unblock' : appSet ? 'app_block' : 'block', severity: unb ? 3 : 2, engine: appSet ? 'appctl' : 'ips',
      title: unb ? t('ev.unblocked', { ip: who }) : t('ev.quarantine', { ip: who }) + (r.signature && r.signature !== 'unblock' ? ' · ' + r.signature : ''),
      detail: [r.action, d.reason, d.timeout ? d.timeout + 's' : null, d.user].filter(Boolean).join(' · '), ref: '#/threats?ip=' + encodeURIComponent(r.src || '') };
  }
  return { ...base, kind: r.kind === 'app' ? 'app' : (r.action === 'blocked' ? 'block' : 'alert'), severity: r.severity || 3,
    engine: r.kind === 'app' ? 'appctl' : 'suricata', title: r.signature || r.kind,
    detail: [r.category, d.app_proto, d.host || d.rrname || d.sni, r.sid ? 'sid ' + r.sid : ''].filter(Boolean).join(' · '),
    ref: r.kind === 'app' ? '#/appctrl?app=' + encodeURIComponent(r.app || '') : '#/ids?sid=' + (r.sid || '') };
}

const MON = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
function syslogTime(s) {
  const m = /^([A-Z][a-z]{2})\s+(\d+)\s+(\d+):(\d+):(\d+)/.exec(s || '');
  if (!m) return toEpoch(s);
  const now = new Date();
  const d = new Date(now.getFullYear(), MON[m[1]] ?? 0, +m[2], +m[3], +m[4], +m[5]);
  if (d - now > 86400000) d.setFullYear(now.getFullYear() - 1);
  return d / 1000;
}
/** dnsmasq blocked queries (/api/dns/queries?status=blocked) -> events. */
export function eventsFromDns(rows = []) {
  return (Array.isArray(rows) ? rows : rows.queries || []).filter((q) => q.status === 'blocked').map((q) => ({
    key: `dns:${q.time}|${q.client}|${q.name}|${q.type}`, time: syslogTime(q.time), kind: 'dns_block', severity: q.category === 'malware' || q.category === 'phishing' ? 1 : 3,
    engine: 'dnsmasq', proto: 'dns', src: q.client || '?', dst: q.name, title: t('ev.dnsBlocked', { name: q.name }),
    detail: [q.type, q.category, q.rule ? 'rule ' + q.rule : null, q.answer].filter(Boolean).join(' · '), ref: '#/dns?q=' + encodeURIComponent(q.name), raw: q,
  }));
}

// incremental cache for the security alert stream (poll with since_id)
const ALERT_CACHE = {};
const KEEP_ROWS = 1500;
async function loadSecurity(api, tg) {
  const c = ALERT_CACHE[tg] || (ALERT_CACHE[tg] = { last: 0, rows: [], missed: 0 });
  const since = c.last;
  let d;
  try { d = await api.get(`/security/alerts?target=${tg}&kind=all&limit=500${c.last ? '&since_id=' + c.last : ''}`); }
  catch (e) {
    if (e.status === 404) return api.get('/ids/alerts?limit=300').then((x) => eventsFromIds(x.alerts));
    throw e;
  }
  const fresh = (d.alerts || []).filter((r) => r.id > c.last);
  if (c.last === since) c.missed += d.missed || 0;   // not when another read already brought the same rows
  if (fresh.length) {
    c.rows = [...fresh, ...c.rows];
    c.last = Math.max(c.last, d.last_id || 0, ...fresh.map((r) => r.id));
    if (c.rows.length > KEEP_ROWS) {   // a flood of small alerts must not push out the serious ones
      const keep = new Set([...c.rows].sort((a, b) => (a.severity || 3) - (b.severity || 3) || b.id - a.id).slice(0, KEEP_ROWS));
      c.missed += c.rows.length - KEEP_ROWS;
      c.rows = c.rows.filter((r) => keep.has(r));
    }
  }
  const events = c.rows.map(eventFromRow);
  events.missed = c.missed;
  return events;
}

const SOURCES = [
  { id: 'fwlog', load: (api, tg) => api.get(`/logs/firewall?limit=300&target=${tg}`).then((d) => { if (d.error) throw new Error(d.error); return eventsFromFwlog(d.entries); }) },
  { id: 'security', load: loadSecurity },
  { id: 'response', load: (api, tg) => api.get(`/analytics/events?target=${tg}&kinds=block,unblock&limit=300`).then((d) => (d.events || []).map(eventFromRow)) },
  { id: 'dns', load: (api, tg) => api.get(`/dns/queries?target=${tg}&status=blocked&limit=300`).then(eventsFromDns) },
];
export function registerEventSource(src) { if (!SOURCES.find((s) => s.id === src.id)) SOURCES.push(src); }
export function eventSources() { return SOURCES.map((s) => s.id); }

export async function collectEvents(api, tg) {
  const res = await Promise.allSettled(SOURCES.map((s) => s.load(api, tg)));
  const seen = new Set();
  const events = res.flatMap((r) => (r.status === 'fulfilled' ? r.value : [])).filter((e) => {
    if (!e.key) return true;
    if (seen.has(e.key)) return false;
    seen.add(e.key); return true;
  }).sort((a, b) => (b.time || 0) - (a.time || 0));
  events.failed = SOURCES.filter((_, i) => res[i].status === 'rejected').map((s) => s.id);   // "no events" and "could not look" differ
  events.missed = res.reduce((n, r) => n + (r.value?.missed || 0), 0);
  return events;
}

export function fmtClock(sec) {
  if (!sec) return '–';
  const d = new Date(sec * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
export function sevLabel(s) { return t('ev.sev' + Math.min(3, Math.max(1, s || 3))); }

export function eventFeed({ max = 50, onSelect, filters = true, live: liveDefault = true, dense = false } = {}) {
  let events = [], kind = '', paused = !liveDefault, seen = new Set();
  const list = h('ol.ev-list', { 'aria-live': 'polite' });
  const counts = {};
  const chips = filters ? h('div.ev-filters', [['', t('ev.all')], ...KINDS.map((k) => [k, t('ev.' + k)])].map(([k, l]) => {
    const b = h('button.ev-chip', { type: 'button', 'aria-pressed': String(k === kind), dataset: { kind: k || 'all' }, onclick: () => { kind = k; chips.querySelectorAll('button').forEach((x) => x.setAttribute('aria-pressed', String(x === b))); render(); } },
      k ? h('i', { style: { background: KIND_COLOR[k] } }) : null, l, (counts[k || 'all'] = h('span.n', '0')));
    return b;
  })) : null;
  const pauseBtn = h('button.ev-live', { type: 'button', 'aria-pressed': String(!paused), onclick: () => { paused = !paused; paintPause(); if (!paused) render(); } });
  function paintPause() { pauseBtn.setAttribute('aria-pressed', String(!paused)); put(pauseBtn, h('span.led', { class: paused ? null : 'ok' }), paused ? t('ev.paused') : t('ev.live')); }
  paintPause();
  const missed = () => (events.missed ? h('li.ev-empty.ev-failed', h('span', t('ev.missed', { n: events.missed.toLocaleString() }))) : null);
  const failed = () => (events.failed?.length ? h('li.ev-empty.ev-failed', h('span', t('ev.failed', { list: events.failed.map((x) => t('ev.src.' + x)).join(', ') }))) : null);
  function render() {
    if (chips) { counts.all.textContent = events.length; KINDS.forEach((k) => { counts[k].textContent = events.filter((e) => e.kind === k).length; }); }
    if (paused) return;
    const shown = events.filter((e) => !kind || e.kind === kind).slice(0, max);
    if (!shown.length) {
      put(list, failed(), missed(), h('li.ev-empty', h('strong', t('ev.none')), h('span', t('ev.noneText'))));
      return;
    }
    const fresh = new Set();
    put(list, failed(), missed(), ...shown.map((e) => {
      const id = e.key || `${e.time}|${e.src}|${e.dst}|${e.title}`;
      const isNew = seen.size && !seen.has(id);
      fresh.add(id);
      const sev = Math.min(3, Math.max(1, e.severity || 3));
      const li = h('li.ev', { class: [`k-${e.kind}`, isNew ? 'new' : null], style: { '--kc': KIND_COLOR[e.kind] || 'var(--text-3)' } },
        h(onSelect ? 'button.ev-btn' : 'div.ev-btn', { type: onSelect ? 'button' : null, onclick: onSelect ? () => onSelect(e) : null },
          h('span.ev-ic', icon(KIND_ICON[e.kind] || 'alert')),
          h('span.ev-main',
            h('span.ev-title', h('span.sev', { class: 's' + sev, title: sevLabel(sev) }, sevLabel(sev)), h('b', e.title)),
            h('span.ev-flow', h('span', e.src), h('span.arr', '→'), h('span', e.dst), dense ? null : h('span.ev-detail', e.detail || ''))),
          h('time.ev-time', fmtClock(e.time))));
      return li;
    }));
    seen = new Set([...seen, ...fresh]);
  }
  const el = h('div.evfeed', { class: dense ? 'dense' : null }, h('div.ev-bar', chips, h('span.grow'), pauseBtn), list);
  render();
  return { el, update(evs) { events = evs || []; render(); }, events: () => events };
}
