/* Shared helpers for the v0.2 engine pages (IDS/IPS, App control, DNS filter, VPN, QoS, Reports, Threats).
 *
 * Usage
 *   import { saveSection, poller, engineBar, capBadge, relTime, ago, nsCmd, rangePicker, metaRow } from '../components/engines.js';
 *   await saveSection('ips', body)       PUT /api/settings/<name>, falls back to GET /config + PUT /config when the
 *                                        backend has no singleton endpoint for that block (ips, app_control, analytics).
 *   poller(ctx, fn, ms)                  run fn now and every ms while the page is current and the tab visible.
 *   engineBar([{label, state:'ok'|'warn'|'bad'|'off', text, title}...])   the LED status row under a page head.
 *   capBadge(ok, label, title)           capability badge: LED + text (never colour alone), crossed out when missing.
 *   relTime(sec) / ago(epoch)            "12s" / "3m ago"
 *   nsCmd(cmd)                           prefix "ip netns exec fac-fw " in the lab, for CLI disclosures.
 *   rangePicker(value, onChange, opts)   1h | 6h | 24h | 7d segmented control.
 *   applyHint(text?)                     callout with a link to validate/apply after a candidate change.
 *   parseSyslogTime('Dec  5 10:11:53')   -> epoch seconds (this year).
 */
import { h, t, registerStrings } from '../core.js';
import { api, target } from '../api.js';
import { invalidateConfig, refreshApply } from '../state.js';
import { icon } from './icons.js';
import { btn } from './ui.js';
import { validateNow, applyDialog } from './applyflow.js';

registerStrings('ko', {
  'eng.applyHint': '후보 구성에 저장했습니다. 검증 → 적용하면 실제 엔진에 반영됩니다.', 'eng.validate': '검증', 'eng.apply': '적용',
  'eng.ago': '{t} 전', 'eng.now': '방금', 'eng.never': '없음', 'eng.r1h': '1시간', 'eng.r6h': '6시간', 'eng.r24h': '24시간', 'eng.r7d': '7일', 'eng.r30d': '30일',
  'eng.notInstalled': '{name}이(가) 설치되어 있지 않습니다', 'eng.installHint': '설치: {cmd}', 'eng.labOnly': '실습 랩 대상에서만 사용할 수 있습니다.',
  'eng.labNeeded': '실습 랩이 필요합니다', 'eng.labNeededText': '실습 랩을 만들고 상단의 대상을 "실습 랩"으로 바꾸면 실제 트래픽으로 확인할 수 있습니다.',
  'eng.missing': '없음', 'eng.available': '사용 가능', 'eng.fallback': '대체 사용', 'eng.candidate': '후보 구성', 'eng.running': '실행 구성',
});
registerStrings('en', {
  'eng.applyHint': 'Saved to the candidate configuration. Validate and apply to change the real engine.', 'eng.validate': 'Validate', 'eng.apply': 'Apply',
  'eng.ago': '{t} ago', 'eng.now': 'just now', 'eng.never': 'never', 'eng.r1h': '1 h', 'eng.r6h': '6 h', 'eng.r24h': '24 h', 'eng.r7d': '7 d', 'eng.r30d': '30 d',
  'eng.notInstalled': '{name} is not installed', 'eng.installHint': 'Install: {cmd}', 'eng.labOnly': 'Available on the Practice Lab target only.',
  'eng.labNeeded': 'Needs the Practice Lab', 'eng.labNeededText': 'Build the Practice Lab and switch the target to "Practice Lab" to try it with real traffic.',
  'eng.missing': 'missing', 'eng.available': 'available', 'eng.fallback': 'fallback', 'eng.candidate': 'candidate', 'eng.running': 'running',
});

export const SINGLETON_FALLBACK = new Set(['ips', 'app_control', 'analytics']);

/** Save one top-level config block into the candidate. */
export async function saveSection(name, body) {
  let r;
  if (!SINGLETON_FALLBACK.has(name)) {
    try { r = await api.put('/settings/' + name, body); } catch (e) { if (e.status !== 404) throw e; r = null; }
  }
  if (!r) {
    const cfg = await api.get('/config');
    cfg[name] = body;
    r = await api.put('/config', cfg);
  }
  invalidateConfig();
  refreshApply();
  return r;
}

/** Poll fn every ms while the page is current; returns a trigger to run it now. */
export function poller(ctx, fn, ms) {
  let busyRun = false;
  const run = async () => {
    if (busyRun || !ctx.isCurrent()) return;
    busyRun = true;
    try { await fn(); } catch (e) { console.warn('poll', e); } finally { busyRun = false; }
  };
  run();
  ctx.every(ms, run);   // run() itself skips while the previous read is on its way
  return run;
}

export function relTime(sec) {
  if (sec == null || !isFinite(sec)) return '–';
  sec = Math.max(0, Math.round(sec));
  if (sec < 60) return sec + 's';
  if (sec < 3600) return Math.floor(sec / 60) + 'm';
  if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
  return Math.floor(sec / 86400) + 'd';
}
export function ago(epoch) {
  if (!epoch) return t('eng.never');
  const s = Date.now() / 1000 - epoch;
  return s < 3 ? t('eng.now') : t('eng.ago', { t: relTime(s) });
}

const LED = { ok: '●', warn: '▲', bad: '■', off: '○' };
export function engineBar(items) {
  return h('div.engbar', { role: 'list' }, items.filter(Boolean).map((it) => h('div.engbar-item', { role: 'listitem', title: it.title || null, dataset: { k: it.k || null } },
    h('span.led', { class: it.state === 'off' ? null : it.state, 'aria-hidden': 'true' }, LED[it.state] || ''),
    h('span.engbar-lbl', it.label), it.text != null ? h('b', it.text) : null)));
}

export function capBadge(ok, label, title) {
  return h('span.capb', { class: ok === true ? 'ok' : ok === 'fallback' ? 'fb' : 'no', title: title || null },
    h('span.capb-i', ok === true ? '✓' : ok === 'fallback' ? '↺' : '✕'), label);
}

export const nsCmd = (cmd, tg = target.get()) => (tg === 'lab' ? 'ip netns exec fac-fw ' : '') + cmd;

export function rangePicker(value, onChange, { ranges = ['1h', '6h', '24h', '7d'] } = {}) {
  const el = h('div.seg.range', { role: 'group', 'aria-label': 'range' });
  const paint = () => el.replaceChildren(...ranges.map((r) => h('button', { type: 'button', 'aria-pressed': String(r === value), dataset: { range: r },
    onclick: () => { value = r; paint(); onChange(r); } }, t('eng.r' + r))));
  paint();
  el.getValue = () => value;
  return el;
}

export function applyHint(text) {
  return h('div.apply-hint', icon('info'), h('span', text || t('eng.applyHint')), h('span.grow'),
    btn(t('eng.validate'), { sm: true, onclick: () => validateNow() }), btn(t('eng.apply'), { sm: true, kind: 'primary', onclick: () => applyDialog() }));
}

const MON = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
export function parseSyslogTime(s) {
  if (typeof s === 'number') return s;
  const m = /^([A-Z][a-z]{2})\s+(\d+)\s+(\d+):(\d+):(\d+)/.exec(s || '');
  if (!m) { const d = Date.parse(s); return isNaN(d) ? null : d / 1000; }
  const now = new Date();
  const d = new Date(now.getFullYear(), MON[m[1]] ?? 0, +m[2], +m[3], +m[4], +m[5]);
  if (d - now > 86400000) d.setFullYear(now.getFullYear() - 1);
  return d / 1000;
}

/** Key/value grid for a status card. rows: [[label, value], ...] */
export function kvGrid(rows) {
  return h('dl.kv', rows.filter(Boolean).flatMap(([k, v]) => [h('dt', k), h('dd', v ?? '–')]));
}

/** "Section" heading inside a panel. */
export const miniH = (text, extra) => h('div.mini-h', text, extra || null);

/** Whether the current target is the lab and the lab is up. */
export async function labState() {
  if (target.get() !== 'lab') return { lab: false, up: false };
  try { const l = await api.get('/lab'); return { lab: true, up: !!l.up, info: l }; } catch { return { lab: true, up: false }; }
}
