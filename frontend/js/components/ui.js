// Shared presentational helpers: page header, panels, chips, empty/error states,
// code blocks with nft highlighting, the "CLI" disclosure, formatters.
import { h, t, toast, navigate } from '../core.js';
import { icon } from './icons.js';

export const CAT = 'img/aegis-176.png';
export const CAT_BIG = 'img/aegis-352.png';   // sign-in and About, where it is drawn large

export function pageHead(title, desc, actions = [], { live = false, meta } = {}) {
  return h('header.page-head',
    h('div', h('div.ph-title', h('h1', title), live ? h('span.live-badge', { title: t('common.liveHint') }, h('span.live-dot', { 'aria-hidden': 'true' }), t('common.live')) : null), desc ? h('p', desc) : null, meta ? h('div.ph-meta', meta) : null),
    actions.length ? h('div.actions', actions) : null);
}

/** Scope panel: the dark "visor" instrument window used for live visuals (same look in both themes). */
export function scope(title, body, { tools = [], sub, flush = false, cls, prompt = '>_' } = {}) {
  return h('section.scope', { class: cls },
    title ? h('div.scope-head', prompt ? h('span.prompt', prompt) : null, h('h2', title), sub ? h('span.sub', sub) : null, tools.length ? h('div.tools', tools) : null) : null,
    h('div.scope-body', { class: flush ? 'flush' : null }, body));
}

export function panel(title, body, { tools = [], sub, flush = false, cls } = {}) {
  return h('section.panel', { class: cls },
    title ? h('div.panel-head', h('h2', title), sub ? h('span.sub', sub) : null, tools.length ? h('div.tools', tools) : null) : null,
    h('div.panel-body', { class: flush ? 'flush' : null }, body));
}

export function btn(label, opts = {}) {
  const { kind, icon: ic, onclick, sm, title, type = 'button', disabled, attrs = {} } = opts;
  const b = h('button.btn', { type, class: [kind, sm ? 'sm' : null], title, disabled, ...attrs }, ic ? icon(ic) : null, label);
  if (onclick) b.addEventListener('click', (e) => busy(b, () => onclick(e)));
  return b;
}

/** Re-render `box` with fn() and put the keyboard focus back on the same control (by position). */
export function keepFocus(box, fn) {
  const all = () => [...box.querySelectorAll('a[href],button,input,select,[tabindex]')];
  const i = box.contains(document.activeElement) ? all().indexOf(document.activeElement) : -1;
  fn();
  if (i >= 0) all()[i]?.focus({ preventScroll: true });
}

export function iconBtn(ic, label, onclick, cls = 'btn ghost sm') {
  return h('button', { type: 'button', class: cls, title: label, 'aria-label': label, onclick }, icon(ic));
}

// Run an async action while the button shows a spinner; errors become toasts.
export async function busy(b, fn) {
  if (b.classList.contains('busy')) return;
  b.classList.add('busy');
  try { return await fn(); } catch (e) { toast(errMsg(e), 'error'); } finally { b.classList.remove('busy'); }
}

export function errMsg(e) {
  if (!e) return t('err.unknown');
  const d = e.detail;
  if (Array.isArray(d)) return d.map((x) => (x.loc ? x.loc.filter((l) => l !== 'body').join('.') + ': ' : '') + x.msg).join('; ');
  if (d && typeof d === 'object') return JSON.stringify(d);
  return String(d || e.message || e);
}

export function chip(text, kind, title) { return h('span.chip', { class: kind, title }, text); }
export function actionChip(a) { return chip(t('action.' + a), a); }
export function tag(text) { return h('span.tag', { class: text === 'any' ? 'any' : null }, text === 'any' ? t('common.any') : text); }
export function tags(list) { return h('div.tags', (list && list.length ? list : ['any']).map(tag)); }

export function empty(title, text, action, { error = false, small = false } = {}) {
  return h('div.empty', { class: [error ? 'error' : null, small ? 'sm' : null], role: error ? 'alert' : null },
    h('span.empty-art', h('img', { src: CAT, alt: '' }), error ? h('span.empty-badge', icon('alert')) : null),
    h('h3', title), text ? h(error ? 'p.err-detail' : 'p', text) : null, action || null);
}
const ERR_TITLE = { network: 'err.netTitle', timeout: 'err.timeoutTitle', denied: 'err.deniedTitle', server: 'err.serverTitle' };
/** A read that failed, never shown as an empty result: the title says which failure it was (no connection, timeout, no permission, server error). */
export function errorState(e, retry) {
  return empty(t(ERR_TITLE[e?.kind] || 'err.title'), errMsg(e), retry ? btn(t('common.retry'), { icon: 'refresh', onclick: retry }) : null, { error: true });
}
export function loading(lines = 4) {
  return h('div.loading', { 'aria-busy': 'true', 'aria-label': t('common.loading') },
    Array.from({ length: lines }, (_, i) => h('div.skeleton', { style: { width: 90 - i * 12 + '%' } })));
}

export function callout(kind, ic, ...body) { return h('div.callout', { class: kind }, icon(ic), h('div', body)); }

export async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast(t('common.copied'), 'ok'); }
  catch {
    const ta = h('textarea', { style: { position: 'fixed', opacity: 0 } }, text);
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast(t('common.copied'), 'ok'); } catch { toast(t('err.copy'), 'error'); }
    ta.remove();
  }
}

// Syntax highlight for nft scripts / shell / ini. Input is plain text, output safe HTML.
const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const NFT_KW = new Set('table chain type hook priority policy counter log prefix comment iifname oifname ip ip6 saddr daddr tcp udp dport sport meta l4proto th ct state to queue bypass num flags delete filter nat inet define set elements packets bytes icmp'.split(' '));
export function highlight(text, lang = 'nft') {
  return text.split('\n').map((line) => {
    let s = esc(line);
    if (/^\s*#/.test(line)) return `<span class="cm">${s}</span>`;
    s = s.replace(/(&quot;.*?&quot;)/g, '<span class="str">$1</span>');
    if (lang === 'nft') {
      s = s.replace(/(<span class="str">.*?<\/span>)|\b(accept)\b|\b(drop|reject)\b|\b(dnat|snat|masquerade)\b|\b(\d+(?:\.\d+){0,3}(?:\/\d+)?)\b|(\b[a-z][a-z0-9]*\b)/g,
        (m, str, ac, dr, nt, num, word) => {
          if (str) return str;
          if (ac) return `<span class="ac">${ac}</span>`;
          if (dr) return `<span class="dr">${dr}</span>`;
          if (nt) return `<span class="nt">${nt}</span>`;
          if (num) return `<span class="num">${num}</span>`;
          if (word && NFT_KW.has(word)) return `<span class="kw">${word}</span>`;
          return m;
        });
    } else if (lang === 'ini') {
      s = s.replace(/^(\s*\[.*\])/, '<span class="kw">$1</span>').replace(/^(\s*[\w-]+)(\s*[=:])/, '<span class="nt">$1</span>$2');
    } else if (lang === 'sh') {
      s = s.replace(/^(\s*\S+)/, '<span class="kw">$1</span>');
    }
    return s;
  }).join('\n');
}

export function codeBlock(text, { lang = 'nft', wrap = false, lines = false, maxHeight } = {}) {
  const pre = h('pre.code', { class: wrap ? 'wrap' : null, style: maxHeight ? { maxHeight } : null, tabindex: 0 });
  let html = highlight(text || '', lang);
  if (lines) html = html.split('\n').map((l, i) => `<span class="ln">${i + 1}</span>${l}`).join('\n');
  pre.innerHTML = html;
  return h('div.code-wrap', h('button.btn.sm.copy', { type: 'button', onclick: () => copy(text || '') }, icon('copy'), t('common.copy')), pre);
}

// "CLI" disclosure: shows the real commands behind a GUI action.
export function cliBox(commands, { note, open = false } = {}) {
  const list = (Array.isArray(commands) ? commands : [commands]).filter(Boolean);
  return h('details.cli', { open },
    h('summary', h('span.prompt', '>_'), h('span', t('cli.equivalent')), list.length ? h('span.faint', `(${list.length})`) : null, h('span.caret', '›')),
    h('div.cli-body',
      note ? h('div.faint', note) : null,
      list.map((c) => h('div.cmd', h('code', c), h('button', { type: 'button', title: t('common.copy'), 'aria-label': t('common.copy'), onclick: () => copy(c) }, icon('copy')))),
      h('a', { href: '#/cli', onclick: (e) => { e.preventDefault(); navigate('#/cli'); } }, t('cli.openConsole'))));
}

export function tabs(items, active) {
  return h('nav.tabs', { 'aria-label': 'tabs' }, items.map(([href, label]) =>
    h('a', { href, class: href === active ? 'active' : null, 'aria-current': href === active ? 'page' : null }, label)));
}

/* ---------- formatters ---------- */
export function fmtNum(n) { return n == null ? '–' : Number(n).toLocaleString(); }
export function fmtCompact(n) {
  if (n == null) return '–';
  const a = Math.abs(n);
  if (a >= 1e9) return (n / 1e9).toFixed(1).replace(/\.0$/, '') + 'G';
  if (a >= 1e6) return (n / 1e6).toFixed(1).replace(/\.0$/, '') + 'M';
  if (a >= 1e4) return (n / 1e3).toFixed(1).replace(/\.0$/, '') + 'K';
  return Math.round(n).toLocaleString();
}
export function fmtBytes(b) {
  if (b == null) return '–';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; let v = b;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : v) + ' ' + u[i];
}
export function fmtBps(b) {
  if (b == null) return '–';
  const u = ['bps', 'Kbps', 'Mbps', 'Gbps']; let i = 0; let v = b;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i];
}
export function fmtTime(ts) {
  if (!ts) return '–';
  const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
  if (isNaN(d)) return String(ts);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
export function fmtDuration(sec) {
  sec = Math.floor(sec || 0);
  const d = Math.floor(sec / 86400), hh = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  return d ? `${d}d ${hh}h` : hh ? `${hh}h ${m}m` : `${m}m ${sec % 60}s`;
}
