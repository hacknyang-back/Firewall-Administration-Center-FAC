/* HackNyang FAC — core UI helpers shared by the admin console and the education area.
 *
 * Exports
 *   h(tag, attrs?, ...children)  Element builder. tag may include .class/#id ("div.card#x").
 *                                attrs: class, style (string|object), dataset (object), on* (functions,
 *                                e.g. onclick), html (innerHTML, trusted strings only), any other
 *                                attribute (false/null/undefined skipped, true -> empty attribute).
 *                                children: Node | string | number | arrays (flattened) | null/false (skipped).
 *   t(key, vars?)                Translate a key for the current language. "{name}" placeholders are
 *                                filled from vars. Falls back to the other language, then the key itself.
 *   registerStrings(lang, dict)  Merge a { key: string } dictionary into a language ('ko' | 'en').
 *   getLang()                    Current language: 'ko' (default) | 'en'. Persisted in localStorage 'fac.lang'.
 *   setLang(lang)                Change language, persist, notify onLangChange listeners.
 *   onLangChange(cb)             Subscribe to language changes; returns an unsubscribe function.
 *   toast(msg, kind?)            Transient notification. kind: 'info' | 'ok' | 'warn' | 'error'.
 *   navigate(hash)               Go to a route, e.g. navigate('#/policies') or navigate('/learn/l1').
 *   getTheme() / setTheme(t)     'light' | 'dark'. Default follows prefers-color-scheme; persisted in 'fac.theme'.
 *   onThemeChange(cb)            Subscribe to theme changes.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';
const SVG_TAGS = new Set(['svg', 'g', 'path', 'rect', 'circle', 'line', 'polyline', 'polygon', 'text', 'tspan', 'defs',
  'linearGradient', 'stop', 'marker', 'title', 'clipPath', 'use', 'ellipse', 'foreignObject', 'pattern', 'mask']);

// The same rule as HN.h (HSF 1.2.0): a text value never becomes a handler or a script address.
const inert = (k, v) => (/^on/i.test(k) && typeof v !== 'function')
  || (/^(xlink:)?href$/i.test(k) && /^(java|vb)script:/i.test(String(v).replace(/[\0-\x20\s]/g, '')));

export function h(tag, attrs, ...children) {
  if (attrs == null || typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs)) {
    if (attrs !== undefined && attrs !== null) children.unshift(attrs);
    attrs = {};
  }
  let name = tag, id = null, classes = [];
  const m = tag.match(/^([a-zA-Z0-9-]*)((?:[.#][\w-]+)*)$/);
  if (m) {
    name = m[1] || 'div';
    (m[2].match(/[.#][\w-]+/g) || []).forEach((p) => (p[0] === '.' ? classes.push(p.slice(1)) : (id = p.slice(1))));
  }
  const isSvg = SVG_TAGS.has(name) || attrs.svg === true;
  const el = isSvg ? document.createElementNS(SVG_NS, name) : document.createElement(name);
  if (id) el.setAttribute('id', id);
  if (classes.length) el.setAttribute('class', classes.join(' '));
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false || k === 'svg' || inert(k, v)) continue;
    if (k === 'class' || k === 'className') {
      const cur = el.getAttribute('class');
      const extra = Array.isArray(v) ? v.filter(Boolean).join(' ') : v;
      el.setAttribute('class', cur ? cur + ' ' + extra : extra);
    } else if (k === 'style' && typeof v === 'object') {
      for (const [sk, sv] of Object.entries(v)) {
        if (sv == null) continue;
        if (sk.startsWith('--')) el.style.setProperty(sk, sv); else el.style[sk] = sv;
      }
    } else if (k === 'dataset') {
      Object.entries(v).forEach(([dk, dv]) => { if (dv != null) el.dataset[dk] = dv; });
    } else if (k.startsWith('on') && typeof v === 'function') {
      el.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (k === 'html') {
      el.innerHTML = v;
    } else if (k === 'value' && !isSvg) {
      el.value = v;
    } else if ((k === 'checked' || k === 'selected' || k === 'disabled') && !isSvg) {
      el[k] = !!v;
    } else {
      el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  const add = (c) => {
    if (c === null || c === undefined || c === false || c === true) return;
    if (Array.isArray(c)) return c.forEach(add);
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  };
  children.forEach(add);
  return el;
}

/* ---------- i18n ---------- */
const dicts = { ko: {}, en: {} };
const langListeners = new Set();
let lang = (() => { try { return localStorage.getItem('fac.lang') === 'en' ? 'en' : 'ko'; } catch { return 'ko'; } })();

export function registerStrings(l, dict) { dicts[l] = Object.assign(dicts[l] || {}, dict); }
export function getLang() { return lang; }
export function setLang(l) {
  l = l === 'en' ? 'en' : 'ko';
  if (l === lang) return;
  lang = l;
  try { localStorage.setItem('fac.lang', l); } catch { /* ignore */ }
  document.documentElement.lang = l;
  langListeners.forEach((cb) => { try { cb(l); } catch (e) { console.warn(e); } });
}
export function onLangChange(cb) { langListeners.add(cb); return () => langListeners.delete(cb); }
export function t(key, vars) {
  let s = dicts[lang][key];
  if (s === undefined) s = dicts[lang === 'ko' ? 'en' : 'ko'][key];
  if (s === undefined) s = key;
  if (vars) s = s.replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined ? vars[k] : '{' + k + '}'));
  return s;
}

/* ---------- theme ---------- */
const themeListeners = new Set();
// The console loads HackNyang Shared Foundation (window.HN), which owns brightness and layout (key fac.theme, fac.design);
// pages without it (trust.html) keep this module's own handling.
// A failed foundation request used to leave a blank console. Retry the same
// local asset once, before any importer takes its reference to window.HN.
if (!window.HN && document.querySelector('script[data-hn-auto]')) {
  const original = document.querySelector('script[data-hn-auto]');
  const retry = document.createElement('script');
  Object.assign(retry.dataset, original.dataset);
  retry.src = '/hn/dist/hn-foundation.js?retry=1';
  await new Promise((done) => {
    retry.onload = retry.onerror = done;
    document.head.append(retry);
  });
  if (!window.HN) {
    document.getElementById('app').textContent = getLang() === 'en'
      ? 'The interface could not load. Check the connection and reload.'
      : '화면을 불러오지 못했습니다. 연결을 확인하고 새로고침하세요.';
    throw new Error('FAC foundation unavailable');
  }
}
const HN = window.HN;
if (HN) window.addEventListener('hn:theme', () => { const th = HN.getTheme(); themeListeners.forEach((cb) => { try { cb(th); } catch (e) { console.warn(e); } }); });
export function getTheme() {
  if (HN) return HN.getTheme();
  let saved = null;
  try { saved = localStorage.getItem('fac.theme'); } catch { /* ignore */ }
  if (saved === 'light' || saved === 'dark') return saved;
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}
export function setTheme(th, persist = true) {
  th = th === 'dark' ? 'dark' : 'light';
  if (HN) return HN.setTheme(th, { store: persist });   // fires hn:theme -> themeListeners
  document.documentElement.dataset.theme = th;
  if (persist) { try { localStorage.setItem('fac.theme', th); } catch { /* ignore */ } }
  themeListeners.forEach((cb) => { try { cb(th); } catch (e) { console.warn(e); } });
}
export function onThemeChange(cb) { themeListeners.add(cb); return () => themeListeners.delete(cb); }

/* ---------- toast ---------- */
export function toast(msg, kind = 'info') {
  let host = document.getElementById('fac-toasts');
  if (!host) {
    host = h('div#fac-toasts.toasts', { role: 'status', 'aria-live': 'polite' });
    document.body.appendChild(host);
  }
  const el = h('div', { class: 'toast toast-' + kind, role: kind === 'error' ? 'alert' : null }, h('span.toast-dot'), h('span.toast-msg', String(msg)));
  const close = () => { el.classList.add('leaving'); setTimeout(() => el.remove(), 180); };
  el.appendChild(h('button.toast-x', { type: 'button', 'aria-label': 'close', onclick: close }, '×'));
  host.appendChild(el);
  setTimeout(close, kind === 'error' ? 7000 : 3800);
  return el;
}

/* ---------- navigation ---------- */
export function navigate(hash) {
  if (!hash) return;
  if (!hash.startsWith('#')) hash = '#' + (hash.startsWith('/') ? hash : '/' + hash);
  if (location.hash === hash) window.dispatchEvent(new HashChangeEvent('hashchange'));
  else location.hash = hash;
}
