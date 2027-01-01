// HackNyang FAC admin console: frame (HackNyang Shared Foundation), banners, hash router, login.
import { h, t, getLang, setLang, onLangChange, toast, navigate, getTheme, setTheme } from './core.js';
import './strings.js';
import { api, eduApi, isDraftOpen, leavePage, session, target } from './api.js';
import { icon } from './components/icons.js';
import { closeAll } from './components/overlay.js';
import { CAT, CAT_BIG, empty, errorState, loading, btn } from './components/ui.js';
import { onApply, startPolling, stopPolling, getApply, invalidateConfig, refreshApply } from './state.js';
import { validateNow, applyDialog, confirmNow, rollbackNow, secondsLeft, countdownModal, closeCountdown, extendNow } from './components/applyflow.js';

/* ------------------------------------------------------------------ routes */
const NAV = [
  ['overview', [['dashboard', 'dashboard', 'dashboard', 'renderDashboard'], ['boarding', 'cat', 'boarding', 'renderBoarding']]],
  ['network', [
    ['interfaces', 'network', 'network', 'renderInterfaces'], ['zones', 'zones', 'network', 'renderZones'],
    ['routes', 'route', 'network', 'renderRoutes'], ['topology', 'topo', 'network', 'renderTopology'], ['lab', 'lab', 'network', 'renderLab']]],
  ['policy', [
    ['policies', 'shield', 'policies', 'renderPolicies'], ['addresses', 'address', 'objects', 'renderAddresses'],
    ['services', 'service', 'objects', 'renderServices'], ['nat', 'nat', 'nat', 'renderNat']]],
  ['monitor', [
    ['sessions', 'sessions', 'monitor', 'renderSessions'], ['traffic', 'traffic', 'monitor', 'renderTraffic'],
    ['fwlog', 'log', 'monitor', 'renderFwlog'], ['audit', 'audit', 'monitor', 'renderAudit'], ['reports', 'report', 'reports', 'renderReports']]],
  ['security', [
    ['threats', 'threat', 'threats', 'renderThreats'], ['ids', 'ids', 'ids', 'renderIds'],
    ['appctrl', 'app', 'apps', 'renderAppctrl'], ['dns', 'dns', 'dns', 'renderDns']]],
  ['services', [['vpn', 'vpn', 'vpn', 'renderVpn'], ['qos', 'qos', 'qos', 'renderQos']]],
  ['tools', [
    ['simulator', 'sim', 'simulator', 'renderSimulator'], ['capture', 'capture', 'tools', 'renderCapture'],
    ['cli', 'cli', 'tools', 'renderCli'], ['ruleset', 'ruleset', 'tools', 'renderRuleset']]],
  ['system', [
    ['configuration', 'config', 'system', 'renderConfiguration'], ['engines', 'engine', 'system', 'renderEngines'],
    ['admin', 'user', 'system', 'renderAdmin'], ['trust', 'lock', 'trust', 'renderTrust'], ['about', 'info', 'system', 'renderAbout']]],
];
const ROUTES = {};
NAV.forEach(([group, items]) => items.forEach(([path, ic, mod, fn]) => { ROUTES[path] = { path, ic, mod, fn, group }; }));
ROUTES.academy = { path: 'academy', edu: './edu/academy.js', fn: 'renderAcademy', group: 'edu' };
ROUTES.easy = { path: 'easy', edu: './edu/easy.js', fn: 'renderEasyCenter', group: 'edu' };
ROUTES.learn = { path: 'learn', edu: './edu/learning.js', fn: 'renderLearningCenter', group: 'edu' };

const root = document.getElementById('app');
let me = { user: 'admin', version: '', auth: true };
let refs = {};
let cleanups = [];
let renderSeq = 0;

function parseHash() {
  const raw = (location.hash || '#/dashboard').replace(/^#\/?/, '');
  const [path, query] = raw.split('?');
  const segs = path.split('/').filter(Boolean).map(decodeURIComponent);
  return { page: segs[0] || 'dashboard', params: segs.slice(1), query: new URLSearchParams(query || '') };
}

/* ------------------------------------------------------------------ chrome */
// The frame is HackNyang Shared Foundation (window.HN, hn/dist): menu, top bar, phone drawer, the four layout/brightness modes.
// FAC hands it its brand, menu, palette and top-bar parts (docs/ADAPTER.md of HSF) and keeps the router, the target switch,
// the commit visor and the safety banners itself.
const HN = window.HN;
let shell = null;
// the old icon-rail choice becomes the shared folded menu once; the stored old value is left alone
try { if (localStorage.getItem('fac.nav') === null && localStorage.getItem('fac.navRail') === 'true') localStorage.setItem('fac.nav', '"rail"'); } catch { /* blocked */ }

const SECTION_ICON = { edu: 'easy', overview: 'dashboard', network: 'network', policy: 'shield', monitor: 'sessions', security: 'threat', services: 'vpn', tools: 'cli', system: 'config' };
// FAC's line icons use the same 24 x 24 stroked grid as the shared ones
const navIcon = (name) => () => { const s = icon(name); s.classList.add('hn-i'); return s; };

/** The adapter: everything the shared frame knows about FAC (validated in tests/e2e/test_hsf_shell.py). */
export function facAdapter(main, actions = []) {
  const item = (path, ic) => ({ id: path, label: t('page.' + path), icon: navIcon(ic), href: '#/' + path });
  return {
    brand: { family: 'HackNyang', name: 'FAC Aegis', href: '#/dashboard', mascot: { src: CAT, alt: t('app.name') } },
    nav: [
      { id: 'edu', label: t('nav.edu'), icon: navIcon(SECTION_ICON.edu), items: [item('academy', 'academy'), item('easy', 'easy'), item('learn', 'learn')] },
      ...NAV.map(([g, items]) => ({ id: g, label: t('nav.' + g), icon: navIcon(SECTION_ICON[g]), items: items.map(([p, ic]) => item(p, ic)) })),
    ],
    search: { label: t('cmdk.placeholder'), shortcut: 'k', onOpen: openPalette },
    user: { name: me.user, onLogout: me.auth ? logout : undefined },
    actions, main, storagePrefix: 'fac',
  };
}

function topParts() {
  const tgt = h('div.seg', { role: 'group', 'aria-label': t('target.label') },
    (me.classroom ? ['lab'] : ['host', 'lab']).map((v) => h('button', { type: 'button', 'aria-pressed': String(target.get() === v), dataset: { target: v },
      onclick: () => { if (target.get() !== v) target.set(v); } }, h('span.tgt-dot', { class: v === 'lab' && labUp ? 'on' : null }), t('target.' + v))));
  const visor = h('div.visor', { role: 'status', 'aria-live': 'polite' });
  const lang = h('div.seg.fac-lang', { role: 'group', 'aria-label': t('lang.toggle') },
    [['ko', '한국어'], ['en', 'EN']].map(([v, l]) => h('button', { type: 'button', lang: v, 'aria-pressed': String(getLang() === v), dataset: { lang: v }, onclick: () => setLang(v) }, l)));
  refs.visor = visor;
  return [h('div.fac-target', h('span.tb-label', t('target.label')), tgt), visor, lang];
}

function renderVisor(st) {
  const v = refs.visor;
  if (!v) return;
  renderBanner(st);
  // "running = candidate" is only true when the kernel really has FAC's rules
  const off = st.live && st.live.state !== 'loaded';
  // ... and that holds while a change waits for the confirm, too: then the kernel has to hold the waiting rules
  const label = st.lost ? t('visor.lost') : off && (st.pending || st.live.expected || !st.dirty) ? t('visor.live.' + st.live.state) : st.pending ? t('visor.pending') : st.dirty ? t('visor.dirty') : t('visor.synced');
  const again = off && st.live.expected && !st.lost && ['changed', 'absent'].includes(st.live.state);   // applying puts it right
  const key = [label, !!st.pending, !!st.dirty, again, target.get(), getLang()].join('|');
  if (v.dataset.key === key) return;   // unchanged: keep the buttons (and the keyboard focus on them)
  v.dataset.key = key;
  v.className = 'visor';
  v.title = label;
  const prompt = h('span.prompt', '>_');
  if (me.classroom) {
    v.classList.add(st.lost || off ? 'off' : st.pending ? 'pending' : st.dirty ? 'dirty' : 'synced');
    v.replaceChildren(prompt, h('span.state-dot'), h('span.vlabel', label));
  } else if (st.pending) {
    v.classList.add('pending');
    v.classList.toggle('off', !!off && !st.lost);
    v.replaceChildren(prompt, h('span.state-dot'), h('span.vlabel', label),
      h('button.vbtn.primary', { type: 'button', onclick: countdownModal, 'aria-label': t('pending.confirm') }, h('span.full', t('pending.confirm')), h('span.short', t('common.confirm'))));
  } else if (st.dirty || again) {
    v.classList.toggle('dirty', !!st.dirty);
    v.classList.toggle('off', again);
    const vb = h('button.vbtn', { type: 'button', onclick: () => validateNow().catch((e) => toast(String(e.message), 'error')) }, t('visor.validate'));
    const ab = h('button.vbtn.primary', { type: 'button', onclick: () => applyDialog().catch((e) => toast(String(e.message), 'error')), 'aria-label': `${t('visor.apply')} → ${t('target.' + target.get())}` },
      t('visor.apply'), h('span.vtgt', ' → ' + t('target.' + target.get())));
    v.replaceChildren(prompt, h('span.state-dot'), h('span.vlabel', label), vb, ab);
  } else {
    v.classList.add(st.lost || off ? 'off' : 'synced');
    v.replaceChildren(prompt, h('span.state-dot'), h('span.vlabel', label));
  }
}

/** A firewall that did not come back the way it was confirmed: what happened, what is open or closed now, what to do. */
function alertBanner(a) {
  const cmd = (a.target === 'lab' ? 'sudo ip netns exec fac-fw ' : 'sudo ') + 'nft delete table inet fac';
  return h('div.banner.alert', { role: 'alert', dataset: { alert: a.kind } }, icon('alert'),
    h('div.banner-text', h('strong', `${t('target.' + a.target)}: ${t('alert.' + a.kind)}`),
      h('span', t('alert.' + a.kind + 'Text')),
      h('span.faint', [a.reason, ...(a.failed || []).map((f) => `${f.engine}: ${f.error || ''}`)].filter(Boolean).join(' · ')),
      a.kind === 'lockdown' ? h('details', h('summary', t('alert.console')), h('p', t('alert.consoleText')), h('code', cmd)) : null),
    h('span.grow'),
    btn(t('alert.retry'), { kind: 'primary', sm: true, icon: 'refresh', onclick: async () => {
      const r = await api.post('/apply/restore', { target: a.target });
      toast(r.ok ? t('alert.restored') : (r.error || t('alert.failed')), r.ok ? 'ok' : 'error');
      await refreshApply();
    } }));
}

/** End of practice from any page: the lab's configuration goes, the administrator's was never touched. */
async function endPractice() {
  await api.del('/config/draft');
  toast(t('draft.ended'), 'ok');
}

function renderBanner(st) {
  const b = refs.banners;
  if (!b) return;
  const s = st.pending ? secondsLeft(st.pending) : null;
  // rebuild only when something other than the countdown changed: a rebuild would take the focus off its buttons
  const key = JSON.stringify([st.pending && [st.pending.id, s == null], st.alerts, !!st.lost, staleSince && [...staleSince], target.get(), labUp, aiRunning && parseHash().page !== 'boarding', isDraftOpen(), getLang()]);
  if (b.dataset.key === key) {
    if (s == null) return;
    b.querySelector('.banner.pending .ptext').textContent = t('pending.text', { target: t('target.' + st.pending.target), sec: s });
    b.querySelector('.banner.pending .count').textContent = s + 's';
    b.querySelector('.banner.pending .countbar > i').style.width = (s / Math.max(1, st.pending.deadline - st.pending.started)) * 100 + '%';
    return;
  }
  b.dataset.key = key;
  const parts = [];
  if (st.lost) parts.push(h('div.banner.alert', { role: 'alert' }, icon('alert'), h('span', t('conn.lost', { time: hm(st.lost) }))));
  else if (staleSince?.size) parts.push(h('div.banner.pending', { role: 'status' }, icon('alert'),
    h('span', t('conn.stale', { what: [...staleSince].map(([k, v]) => `${t('conn.' + k)} (${hm(v)})`).join(', ') }))));
  (st.alerts || []).forEach((a) => parts.push(alertBanner(a)));
  if (st.pending) {
    const total = st.pending.deadline ? Math.max(1, st.pending.deadline - st.pending.started) : 1;
    parts.push(h('div.banner.pending', { role: 'alert' }, icon('alert'),
      h('span.ptext', s == null ? t('pending.textNoDeadline', { target: t('target.' + st.pending.target) })
        : t('pending.text', { target: t('target.' + st.pending.target), sec: s })),
      s != null ? h('span.count', s + 's') : null,
      s != null ? h('div.countbar', h('i', { style: { width: (s / total) * 100 + '%' } })) : null,
      h('span.grow'),
      me.classroom ? h('code', 'CLI · confirm / cancel') : [s != null ? btn(t('af.extend'), { sm: true, icon: 'plus', onclick: () => extendNow(60) }) : null,
      btn(t('pending.rollback'), { kind: 'danger', sm: true, onclick: rollbackNow }),
      btn(t('pending.confirm'), { kind: 'primary', sm: true, icon: 'check', onclick: confirmNow })]));
  }
  if (target.get() === 'lab') parts.push(h('div.banner.lab', icon('lab'), h('span', me.classroom ? (getLang() === 'ko' ? '전용 실습망 · 변경은 별도 터미널에서만 가능합니다.' : 'Private Lab · make changes in the terminal only.') : t('target.labBanner')),
    me.classroom ? h('a', { href: '#/academy/lab' }, getLang() === 'ko' ? '실험으로 복귀' : 'Back to experiment') : null, labUp ? null
    : h('a', { href: '#/lab', style: { marginLeft: 'auto', whiteSpace: 'nowrap' } }, t('page.lab'))));
  if (target.get() === 'lab' && isDraftOpen()) parts.push(h('div.banner.lab', { dataset: { testid: 'draft-banner' } }, icon('easy'), h('span', t('draft.banner')), h('span.grow'),
    btn(t('draft.end'), { sm: true, onclick: endPractice })));
  if (aiRunning && parseHash().page !== 'boarding') parts.push(h('div.banner.lab.ai', { role: 'status' }, icon('cat'), h('span', t('shell.aiRunning')),
    h('a', { href: '#/boarding', style: { marginLeft: 'auto', whiteSpace: 'nowrap' } }, t('shell.aiOpen'))));
  b.replaceChildren(...parts);
}

// An AI session is visible on every page, with one click to the stop controls.
let aiRunning = false;
// a failed read keeps the last known answer: "could not read" is not "no AI session" (the connection notice says the rest)
const once = HN.createShare();   // asked by the frame, by its timer and by every page: one request at a time
const checkAi = () => once('ai', async () => {
  if (showingLogin) return;
  try {
    const on = (await api.get('/agent/state?since=1000000')).session?.status === 'active';
    if (on !== aiRunning) { aiRunning = on; renderBanner(getApply()); }
  } catch { /* keep */ }
});

let labUp = false;
async function checkLab() {
  try { labUp = !!(await api.get('/lab')).up; } catch { /* keep the last known state */ }
  document.querySelectorAll('.fac-target [data-target="lab"] .tgt-dot').forEach((d) => d.classList.toggle('on', labUp));
}

const hm = (ms) => new Date(ms).toLocaleTimeString();
// live sources (sessions, counters, throughput) that stopped answering, with the time of their last good answer
let staleSince = null;
window.addEventListener('fac:stale', (e) => { staleSince = e.detail; renderBanner(getApply()); });
window.addEventListener('fac:draft', () => {
  if (showingLogin || !refs.content) return;
  invalidateConfig();
  refreshApply();
  // the configuration behind an admin page was just exchanged; a lab page (the usual cause) goes on
  if (target.get() !== 'lab' || ROUTES[parseHash().page]?.edu) return;
  // a form that is still open was filled from the configuration that is gone: saving it would write into the other one
  if (closeAll({ keep: true })) toast(t('draft.formClosed'), 'warn');
  route();
});

let shellTimers = [];
function dropShell() {
  shellTimers.forEach((f) => f()); shellTimers = [];
  onApplyOff && onApplyOff(); onApplyOff = null;
  shell?.destroy(); shell = null;
}
function buildShell() {
  stopPage();
  dropShell();
  refs = {};
  // <main> holds the safety banners (pinned) and the page; the router replaces only #content
  refs.content = h('div.content', { id: 'content' });
  refs.banners = h('div.banners');
  const main = h('main.fac-main', refs.banners, refs.content);
  shell = HN.createShell(root, facAdapter(main, topParts()));
  onApplyOff = onApply((st) => renderVisor(st));
  // the countdown of a pending change moves without the server; the AI notice is read on its own, slower clock
  shellTimers.push(HN.every(1000, () => { const st = getApply(); if (st.pending) renderBanner(st); }));
  shellTimers.push(HN.every(15000, checkAi));
  route();
  checkAi();
}
let onApplyOff = null;

/* ------------------------------------------------------------------ router */
// the number goes up here, so that a page is over when it is left, also for the login screen, which no route() follows
function stopPage() { renderSeq += 1; cleanups.forEach((f) => { try { f(); } catch { /* ignore */ } }); cleanups = []; leavePage(); }

async function route() {
  if (!refs.content) return;
  stopPage();
  const seq = renderSeq;
  // A page goes on after its last await, even when it was left in the meantime. What it starts then must end at once: put into
  // `cleanups` it would belong to the next page, and the left page would keep asking the server and stay in memory as long as that one.
  const keep = (f) => { if (seq === renderSeq) cleanups.push(f); else { try { f(); } catch { /* ignore */ } } };
  const { page, params, query } = parseHash();
  const r = ROUTES[page];
  shell?.setActive(r ? page : null);   // menu, section pills and the path in the top bar
  document.title = (r ? t('page.' + page) + ' · ' : '') + 'HackNyang FAC Aegis';
  const el = h('div.page', { dataset: { page } });
  refs.content.replaceChildren(el);
  if (shell) shell.main.scrollTop = 0;
  if (r && page !== 'boarding') checkAi();   // leaving the AI page shows its notice at once
  if (!r) {
    el.append(empty(t('notfound.title'), t('notfound.text'), btn(t('notfound.home'), { kind: 'primary', onclick: () => navigate('#/dashboard') })));
    return;
  }
  el.append(loading());
  const ctx = {
    api: r.edu ? eduApi : api, target, t, lang: getLang(), h, navigate, toast, params, query,
    onCleanup: keep,
    // a page timer: only while the tab is shown, never over a read that is still on its way; shown again, the timers whose value is
    // older than their interval read one after another (100 ms apart), the others when they are due
    every: (ms, fn, opts) => { const stop = window.HN.every(ms, fn, opts); keep(stop); return stop; },
    isCurrent: () => seq === renderSeq,
    rerender: () => route(),
  };
  try {
    const mod = await import(r.edu || `./pages/${r.mod}.js`);
    if (seq !== renderSeq) return;
    el.replaceChildren();
    const ret = await mod[r.fn](el, ctx);
    if (typeof ret === 'function') keep(ret);
  } catch (e) {
    if (seq !== renderSeq) return;
    console.warn('page failed', page, e);
    if (r.edu) {
      el.replaceChildren(h('div.edu-fallback', empty(t('edu.loadFail'), t('edu.loadFailText'),
        h('div.row', btn(t('common.retry'), { icon: 'refresh', onclick: () => location.reload() }), btn(t('notfound.home'), { kind: 'ghost', onclick: () => navigate('#/dashboard') })))));
    } else {
      el.replaceChildren(errorState(e, () => route()));
    }
  }
}

/* ------------------------------------------------------------------ command palette (Ctrl+K) */
function openPalette() {
  if (document.querySelector('.cmdk')) return;
  const items = [...NAV.flatMap(([g, list]) => list.map(([p, ic]) => ({ p, ic, label: t('page.' + p), group: t('nav.' + g) }))),
    { p: 'academy', ic: 'academy', label: t('page.academy'), group: t('nav.edu') }, { p: 'easy', ic: 'easy', label: t('page.easy'), group: t('nav.edu') }, { p: 'learn', ic: 'learn', label: t('page.learn'), group: t('nav.edu') }];
  let hl = 0, shown = items;
  const input = h('input', { type: 'search', placeholder: t('cmdk.placeholder'), 'aria-label': t('cmdk.placeholder'), autocomplete: 'off' });
  const list = h('ul', { role: 'listbox' });
  const scrim = h('div.scrim', { onclick: () => close() });
  const box = h('div.cmdk', { role: 'dialog', 'aria-modal': 'true', 'aria-label': t('cmdk.open') }, input, list);
  function paint() {
    const q = input.value.trim().toLowerCase();
    shown = items.filter((i) => !q || (i.label + ' ' + i.p + ' ' + i.group).toLowerCase().includes(q));
    hl = Math.min(hl, Math.max(0, shown.length - 1));
    list.replaceChildren(...shown.map((i, k) => h('li', { role: 'option', 'aria-selected': String(k === hl) },
      h('a', { href: '#/' + i.p, class: k === hl ? 'hl' : null, onclick: () => close() }, icon(i.ic), i.label, h('span.g', i.group)))));
  }
  function close() { scrim.remove(); box.remove(); document.removeEventListener('keydown', key, true); }
  function key(e) {
    if (e.key === 'Escape') { e.preventDefault(); close(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); hl = Math.min(shown.length - 1, hl + 1); paint(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); hl = Math.max(0, hl - 1); paint(); }
    else if (e.key === 'Enter' && shown[hl]) { e.preventDefault(); close(); navigate('#/' + shown[hl].p); }
  }
  input.addEventListener('input', () => { hl = 0; paint(); });
  document.addEventListener('keydown', key, true);
  document.body.append(scrim, box);
  paint();
  input.focus();
}

/* ------------------------------------------------------------------ login */
function renderLogin() {
  stopPage(); stopPolling(); dropShell(); closeCountdown(); closeAll();
  refs = {};
  const user = h('input.input', { id: 'login-user', name: 'username', autocomplete: 'username', value: 'admin', required: true });
  const pass = h('input.input', { id: 'login-pass', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
  const err = h('div.err', { role: 'alert', style: { color: 'var(--deny-ink)', minHeight: '18px', fontSize: '13px' } });
  const submit = h('button.btn.primary', { type: 'submit', style: { height: '38px' } }, t('login.submit'));
  const form = h('form', { 'aria-labelledby': 'login-h' },
    h('h2#login-h', t('login.title')),
    h('div.field', h('label', { for: 'login-user' }, t('login.user')), user),
    h('div.field', h('label', { for: 'login-pass' }, t('login.pass')), pass),
    err, submit,
    h('div.row.opts',
      h('div.seg', [['ko', '한국어'], ['en', 'EN']].map(([v, l]) => h('button', { type: 'button', 'aria-pressed': String(getLang() === v), onclick: () => setLang(v) }, l))),
      h('button.icon-btn', { type: 'button', 'aria-label': t('theme.toggle'), onclick: () => setTheme(getTheme() === 'dark' ? 'light' : 'dark') }, icon('moon'))),
    h('p.faint', { style: { fontSize: '12px', margin: 0 } }, t('login.default')),
    h('p', { style: { fontSize: '12.5px', margin: 0 } }, h('a', { href: 'trust.html' }, t('login.trust'))));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.textContent = '';
    submit.classList.add('busy');
    try {
      session.set((await api.post('/login', { username: user.value.trim(), password: pass.value })).token);
      await boot();
    } catch (ex) {
      err.textContent = ex.status === 401 ? t('login.failed') : ex.status === 429 ? t('login.throttled') : (ex.message || t('err.network'));
      pass.select();
    } finally { submit.classList.remove('busy'); }
  });
  root.replaceChildren(h('div.login-wrap',
    h('div.login-art',
      h('div', h('img.big-cat', { src: CAT_BIG, alt: 'HackNyang FAC Aegis' }),
        h('h1', t('login.headline')), h('p', t('login.lead'))),
      h('div.term', h('div', h('b', 'fac@fw'), ':~$ nft list table inet fac'), h('div', h('b', 'fac@fw'), ':~$ conntrack -L -o extended'),
        h('div', 'HackNyang FAC Aegis · Firewall Administration Center'))),
    h('div.login-form', form)));
  setTimeout(() => pass.focus(), 50);
  showingLogin = true;
}
let showingLogin = false;

async function logout() {
  try { await api.post('/logout'); } catch { /* ignore */ }
  session.set('');
  renderLogin();
}

/* ------------------------------------------------------------------ boot */
async function boot() {
  try {
    const s = await api.get('/session', { urgent: true });   // unauthenticated probe: no 401 noise
    if (!s.authenticated) return renderLogin();
    me = await api.get('/me', { urgent: true });
    if (me.classroom) localStorage.setItem('fac.target', 'lab');
  } catch (e) {
    if (e.status === 401) return renderLogin();
    root.replaceChildren(h('div', { style: { padding: '60px' } }, empty(t('err.title'), t('err.network'), btn(t('common.retry'), { icon: 'refresh', onclick: boot }), { error: true })));
    return;
  }
  showingLogin = false;
  invalidateConfig();
  startPolling();   // before the frame and the page: a tab that is shown again asks in the order in which its timers were started
  buildShell();
  refreshApply();
  checkLab();
}

document.documentElement.lang = getLang();
window.addEventListener('hashchange', () => { if (!showingLogin) route(); });
window.addEventListener('fac:target', () => { if (!showingLogin) { invalidateConfig(); buildShell(); refreshApply(); checkLab(); } });
// all tabs share the target: follow at once, never show one target and act on the other
window.addEventListener('storage', (e) => {
  if (e.key !== 'fac.target' || showingLogin) return;
  window.dispatchEvent(new CustomEvent('fac:target', { detail: target.get() }));
  toast(t('target.otherTab', { target: t('target.' + target.get()) }), 'warn');
});
window.addEventListener('fac:unauthorized', () => { session.set(''); if (!showingLogin && me.auth !== false) renderLogin(); });
window.addEventListener('fac:lab', () => checkLab());
onLangChange(() => { if (showingLogin) renderLogin(); else if (refs.content) buildShell(); });
boot();
