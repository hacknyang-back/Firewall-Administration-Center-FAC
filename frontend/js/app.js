// HackNyang FAC admin console: shell (sidebar, top bar, banners), hash router, login.
import { h, t, getLang, setLang, onLangChange, toast, navigate, getTheme, setTheme } from './core.js';
import './strings.js';
import { api, eduApi, isDraftOpen, session, target } from './api.js';
import { icon } from './components/icons.js';
import { CAT, empty, errorState, loading, btn } from './components/ui.js';
import { onApply, startPolling, stopPolling, getApply, invalidateConfig, refreshApply } from './state.js';
import { validateNow, applyDialog, confirmNow, rollbackNow, secondsLeft, countdownModal, extendNow } from './components/applyflow.js';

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
// Sidebar state survives reloads: collapsed groups and the icon rail (desktop only).
const store = {
  get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* private mode */ } },
};
let closedGroups = new Set(store.get('fac.navClosed', []));
document.body.classList.toggle('nav-rail', !!store.get('fac.navRail', false));

function sidebar() {
  const link = (path, ic) => h('a.nav-item', { href: '#/' + path, dataset: { path }, title: t('page.' + path) }, icon(ic), h('span', t('page.' + path)));
  const group = (name, items) => {
    const open = !closedGroups.has(name);
    const id = 'navg-' + name;
    const head = h('button.nav-group-label', { type: 'button', 'aria-expanded': String(open), 'aria-controls': id,
      onclick: () => {
        const nowOpen = head.getAttribute('aria-expanded') !== 'true';
        head.setAttribute('aria-expanded', String(nowOpen));
        head.parentElement.classList.toggle('closed', !nowOpen);
        if (nowOpen) closedGroups.delete(name); else closedGroups.add(name);
        store.set('fac.navClosed', [...closedGroups]);
      } }, h('span', t('nav.' + name)), icon('chevronDown'));
    return h('div.nav-group', { role: 'group', 'aria-label': t('nav.' + name), class: open ? null : 'closed', dataset: { group: name } },
      head, h('div.nav-list', { id }, items.map(([p, ic]) => link(p, ic))));
  };
  const rail = h('button.rail-toggle', { type: 'button', 'aria-pressed': String(document.body.classList.contains('nav-rail')),
    'aria-label': t('nav.rail'), title: t('nav.rail'),
    onclick: () => { const on = document.body.classList.toggle('nav-rail'); rail.setAttribute('aria-pressed', String(on)); store.set('fac.navRail', on); } }, icon('rail'));
  return h('aside.sidebar', { 'aria-label': t('app.full') },
    h('a.brand', { href: '#/dashboard', 'aria-label': t('app.name') },
      h('img', { src: CAT, alt: '' }),
      h('div', h('div.brand-name', 'HackNyang ', h('b', 'FAC'), h('span.brand-aegis', ' Aegis')), h('div.brand-sub', t('app.full')))),
    h('nav.nav', { 'aria-label': 'main' },
      h('div.edu-entries', { role: 'group', 'aria-label': t('nav.edu') },
        h('a.edu-entry', { href: '#/easy', dataset: { path: 'easy' }, title: t('page.easy') }, icon('easy'), h('b', t('page.easy')), h('span', t('edu.easySub'))),
        h('a.edu-entry', { href: '#/learn', dataset: { path: 'learn' }, title: t('page.learn') }, icon('learn'), h('b', t('page.learn')), h('span', t('edu.learnSub')))),
      NAV.map(([g, items]) => group(g, items))),
    h('div.nav-foot', h('span', 'v' + (me.version || '')), h('span.nav-by', 'by HackNyang'), rail));
}

function topbar() {
  const crumb = h('div.crumb');
  const tgt = h('div.seg', { role: 'group', 'aria-label': t('target.label') },
    ['host', 'lab'].map((v) => h('button', { type: 'button', 'aria-pressed': String(target.get() === v), dataset: { target: v },
      onclick: () => { if (target.get() !== v) target.set(v); } }, h('span.tgt-dot', { class: v === 'lab' && labUp ? 'on' : null }), t('target.' + v))));
  const visor = h('div.visor', { role: 'status', 'aria-live': 'polite' });
  const lang = h('div.seg', { role: 'group', 'aria-label': t('lang.toggle') },
    [['ko', '한국어'], ['en', 'EN']].map(([v, l]) => h('button', { type: 'button', lang: v, 'aria-pressed': String(getLang() === v), dataset: { lang: v }, onclick: () => setLang(v) }, l)));
  const theme = h('button.icon-btn', { type: 'button', id: 'theme-toggle', 'aria-label': t('theme.toggle'), title: t('theme.toggle'),
    onclick: () => { setTheme(getTheme() === 'dark' ? 'light' : 'dark'); theme.replaceChildren(icon(getTheme() === 'dark' ? 'sun' : 'moon')); } },
  icon(getTheme() === 'dark' ? 'sun' : 'moon'));
  const out = me.auth ? h('button.icon-btn', { type: 'button', 'aria-label': t('user.logout'), title: `${me.user} · ${t('user.logout')}`, onclick: logout }, icon('logout')) : null;
  refs.crumb = crumb; refs.visor = visor;
  const k = h('button.cmdk-btn', { type: 'button', onclick: openPalette, 'aria-label': t('cmdk.open') }, icon('search'), h('span', t('cmdk.placeholder')), h('span.kbd', 'Ctrl K'));
  const menu = h('button.icon-btn.nav-toggle', { type: 'button', 'aria-label': t('nav.menu'), title: t('nav.menu'), 'aria-expanded': 'false',
    onclick: () => menu.setAttribute('aria-expanded', String(document.body.classList.toggle('nav-open'))) }, icon('menu'));
  return h('header.topbar', menu, crumb, h('div.spacer'), k,
    h('div.tb-ops', h('span.tb-label', t('target.label')), tgt, visor),
    h('div.tb-prefs', lang, theme, out));
}

function renderVisor(st) {
  const v = refs.visor;
  if (!v) return;
  renderBanner(st);
  // "running = candidate" is only true when the kernel really has FAC's rules
  const off = st.live && st.live.state !== 'loaded';
  const label = st.lost ? t('visor.lost') : st.pending ? t('visor.pending') : off && (st.live.expected || !st.dirty) ? t('visor.live.' + st.live.state) : st.dirty ? t('visor.dirty') : t('visor.synced');
  const key = [label, !!st.pending, !!st.dirty, target.get(), getLang()].join('|');
  if (v.dataset.key === key) return;   // unchanged: keep the buttons (and the keyboard focus on them)
  v.dataset.key = key;
  v.className = 'visor';
  v.title = label;
  const prompt = h('span.prompt', '>_');
  if (st.pending) {
    v.classList.add('pending');
    v.replaceChildren(prompt, h('span.state-dot'), h('span.vlabel', label),
      h('button.vbtn.primary', { type: 'button', onclick: countdownModal }, t('pending.confirm')));
  } else if (st.dirty) {
    v.classList.add('dirty');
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
      s != null ? btn(t('af.extend'), { sm: true, icon: 'plus', onclick: () => extendNow(60) }) : null,
      btn(t('pending.rollback'), { kind: 'danger', sm: true, onclick: rollbackNow }),
      btn(t('pending.confirm'), { kind: 'primary', sm: true, icon: 'check', onclick: confirmNow })));
  }
  if (target.get() === 'lab') parts.push(h('div.banner.lab', icon('lab'), h('span', t('target.labBanner')), labUp ? null
    : h('a', { href: '#/lab', style: { marginLeft: 'auto', whiteSpace: 'nowrap' } }, t('page.lab'))));
  if (target.get() === 'lab' && isDraftOpen()) parts.push(h('div.banner.lab', { dataset: { testid: 'draft-banner' } }, icon('easy'), h('span', t('draft.banner')), h('span.grow'),
    btn(t('draft.end'), { sm: true, onclick: endPractice })));
  if (aiRunning && parseHash().page !== 'boarding') parts.push(h('div.banner.lab.ai', { role: 'status' }, icon('cat'), h('span', t('shell.aiRunning')),
    h('a', { href: '#/boarding', style: { marginLeft: 'auto', whiteSpace: 'nowrap' } }, t('shell.aiOpen'))));
  b.replaceChildren(...parts);
}

// An AI session is visible on every page, with one click to the stop controls.
let aiRunning = false;
async function checkAi() {
  try { aiRunning = (await api.get('/agent/state?since=1000000')).session?.status === 'active'; } catch { aiRunning = false; }
}

let labUp = false;
async function checkLab() {
  try { labUp = !!(await api.get('/lab')).up; } catch { labUp = false; }
  document.querySelectorAll('.topbar [data-target="lab"] .tgt-dot').forEach((d) => d.classList.toggle('on', labUp));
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
  if (target.get() === 'lab' && !ROUTES[parseHash().page]?.edu && !document.querySelector('.drawer, .modal')) route();
});

let pendingTick = null;
function buildShell() {
  stopPage();
  refs = {};
  const content = h('main.content', { id: 'content', tabindex: -1 });
  refs.content = content;
  refs.banners = h('div.banners');
  root.replaceChildren(h('div.shell', sidebar(), h('div.main', topbar(), refs.banners, content)));
  onApplyOff && onApplyOff();
  onApplyOff = onApply((st) => { renderVisor(st); checkAi(); });
  clearInterval(pendingTick);
  pendingTick = setInterval(() => { const st = getApply(); if (st.pending) renderBanner(st); }, 1000);
  route();
}
let onApplyOff = null;

/* ------------------------------------------------------------------ router */
function stopPage() { cleanups.forEach((f) => { try { f(); } catch { /* ignore */ } }); cleanups = []; }

async function route() {
  if (!refs.content) return;
  stopPage();
  const seq = ++renderSeq;
  const { page, params, query } = parseHash();
  const r = ROUTES[page];
  document.querySelectorAll('.nav [data-path]').forEach((a) => {
    const on = a.dataset.path === page;
    a.classList.toggle('active', on);
    if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    if (on) { const g = a.closest('.nav-group.closed'); if (g) { g.classList.remove('closed'); g.querySelector('.nav-group-label')?.setAttribute('aria-expanded', 'true'); } }
  });
  const groupLabel = r ? t('nav.' + r.group) : '';
  refs.crumb.replaceChildren(...(groupLabel ? [h('span.crumb-group', groupLabel), h('span.crumb-sep', { 'aria-hidden': 'true' }, '/')] : []), h('strong', r ? t('page.' + page) : '404'));
  document.title = (r ? t('page.' + page) + ' · ' : '') + 'HackNyang FAC Aegis';
  const el = h('div.page', { dataset: { page } });
  refs.content.replaceChildren(el);
  refs.content.scrollTop = 0;
  if (!r) {
    el.append(empty(t('notfound.title'), t('notfound.text'), btn(t('notfound.home'), { kind: 'primary', onclick: () => navigate('#/dashboard') })));
    return;
  }
  el.append(loading());
  const ctx = {
    api: r.edu ? eduApi : api, target, t, lang: getLang(), h, navigate, toast, params, query,
    onCleanup: (f) => cleanups.push(f),
    isCurrent: () => seq === renderSeq,
    rerender: () => route(),
  };
  try {
    const mod = await import(r.edu || `./pages/${r.mod}.js`);
    if (seq !== renderSeq) return;
    el.replaceChildren();
    const ret = await mod[r.fn](el, ctx);
    if (typeof ret === 'function') cleanups.push(ret);
  } catch (e) {
    if (seq !== renderSeq) return;
    console.warn('page failed', page, e);
    if (r.edu) {
      el.replaceChildren(h('div.edu-fallback', empty(t('edu.loadFail'), t('edu.loadFailText'),
        h('div.row', btn(t('common.retry'), { icon: 'refresh', onclick: () => route() }), btn(t('notfound.home'), { kind: 'ghost', onclick: () => navigate('#/dashboard') })))));
    } else {
      el.replaceChildren(errorState(e, () => route()));
    }
  }
}

/* ------------------------------------------------------------------ command palette (Ctrl+K) */
function openPalette() {
  if (document.querySelector('.cmdk')) return;
  const items = [...NAV.flatMap(([g, list]) => list.map(([p, ic]) => ({ p, ic, label: t('page.' + p), group: t('nav.' + g) }))),
    { p: 'easy', ic: 'easy', label: t('page.easy'), group: t('nav.edu') }, { p: 'learn', ic: 'learn', label: t('page.learn'), group: t('nav.edu') }];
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
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K') && !showingLogin) { e.preventDefault(); openPalette(); }
});

/* ------------------------------------------------------------------ login */
function renderLogin() {
  stopPage(); stopPolling();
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
      h('div', h('img.big-cat', { src: CAT, alt: 'HackNyang FAC Aegis' }),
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
    const s = await api.get('/session');   // unauthenticated probe: no 401 noise
    if (!s.authenticated) return renderLogin();
    me = await api.get('/me');
  } catch (e) {
    if (e.status === 401) return renderLogin();
    root.replaceChildren(h('div', { style: { padding: '60px' } }, empty(t('err.title'), t('err.network'), btn(t('common.retry'), { icon: 'refresh', onclick: boot }), { error: true })));
    return;
  }
  showingLogin = false;
  invalidateConfig();
  buildShell();
  startPolling();
  checkLab();
}

setTheme(getTheme(), false);
document.documentElement.lang = getLang();
window.matchMedia?.('(prefers-color-scheme: dark)').addEventListener?.('change', () => {
  try { if (!localStorage.getItem('fac.theme')) setTheme(getTheme(), false); } catch { /* ignore */ }
});
const closeNav = () => { document.body.classList.remove('nav-open'); document.querySelector('.nav-toggle')?.setAttribute('aria-expanded', 'false'); };
window.addEventListener('hashchange', closeNav);
window.addEventListener('keydown', (e) => { if (e.key === 'Escape' && document.body.classList.contains('nav-open')) closeNav(); });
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
