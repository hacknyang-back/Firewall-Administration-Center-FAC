// Thin REST client for the FAC backend. Every mutating call sends X-FAC-Request
// (CSRF guard). All functions return parsed JSON or throw ApiError.
import { t } from './core.js';

/** kind says why, so a screen never shows "could not reach the server" as "nothing there":
 *  network (no answer) · timeout · auth (401) · denied (403) · server (5xx) · request (other 4xx) */
export class ApiError extends Error {
  constructor(status, detail, kind) {
    super(typeof detail === 'string' ? detail : JSON.stringify(detail));
    this.status = status; this.detail = detail;
    this.kind = kind || (status === 401 ? 'auth' : status === 403 ? 'denied' : status >= 500 ? 'server' : 'request');
  }
}
// A read that has not answered in this time is reported as such instead of leaving the screen loading. Changes have no
// limit here: an apply may take long, and its outcome is decided and kept by the server (confirm window, rollback).
const READ_TIMEOUT_MS = 30000;

// A browser opens at most six connections to one server (HTTP/1.1). Page reads take five at most, so when they hang, one is left for the
// apply status, a confirm or a rollback. One page takes four at most: a tab that is shown again does not ask for everything in the same
// moment, and what the page before left unanswered is not in the way of the page on the screen. Its reads are not cancelled: a save may
// be waiting for one.
const MAX_READS = 5, MAX_PAGE_READS = 4;
let reading = 0, page = { reading: 0 };
const waiting = [];
function next() {
  while (reading < MAX_READS) {
    const can = waiting.filter((w) => w.page.reading < MAX_PAGE_READS);
    const w = can.find((x) => x.page === page) || can[0];   // the page on the screen comes before the one that was left
    if (!w) return;
    waiting.splice(waiting.indexOf(w), 1);
    reading += 1; w.page.reading += 1; w.go();
  }
}
// The time limit counts from the call: when nothing answers, the whole page says so after 30 s, also what was still waiting for its turn.
// Where answers do come, only slowly, a read that had to wait gets the whole time.
async function inTurn(ask) {
  const mine = page, called = Date.now();
  await new Promise((go) => { waiting.push({ page: mine, go }); next(); });
  const left = mine.answered >= called ? READ_TIMEOUT_MS : Math.max(1, called + READ_TIMEOUT_MS - Date.now());
  try { const r = await ask(left); mine.answered = Date.now(); return r; } finally { reading -= 1; mine.reading -= 1; next(); }
}
/** The page on the screen is left: the next one takes its own turns. */
export function leavePage() { page = { reading: 0 }; }

// The login lives in this tab only and travels in a header. A cookie would also be sent to every other
// web server on the same host, whatever its port.
export const session = {
  get: () => sessionStorage.getItem('fac.session') || '',
  set: (tok) => (tok ? sessionStorage.setItem('fac.session', tok) : sessionStorage.removeItem('fac.session')),
};

// Practice draft: while a lab is open the server keeps its configuration apart from the administrator's.
// The education pages always use the draft; the other pages use it while the Lab is the target.
let draftOpen = false;
export const isDraftOpen = () => draftOpen;
function noteDraft(r) {
  const on = r.headers.get('x-fac-draft');
  if (!on || (on === 'open') === draftOpen) return;
  draftOpen = on === 'open';
  window.dispatchEvent(new CustomEvent('fac:draft'));
}

async function send(method, path, body, { signal, edu } = {}) {
  const opt = { method, headers: { 'X-FAC-Request': '1' }, credentials: 'same-origin', signal };
  if (session.get()) opt.headers['X-FAC-Session'] = session.get();
  if (edu || (draftOpen && target.get() === 'lab')) opt.headers['X-FAC-Draft'] = 'edu';
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  let r;
  try { r = await fetch('/api' + path, opt); } catch (e) {
    if (e.name === 'TimeoutError') throw new ApiError(0, t('err.timeout'), 'timeout');
    if (e.name === 'AbortError') throw e;   // the caller cancelled (page left): not a failure to report
    throw new ApiError(0, t('err.network'), 'network');
  }
  noteDraft(r);
  if (!r.ok) {
    const data = (r.headers.get('content-type') || '').includes('json') ? await r.json() : await r.text();
    if (r.status === 401) window.dispatchEvent(new CustomEvent('fac:unauthorized'));
    throw new ApiError(r.status, data && data.detail !== undefined ? data.detail : data);
  }
  return r;
}
async function req(method, path, body, o) {
  const r = await send(method, path, body, o);
  return (r.headers.get('content-type') || '').includes('json') ? r.json() : r.text();
}
const client = (o) => ({
  /** ``urgent``: not one of the page reads that take turns: the apply status, the login, the configuration and the apply dialog */
  get: (p, { urgent, ...more } = {}) => {
    const ask = (ms = READ_TIMEOUT_MS) => req('GET', p, undefined, { signal: AbortSignal.timeout(ms), ...o, ...more });
    return urgent ? ask() : inTurn(ask);
  },
  post: (p, b = {}, more) => req('POST', p, b, { ...o, ...more }),
  put: (p, b) => req('PUT', p, b, o),
  del: (p) => req('DELETE', p, undefined, o),
  blob: async (p) => (await send('GET', p, undefined, o)).blob(),
  /** a link cannot carry the session header: fetch the file, then save it or show it in a new tab */
  async download(p, name) {
    const url = URL.createObjectURL(await (await send('GET', p, undefined, o)).blob());
    Object.assign(document.createElement('a'), name ? { href: url, download: name } : { href: url, target: '_blank', rel: 'noopener' }).click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  },
});
export const api = client({});
export const eduApi = { ...client({ edu: true }), admin: api };

// Current apply/monitor target: 'host' (this machine) or 'lab' (practice namespaces)
export const target = {
  get: () => (localStorage.getItem('fac.target') === 'lab' ? 'lab' : 'host'),
  set: (t) => { localStorage.setItem('fac.target', t); window.dispatchEvent(new CustomEvent('fac:target', { detail: t })); },
};
