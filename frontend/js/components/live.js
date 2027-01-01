/* Live data hub: one poller per data source, shared by every visual on the page.
 *
 * Usage
 *   import { live, history, pushThroughput } from '../components/live.js';
 *   const off = live.subscribe('throughput', (data, hist) => { ... }, { every: 2000 });
 *   ctx.onCleanup(off);                         // stops the poller when the last subscriber leaves
 *
 * Sources (all GET, target-aware via ?target=):
 *   'throughput'  /api/throughput   -> { time, rates:{if:{rx_bps,tx_bps,rx_pps,tx_pps}}, totals }
 *                                     hist = per-interface history { if: [{x, rx, tx}] } (last 90 samples)
 *   'sessions'    /api/sessions     -> { source, count, sessions:[...] }
 *   'counters'    /api/counters     -> { loaded, counters:{ 'fac:pol:10': {packets,bytes,chain} } }
 *                                     hist = { total_drop:[{x,y}], ... } derived per-sample deltas
 * A subscriber gets the last value immediately if one is cached.
 * Note: the exported `history` shadows window.history inside the importing module;
 * import it as `history as tpHistory` or call window.history explicitly.
 */
import { api, target } from '../api.js';

const MAXPTS = 90;
const HIST = { host: {}, lab: {} };
export const history = HIST;

export function pushThroughput(tg, data) {
  const store = HIST[tg] || (HIST[tg] = {});
  const ts = data.time || Date.now() / 1000;
  for (const [ifn, r] of Object.entries(data.rates || {})) {
    if (ifn === 'lo') continue;
    const arr = (store[ifn] = store[ifn] || []);
    if (arr.length && arr.at(-1).x >= ts) continue;
    arr.push({ x: ts, rx: r.rx_bps, tx: r.tx_bps, rxp: r.rx_pps, txp: r.tx_pps });
    if (arr.length > MAXPTS) arr.shift();
  }
  return store;
}

/** Sum of rx+tx across interfaces per sample (aligned on the tail). */
export function totalSeries(store, names) {
  names = names || Object.keys(store);
  const len = Math.max(0, ...names.map((n) => store[n]?.length || 0));
  const out = [];
  for (let i = 0; i < len; i++) {
    let rx = 0, tx = 0, x = 0;
    names.forEach((n) => { const a = store[n] || []; const p = a[a.length - len + i]; if (p) { rx += p.rx; tx += p.tx; x = p.x; } });
    if (x) out.push({ x, rx, tx });
  }
  return out;
}

const CNT = { host: [], lab: [] };
function pushCounters(tg, data) {
  const arr = CNT[tg] || (CNT[tg] = []);
  const now = Date.now() / 1000;
  let drops = 0, pol = 0, est = 0;
  for (const [k, v] of Object.entries(data.counters || {})) {
    if (/^fac:sys:(fwd|in)-default$/.test(k)) drops += v.packets;
    else if (/^fac:pol:/.test(k)) pol += v.packets;
    else if (k === 'fac:sys:est') est += v.packets;
  }
  arr.push({ x: now, drops, pol, est, raw: data.counters || {} });
  if (arr.length > MAXPTS) arr.shift();
  return arr;
}
export const counterHistory = CNT;

const SOURCES = {
  throughput: { path: '/throughput', every: 2000, push: pushThroughput, hist: (tg) => HIST[tg] },
  sessions: { path: '/sessions', every: 4000 },
  counters: { path: '/counters', every: 5000, push: pushCounters, hist: (tg) => CNT[tg] },
};

const STALE = new Map();   // name -> time of the last good answer; the shell shows a banner while it is not empty
/** A page's own reader reports here too: stale(name, timeOfLastGoodAnswer) when a read failed, stale(name, null) when it worked. */
export function stale(name, since) {
  if (since ? STALE.has(name) : !STALE.has(name)) return;
  if (since) STALE.set(name, since); else STALE.delete(name);
  window.dispatchEvent(new CustomEvent('fac:stale', { detail: new Map(STALE) }));
}

const state = {};   // name -> { subs:Set, timer, last, tg }
function tick(name) {
  const s = state[name], src = SOURCES[name];
  const tg = target.get();
  const request = s.request = Symbol();
  const current = () => state[name] === s && s.request === request && target.get() === tg;
  return api.get(src.path + '?target=' + tg).then((d) => {
    if (!current()) return;
    if (src.push) src.push(tg, d);
    s.last = d; s.tg = tg; s.ok = Date.now();
    stale(name, null);
    s.subs.forEach((f) => { try { f(d, src.hist ? src.hist(tg) : null); } catch (e) { console.warn(e); } });
  }).catch((e) => { if (current() && e.status !== 401) stale(name, s.ok || Date.now()); });   // values stay, with a notice that they are old
}

export const live = {
  subscribe(name, fn, { every } = {}) {
    const src = SOURCES[name];
    if (!src) throw new Error('unknown live source ' + name);
    let s = state[name];
    if (!s) {
      s = state[name] = { subs: new Set(), timer: null, last: null };
      // runs only while the tab is shown, reads when it is shown again and the value is old, skips a tick while the last read is on its way
      s.timer = window.HN.every(every || src.every, () => tick(name));
      tick(name);
    } else if (s.last && s.tg === target.get()) {
      setTimeout(() => {
        if (s.subs.has(fn) && s.tg === target.get()) fn(s.last, src.hist ? src.hist(s.tg) : null);
      }, 0);
    }
    s.subs.add(fn);
    return () => {
      s.subs.delete(fn);
      if (!s.subs.size) { s.timer(); delete state[name]; stale(name, null); }
    };
  },
  last(name) { return state[name]?.tg === target.get() ? state[name].last : null; },
  refresh(name) { if (state[name]) tick(name); },
};
