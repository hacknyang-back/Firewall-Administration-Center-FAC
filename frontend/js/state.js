// Shared client state: candidate config cache, apply status polling, target helpers.
import { api, target } from './api.js';

const listeners = { apply: new Set(), config: new Set() };
let cfg = null;
let applyStatus = { pending: null, dirty: false, last_event: null };
let pollTimer = null;
let lastContact = 0;

export const tq = (extra = '') => `?target=${target.get()}${extra}`;

export async function getConfig(force = false) {
  if (!cfg || force) cfg = await api.get('/config', { urgent: true });
  return cfg;
}
export function cachedConfig() { return cfg; }

/** Run a config-mutating API call; refresh the cache from its response and the apply status. */
export async function mutate(promise) {
  const r = await promise;
  if (r && r.config) { cfg = r.config; listeners.config.forEach((f) => f(cfg)); }
  refreshApply();
  return r;
}

export function onConfig(cb) { listeners.config.add(cb); return () => listeners.config.delete(cb); }
export function onApply(cb) { listeners.apply.add(cb); cb(applyStatus); return () => listeners.apply.delete(cb); }
export function getApply() { return applyStatus; }

export async function refreshApply() {
  try {
    applyStatus = await api.get('/apply/status?target=' + target.get(), { signal: AbortSignal.timeout(5000), urgent: true });
    lastContact = Date.now();
    // server clock offset, so the confirm countdown does not depend on matching clocks
    if (applyStatus && applyStatus.now) window.__facSkew = applyStatus.now - Date.now() / 1000;
    listeners.apply.forEach((f) => f(applyStatus));
  } catch (e) {
    if (e.status === 401) return applyStatus;   // the login screen handles it
    applyStatus = { ...applyStatus, lost: lastContact || Date.now() };   // say so: old values must not look live
    listeners.apply.forEach((f) => f(applyStatus));
  }
  return applyStatus;
}
// Every 4 s while the tab is shown; a slow server is never asked twice at the same time. A hidden tab asks nothing. Shown again it reads
// at once, however short the absence was (an own onShow: HSF would keep a value younger than 4 s), and before every other timer, because
// this one is started first (boot(), which also asks for the first status). The confirm deadline and the automatic rollback are kept by
// the server, not by this poll.
export function startPolling() {
  stopPolling();
  pollTimer = window.HN.every(4000, refreshApply, { onShow: () => refreshApply() });
}
export function stopPolling() { if (pollTimer) pollTimer(); pollTimer = null; }
export function invalidateConfig() { cfg = null; }
