/* Phase-2 engine toolkit for the education area: Suricata IDS/IPS + active
 * response, DNS filter, application control, WireGuard road warrior, QoS and
 * commit-confirmed applies. Every helper is a REAL call to the documented API
 * (docs/dev-notes/security-engines.md, network-engines.md), always with
 * target "lab". makeKit() exposes it as `k.eng`.
 *
 * Safety model (on top of the candidate-config snapshot in kit.js):
 *   k.snapshot()  also records the engine baseline: active quarantine entries,
 *                 whether Suricata ran outside the config (POST /ids/start).
 *   k.restore()   rolls back a pending edu apply, disconnects the road-warrior
 *                 client the lab connected, restores + applies the candidate,
 *                 removes quarantine entries the lab created and puts Suricata
 *                 back into its previous running state.
 *   leftovers()   what is still not clean (used by the standard cleanup step). */
import { store, sleep } from './dom.js';

/** lab hosts a lesson may get quarantined (attacker, C2 server, sites, DMZ server) */
export const LAB_BLOCK_IPS = ['203.0.113.50', '203.0.113.60', '203.0.113.61', '203.0.113.62', '203.0.113.63', '203.0.113.64',
  '203.0.113.65', '203.0.113.66', '203.0.113.80', '172.16.10.10', '192.168.10.10'];
export const EDU_BLOCK_REASON = 'edu lab';
const blockKey = (x) => [x.client || '', x.ip, x.set || 'fac_block4'].join('|');
/* SIDs of the FAC local rules the labs trigger. Text = backend/fac/content/suricata/fac-local.rules
 * (tests/test_content.py checks the copy stays identical). */
export const FAC_RULES = {
  9000001: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"FAC Web attack tool User-Agent (sqlmap)"; flow:established,to_server; http.user_agent; content:"sqlmap/"; nocase; classtype:web-application-attack; target:dest_ip; metadata:fac_action block, fac_lab web-attack; sid:9000001; rev:3;)',
  9000010: 'alert dns any any -> any any (msg:"FAC DNS query for known malware domain (badcat.example)"; dns.query; dotprefix; content:".badcat.example"; endswith; nocase; classtype:trojan-activity; target:src_ip; metadata:fac_lab malware-dns; sid:9000010; rev:1;)',
  9000011: 'alert tls any any -> any any (msg:"FAC TLS connection to C2 server (SNI badcat.example)"; flow:established,to_server; tls.sni; dotprefix; content:".badcat.example"; endswith; nocase; classtype:command-and-control; target:src_ip; metadata:fac_action block, fac_match name, fac_lab c2-tls; sid:9000011; rev:2;)',
  9000012: 'alert http any any -> any any (msg:"FAC HTTP request to malware host (badcat.example)"; flow:established,to_server; http.host; dotprefix; content:".badcat.example"; endswith; classtype:trojan-activity; target:src_ip; metadata:fac_action block, fac_match name, fac_lab malware-http; sid:9000012; rev:2;)',
};

const clone = (x) => JSON.parse(JSON.stringify(x));

export function makeEngines(k) {
  const api = k.api;
  const engKey = () => 'eng.' + k.labId;

  const e = {
    // ------------------------------------------------------------ config sections (ips/app_control are not PUT-able singletons)
    async section(name) { return (await k.config())[name]; },
    /** patch one config section in the candidate: fn(sectionObject, wholeConfig) mutates in place */
    async setSection(name, fn) {
      const cfg = await k.config();
      const next = clone(cfg);
      fn(next[name], next);
      await api.put('/config', next);
      return next[name];
    },

    // ------------------------------------------------------------ capability (graceful skip)
    async capability() {
      const out = { suricata: false, dnsmasq: false, wireguard: false, tc: true, nfqueue: false };
      try { const c = await api.get('/security/capability'); out.suricata = !!(c.suricata && c.suricata.installed); out.nfqueue = !!(c.nfqueue && c.nfqueue.available); out.dnsmasq = !!(c.tools && c.tools.dnsmasq); } catch { /* old backend */ }
      try { const n = await api.get('/net/capabilities'); out.wireguard = !!(n.wireguard || n.wireguard_go); out.dnsmasq = out.dnsmasq || !!n.dnsmasq; } catch { /* ignore */ }
      return out;
    },

    // ------------------------------------------------------------ engine baseline / cleanup
    async baseline() {
      if (store.get(engKey())) return store.get(engKey());
      const b = { blocks: [], ids: null, road: false, time: Date.now() };
      try { b.blocks = (await e.blocks()).active.map(blockKey); } catch { /* ignore */ }
      try {
        const st = await api.get('/security/status?target=lab');
        b.ids = { running: !!st.running, mode: st.mode || null, configured: !!(st.configured && st.configured.enabled) };
      } catch { /* ignore */ }
      store.set(engKey(), b);
      return b;
    },
    markRoad() { const b = store.get(engKey()); if (b) { b.road = true; store.set(engKey(), b); } },
    /** called by k.restore() BEFORE the candidate is put back */
    async preRestore() {
      const notes = [];
      try {
        const st = await api.get('/apply/status?target=lab');
        if (st.pending && /^edu/.test(st.pending.message || '')) { await api.post('/rollback'); notes.push('rollback'); }
      } catch { /* ignore */ }
      const b = store.get(engKey());
      if (b && b.road) { try { await api.post('/vpn/lab/road/disconnect'); notes.push('road down'); } catch { /* ignore */ } }
      return notes;
    },
    /** called by k.restore() AFTER the candidate was applied */
    async postRestore() {
      const b = store.get(engKey()) || { blocks: [], ids: null };
      try {
        const keep = new Set(b.blocks || []);
        for (const x of (await e.blocks()).active) {
          if (!keep.has(blockKey(x)) && (LAB_BLOCK_IPS.includes(x.ip) || x.reason === EDU_BLOCK_REASON)) await e.unblock(x.ip, x.set, x.client).catch(() => null);
        }
      } catch { /* ignore */ }
      try {
        const st = await api.get('/security/status?target=lab');
        if (b.ids && b.ids.running && !st.running) await api.post('/security/ids/start', { target: 'lab', mode: b.ids.mode || 'ids' });
        if (b.ids && !b.ids.running && st.running && !(st.configured && st.configured.enabled)) await api.post('/security/ids/stop', { target: 'lab' });
      } catch { /* ignore */ }
      store.del(engKey());
    },
    /** engine state that a finished lab must not leave behind */
    async leftovers() {
      const left = [];
      try { const st = await api.get('/apply/status?target=lab'); if (st.pending) left.push('pending apply'); } catch { /* ignore */ }
      try { (await e.blocks()).active.filter((x) => LAB_BLOCK_IPS.includes(x.ip) || x.reason === EDU_BLOCK_REASON).forEach((x) => left.push('block ' + x.ip)); } catch { /* ignore */ }
      return left;
    },
    /** prepare(): lab hosts must not be quarantined by an earlier session */
    async clearLabBlocks() {
      const out = [];
      try {
        for (const x of (await e.blocks()).active) {
          if (LAB_BLOCK_IPS.includes(x.ip)) { await e.unblock(x.ip, x.set).catch(() => null); out.push(x.ip); }
        }
      } catch { /* ignore */ }
      return out;
    },

    // ------------------------------------------------------------ IDS / IPS
    ids: {
      status: () => api.get('/security/status?target=lab'),
      pipeline: () => api.get('/security/ids/pipeline?target=lab'),
      start: (mode = 'ids') => api.post('/security/ids/start', { target: 'lab', mode }),
      stop: () => api.post('/security/ids/stop', { target: 'lab' }),
      rule: async (sid) => ((await api.get('/security/rules?sid=' + sid)).rules || [])[0] || null,
      /** enable Suricata through the config (survives applies). opts: {mode, activeResponse, threshold, sids} */
      async enable(opts = {}) {
        await e.setSection('ips', (s) => {
          s.enabled = true; s.mode = opts.mode || 'ids';
          s.active_response = { ...s.active_response, enabled: opts.activeResponse !== false };
          if (opts.threshold != null) s.active_response.severity_threshold = opts.threshold;
          if (opts.ruleMetadata != null) s.active_response.rule_metadata = opts.ruleMetadata;
          if (opts.timeout != null) s.active_response.block_timeout_sec = opts.timeout;
        });
        return k.apply('edu ids ' + k.labId);
      },
    },
    async lastAlertId() { try { return (await api.get('/security/alerts?target=lab&kind=all&limit=1')).last_id || 0; } catch { return 0; } },
    /** poll alerts newer than sinceId until pred matches (or timeout) */
    async waitAlerts(sinceId, { kind = 'all', pred = () => true, seconds = 12 } = {}) {
      const t0 = Date.now();
      let alerts = [];
      while (Date.now() - t0 < seconds * 1000) {
        const r = await api.get(`/security/alerts?target=lab&kind=${kind}&since_id=${sinceId}&limit=50`);
        alerts = r.alerts || [];
        if (alerts.some(pred)) return alerts;
        await sleep(700);
      }
      return alerts;
    },
    blocks: () => api.get('/security/blocks?target=lab'),
    async waitBlock(ip, seconds = 10) {
      const t0 = Date.now();
      while (Date.now() - t0 < seconds * 1000) {
        const b = await e.blocks();
        const hit = b.active.find((x) => x.ip === ip);
        if (hit) return { entry: hit, blocks: b };
        await sleep(600);
      }
      return { entry: null, blocks: await e.blocks() };
    },
    block: (ip, timeout = 600) => api.post('/security/blocks', { target: 'lab', ip, timeout, reason: EDU_BLOCK_REASON }),
    unblock: (ip, set, client) => api.del(`/security/blocks/${encodeURIComponent(ip)}?target=lab${set ? '&set=' + encodeURIComponent(set) : ''}${client ? '&client=' + encodeURIComponent(client) : ''}`),

    // ------------------------------------------------------------ DNS filter
    dns: {
      status: () => api.get('/dns/status?target=lab'),
      stats: () => api.get('/dns/stats?target=lab'),
      test: (name, src = 'fac-lan') => api.post('/dns/test', { target: 'lab', name, src }),
      check: (name) => api.post('/dns/check', { name }),
      async enable(opts = {}) {
        await e.setSection('dns_filter', (d) => {
          d.enabled = true;
          d.categories = opts.categories || ['ads', 'malware'];
          d.allowed_domains = opts.allow || [];
          d.blocked_domains = opts.block || d.blocked_domains || [];
          d.force_redirect = opts.redirect !== false;
          d.block_dot = true;
        });
        return k.apply('edu dns ' + k.labId);
      },
    },

    // ------------------------------------------------------------ application control
    apps: {
      catalog: () => api.get('/security/apps'),
      stats: () => api.get('/security/apps/stats?target=lab&source=auto'),
      async set(rules, enabled = true) {
        await e.setSection('app_control', (a) => { a.enabled = enabled; a.rules = rules.map((r) => ({ src_zone: 'any', src: ['any'], enabled: true, comment: EDU_BLOCK_REASON, ...r })); });
        return k.apply('edu app ' + k.labId);
      },
    },

    // ------------------------------------------------------------ WireGuard road warrior (lab host fac-road 203.0.113.80)
    vpn: {
      status: () => api.get('/vpn/status?target=lab'),
      setup: () => api.post('/vpn/lab/road/setup'),
      async connect() { const r = await api.post('/vpn/lab/road/connect'); e.markRoad(); return r; },
      disconnect: () => api.post('/vpn/lab/road/disconnect'),
      road: () => api.get('/vpn/lab/road/status'),
      probe: (proto, dst, port) => api.post('/vpn/lab/road/probe', proto === 'icmp' ? { proto, dst } : { proto, dst, port }),
    },

    // ------------------------------------------------------------ QoS
    qos: {
      stats: () => api.get('/qos/stats?target=lab'),
      status: () => api.get('/qos/status?target=lab'),
      async shape({ iface = 'ens34', mbit = 10, classes } = {}) {
        await e.setSection('qos', (q) => {
          q.enabled = true; q.interface = iface; q.bandwidth_mbit = mbit; q.default_rate_mbit = 1;
          q.classes = classes || [{ name: 'Web', rate_mbit: Math.round(mbit * 0.6), ceil_mbit: mbit, priority: 1, match_service: ['HTTP', 'HTTPS'], description: EDU_BLOCK_REASON }];
        });
        return k.apply('edu qos ' + k.labId);
      },
      /** bulk download while polling class stats every second -> { p, samples[] } */
      async bulkWatch(seconds = 3, onSample = null) {
        const samples = [];
        let done = false;
        const job = k.bulk('fac-lan', '203.0.113.60', seconds).finally(() => { done = true; });
        while (!done) {
          await sleep(900);
          try { const s = await e.qos.stats(); samples.push(s); if (onSample) onSample(s); } catch { /* ignore */ }
        }
        return { p: await job, samples };
      },
    },

    // ------------------------------------------------------------ commit-confirmed
    confirm: {
      status: () => api.get('/apply/status?target=lab'),
      /** apply with an auto-rollback timer; returns the raw apply answer (state pending_confirm) */
      async apply(seconds, message) {
        const r = await api.post('/apply', { target: 'lab', confirm_timeout: seconds, message: message || 'edu confirm ' + k.labId });
        if (!r.ok) throw new Error(r.error || 'apply failed');
        return r;
      },
      extend: (seconds = 60) => api.post('/confirm/extend', { seconds }),
      commit: () => api.post('/confirm'),
      rollback: () => api.post('/rollback'),
      /** wait until no apply is pending (auto-rollback fired or confirmed) */
      async waitSettled(maxSeconds = 120, onTick = null) {
        const t0 = Date.now();
        for (;;) {
          const st = await e.confirm.status();
          if (!st.pending) return st;
          if (onTick) onTick(st);
          if (Date.now() - t0 > maxSeconds * 1000) return st;
          await sleep(1000);
        }
      },
    },
    netPlan: () => api.post('/net/plan', { target: 'lab' }),
    netVerify: () => api.post('/net/verify', { target: 'lab', use_running: false }),

    // ------------------------------------------------------------ analytics / report
    report: {
      summary: (period = '1h') => api.get(`/reports/summary?target=lab&period=${period}`),
      sample: () => api.post('/analytics/sample?target=lab'),
      live: () => api.get('/analytics/live?target=lab'),
      htmlPath: (period = '1h', lang = 'en') => `/reports/${period}.html?target=lab&lang=${lang}`,
      csvPath: (period = '1h') => `/reports/${period}.csv?target=lab`,
    },
  };
  return e;
}
