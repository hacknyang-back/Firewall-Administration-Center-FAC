/* Lab toolkit: every helper performs a REAL backend call and returns data plus
 * an evidence view (DOM). Used by lab steps (content/labs*.js via ../steps.js),
 * the Easy Center sandbox and "try it live" buttons in lessons.
 *
 * Traffic tools (all through the Practice Lab, never the host):
 *   k.probe(src, proto, dst, port)          POST /api/lab/probe   (icmp/tcp/udp)
 *   k.http(src, ip, {host, path, ua, port})  POST /api/lab/http
 *   k.dns(src, name, server?)               POST /api/lab/dns     (default server = lab DNS 203.0.113.50)
 *   k.tls(src, ip, sni, port?)              POST /api/lab/tls
 *   k.bulk(src, ip, seconds?, port?)        POST /api/lab/bulk
 *   k.run(tool, args)                       dispatcher used by the sandbox
 * Every tool returns the same normalized shape (see norm()).
 *
 * Config helpers (candidate config, then k.apply() pushes it to the lab):
 *   k.cfg.addPolicy / delPolicy / patchPolicy / movePolicy / addAddress / addService / addNat / delNat / setNat
 *   k.change(fn)                 run fn (config edits) then apply to the lab; returns the apply result
 *   k.withTempConfig(mut, fn)    snapshot -> mut -> apply -> fn -> ALWAYS restore + apply
 *   k.watchCounters(keys, opts)  poll /api/counters while something runs; returns a time series
 *   k.endpoint(method, path, body)  generic call for phase-2 engines (tracked in the CLI panel)
 */
import { h, L, store, sleep } from './dom.js';
import { NODES, nodeOfIp, siteOfIp } from './topology.js';
import { BASELINE } from './content/baseline.js';
import { readPcap, hexRows } from './pcap.js';
import { makeEngines } from './engines.js';

export const HOST_IP = { 'fac-lan': '192.168.10.10', 'fac-wan': '203.0.113.50', 'fac-dmz': '172.16.10.10' };
export const LAB_DNS = '203.0.113.50';
/** lab "Internet" sites (mirrors backend lab.SITES; GET /api/lab/sites is the live source) */
export const SITES = [
  { ip: '203.0.113.60', name: 'www.example.com', category: 'web', short: 'www' },
  { ip: '203.0.113.61', name: 'ads.tracker.example', category: 'ads', short: 'ads' },
  { ip: '203.0.113.62', name: 'video.streamcat.example', category: 'video', short: 'video' },
  { ip: '203.0.113.63', name: 'chat.meowtalk.example', category: 'messenger', short: 'chat' },
  { ip: '203.0.113.64', name: 'files.p2pshare.example', category: 'p2p', short: 'p2p' },
  { ip: '203.0.113.65', name: 'update.catos.example', category: 'update', short: 'update' },
  { ip: '203.0.113.66', name: 'malware.badcat.example', category: 'malware', short: 'malware' },
];
export const EDU_TAG = 'edu lab';
/** engine sections a lab may switch on; prepare() starts every lab with them off */
export const ENGINE_SECTIONS = ['ips', 'dns_filter', 'app_control', 'qos', 'wireguard'];

const T = {
  allowed: { ko: '통과', en: 'Allowed' }, blocked: { ko: '차단', en: 'Blocked' },
  reachedErr: { ko: '도달했지만 실패', en: 'Reached, but failed' },
  yourPkt: { ko: '보낸 패킷', en: 'Your packet' }, seen: { ko: '서버가 본 출발지', en: 'Server saw source' },
  answered: { ko: '응답한 서버', en: 'Answered by' },
  hits: { ko: '증가한 nft 카운터', en: 'nft counters that moved' }, none: { ko: '(없음)', en: '(none)' },
  decided: { ko: '판정한 규칙', en: 'Deciding rule' },
  ct: { ko: 'conntrack 세션 (fac-fw)', en: 'conntrack session (fac-fw)' },
  orig: { ko: '원래 방향 (orig)', en: 'Original direction' }, reply: { ko: '응답 방향 (reply)', en: 'Reply direction' },
  noct: { ko: '이 연결의 conntrack 항목이 없습니다.', en: 'No conntrack entry for this connection.' },
  verdict: { ko: '판정', en: 'Verdict' }, rewrite: { ko: '바뀐 값', en: 'rewritten' },
  equiv: { ko: '같은 일을 하는 명령', en: 'Equivalent command' },
};

export function ruleTone(rule) {
  if (!rule) return '';
  if (rule.startsWith('fac:nat')) return 'nat';
  if (rule === 'fac:sys:est' || rule === 'fac:sys:in-est') return 'info';
  if (rule.includes('default') || rule === 'fac:sys:invalid' || rule === 'fac:sys:no-syn') return 'deny';
  return 'pol';
}

/** the rule that decided a NEW connection: a policy, else a default/system rule (never est/nat) */
export function decisive(hits) {
  const keys = Object.keys(hits || {}).filter((r) => !r.startsWith('fac:log:') && !r.startsWith('fac:nat:'));
  return keys.find((r) => r.startsWith('fac:pol:'))
    || keys.find((r) => r.endsWith('-default'))
    || keys.find((r) => r.startsWith('fac:sys:') && !/est$/.test(r))
    || null;
}

const toolProto = { icmp: 'icmp', ping: 'icmp', tcp: 'tcp', udp: 'udp', http: 'tcp', tls: 'tcp', bulk: 'tcp', dns: 'udp' };

let turn = Promise.resolve();            // the last withTempConfig of this tab

export function makeKit(ctx, opts = {}) {
  const { api, lang } = ctx;
  const t = (o) => L(o, lang);
  const labId = opts.labId || 'adhoc';

  /** normalize a /api/lab/* answer into one shape */
  function norm(tool, raw, meta) {
    const res = raw.result || {};
    const hits = {};
    (raw.rule_hits || []).forEach((x) => { hits[x.rule] = (hits[x.rule] || 0) + x.packets; });
    const proto = toolProto[tool] || meta.proto;
    const ct = pickConntrack(raw.conntrack || [], meta.src, proto, meta.dst, meta.port, res);
    let reached = !!res.ok;
    if (tool === 'http') reached = res.status != null;
    if (tool === 'dns') reached = res.rcode != null;
    if (tool === 'tls') reached = !!res.connected;
    if (tool === 'bulk') reached = (res.bytes || 0) > 0;
    return {
      tool, raw, res, ok: !!res.ok, reached, error: res.error, ms: res.ms, reply: res.reply, local: res.local,
      hits, rule: decisive(hits), ct, command: raw.command, src: meta.src, proto, dst: meta.dst, port: meta.port, meta,
    };
  }

  function animate(p, label, replyLabel) {
    if (!k.topo) return;
    const site = siteOfIp(p.dst, p.port);
    const to = p.reply && p.reply.server ? p.reply.server : nodeOfIp(p.dst);
    k.topo.animate({ from: p.src, to, site, ok: p.reached, passed: p.reached || !!p.ct, label, replyLabel, rule: p.rule });
  }

  /** the lab two-tables puts in a table that stands for another program. Left half way, it would block packets here and nobody would know why */
  let swept = labId === 'two-tables';
  async function alone(again) {
    if (swept && !again) return;
    swept = true;
    await api.del('/lab/other-table').catch(() => null);
  }

  const k = {
    ctx, lang, api, vars: opts.vars || {}, topo: opts.topo || null, t, labId,
    eng: null,

    /** run fn and collect the CLI commands the backend executed meanwhile */
    async track(fn) {
      let mark = 0;
      try { const h0 = await api.get('/cli/history?limit=20&_=' + Date.now()); mark = Math.max(0, ...h0.map((c) => c.ts || 0)); } catch { /* ignore */ }  // history is ordered by completion, ts is start: take the max
      const out = await fn();
      let cmds = [];
      try {
        const h1 = await api.get('/cli/history?limit=80&_=' + Date.now());
        cmds = h1.filter((c) => c.ts > mark).reverse().map((c) => ({ cmd: c.cmdline, rc: c.rc }));
      } catch { /* ignore */ }
      return { out, cmds };
    },

    async labStatus() { return api.get('/lab'); },
    async createLab() { const r = await api.post('/lab/create'); if (!r.ok) throw new Error((r.steps || []).filter((x) => !x.ok).map((x) => x.cmd + ': ' + x.err).join('\n') || 'lab create failed'); return r; },
    async apply(message) {
      const r = await api.post('/apply', { target: 'lab', confirm_timeout: 0, message: message || 'edu lab ' + labId });
      if (!r.ok) {
        const err = r.error || (r.validation && (r.validation.errors || []).join('; ')) || 'apply failed';
        throw new Error(err);
      }
      return r;
    },
    async counters() { const r = await api.get('/counters?target=lab'); return r.counters || {}; },
    async sessions() { return (await api.get('/sessions?target=lab')).sessions || []; },
    async compile() { return api.get('/compile'); },
    async config() { return api.get('/config'); },
    async fwlog(limit = 60) { const r = await api.get('/logs/firewall?target=lab&limit=' + limit); return r.entries || []; },
    async endpoint(method, path, body) {
      const m = method.toLowerCase();
      return m === 'get' ? api.get(path) : m === 'delete' ? api.del(path) : api[m](path, body || {});
    },

    // ------------------------------------------------------------ snapshot / restore
    snapKey: 'snap.' + labId,
    hasSnapshot() { return !!store.get('snap.' + labId); },
    async snapshot() {
      if (!store.get('snap.' + labId)) {
        await api.del('/config/draft');                       // what an earlier lab left behind is not a starting point
        await api.put('/config', await api.get('/config'));   // the server keeps a draft from here on; the real config stays as it is
        store.set('snap.' + labId, 1);
      }
      await k.eng.baseline();
    },
    /** drop the practice draft, put the real config back into the lab + engine cleanup (pending edu apply, road client, quarantine, Suricata state) */
    async restore() {
      await k.eng.preRestore();
      await api.del('/lab/other-table');                      // "another program's" table of the lab two-tables
      await api.del('/config/draft');
      const r = await k.apply('edu restore ' + labId);
      await k.eng.postRestore();
      store.del('snap.' + labId);
      return r;
    },

    /** prep: lab up, baseline config present, rules loaded. returns notes */
    async prepare() {
      const notes = [];
      const st = await k.labStatus();
      if (st.owned === false) throw new Error(t({ ko: '다른 설치본의 실습망입니다. 소유자를 확인하세요.', en: 'Cannot verify Lab ownership. Check with its owner.' }));
      if (!st.up || Object.values(st.servers || {}).some((x) => !x)) { await k.createLab(); notes.push(t({ ko: '실습 네트워크를 새로 만들었습니다.', en: 'Built the practice network.' })); }
      else notes.push(t({ ko: '실습 네트워크가 이미 실행 중입니다.', en: 'Practice network is already running.' }));
      await api.del('/lab/other-table');                      // a lab that was closed half way may have left it
      await k.snapshot();
      const cfg = await k.config();
      let next = cfg;
      if (!baselineOk(cfg)) {
        next = { ...cfg, ...BASELINE };
        notes.push(t({ ko: '내 설정이 실습 기본값과 달라서 이 실습은 기본 설정으로 시작합니다. (내 설정은 따로 보관되며 바뀌지 않습니다)', en: 'This lab starts from the factory baseline because your config differs from it. (Your own config is kept separately and is not changed.)' }));
      }
      // engine-neutral start: every lab begins with the security/network engines off (restored at the end)
      const on = ENGINE_SECTIONS.filter((x) => next[x] && next[x].enabled);
      if (on.length) {
        next = JSON.parse(JSON.stringify(next));
        on.forEach((x) => { next[x].enabled = false; });
        notes.push(t({ ko: `실습을 같은 조건에서 시작하도록 켜져 있던 엔진을 잠시 껐습니다: ${on.join(', ')}`, en: `Turned engines off for a clean start (restored at the end): ${on.join(', ')}` }));
      }
      if (next !== cfg) await api.put('/config', next);
      const cleared = await k.eng.clearLabBlocks();
      if (cleared.length) notes.push(t({ ko: `이전 실습이 남긴 격리(차단) 항목을 풀었습니다: ${cleared.join(', ')}`, en: `Released quarantine entries left by an earlier session: ${cleared.join(', ')}` }));
      await k.apply();
      notes.push(t({ ko: '후보 설정을 실습 방화벽(fac-fw)에 적용했습니다.', en: 'Applied the candidate config to the lab firewall (fac-fw).' }));
      return notes;
    },

    // ------------------------------------------------------------ config editing
    cfg: {
      async addPolicy(pol, position) {
        const cfg = await k.config();
        if (cfg.policies.some((p) => p.id === pol.id)) await api.del('/config/policies/' + pol.id);
        const body = { comment: EDU_TAG, ...pol };
        await api.post('/config/policies', position == null ? body : { ...body, position });
      },
      async delPolicy(id) { const cfg = await k.config(); if (cfg.policies.some((p) => p.id === id)) await api.del('/config/policies/' + id); },
      async patchPolicy(id, patch) { const cfg = await k.config(); const p = cfg.policies.find((x) => x.id === id); if (!p) throw new Error('policy ' + id + ' not found'); await api.put('/config/policies/' + id, { ...p, ...patch }); },
      async movePolicy(id, toIndex) { await api.post('/policies/move', { id, to_index: toIndex }); },
      async addAddress(obj) { const cfg = await k.config(); if (cfg.addresses.some((a) => a.name === obj.name)) await api.del('/config/addresses/' + obj.name); await api.post('/config/addresses', { description: EDU_TAG, ...obj }); },
      async addService(obj) { const cfg = await k.config(); if (cfg.services.some((a) => a.name === obj.name)) await api.del('/config/services/' + obj.name); await api.post('/config/services', { description: EDU_TAG, ...obj }); },
      async addNat(obj) { const cfg = await k.config(); if (cfg.nat.some((n) => n.id === obj.id)) await api.del('/config/nat/' + obj.id); await api.post('/config/nat', { comment: EDU_TAG, ...obj }); },
      async delNat(id) { const cfg = await k.config(); if (cfg.nat.some((n) => n.id === id)) await api.del('/config/nat/' + id); },
      async setNat(id, patch) { const cfg = await k.config(); const n = cfg.nat.find((x) => x.id === id); if (!n) throw new Error('nat ' + id + ' not found'); await api.put('/config/nat/' + id, { ...n, ...patch }); },
    },
    /** edit the candidate config, then apply it to the lab */
    async change(fn) { await fn(k.cfg); return k.apply(); },
    /** change config temporarily: always restores the exact previous candidate and re-applies it. One at a time, also across pages:
     *  a second one would take the temporary configuration of the first one for the real one */
    withTempConfig(mutate, fn) {
      const mine = turn.then(() => k.tempConfig(mutate, fn));
      turn = mine.catch(() => null);
      return mine;
    },
    async tempConfig(mutate, fn) {
      await alone(true);
      const open = (await api.get('/config/draft')).active;
      const before = await k.config();
      const own = !store.get('eng.' + labId);
      if (own) await k.eng.baseline();
      try {
        await mutate(k.cfg, k);
        await k.apply('edu temp ' + labId);
        return await fn();
      } finally {
        if (own) await k.eng.preRestore();
        await (open ? api.put('/config', before) : api.del('/config/draft'));
        await k.apply('edu temp-restore ' + labId);
        if (own) await k.eng.postRestore();
      }
    },

    /** poll nft counters every `interval` ms while `during()` runs (or for `seconds`) */
    async watchCounters(keys, { interval = 500, seconds = 3, during = null, onTick = null } = {}) {
      const series = [];
      const t0 = performance.now();
      const read = async () => {
        const c = await k.counters();
        const row = { t: Math.round(performance.now() - t0) };
        keys.forEach((key) => { row[key] = c[key] ? c[key].packets : 0; row[key + ':bytes'] = c[key] ? c[key].bytes : 0; });
        series.push(row); if (onTick) onTick(row, series);
      };
      await read();
      let done = false; let result;
      const job = during ? during().then((r) => { result = r; done = true; }, (e) => { done = true; throw e; }) : sleep(seconds * 1000).then(() => { done = true; });
      while (!done) { await sleep(interval); await read(); }
      await job;
      await read();
      return { series, result };
    },

    /** capture in fac-fw on `iface` while fn() runs; returns { cap, pcap: {packets}, result } */
    async captureWhile(iface, filter, fn, { count = 20, seconds = 4 } = {}) {
      const capP = api.post('/capture', { iface, filter, count, seconds, target: 'lab' });
      await sleep(900);
      let result = null;
      try { result = await fn(); } catch (e) { result = { error: String(e.message || e) }; }
      const cap = await capP;
      if (!cap.ok) throw new Error(cap.error || 'tcpdump');   // a failed capture is not "0 packets"
      const pcap = readPcap(await (await api.blob('/captures/' + encodeURIComponent(cap.pcap))).arrayBuffer());
      return { cap, pcap, result };
    },

    async simulate(body) { return api.post('/simulate', { target: 'lab', sport: 40000, ...body }); },

    // ------------------------------------------------------------ traffic
    async probe(src, proto, dst, port) {
      const body = { src, proto, dst };
      if (proto !== 'icmp') body.port = port;
      await alone();
      const p = norm(proto === 'icmp' ? 'icmp' : proto, await api.post('/lab/probe', body), { src, proto, dst, port });
      const lbl = proto === 'icmp' ? `icmp → ${dst}` : `${proto} → ${dst}:${port}`;
      const rl = p.reply && p.reply.seen_src ? (lang === 'ko' ? `응답 (서버가 본 출발지 ${p.reply.seen_src})` : `reply (server saw ${p.reply.seen_src})`) : (lang === 'ko' ? '응답' : 'reply');
      animate(p, lbl, rl);
      return p;
    },
    async http(src, ip, o = {}) {
      const port = o.port || 80;
      const body = { src, ip, port, path: o.path || '/', host: o.host || undefined, user_agent: o.ua || undefined };
      await alone();
      const p = norm('http', await api.post('/lab/http', body), { src, dst: ip, port, host: o.host || ip, path: body.path });
      p.http = { status: p.res.status, host: p.reply && p.reply.host, path: p.reply && p.reply.path, ua: p.reply && p.reply.user_agent, sentHost: o.host || ip };
      animate(p, `GET ${o.host || ip}${body.path}`, p.http.status ? `HTTP ${p.http.status}` : '');
      return p;
    },
    async dns(src, name, server = LAB_DNS) {
      await alone();
      const p = norm('dns', await api.post('/lab/dns', { src, name, server }), { src, dst: server, port: 53, name });
      p.dns = { name, rcode: p.res.rcode, answers: p.res.answers || [], blocked: !!p.res.blocked, server };
      animate(p, `dns ${name}?`, p.dns.answers[0] ? `A ${p.dns.answers[0]}` : (p.dns.rcode || ''));
      return p;
    },
    async tls(src, ip, sni, port = 443) {
      await alone();
      const p = norm('tls', await api.post('/lab/tls', { src, ip, sni, port }), { src, dst: ip, port, sni });
      p.tls = { sni, connected: !!p.res.connected, handshake: p.res.handshake };
      animate(p, `ClientHello SNI=${sni}`, lang === 'ko' ? '연결됨' : 'connected');
      return p;
    },
    async bulk(src, ip, seconds = 3, port = 80) {
      await alone();
      const p = norm('bulk', await api.post('/lab/bulk', { src, ip, port, seconds }), { src, dst: ip, port });
      p.bulk = { bytes: p.res.bytes || 0, seconds: p.res.seconds, mbps: p.res.mbps };
      animate(p, `GET /bulk (${seconds}s)`, p.bulk.mbps ? `${p.bulk.mbps} Mbit/s` : '');
      return p;
    },
    /** sandbox dispatcher: tool in ping|tcp|udp|http|dns|tls|bulk */
    async run(tool, a) {
      switch (tool) {
        case 'ping': return k.probe(a.src, 'icmp', a.dst);
        case 'tcp': case 'udp': return k.probe(a.src, tool, a.dst, a.port);
        case 'http': return k.http(a.src, a.dst, { host: a.host, path: a.path, port: a.port, ua: a.ua });
        case 'dns': return k.dns(a.src, a.name, a.server || LAB_DNS);
        case 'tls': return k.tls(a.src, a.dst, a.sni, a.port || 443);
        case 'bulk': return k.bulk(a.src, a.dst, a.seconds || 3, a.port || 80);
        default: throw new Error('unknown tool ' + tool);
      }
    },

    // ------------------------------------------------------------ views
    view: {
      /** evidence card for any normalized tool result */
      probe(p) { return k.view.result(p); },
      result(p) {
        const good = p.ok;
        const local = p.local ? `${p.local[0]}:${p.local[1]}` : p.ct && p.ct.orig.sport ? `${p.ct.orig.src}:${p.ct.orig.sport}` : (HOST_IP[p.src] + (p.proto === 'icmp' ? '' : ':?'));
        const dst = p.proto === 'icmp' ? p.dst : `${p.dst}:${p.port}`;
        const head = good ? t(T.allowed) : p.reached ? t(T.reachedErr) : t(T.blocked);
        const tone = good ? 'is-ok' : p.reached ? 'is-info' : 'is-deny';
        const detail = good ? `${p.ms ?? ''}${p.ms != null ? ' ms' : ''}` : (p.error || (p.dns && p.dns.rcode) || (p.http && p.http.status ? 'HTTP ' + p.http.status : ''));
        return h('div.edu-ev', { dataset: { tool: p.tool, ok: String(good) } },
          h('div.edu-ev-verdict', { class: tone }, h('strong', head), h('span', detail)),
          h('dl.edu-ev-kv',
            h('dt', t(T.yourPkt)), h('dd', h('code', `${p.proto} ${local} → ${dst}`)),
            p.tool === 'http' ? [h('dt', 'HTTP'), h('dd', h('code', `GET ${p.meta.path} · Host: ${p.http.sentHost}`), p.http.status ? h('span.edu-muted', `  → ${p.http.status}`) : null)] : null,
            p.tool === 'http' && p.http.host ? [h('dt', t({ ko: '서버가 받은 Host', en: 'Host the server got' })), h('dd', h('code.is-hl', p.http.host))] : null,
            p.tool === 'dns' ? [h('dt', t({ ko: 'DNS 질의', en: 'DNS query' })), h('dd', h('code', `${p.dns.name} A? @${p.dns.server}`))] : null,
            p.tool === 'dns' && p.dns.rcode ? [h('dt', t({ ko: 'DNS 응답', en: 'DNS answer' })), h('dd', h('code', { class: p.dns.rcode === 'NOERROR' ? '' : 'is-deny' }, `${p.dns.rcode}${p.dns.answers.length ? ' · ' + p.dns.answers.join(', ') : ''}`))] : null,
            p.tool === 'tls' ? [h('dt', 'TLS SNI'), h('dd', h('code.is-hl', p.tls.sni), h('span.edu-muted', p.tls.connected ? t({ ko: '  ClientHello 전송됨 (평문)', en: '  ClientHello sent (cleartext)' }) : ''))] : null,
            p.tool === 'bulk' ? [h('dt', t({ ko: '처리량', en: 'Throughput' })), h('dd', h('code', `${fmtBytes(p.bulk.bytes)} / ${p.bulk.seconds}s = ${p.bulk.mbps} Mbit/s`))] : null,
            p.reply && p.reply.seen_src ? [h('dt', t(T.seen)), h('dd', h('code.is-nat', `${p.reply.seen_src}:${p.reply.seen_sport}`))] : null,
            p.reply && p.reply.server ? [h('dt', t(T.answered)), h('dd', h('code', `${p.reply.server} :${p.reply.port}`))] : null,
            p.proto === 'icmp' && typeof p.reply === 'string' ? [h('dt', 'ping'), h('dd', h('code', p.reply))] : null,
            p.rule ? [h('dt', t(T.decided)), h('dd', k.view.chip(p.rule, p.hits[p.rule]))] : null,
            h('dt', t(T.hits)), h('dd.edu-chips', Object.keys(p.hits).length
              ? Object.entries(p.hits).map(([r, n]) => k.view.chip(r, n))
              : h('span.edu-muted', t(T.none))),
            p.command ? [h('dt', t(T.equiv)), h('dd', h('code.edu-muted', p.command))] : null,
          ),
          p.proto !== 'icmp' || p.ct ? k.view.tuple(p.ct) : null);
      },
      chip(rule, n) { return h('span.edu-chip', { class: 'is-' + ruleTone(rule) }, h('code', rule), n != null ? h('b', '+' + n) : null); },
      tuple(c) {
        if (!c) return h('p.edu-muted', t(T.noct));
        const f = (x) => x.sport ? `${x.src}:${x.sport} → ${x.dst}:${x.dport}` : `${x.src} → ${x.dst}`;
        const flags = [c.state, ...(c.flags || [])].filter(Boolean).join(' ');
        const diff = (a, b) => (a !== b ? 'is-nat' : '');
        return h('div.edu-tuple',
          h('div.edu-tuple-h', h('span', t(T.ct)), h('code', `${c.proto} ${flags}${c.bytes ? ' · ' + fmtBytes(c.bytes) : ''}`)),
          h('div.edu-tuple-row', h('span', t(T.orig)), h('code', f(c.orig))),
          h('div.edu-tuple-row', h('span', t(T.reply)),
            h('code',
              h('span', { class: diff(c.reply.src, c.orig.dst) }, c.reply.src), c.reply.sport ? h('span', { class: diff(c.reply.sport, c.orig.dport) }, ':' + c.reply.sport) : null,
              ' → ',
              h('span', { class: diff(c.reply.dst, c.orig.src) }, c.reply.dst), c.reply.dport ? h('span', { class: diff(c.reply.dport, c.orig.sport) }, ':' + c.reply.dport) : null)),
          (c.snat || c.dnat) ? h('p.edu-tuple-note', [c.snat ? 'SNAT' : null, c.dnat ? 'DNAT' : null].filter(Boolean).join(' + ') + ' — ' + t({ ko: '보라색 값이 NAT로 바뀐 부분입니다.', en: 'violet values were rewritten by NAT.' })) : null);
      },
      sim(r) {
        return h('div.edu-sim',
          h('div.edu-ev-verdict', { class: r.verdict === 'accept' ? 'is-ok' : r.verdict === 'local' ? 'is-info' : 'is-deny' },
            h('strong', t(T.verdict) + ': ' + r.verdict.toUpperCase()), h('span', r.reason)),
          h('ol.edu-sim-steps', r.steps.map((st) => h('li', { class: [st.changed ? 'is-nat' : '', st.verdict ? (st.verdict === 'accept' ? 'is-ok' : 'is-deny') : ''] },
            h('span.edu-sim-stage', st.stage), st.hook && st.hook !== '-' ? h('span.edu-sim-hook', st.hook) : null,
            h('span.edu-sim-detail', st.detail),
            st.packet ? h('code.edu-sim-pkt', `${st.packet.src}${st.packet.sport && st.packet.proto !== 'icmp' ? ':' + st.packet.sport : ''} → ${st.packet.dst}${st.packet.dport ? ':' + st.packet.dport : ''}`) : null))));
      },
      /** which policies the simulator evaluated and why they (did not) match */
      evaluated(r) {
        const ev = ((r.steps || []).find((s) => s.evaluated) || {}).evaluated || [];
        if (!ev.length) return null;
        return h('table.edu-table', h('thead', h('tr', h('th', t({ ko: '정책', en: 'policy' })), h('th', t({ ko: '일치', en: 'match' })), h('th', t({ ko: '이유', en: 'why' })))),
          h('tbody', ev.map((e) => h('tr', { class: e.match ? 'is-ok' : '' }, h('td', `${e.policy} ${e.name}`), h('td', e.match ? '✓' : '✗'), h('td', e.why)))));
      },
      rules(script, pred) {
        const lines = script.split('\n');
        return h('pre.edu-code', lines.map((ln) => h('span', { class: pred && pred(ln) ? 'is-hl' : '' }, ln + '\n')));
      },
      notes(list) { return h('ul.edu-notes', list.map((x) => h('li', x))); },
      json(obj) { return h('pre.edu-code', JSON.stringify(obj, null, 2)); },
      /** apply result: one line per engine step (apply.py returns per-engine `steps`) */
      applied(r) {
        return h('div.edu-applied',
          h('div.edu-applied-h', h('strong', t({ ko: `리비전 ${r.revision} 적용됨`, en: `Applied as revision ${r.revision}` })), h('span.edu-muted', r.state || '')),
          (r.steps || []).map((s) => h('div.edu-applied-row', { class: s.ok ? 'is-ok' : 'is-bad' }, h('span.edu-applied-dot'), h('b', s.engine), h('span', s.ok ? 'ok' : (s.error || 'failed')))),
          (r.warnings || []).length ? h('p.edu-muted', '⚠ ' + r.warnings.join(' · ')) : null);
      },
      /** before/after comparison. rows: [{label, before, after, good?: 'before'|'after'}] */
      compare(rows, heads = [{ ko: '변경 전', en: 'Before' }, { ko: '변경 후', en: 'After' }]) {
        return h('div.edu-compare', { role: 'table' },
          h('div.edu-compare-row.is-head', { role: 'row' }, h('span', { role: 'columnheader' }, ''), h('span', { role: 'columnheader' }, t(heads[0])), h('span', { role: 'columnheader' }, t(heads[1]))),
          rows.map((r) => h('div.edu-compare-row', { role: 'row', class: String(r.before) !== String(r.after) ? 'is-diff' : '' },
            h('span', { role: 'rowheader' }, t(r.label)), h('code', { role: 'cell' }, fmtCell(r.before, t)), h('code', { role: 'cell' }, fmtCell(r.after, t)))));
      },
      /** tiny bar chart of a counter series (key = counter name) */
      series(series, key, label) {
        const vals = series.map((r, i) => (i ? r[key] - series[i - 1][key] : 0)).slice(1);
        const max = Math.max(1, ...vals);
        return h('figure.edu-spark', { 'aria-label': `${label || key}: ${vals.join(', ')}` },
          h('div.edu-spark-bars', vals.map((v) => h('span', { style: { height: `${Math.max(2, (v / max) * 100)}%` }, title: String(v) }))),
          h('figcaption', h('code', key), ' ', h('span.edu-muted', `Δ ${series.length ? series[series.length - 1][key] - series[0][key] : 0} pkts`)));
      },
      /** hex dump of packet bytes; marks = [{off, len, cls}] */
      hex(bytes, marks = [], from = 0, to = bytes.length) {
        const cls = (i) => { const m = marks.find((x) => i >= x.off && i < x.off + x.len); return m ? m.cls : ''; };
        const rows = hexRows(bytes, from, to);
        const pr = (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '·');
        return h('div.edu-hex', { role: 'img', 'aria-label': 'hex dump' }, rows.map((r) => h('div.edu-hex-row',
          h('span.edu-hex-off', r.off.toString(16).padStart(4, '0')),
          h('span.edu-hex-bytes', r.cells.map((i) => h('span', { class: i < 0 ? 'is-pad' : cls(i) }, i < 0 ? '  ' : bytes[i].toString(16).padStart(2, '0')))),
          h('span.edu-hex-ascii', r.cells.map((i) => h('span', { class: i < 0 ? 'is-pad' : cls(i) }, i < 0 ? ' ' : pr(bytes[i])))))));
      },
      logs(entries) {
        if (!entries.length) return h('p.edu-muted', t({ ko: '읽을 수 있는 방화벽 로그가 없습니다.', en: 'No readable firewall log entries.' }));
        return h('table.edu-table.edu-logtable', h('thead', h('tr', ['rule', 'action', 'in→out', 'src', 'dst', 'dpt'].map((x) => h('th', x)))),
          h('tbody', entries.map((e) => h('tr', { class: e.action === 'accept' ? 'is-ok' : 'is-deny' }, h('td', h('code', e.rule)), h('td', e.action), h('td', `${e.in || ''}→${e.out || ''}`), h('td', e.src), h('td', e.dst), h('td', e.dpt || '')))));
      },
    },
  };
  k.eng = makeEngines(k);
  return k;
}

function fmtCell(v, t) { if (v == null) return '—'; if (typeof v === 'object') return t(v); return String(v); }
export function fmtBytes(n) {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB']; let i = 0; let x = n;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i += 1; }
  return `${x.toFixed(i ? 1 : 0)} ${u[i]}`;
}

function pickConntrack(list, src, proto, dst, port, res) {
  const sip = HOST_IP[src];
  const cand = list.filter((c) => c.proto === proto && c.orig && c.orig.src === sip && c.orig.dst === dst
    && (proto === 'icmp' || port == null || String(c.orig.dport) === String(port)));
  if (res.local && proto !== 'icmp') {
    const exact = cand.find((c) => String(c.orig.sport) === String(res.local[1]));
    if (exact) return exact;
  }
  if (!res.ok) { const u = cand.find((c) => c.unreplied || (c.flags || []).includes('UNREPLIED')); if (u) return u; }
  return cand[0] || null;
}

export function baselineOk(cfg) {
  const pol = Object.fromEntries((cfg.policies || []).map((p) => [p.id, p]));
  const nat = Object.fromEntries((cfg.nat || []).map((n) => [n.id, n]));
  const want = BASELINE.policies.map((p) => p.id);
  if ((cfg.policies || []).length !== want.length) return false;
  if ((cfg.policies || []).map((p) => p.id).join() !== want.join()) return false;
  for (const p of BASELINE.policies) {
    const c = pol[p.id];
    if (!c || c.enabled === false || c.action !== p.action || c.src_zone !== p.src_zone || c.dst_zone !== p.dst_zone
      || c.service.join() !== p.service.join() || (c.src || []).join() !== p.src.join() || (c.dst || []).join() !== p.dst.join()) return false;
  }
  if ((cfg.nat || []).length !== BASELINE.nat.length) return false;
  for (const n of BASELINE.nat) { const c = nat[n.id]; if (!c || c.enabled === false || c.type !== n.type) return false; }
  if ((cfg.settings || {}).default_forward_policy !== 'drop') return false;
  const zones = Object.fromEntries((cfg.zones || []).map((z) => [z.name, z.interfaces.join()]));
  if (zones.WAN !== 'ens33' || zones.LAN !== 'ens34' || zones.DMZ !== 'ens35') return false;
  const svc = Object.fromEntries((cfg.services || []).map((s) => [s.name, s]));
  for (const s of BASELINE.services) { const c = svc[s.name]; if (!c || c.protocol !== s.protocol || c.ports.join() !== s.ports.join()) return false; }
  const adr = Object.fromEntries((cfg.addresses || []).map((s) => [s.name, s]));
  for (const a of BASELINE.addresses) { const c = adr[a.name]; if (!c || c.value.join() !== a.value.join()) return false; }
  return true;
}

export { NODES };
