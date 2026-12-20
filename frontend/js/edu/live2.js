/* Learning Center "try it live" kinds for the v0.2 engines. Every kind that
 * changes the lab runs inside k.withTempConfig (candidate + engine state are
 * restored and re-applied afterwards, quarantine entries released, the road
 * client disconnected). `show(node)` replaces the output while a run is still
 * going (live HTB bars, the commit-confirmed countdown). */
import { h, sleep } from './dom.js';
import { trace, eveCard, ruleMatch, htbBars, countdown, blockTable, tunnel, kv, pipeTrace, alertList, dnsPath } from './viz.js';

export const ENGINE_LIVE_KINDS = ['ids-live', 'ar-live', 'eve-events', 'dns-filter-live', 'vpn-live', 'qos-live', 'app-live', 'c2-live',
  'quarantine-live', 'apply-status', 'rollback-live'];

const TEMP = { ko: '임시 변경: 결과를 보여 준 뒤 설정과 엔진 상태(Suricata, 격리 목록, VPN 클라이언트)를 원래대로 되돌리고 다시 적용했습니다.', en: 'Temporary change: after the result, the config and engine state (Suricata, quarantine set, VPN client) were put back and re-applied.' };
const stack = (...xs) => h('div.edu-stack', xs.filter(Boolean));
const ids = (opts) => async (_c, k) => k.eng.setSection('ips', (s) => {
  s.enabled = true; s.mode = 'ids';
  s.active_response = { ...s.active_response, enabled: !!opts.ar, severity_threshold: opts.ar ? 1 : 0, block_timeout_sec: 600 };
});
async function need(k, what) {
  const c = await k.eng.capability();
  if (!c[what]) throw new Error(`${what} is not installed in this lab environment (see docs/USER_ACTIONS.md)`);
}

export async function engineLive(k, lv, t, lang, show) {
  const note = h('p.edu-muted', t(TEMP));
  switch (lv.kind) {
    case 'ids-live': {
      await need(k, 'suricata');
      const r = await k.withTempConfig(ids({ ar: false }), async () => {
        await sleep(600);
        const last = await k.eng.lastAlertId();
        const p = await k.http('fac-wan', '203.0.113.1', { ua: 'sqlmap/1.7', path: '/?id=1' });
        const alerts = await k.eng.waitAlerts(last, { pred: (a) => a.sid === 9000001 });
        return { p, alert: alerts.find((a) => a.sid === 9000001), pipe: await k.eng.ids.pipeline() };
      });
      return stack(k.view.result(r.p), pipeTrace(k, r.pipe).el,
        r.alert ? eveCard(r.alert, lang, { focus: ['alert.signature_id', 'http.http_user_agent', 'alert.action'] }) : h('p.edu-muted', 'no alert'),
        r.alert ? ruleMatch(9000001, r.alert, lang) : null, note);
    }
    case 'ar-live': {
      await need(k, 'suricata');
      const r = await k.withTempConfig(ids({ ar: true }), async () => {
        await sleep(600);
        const last = await k.eng.lastAlertId();
        const a = await k.http('fac-wan', '203.0.113.1', { ua: 'sqlmap/1.7', path: '/?id=1' });
        const alerts = await k.eng.waitAlerts(last, { pred: (x) => x.sid === 9000001 });
        const { entry } = await k.eng.waitBlock('203.0.113.50');
        const b = await k.http('fac-wan', '203.0.113.1', { ua: 'Mozilla/5.0' });
        const blocks = await k.eng.blocks();
        await k.eng.unblock('203.0.113.50').catch(() => null);
        const c = await k.http('fac-wan', '203.0.113.1', { ua: 'Mozilla/5.0' });
        return { a, alert: alerts.find((x) => x.sid === 9000001), entry, b, c, blocks };
      });
      const tr = trace([
        { id: 'atk', label: { ko: '공격', en: 'Attack' } }, { id: 'eve', label: { ko: '경보', en: 'Alert' } },
        { id: 'set', label: 'fac_block4' }, { id: 'drop', label: { ko: '다음 요청', en: 'Next request' } }, { id: 'rel', label: { ko: '해제', en: 'Release' } },
      ], { lang, loop: true, title: { ko: '능동 대응 한 바퀴 (실측)', en: 'One active-response loop (measured)' } });
      setTimeout(() => tr.play([
        { id: 'atk', state: r.a.ok ? 'warn' : 'deny', value: r.a.ok ? `HTTP ${r.a.http.status}` : r.a.error },
        { id: 'eve', state: r.alert ? 'warn' : null, value: r.alert ? `SID ${r.alert.sid}` : '—' },
        { id: 'set', state: r.entry ? 'deny' : null, value: r.entry ? `${r.entry.ip} ${r.entry.remaining}s` : '—' },
        { id: 'drop', state: r.b.reached ? 'ok' : 'deny', value: r.b.reached ? `HTTP ${r.b.http.status}` : `fac:ips:block-src +${r.b.hits['fac:ips:block-src'] || 0}` },
        { id: 'rel', state: r.c.ok ? 'ok' : 'deny', value: r.c.ok ? `HTTP ${r.c.http.status}` : r.c.error },
      ]));
      return stack(tr.el, blockTable(r.blocks, lang, { highlight: '203.0.113.50' }), note);
    }
    case 'eve-events': {
      await need(k, 'suricata');
      const evs = await k.withTempConfig(ids({ ar: false }), async () => {
        await sleep(600);
        const t0 = Date.now() / 1000 - 1;
        await k.dns('fac-lan', 'www.example.com');
        await k.tls('fac-lan', '203.0.113.63', 'chat.meowtalk.example');
        await k.http('fac-lan', '203.0.113.60', { host: 'www.example.com' });
        await sleep(2500);
        return ((await k.endpoint('GET', '/security/eve/events?target=lab&types=dns,tls,http&limit=60')).events || []).filter((e) => !e.ts || e.ts >= t0).slice(0, 12);
      });
      return stack(h('table.edu-table', h('thead', h('tr', ['type', 'src → dst', t({ ko: '핵심 필드', en: 'key field' }), 'flow_id'].map((x) => h('th', x)))),
        h('tbody', evs.map((e) => h('tr', h('td', h('code', e.type)), h('td', h('code', `${e.src} → ${e.dst}`)),
          h('td', e.type === 'dns' ? `${e.rrname || ''} ${e.rrtype || ''} ${e.rcode || ''} ${(e.answers || []).join(',')}` : e.type === 'tls' ? `sni=${e.sni}` : `${e.method || ''} ${e.host || ''}${e.url || ''} ${e.status || ''}`),
          h('td', h('code', String(e.flow_id || '').slice(-6))))))), note);
    }
    case 'dns-filter-live': {
      await need(k, 'dnsmasq');
      const tests = await k.withTempConfig(async (_c, kk) => kk.eng.setSection('dns_filter', (d) => { d.enabled = true; d.categories = ['ads', 'malware']; d.force_redirect = true; d.allowed_domains = []; }),
        async () => [await k.eng.dns.test('ads.tracker.example'), await k.eng.dns.test('www.example.com'), await k.eng.dns.test('c2.badcat.example')]);
      const views = tests.map((x) => dnsPath(k, x));
      views.forEach((v, i) => setTimeout(() => v.play(), 150 + i * 2600));
      return stack(...views.map((v) => v.el), note);
    }
    case 'vpn-live': {
      await need(k, 'wireguard');
      const r = await k.withTempConfig(async (c, kk) => {
        const s1 = await kk.eng.vpn.setup();
        await c.addPolicy({ id: 41, name: 'Edu-VPN-to-LAN', src_zone: s1.zone || 'VPN', dst_zone: 'LAN', src: ['any'], dst: ['any'], service: ['SSH', 'PING'], action: 'accept' });
      }, async () => {
        const con = await k.eng.vpn.connect();
        await k.eng.vpn.probe('icmp', '192.168.10.10').catch(() => null);
        let st;
        for (let i = 0; i < 8; i += 1) { st = await k.eng.vpn.status(); if ((st.peers || []).some((p) => p.live && p.live.connected)) break; await sleep(700); }
        const road = await k.eng.vpn.road();
        const through = await k.eng.vpn.probe('tcp', '192.168.10.10', 22);
        await k.eng.vpn.disconnect();
        const after = await k.eng.vpn.probe('tcp', '192.168.10.10', 22);
        return { con, st, road, through, after };
      });
      const live = ((r.st.peers || []).find((p) => p.name === 'lab-road') || {}).live || {};
      const tr = trace([
        { id: 'init', label: 'Initiation', sub: '148 B' }, { id: 'resp', label: 'Response', sub: '92 B' },
        { id: 'keys', label: { ko: '세션 키', en: 'Session keys' }, sub: 'ChaCha20-Poly1305' }, { id: 'data', label: { ko: '데이터', en: 'Data' }, sub: 'tcp/22' },
        { id: 'down', label: { ko: '터널 내림', en: 'Tunnel down' } },
      ], { lang, title: { ko: 'WireGuard 핸드셰이크와 실제 터널', en: 'WireGuard handshake and the real tunnel' } });
      setTimeout(() => tr.play([
        { id: 'init', state: 'info', value: 'road → fw :51820', cap: t({ ko: '첫 패킷이 나가려 하자 집 PC가 시작 메시지(148바이트)를 보냅니다.', en: 'The first outgoing packet makes the home PC send the initiation (148 bytes).' }) },
        { id: 'resp', state: live.connected ? 'ok' : 'deny', value: 'fw → road', cap: t({ ko: 'FAC가 피어 공개키를 확인하고 응답(92바이트)을 보냅니다. 1-RTT.', en: 'FAC checks the peer key and answers with the response (92 bytes): one round trip.' }) },
        { id: 'keys', state: live.connected ? 'ok' : null, value: live.handshake_age != null ? `${live.handshake_age}s ago` : '—' },
        { id: 'data', state: r.through.result.ok ? 'ok' : 'deny', value: r.through.result.ok ? `seen ${r.through.result.reply.seen_src}` : r.through.result.error },
        { id: 'down', state: r.after.result.ok ? 'deny' : 'ok', value: r.after.result.ok ? 'still reachable?' : r.after.result.error },
      ]));
      return stack(tr.el, tunnel(r.st, r.road, lang), note);
    }
    case 'qos-live': {
      const holder = h('div');
      const r = await k.withTempConfig(async (_c, kk) => kk.eng.setSection('qos', (q) => {
        q.enabled = true; q.interface = 'ens34'; q.bandwidth_mbit = 10; q.default_rate_mbit = 1;
        q.classes = [{ name: 'Web', rate_mbit: 6, ceil_mbit: 10, priority: 1, match_service: ['HTTP', 'HTTPS'], description: 'edu lab' }];
      }), async () => {
        show(stack(h('p.edu-muted', t({ ko: 'HTB 적용됨. 3초 다운로드 중...', en: 'HTB applied. Downloading for 3 s…' })), holder));
        return k.eng.qos.bulkWatch(3, (st) => holder.replaceChildren(htbBars(st, lang, { title: { ko: '1초마다 읽은 클래스 통계', en: 'Class stats read every second' } })));
      });
      const webRate = (x) => ((x.egress.classes || []).find((c) => c.name === 'Web') || {}).rate_bps || 0;
      const best = r.samples.filter((x) => x.egress).sort((a, b) => webRate(b) - webRate(a))[0];
      return stack(k.view.result(r.p), best ? htbBars(best, lang, { title: { ko: '다운로드 중 가장 바빴던 표본', en: 'Busiest sample during the download' } }) : null, note);
    }
    case 'app-live': {
      const r = await k.withTempConfig(async (_c, kk) => kk.eng.setSection('app_control', (a) => { a.enabled = true; a.rules = [{ app: 'streamcat', action: 'block', src_zone: 'any', src: ['any'], enabled: true, comment: 'edu lab' }]; }),
        async () => ({ v: await k.tls('fac-lan', '203.0.113.62', 'video.streamcat.example'), w: await k.http('fac-lan', '203.0.113.60', { host: 'www.example.com' }) }));
      return stack(k.view.compare([
        { label: { ko: '결과', en: 'Result' }, before: r.v.reached ? 'connected' : r.v.error, after: r.w.ok ? `HTTP ${r.w.http.status}` : r.w.error },
        { label: { ko: '판정 규칙', en: 'Deciding rule' }, before: Object.keys(r.v.hits).find((x) => x.startsWith('fac:app:')) || r.v.rule, after: r.w.rule },
      ], [{ ko: 'video.streamcat.example', en: 'video.streamcat.example' }, { ko: 'www.example.com', en: 'www.example.com' }]), note);
    }
    case 'c2-live': {
      await need(k, 'suricata');
      const r = await k.withTempConfig(ids({ ar: true }), async () => {
        await sleep(600);
        const last = await k.eng.lastAlertId();
        const a = await k.tls('fac-lan', '203.0.113.66', 'c2.badcat.example');
        const alerts = await k.eng.waitAlerts(last, { pred: (x) => x.sid === 9000011 });
        const { entry, blocks } = await k.eng.waitBlock('203.0.113.66');
        const b = await k.http('fac-lan', '203.0.113.66', { host: 'malware.badcat.example', path: '/beacon' });
        return { a, alerts, entry, blocks, b };
      });
      return stack(alertList(k, r.alerts), blockTable(r.blocks, lang, { highlight: '203.0.113.66' }), k.view.result(r.b), note);
    }
    case 'quarantine-live': {
      const out = {};
      try {
        out.before = await k.http('fac-lan', '172.16.10.10', { port: 8080 });
        out.add = await k.eng.block('172.16.10.10', 300);
        out.during = await k.http('fac-lan', '172.16.10.10', { port: 8080 });
        out.blocks = await k.eng.blocks();
      } finally {
        await k.eng.unblock('172.16.10.10').catch(() => null);
      }
      out.after = await k.http('fac-lan', '172.16.10.10', { port: 8080 });
      return stack(k.view.compare([
        { label: 'LAN → DMZ :8080', before: out.before.ok ? `HTTP ${out.before.http.status}` : out.before.error, after: out.during.ok ? `HTTP ${out.during.http.status}` : `${out.during.error} (${Object.keys(out.during.hits).join(', ')})` },
        { label: { ko: '해제 후', en: 'After release' }, before: '', after: out.after.ok ? `HTTP ${out.after.http.status}` : out.after.error },
      ], [{ ko: '격리 전', en: 'Before quarantine' }, { ko: '격리 중', en: 'Quarantined' }]), h('p', h('code', out.add.command || '')), blockTable(out.blocks, lang, { highlight: '172.16.10.10' }),
      h('p.edu-muted', t({ ko: '격리 항목은 바로 해제했습니다. 정책을 고치지 않고 한 주소만 존에서 떼어 내는 비상 수단입니다.', en: 'The entry was released right away. It is an emergency lever that cuts one address out of its zone without editing policies.' })));
    }
    case 'apply-status': {
      const st = await k.eng.confirm.status();
      return h('ol.edu-engines', [...st.engines].sort((a, b) => a.order - b.order).map((e) => h('li', h('b', `${e.order}`), h('code', e.name), h('span.edu-muted', (e.sections || []).join(', ') || t({ ko: '항상', en: 'always' })))));
    }
    case 'rollback-live': {
      const open = (await k.api.get('/config/draft')).active;
      const before = await k.config();
      let res;
      try {
        await k.eng.setSection('routes', (_r, cfg) => { cfg.routes = (cfg.routes || []).concat([{ destination: '203.0.113.0/25', gateway: '172.16.10.10', interface: null, metric: 100, description: 'edu lab', enabled: true }]); });
        const r = await k.eng.confirm.apply(12, 'edu lesson rollback');
        const cd = countdown(r.deadline, lang, { total: 12 });
        const during = await k.http('fac-lan', '203.0.113.60', { host: 'www.example.com' });
        show(stack(h('div.edu-cd-row', cd.el, h('p', t({ ko: '확인하지 않고 기다리는 중... 서비스는 지금 깨져 있습니다.', en: 'Waiting without confirming… the service is broken right now.' }))), k.view.result(during)));
        const st = await k.eng.confirm.waitSettled(60, (s2) => s2.pending && cd.update(s2.pending.deadline));
        cd.done('↺', 'warn');
        const after = await k.http('fac-lan', '203.0.113.60', { host: 'www.example.com' });
        res = { during, st, after, cd };
      } finally {
        try { const st = await k.eng.confirm.status(); if (st.pending) await k.eng.confirm.rollback(); } catch { /* ignore */ }
        await (open ? k.api.put('/config', before) : k.api.del('/config/draft'));
        await k.apply('edu temp-restore lesson');
      }
      const ev = res.st.last_event || {};
      return stack(h('div.edu-cd-row', res.cd.el, kv([['last event', ev.type], ['reason', ev.reason]])), k.view.compare([
        { label: 'LAN → www', before: res.during.ok ? 'HTTP ' + res.during.http.status : res.during.error, after: res.after.ok ? 'HTTP ' + res.after.http.status : res.after.error },
      ], [{ ko: '확인 대기 중', en: 'While pending' }, { ko: '자동 롤백 후', en: 'After auto-rollback' }]), note);
    }
    default: return null;
  }
}
