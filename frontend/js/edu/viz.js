/* Engine visualisations for the education area. All of them are driven by
 * REAL data from the engines (k.eng.*) and animate only in answer to a learner
 * action; prefers-reduced-motion jumps straight to the end state.
 *
 *   trace(stages, {title})        a signal path: pins on one wire, a token walks it.
 *                                 Used for the IDS pipeline, the active-response loop,
 *                                 the DNS filter decision path, the WireGuard tunnel and
 *                                 commit-confirmed. -> {el, set(id, state, value), play(steps), reset()}
 *   eveCard(alert, lang)          an EVE alert record with the important fields explained
 *   ruleMatch(sid, alert, lang)   the Suricata rule beside the live event: which keyword matched what
 *   htbBars(stats, lang)          HTB classes as rate bars against guarantee (rate) and ceiling
 *   countdown(deadline, lang)     commit-confirmed ring that counts down to the auto-rollback
 *   blockTable(blocks, lang)      quarantine set entries + the nft counters that enforce it
 *   tunnel(status, road, lang)    WireGuard peer card: handshake age, rx/tx, endpoint, AllowedIPs */
import { h, s, L, rich, sleep, reducedMotion } from './dom.js';
import { FAC_RULES } from './engines.js';

const tt = (o, lang) => L(o, lang);
const fmtB = (n) => { if (!n) return '0 B'; const u = ['B', 'KB', 'MB', 'GB']; let i = 0; let x = n; while (x >= 1024 && i < 3) { x /= 1024; i += 1; } return `${x.toFixed(i ? 1 : 0)} ${u[i]}`; };
export const mbit = (bps) => (bps == null ? '—' : `${(bps / 1e6).toFixed(bps < 1e7 ? 2 : 1)} Mbit/s`);

/* ------------------------------------------------------------ trace */
export function trace(stages, { title, lang = 'en', loop = false } = {}) {
  const pins = {};
  const values = {};
  const caption = h('p.edu-trace-cap', { 'aria-live': 'polite' });
  const list = h('ol.edu-trace-pins', { class: loop ? 'is-loop' : '' }, stages.map((st, i) => {
    values[st.id] = h('span.edu-trace-val', st.value != null ? String(st.value) : '');
    const li = h('li.edu-trace-pin', { dataset: { id: st.id, i: String(i) } },
      h('span.edu-trace-dot', { 'aria-hidden': 'true' }),
      h('span.edu-trace-label', tt(st.label, lang)),
      st.sub ? h('span.edu-trace-sub', { title: tt(st.sub, lang) }, tt(st.sub, lang)) : null,
      values[st.id]);
    pins[st.id] = li;
    return li;
  }));
  const token = h('span.edu-trace-token', { 'aria-hidden': 'true' });
  const wire = h('div.edu-trace-wire', list, token);
  const el = h('figure.edu-trace', title ? h('figcaption.edu-trace-title', tt(title, lang)) : null, wire, caption);

  function moveToken(id, state) {
    const pin = pins[id];
    if (!pin) return;
    const dot = pin.querySelector('.edu-trace-dot');
    const wr = wire.getBoundingClientRect(); const dr = dot.getBoundingClientRect();
    token.style.transform = `translate(${dr.left - wr.left + dr.width / 2 - 7}px, ${dr.top - wr.top + dr.height / 2 - 7}px)`;
    token.className = 'edu-trace-token is-on' + (state ? ' is-' + state : '');
  }
  const api = {
    el,
    set(id, state, value) {
      const pin = pins[id];
      if (!pin) return;
      pin.classList.remove('is-active', 'is-ok', 'is-deny', 'is-info', 'is-warn', 'is-skip');
      if (state) pin.classList.add('is-' + state);
      if (value !== undefined) values[id].textContent = value == null ? '' : String(value);
    },
    caption(text) { caption.replaceChildren(...rich(text || '')); },
    reset() { Object.keys(pins).forEach((id) => api.set(id, null)); token.className = 'edu-trace-token'; caption.textContent = ''; },
    /** steps: [{id, state, value, cap}] played in order */
    async play(steps, { delay = 650 } = {}) {
      const fast = reducedMotion();
      for (let i = 0; i < 50 && !el.isConnected; i += 1) await sleep(100);  // views are attached after run() returns
      for (const st of steps) {
        api.set(st.id, st.state || 'active', st.value);
        if (st.cap) api.caption(st.cap);
        if (!fast && el.isConnected) { moveToken(st.id, st.state); await sleep(delay); }
      }
      if (fast && steps.length) moveToken(steps[steps.length - 1].id, steps[steps.length - 1].state);
    },
  };
  return api;
}

/* ------------------------------------------------------------ EVE alert anatomy */
const EVE_NOTES = {
  timestamp: { ko: '센서가 패킷을 본 시각 (UTC)', en: 'When the sensor saw the packet (UTC)' },
  flow_id: { ko: '같은 연결의 모든 이벤트(alert, http, flow)를 묶는 번호', en: 'Ties every event of one connection (alert, http, flow) together' },
  in_iface: { ko: '패킷을 본 인터페이스. FAC는 내부 존(ens34/ens35)을 감시해 NAT 전 진짜 주소를 봅니다', en: 'Interface that saw it. FAC watches the inside (ens34/ens35) to see real, pre-NAT addresses' },
  src_ip: { ko: '이 패킷의 출발지', en: 'Source of this packet' },
  dest_ip: { ko: '이 패킷의 목적지 (DNAT 뒤라서 DMZ 서버 주소)', en: 'Destination of this packet (after DNAT: the DMZ server)' },
  proto: { ko: 'L4 프로토콜', en: 'L4 protocol' },
  app_proto: { ko: 'Suricata가 포트가 아니라 내용으로 알아낸 응용 프로토콜', en: 'Application protocol Suricata detected from the content, not the port' },
  'alert.action': { ko: 'allowed = 탐지만 함(IDS). blocked = 인라인 IPS가 실제로 버림', en: 'allowed = detected only (IDS); blocked = an inline IPS really dropped it' },
  'alert.signature_id': { ko: '규칙 번호(SID). 9000001-099는 FAC 로컬 규칙', en: 'Rule number (SID). 9000001-099 are FAC local rules' },
  'alert.signature': { ko: '규칙의 msg 문구', en: 'The rule’s msg text' },
  'alert.category': { ko: 'classtype에서 온 분류', en: 'Category from the rule’s classtype' },
  'alert.severity': { ko: '1이 가장 심각. 능동 대응 임계값과 비교됩니다(기본 0 = 쓰지 않음)', en: '1 is the most severe; compared with the active-response threshold (default 0 = off)' },
  'alert.source.ip': { ko: 'target 키워드로 정한 공격자 쪽. 능동 대응은 이 값과 conntrack의 연결을 함께 보고 정합니다', en: 'Attacker side set by the target keyword; active response decides from this and the conntrack entry' },
  'alert.metadata.fac_action': { ko: 'fac_action block = FAC가 차단할 대상이라는 표시', en: 'fac_action block marks rules FAC acts on' },
  'http.http_user_agent': { ko: '규칙의 content가 실제로 일치한 값', en: 'The value the rule’s content really matched' },
  'tls.sni': { ko: '평문 ClientHello의 서버 이름', en: 'Server name from the cleartext ClientHello' },
  'dns.rrname': { ko: '질의한 이름', en: 'The queried name' },
  'http.hostname': { ko: 'HTTP Host 헤더', en: 'HTTP Host header' },
};

/** rebuild the EVE shape from FAC's normalised alert row (fields come from eve.json via engine/ids.py) */
export function eveShape(a) {
  const d = a.data || {};
  const ev = {
    timestamp: new Date(a.ts * 1000).toISOString(),
    flow_id: d.flow_id,
    in_iface: d.iface,
    event_type: 'alert',
    src_ip: a.src, src_port: a.sport, dest_ip: a.dst, dest_port: a.dport, proto: (a.proto || '').toUpperCase(),
    app_proto: d.app_proto,
    alert: {
      action: a.action, gid: 1, signature_id: a.sid, signature: a.signature, category: a.category, severity: a.severity,
      source: d.source_ip ? { ip: d.source_ip } : undefined,
      metadata: d.fac_action ? { fac_action: [d.fac_action] } : undefined,
    },
  };
  if (d.user_agent || d.url) ev.http = { hostname: d.host, url: d.url, http_user_agent: d.user_agent };
  if (d.sni) ev.tls = { sni: d.sni };
  if (d.rrname) ev.dns = { rrname: d.rrname };
  return ev;
}

export function eveCard(alert, lang, { focus = [] } = {}) {
  const ev = eveShape(alert);
  const notes = [];
  const lines = [];
  const pad = (n) => '  '.repeat(n);
  const walk = (obj, depth, path) => {
    const keys = Object.keys(obj).filter((key) => obj[key] !== undefined && obj[key] !== null);
    keys.forEach((key, i) => {
      const v = obj[key];
      const full = path ? path + '.' + key : key;
      const comma = i < keys.length - 1 ? ',' : '';
      const note = EVE_NOTES[full];
      const hot = focus.includes(full);
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        lines.push(h('span.edu-eve-line', pad(depth), h('span.edu-eve-k', `"${key}"`), ': {'));
        walk(v, depth + 1, full);
        lines.push(h('span.edu-eve-line', pad(depth) + '}' + comma));
        return;
      }
      const n = note ? notes.push({ key: full, note }) : 0;
      lines.push(h('span.edu-eve-line', { class: [note ? 'has-note' : '', hot ? 'is-hot' : ''], dataset: { key: full } },
        pad(depth), h('span.edu-eve-k', `"${key}"`), ': ',
        h('span.edu-eve-v', JSON.stringify(v)), comma,
        n ? h('sup.edu-eve-ref', String(n)) : null));
    });
  };
  lines.push(h('span.edu-eve-line', '{'));
  walk(ev, 1, '');
  lines.push(h('span.edu-eve-line', '}'));
  return h('div.edu-eve',
    h('pre.edu-eve-json', { tabindex: '0', 'aria-label': 'EVE JSON' }, lines.map((l) => [l, '\n'])),
    h('ol.edu-eve-notes', notes.map((x) => h('li', { class: focus.includes(x.key) ? 'is-hot' : '' }, h('code', x.key), h('span', tt(x.note, lang))))));
}

/* ------------------------------------------------------------ rule vs live event */
export function ruleMatch(sid, alert, lang) {
  const text = FAC_RULES[sid];
  if (!text) return null;
  const d = (alert && alert.data) || {};
  const val = d.user_agent || d.sni || d.rrname || d.host || '';
  const m = text.match(/content:"([^"]+)"/);
  const needle = m ? m[1] : '';
  const buf = (text.match(/\b(http\.user_agent|tls\.sni|dns\.query|http\.host)\b/) || [])[1] || '';
  const parts = text.split(/(content:"[^"]+"|http\.user_agent|tls\.sni|dns\.query|http\.host|sid:\d+|msg:"[^"]+"|target:\w+|fac_action block|nocase|endswith|dotprefix)/);
  const cls = (p) => (p.startsWith('content:') ? 'is-content' : /^(http\.|tls\.|dns\.)/.test(p) ? 'is-buf' : p.startsWith('sid:') ? 'is-sid' : p.startsWith('target:') || p === 'fac_action block' ? 'is-act' : /^(nocase|endswith|dotprefix)$/.test(p) ? 'is-mod' : '');
  const idx = needle ? val.toLowerCase().indexOf(needle.replace(/^\./, '').toLowerCase()) : -1;
  const hay = idx >= 0 ? [val.slice(0, idx), h('mark', val.slice(idx, idx + needle.replace(/^\./, '').length)), val.slice(idx + needle.replace(/^\./, '').length)] : [val];
  return h('div.edu-rulematch',
    h('pre.edu-code.edu-rule', parts.map((p) => (cls(p) ? h('span', { class: cls(p) }, p) : p))),
    h('div.edu-rulematch-row',
      h('span.edu-rulematch-buf', h('code', buf || 'buffer')),
      h('span.edu-rulematch-arrow', { 'aria-hidden': 'true' }),
      h('code.edu-rulematch-val', hay.length ? hay : '—')),
    h('p.edu-muted', tt({
      ko: `규칙은 \`${buf}\` 버퍼(Suricata가 해석해 꺼낸 필드)에서 "${needle}"를 찾습니다. 실제 이벤트의 값에 표시된 부분이 일치한 곳입니다.`,
      en: `The rule looks for "${needle}" in the \`${buf}\` buffer (a field Suricata parsed out). The marked part of the live value is where it matched.`,
    }, lang).replace(/`([^`]+)`/g, '$1')));
}

/* ------------------------------------------------------------ HTB bars */
export function htbBars(stats, lang, { title } = {}) {
  const eg = (stats && stats.egress) || { classes: [] };
  const classes = eg.classes || [];
  const total = classes.find((c) => c.classid === '1:1') || {};
  const scale = Math.max(total.ceil_bits || 0, ...classes.map((c) => c.ceil_bits || 0), 1);
  const rows = classes.filter((c) => c.classid !== '1:1').concat(total.classid ? [total] : []);
  return h('figure.edu-hq', { 'aria-label': 'HTB classes' },
    title ? h('figcaption.edu-trace-title', tt(title, lang)) : null,
    h('div.edu-hq-head', h('code', `${eg.dev || '?'} · htb · leaf ${stats.leaf || '?'}`), h('span.edu-muted', stats.classifier || '')),
    rows.map((c) => {
      const pct = (v) => `${Math.min(100, ((v || 0) / scale) * 100)}%`;
      return h('div.edu-hq-row', { class: c.classid === '1:1' ? 'is-total' : '' },
        h('div.edu-hq-name', h('b', c.name || c.classid), h('code', c.classid)),
        h('div.edu-hq-track', { role: 'img', 'aria-label': `${c.name}: ${mbit(c.rate_bps)} (rate ${mbit(c.rate_bits)}, ceil ${mbit(c.ceil_bits)})` },
          h('span.edu-hq-fill', { style: { width: pct(c.rate_bps) } }),
          h('span.edu-hq-mark.is-rate', { style: { left: pct(c.rate_bits) }, title: 'rate' }),
          h('span.edu-hq-mark.is-ceil', { style: { left: pct(c.ceil_bits) }, title: 'ceil' })),
        h('div.edu-hq-num', h('strong', mbit(c.rate_bps)), h('small', `rate ${mbit(c.rate_bits)} · ceil ${mbit(c.ceil_bits)}`),
          h('small', `${fmtB(c.bytes)} · drops ${c.drops ?? 0} · overlimits ${c.overlimits ?? 0}${c.borrowed != null ? ' · borrowed ' + c.borrowed : ''}`)));
    }),
    h('p.edu-hq-legend', h('span.is-rate', tt({ ko: 'rate = 보장', en: 'rate = guaranteed' }, lang)), h('span.is-ceil', tt({ ko: 'ceil = 상한', en: 'ceil = maximum' }, lang)), h('span.is-fill', tt({ ko: '막대 = 지금 측정된 속도', en: 'bar = measured right now' }, lang))));
}

/* ------------------------------------------------------------ commit-confirmed countdown */
export function countdown(deadline, lang, { total } = {}) {
  const r = 26; const c = 2 * Math.PI * r;
  const arc = s('circle.edu-cd-arc', { cx: 32, cy: 32, r, 'stroke-dasharray': c.toFixed(1), 'stroke-dashoffset': '0' });
  const num = h('strong.edu-cd-num', '–');
  const label = h('span.edu-cd-label', tt({ ko: '자동 롤백까지', en: 'until auto-rollback' }, lang));
  const el = h('div.edu-cd', { role: 'timer', 'aria-live': 'off' }, s('svg', { viewBox: '0 0 64 64', width: 64, height: 64, 'aria-hidden': 'true' }, s('circle.edu-cd-bg', { cx: 32, cy: 32, r }), arc), h('div', num, label));
  let dl = deadline * 1000; let span = (total || (deadline - Date.now() / 1000)) * 1000;
  let timer = null;
  const tick = () => {
    const left = Math.max(0, dl - Date.now());
    num.textContent = `${Math.ceil(left / 1000)} s`;
    arc.setAttribute('stroke-dashoffset', String((c * (1 - left / Math.max(span, 1))).toFixed(1)));
    el.classList.toggle('is-low', left < 6000);
    if (left <= 0 || !el.isConnected) { clearInterval(timer); timer = null; }
  };
  const api = {
    el,
    update(newDeadline) { const left = newDeadline * 1000 - Date.now(); dl = newDeadline * 1000; span = Math.max(span, left); if (!timer) timer = setInterval(tick, 250); tick(); },
    done(text, tone) { clearInterval(timer); timer = null; num.textContent = text; label.textContent = ''; el.classList.remove('is-low'); el.classList.add('is-' + (tone || 'ok')); arc.setAttribute('stroke-dashoffset', '0'); },
  };
  timer = setInterval(tick, 250); setTimeout(tick);
  return api;
}

/* ------------------------------------------------------------ quarantine */
export function blockTable(b, lang, { highlight } = {}) {
  const ct = b.counters || {};
  return h('div.edu-blocks',
    b.active.length
      ? h('table.edu-table', h('thead', h('tr', ['ip', 'set', tt({ ko: '이유', en: 'reason' }, lang), 'SID', tt({ ko: '남은 시간', en: 'expires in' }, lang), 'kernel'].map((x) => h('th', x)))),
        h('tbody', b.active.map((x) => h('tr', { class: x.ip === highlight ? 'is-deny' : '' },
          h('td', h('code', x.client ? `${x.client} ↔ ${x.ip}` : x.ip)), h('td', h('code', x.set)), h('td', x.reason), h('td', x.sid ? String(x.sid) : '—'),
          h('td', x.remaining != null ? `${x.remaining} s` : '∞'), h('td', x.in_kernel ? '✓' : '✗')))))
      : h('p.edu-muted', tt({ ko: '격리 목록(fac_block4, fac_cut4)이 비어 있습니다.', en: 'The quarantine sets (fac_block4, fac_cut4) are empty.' }, lang)),
    h('div.edu-chips', ['fac:ips:block-src', 'fac:ips:block-dst', 'fac:ips:block-in', 'fac:ips:cut'].map((key) => h('span.edu-chip', { class: (ct[key] && ct[key].packets) ? 'is-deny' : 'is-info' }, h('code', key), h('b', `${ct[key] ? ct[key].packets : 0} pkts`)))));
}

/* ------------------------------------------------------------ WireGuard */
export function tunnel(status, road, lang) {
  const peer = (status.peers || []).find((p) => p.name === 'lab-road') || (status.peers || [])[0] || {};
  const live = peer.live || {};
  const rp = (road && road.peers && road.peers[0]) || {};
  const cell = (k2, v) => [h('dt', k2), h('dd', h('code', v == null || v === '' ? '—' : String(v)))];
  return h('div.edu-wg',
    h('div.edu-wg-side',
      h('h4', tt({ ko: '원격 사용자 fac-road (wgroad)', en: 'Remote user fac-road (wgroad)' }, lang)),
      h('dl.edu-kv', cell('address', '203.0.113.80 → tunnel 10.99.0.x'), cell('endpoint', rp.endpoint), cell('AllowedIPs', (rp.allowed_ips || []).join(', ')), cell('handshake', rp.handshake_age != null ? `${rp.handshake_age} s ago` : null))),
    h('div.edu-wg-pipe', { class: live.connected ? 'is-up' : 'is-down', 'aria-hidden': 'true' }, h('span', 'UDP 51820'), h('i'), h('span', live.connected ? 'ChaCha20-Poly1305' : '—')),
    h('div.edu-wg-side',
      h('h4', tt({ ko: `FAC ${status.interface || 'wg0'} (${status.mode || '?'})`, en: `FAC ${status.interface || 'wg0'} (${status.mode || '?'})` }, lang)),
      h('dl.edu-kv', cell('listen', status.listen_port), cell('peer', peer.name), cell('AllowedIPs', (peer.allowed_ips || []).join(', ')),
        cell('endpoint', live.endpoint), cell('handshake', live.handshake_age != null ? `${live.handshake_age} s ago` : null), cell('rx / tx', live.rx_bytes != null ? `${fmtB(live.rx_bytes)} / ${fmtB(live.tx_bytes)}` : null))));
}

/* ------------------------------------------------------------ small helpers */
export function kv(rows) { return h('dl.edu-kv', rows.map(([a, b]) => [h('dt', a), h('dd', b instanceof Node ? b : h('code', b == null ? '—' : String(b)))])); }
export { fmtB };

/* ------------------------------------------------------------ engine views shared by labs and lessons (k = lab kit) */
export const PIPE = [
  { id: 'capture', label: { ko: '복사 수집', en: 'Capture' }, sub: 'AF_PACKET' },
  { id: 'decode', label: { ko: '디코드', en: 'Decode' }, sub: 'IP/TCP' },
  { id: 'detect', label: { ko: '시그니처 검사', en: 'Detect' }, sub: { ko: '규칙', en: 'rules' } },
  { id: 'alert', label: { ko: '경보', en: 'Alert' }, sub: 'eve.json' },
  { id: 'respond', label: { ko: '능동 대응', en: 'Respond' }, sub: 'fac_block4 / fac_cut4' },
  { id: 'enforce', label: { ko: '차단 집행', en: 'Enforce' }, sub: 'nft' },
];
export function pipeTrace(k, p, title) {
  const tr = trace(PIPE, { lang: k.lang, title: title || { ko: 'Suricata 검사 파이프라인 (실측값)', en: 'Suricata inspection pipeline (live values)' } });
  const st = Object.fromEntries((p.stages || []).map((x) => [x.id, x]));
  const sum = (o) => Object.values(o || {}).reduce((a, b) => a + (b || 0), 0);
  tr.set('capture', p.running ? 'ok' : null, st.capture ? `${st.capture.packets ?? 0} pkts · ${(st.capture.interfaces || []).join(',')}` : '');
  tr.set('decode', p.running ? 'ok' : null, st.decode ? `${st.decode.packets ?? 0} pkts` : '');
  tr.set('detect', p.running ? 'ok' : null, st.detect ? `${st.detect.rules_loaded ?? 0} rules` : '');
  tr.set('alert', st.alert && st.alert.alerts_1h ? 'warn' : null, st.alert ? `${st.alert.alerts_1h ?? 0} / 1h` : '');
  tr.set('respond', st.respond && st.respond.active_response ? (st.respond.blocks_active ? 'deny' : 'info') : 'skip', st.respond ? (st.respond.active_response ? `on · ${st.respond.blocks_active ?? 0} active` : 'off') : '');
  tr.set('enforce', st.enforce && sum(st.enforce.set_counters) ? 'deny' : null, st.enforce ? `${sum(st.enforce.set_counters)} pkts dropped` : '');
  const how = p.mode === 'ids' ? { ko: ' 사본을 검사하므로(IDS) 패킷은 기다리지 않고 지나갑니다.', en: ' It inspects a copy (IDS), so packets never wait for it.' }
    : p.mode === 'ips' ? { ko: ' 큐에 넣은 패킷은 Suricata의 판정을 기다립니다.', en: ' Queued packets wait for Suricata’s verdict.' } : { ko: '', en: '' };
  tr.caption(k.t({ ko: `모드 **${p.mode}**, ${p.running ? '실행 중' : '정지'}.${how.ko}`, en: `Mode **${p.mode}**, ${p.running ? 'running' : 'stopped'}.${how.en}` }));
  return tr;
}
export function alertList(k, alerts) {
  if (!alerts.length) return h('p.edu-muted', k.t({ ko: '새 경보 없음', en: 'No new alerts' }));
  return h('table.edu-table', h('thead', h('tr', ['SID', 'signature', 'src → dst', 'sev', 'action'].map((x) => h('th', x)))),
    h('tbody', alerts.slice(0, 8).map((a) => h('tr', { class: a.severity === 1 ? 'is-deny' : '' }, h('td', h('code', String(a.sid))), h('td', a.signature), h('td', h('code', `${a.src}:${a.sport} → ${a.dst}:${a.dport}`)), h('td', String(a.severity)), h('td', a.action)))));
}

/* DNS filter decision path for one /api/dns/test answer */
export function dnsPath(k, x) {
  const e = x.expected || {}; const r = x.result || {};
  const hits = Object.fromEntries((x.rule_hits || []).map((y) => [y.rule, y.packets]));
  const tr = trace([
    { id: 'q', label: { ko: '질의', en: 'Query' }, sub: x.result && x.result.name },
    { id: 'redir', label: { ko: '53번 리다이렉트', en: 'Port-53 redirect' }, sub: 'fac:dns:redirect' },
    { id: 'allow', label: { ko: '허용 목록', en: 'Allowlist' }, sub: 'server=/d/#' },
    { id: 'block', label: { ko: '차단 목록', en: 'Blocklist' }, sub: { ko: '카테고리', en: 'categories' } },
    { id: 'up', label: { ko: '상위 DNS', en: 'Upstream' }, sub: '203.0.113.50' },
    { id: 'ans', label: { ko: '응답', en: 'Answer' }, sub: 'rcode' },
  ], { lang: k.lang, title: { ko: `DNS 필터 판단 경로: ${r.name}`, en: `DNS filter decision path: ${r.name}` } });
  const steps = [
    { id: 'q', state: 'ok', value: 'A?' },
    { id: 'redir', state: hits['fac:dns:redirect'] ? 'info' : 'skip', value: hits['fac:dns:redirect'] ? `+${hits['fac:dns:redirect']}` : '—' },
    { id: 'allow', state: e.allowed_by ? 'ok' : 'skip', value: e.allowed_by || k.t({ ko: '해당 없음', en: 'no match' }) },
    { id: 'block', state: e.blocked ? 'deny' : 'skip', value: e.blocked ? `${e.category || 'custom'} · ${e.rule}` : k.t({ ko: '해당 없음', en: 'no match' }) },
  ];
  if (!e.blocked) steps.push({ id: 'up', state: 'ok', value: 'forward' });
  steps.push({ id: 'ans', state: r.rcode === 'NOERROR' ? 'ok' : 'deny', value: `${r.rcode}${(r.answers || []).length ? ' ' + r.answers[0] : ''}` });
  return { el: tr.el, play: () => tr.play(steps, { delay: 380 }) };
}
