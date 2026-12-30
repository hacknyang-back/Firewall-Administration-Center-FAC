/* Interactive lesson widgets, v0.2 (pure browser logic, no backend):
 *   lpmGame(lang)        routing table longest-prefix-match game (RFC 4632)
 *   tokenBucket(lang)    token bucket + HTB borrowing simulator (tc-tbf(8), tc-htb(8))
 *   helloBuilder(lang)   TLS ClientHello byte builder with SNI / ECH outer SNI (RFC 8446, 6066, 9849)
 *   sigMatch(lang)       IDS (alert on a copy) vs IPS (inline verdict) signature matcher
 *   cryptoKey(lang)      WireGuard cryptokey routing: AllowedIPs out and in
 *   appId(lang)          which identification method sees what (port / DNS / SNI / DPI)
 * Every widget returns { el }. */
import { h, L, rich, sleep, reducedMotion } from './dom.js';
import { hexRows } from './pcap.js';

const ip2n = (s) => { const p = s.trim().split('.'); if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || +x > 255)) return null; return ((+p[0] << 24) >>> 0) + (+p[1] << 16) + (+p[2] << 8) + +p[3]; };
export function inPrefix(ip, cidr) {
  const [net, len] = cidr.split('/'); const n = ip2n(ip), m = ip2n(net); const l = +len;
  if (n == null || m == null) return false;
  const mask = l === 0 ? 0 : (0xffffffff << (32 - l)) >>> 0;
  return ((n & mask) >>> 0) === ((m & mask) >>> 0);
}
/** longest prefix match over [{dst:'a.b.c.d/len', ...}] */
export function lpm(routes, ip) {
  const m = routes.filter((r) => inPrefix(ip, r.dst));
  return { matches: m, best: m.sort((a, b) => +b.dst.split('/')[1] - +a.dst.split('/')[1])[0] || null };
}

/* ---------------------------------------------------------- LPM game */
const ROUTES = [
  { dst: '0.0.0.0/0', via: 'via 203.0.113.254 dev ens33', note: { ko: '기본 경로', en: 'default route' } },
  { dst: '203.0.113.0/24', via: 'dev ens33', note: { ko: 'WAN 직결', en: 'WAN connected' } },
  { dst: '192.168.10.0/24', via: 'dev ens34', note: { ko: 'LAN 직결', en: 'LAN connected' } },
  { dst: '192.168.10.128/25', via: 'via 192.168.10.254 dev ens34', note: { ko: '실험실 라우터 뒤', en: 'behind lab router' } },
  { dst: '172.16.10.0/24', via: 'dev ens35', note: { ko: 'DMZ 직결', en: 'DMZ connected' } },
  { dst: '172.16.10.10/32', via: 'via 172.16.10.2 dev ens35', note: { ko: '호스트 경로', en: 'host route' } },
  { dst: '10.0.0.0/8', via: 'dev wg0', note: { ko: 'VPN 터널', en: 'VPN tunnel' } },
  { dst: '10.99.0.0/24', via: 'dev wg1', note: { ko: '다른 VPN', en: 'another VPN' } },
];
const QUESTIONS = ['192.168.10.200', '8.8.8.8', '172.16.10.10', '10.99.0.7', '192.168.10.20', '203.0.113.77', '10.1.2.3', '172.16.10.99'];

export function lpmGame(lang) {
  const t = (o) => L(o, lang);
  let q = 0, score = 0, answered = false;
  const ipEl = h('code.edu-lpm-ip');
  const msg = h('p.edu-lpm-msg', { 'aria-live': 'polite' });
  const scoreEl = h('span.edu-muted');
  const nextB = h('button.edu-btn.is-small', { type: 'button', onclick: () => { q = (q + 1) % QUESTIONS.length; render(); } }, t({ ko: '다음 주소', en: 'Next address' }));
  const rows = ROUTES.map((r, i) => h('button.edu-lpm-row', { type: 'button', onclick: () => pick(i) },
    h('code', r.dst), h('span.edu-lpm-via', r.via), h('span.edu-lpm-len', '/' + r.dst.split('/')[1]), h('small', t(r.note))));
  function render() {
    answered = false; ipEl.textContent = QUESTIONS[q];
    rows.forEach((b) => { b.className = 'edu-lpm-row'; b.disabled = false; });
    msg.replaceChildren(t({ ko: '이 목적지로 가는 패킷은 어느 경로를 탈까요? 한 줄을 고르세요.', en: 'Which route will a packet to this destination take? Pick one row.' }));
  }
  function pick(i) {
    if (answered) return; answered = true;
    const { matches, best } = lpm([...ROUTES], QUESTIONS[q]);
    const bi = ROUTES.indexOf(best);
    rows.forEach((b, j) => { b.disabled = true; if (matches.includes(ROUTES[j])) b.classList.add('is-match'); if (j === bi) b.classList.add('is-best'); if (j === i && j !== bi) b.classList.add('is-wrong'); });
    if (i === bi) score += 1;
    scoreEl.textContent = `${t({ ko: '점수', en: 'Score' })} ${score}`;
    msg.replaceChildren(...rich(i === bi
      ? t({ ko: `정답! 일치하는 경로 ${matches.length}개 중 프리픽스가 가장 긴 **${best.dst}**가 선택됩니다.`, en: `Correct! Of ${matches.length} matching routes, the longest prefix **${best.dst}** is chosen.` })
      : t({ ko: `아쉽네요. 일치하는 경로는 ${matches.map((m) => '`' + m.dst + '`').join(', ')}이고, 가장 긴 **${best.dst}**가 선택됩니다. 표에 적힌 순서는 상관없습니다.`, en: `Not quite. Matching routes: ${matches.map((m) => '`' + m.dst + '`').join(', ')}; the longest, **${best.dst}**, is chosen. Table order does not matter.` })));
  }
  render();
  return { el: h('section.edu-widget.edu-lpm',
    h('div.edu-widget-row', h('h3', t({ ko: '최장 일치 게임', en: 'Longest-prefix-match game' })), scoreEl),
    h('p', t({ ko: '목적지:', en: 'Destination:' }), ' ', ipEl),
    h('div.edu-lpm-table', { role: 'group', 'aria-label': t({ ko: '라우팅 테이블', en: 'Routing table' }) }, rows),
    msg, h('div', nextB)) };
}

/* ---------------------------------------------------------- token bucket + HTB */
export function simulateBucket({ rate, burst, load, seconds = 4, dt = 0.05, pkt = 1500 }) {
  // rate, load in Mbit/s; burst in KB. Tokens in bytes. Excess is dropped (policer view).
  const rateB = (rate * 1e6) / 8, loadB = (load * 1e6) / 8, cap = burst * 1024;
  let tokens = cap; const out = [];
  for (let k = 0; k * dt < seconds; k += 1) {
    tokens = Math.min(cap, tokens + rateB * dt);
    const offered = loadB * dt;
    const pass = Math.min(offered, Math.floor(tokens / pkt) * pkt);
    tokens -= pass;
    out.push({ t: +(k * dt).toFixed(2), offered, pass, drop: offered - pass, tokens });
  }
  return out;
}
export function htbShare(link, classes) {
  // each class: { rate, ceil, demand }. Guarantee min(demand, rate), then lend the rest proportional to rate up to ceil.
  const got = classes.map((c) => Math.min(c.demand, c.rate));
  let spare = Math.max(0, link - got.reduce((a, b) => a + b, 0));
  for (let round = 0; round < 8 && spare > 1e-9; round += 1) {
    const hungry = classes.map((c, i) => (got[i] < Math.min(c.demand, c.ceil) ? i : -1)).filter((i) => i >= 0);
    if (!hungry.length) break;
    const wsum = hungry.reduce((a, i) => a + classes[i].rate, 0);
    let used = 0;
    hungry.forEach((i) => { const add = Math.min(spare * (classes[i].rate / wsum), Math.min(classes[i].demand, classes[i].ceil) - got[i]); got[i] += add; used += add; });
    spare -= used;
  }
  return got.map((x) => +x.toFixed(2));
}

export function tokenBucket(lang) {
  const t = (o) => L(o, lang);
  const st = { rate: 10, burst: 320, load: 20 };
  const svg = h('div.edu-tb-chart', { role: 'img' });
  const meter = h('div.edu-tb-bucket', h('span'));
  const summary = h('p.edu-tb-sum', { 'aria-live': 'polite' });
  const slider = (key, label, min, max, step, unit) => {
    const v = h('b', `${st[key]} ${unit}`);
    const inp = h('input', { type: 'range', min, max, step, value: st[key], 'aria-label': t(label), oninput: () => { st[key] = +inp.value; v.textContent = `${st[key]} ${unit}`; draw(); } });
    return h('label.edu-tb-ctl', h('span', t(label)), inp, v);
  };
  let anim = null;
  function draw() {
    const data = simulateBucket(st);
    const max = Math.max(...data.map((d) => d.offered)) || 1;
    svg.replaceChildren(...data.map((d) => h('span.edu-tb-col', { title: `${d.t}s` },
      h('i.is-drop', { style: { height: `${(d.drop / max) * 100}%` } }), h('i.is-pass', { style: { height: `${(d.pass / max) * 100}%` } }))));
    const passed = data.reduce((a, d) => a + d.pass, 0), off = data.reduce((a, d) => a + d.offered, 0);
    const avg = (passed * 8) / 1e6 / (data.length * 0.05);
    svg.setAttribute('aria-label', t({ ko: `통과 ${avg.toFixed(1)} Mbit/s`, en: `passed ${avg.toFixed(1)} Mbit/s` }));
    summary.replaceChildren(...rich(t({ ko: `제공 ${st.load} Mbit/s → 평균 통과 **${avg.toFixed(1)} Mbit/s**, 바로 못 보낸 양 ${(100 - (passed / off) * 100).toFixed(0)}%. 처음 잠깐은 버킷에 모아 둔 토큰(${st.burst} KB) 덕분에 더 많이 통과합니다(버스트).`, en: `Offered ${st.load} Mbit/s → average passed **${avg.toFixed(1)} Mbit/s**, not sent at once ${(100 - (passed / off) * 100).toFixed(0)}%. At first more gets through thanks to the ${st.burst} KB of saved tokens (the burst).` })));
    // bucket fill animation over the run
    cancelAnimationFrame(anim);
    const fill = meter.firstChild; const cap = st.burst * 1024;
    if (reducedMotion()) { fill.style.height = `${(data[data.length - 1].tokens / cap) * 100}%`; return; }
    let k = 0; const step = () => { fill.style.height = `${(data[k].tokens / cap) * 100}%`; k += 1; if (k < data.length) anim = requestAnimationFrame(step); };
    anim = requestAnimationFrame(step);
  }
  // HTB borrowing
  const link = 100;
  const cls = [
    { name: { ko: '업무(VoIP)', en: 'Business (VoIP)' }, rate: 20, ceil: 100, demand: 10 },
    { name: { ko: '웹', en: 'Web' }, rate: 50, ceil: 100, demand: 80 },
    { name: { ko: '영상 스트리밍', en: 'Video streaming' }, rate: 30, ceil: 40, demand: 90 },
  ];
  const htbOut = h('div.edu-htb');
  const drawHtb = () => {
    const got = htbShare(link, cls);
    htbOut.replaceChildren(...cls.map((c, i) => h('div.edu-htb-row',
      h('span', t(c.name)),
      h('label', t({ ko: '요구', en: 'demand' }), h('input', { type: 'range', min: 0, max: 100, value: c.demand, 'aria-label': t(c.name) + ' demand', oninput: (e) => { c.demand = +e.target.value; drawHtb(); } })),
      h('div.edu-htb-bar', h('i.is-rate', { style: { width: c.rate + '%' } }), h('i.is-got', { style: { width: got[i] + '%' } }), h('i.is-ceil', { style: { left: c.ceil + '%' } })),
      h('code', `${got[i]} / ${c.demand} Mbit/s (rate ${c.rate}, ceil ${c.ceil})`))));
  };
  draw(); drawHtb();
  return { el: h('section.edu-widget.edu-tb',
    h('h3', t({ ko: '토큰 버킷 시뮬레이터', en: 'Token bucket simulator' })),
    h('div.edu-tb-ctls', slider('rate', { ko: '속도 rate', en: 'rate' }, 1, 50, 1, 'Mbit/s'), slider('burst', { ko: '버스트 burst', en: 'burst' }, 8, 512, 8, 'KB'), slider('load', { ko: '들어오는 트래픽', en: 'offered load' }, 1, 60, 1, 'Mbit/s')),
    h('div.edu-tb-stage', meter, svg),
    h('p.edu-legend', h('span.is-net', t({ ko: '통과', en: 'passed' })), h('span.is-drop', t({ ko: '초과분(버림/대기)', en: 'excess (dropped/queued)' })), h('span', t({ ko: '왼쪽 통 = 남은 토큰', en: 'left bucket = tokens left' }))),
    summary,
    h('h3', t({ ko: 'HTB: 남는 대역폭 빌려 쓰기 (링크 100 Mbit/s)', en: 'HTB: borrowing spare bandwidth (100 Mbit/s link)' })),
    htbOut,
    h('p.edu-muted', t({ ko: '각 클래스는 rate만큼 보장받고, 남는 대역은 ceil까지 빌립니다. 우선순위가 같으면 rate 비율로 나눕니다. 다르면 번호가 낮은 클래스가 먼저 받습니다. 요구량 슬라이더를 움직여 보세요.', en: 'Each class is guaranteed its rate; spare bandwidth is lent up to ceil. With equal priority it is shared in proportion to rate. Otherwise the lower number gets it first. Move the demand sliders.' }))) };
}

/* ---------------------------------------------------------- TLS ClientHello builder */
export function buildClientHello(sni, { ech = false, outer = 'public.example' } = {}) {
  const enc = (s) => [...s].map((c) => c.charCodeAt(0));
  const u16 = (n) => [(n >> 8) & 255, n & 255];
  const u24 = (n) => [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  const name = enc(ech ? outer : sni);
  const sniExt = [0x00, 0x00, ...u16(name.length + 5), ...u16(name.length + 3), 0x00, ...u16(name.length), ...name];
  const exts = [...sniExt, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
  if (ech) { const payload = Array.from({ length: 48 }, (_, i) => (i * 73 + 41) & 255); exts.push(0xfe, 0x0d, ...u16(payload.length), ...payload); }
  const body = [0x03, 0x03, ...Array.from({ length: 32 }, (_, i) => (i * 29 + 7) & 255), 0x20, ...Array.from({ length: 32 }, (_, i) => (i * 13 + 3) & 255),
    0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0x01, 0x00, ...u16(exts.length), ...exts];
  const hs = [0x01, ...u24(body.length), ...body];
  const rec = [0x16, 0x03, 0x01, ...u16(hs.length), ...hs];
  const extStart = 5 + 4 + body.length - exts.length;
  return { bytes: Uint8Array.from(rec), marks: [
    { off: 0, len: 5, cls: 'is-rec' }, { off: 5, len: 4, cls: 'is-hs' },
    { off: extStart, len: 9, cls: 'is-ext' }, { off: extStart + 9, len: name.length, cls: 'is-sni' },
    ...(ech ? [{ off: extStart + sniExt.length + 7, len: 4, cls: 'is-ext' }, { off: extStart + sniExt.length + 11, len: 48, cls: 'is-ech' }] : []),
  ] };
}

function hexView(bytes, marks) {
  const cls = (i) => (marks.find((x) => i >= x.off && i < x.off + x.len) || {}).cls || '';
  const pr = (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '·');
  return h('div.edu-hex', hexRows(bytes).map((r) => h('div.edu-hex-row', h('span.edu-hex-off', r.off.toString(16).padStart(4, '0')),
    h('span.edu-hex-bytes', r.cells.map((i) => h('span', { class: i < 0 ? 'is-pad' : cls(i) }, i < 0 ? '  ' : bytes[i].toString(16).padStart(2, '0')))),
    h('span.edu-hex-ascii', r.cells.map((i) => h('span', { class: i < 0 ? 'is-pad' : cls(i) }, i < 0 ? ' ' : pr(bytes[i])))))));
}

export function helloBuilder(lang) {
  const t = (o) => L(o, lang);
  const inp = h('input.edu-input', { value: 'chat.meowtalk.example', spellcheck: 'false', 'aria-label': 'SNI' });
  const ech = h('input', { type: 'checkbox' });
  const out = h('div.edu-stack');
  const render = () => {
    const name = (inp.value.trim() || 'x').replace(/[^A-Za-z0-9.-]/g, '').slice(0, 60) || 'x';
    const { bytes, marks } = buildClientHello(name, { ech: ech.checked });
    out.replaceChildren(hexView(bytes, marks),
      h('p.edu-legend', h('span.is-rec', t({ ko: '레코드 헤더 16 03 01', en: 'record header 16 03 01' })), h('span.is-hs', t({ ko: 'Handshake: ClientHello(01)', en: 'Handshake: ClientHello (01)' })), h('span.is-ext', t({ ko: '확장 헤더', en: 'extension header' })), h('span.is-sni', 'SNI'), ech.checked ? h('span.is-ech', t({ ko: 'ECH 암호문', en: 'ECH ciphertext' })) : null),
      h('p.edu-muted', ...rich(ech.checked
        ? t({ ko: `ECH 켬: 전송되는 SNI는 공개용 이름 \`public.example\`뿐이고, 진짜 이름 \`${name}\`은 확장 0xfe0d 안에 암호화되어 들어갑니다. 방화벽은 "어느 사이트"를 더 이상 알 수 없습니다.`, en: `ECH on: the only SNI sent in cleartext is the public name \`public.example\`; the real name \`${name}\` is encrypted inside extension 0xfe0d. The firewall can no longer tell which site.` })
        : t({ ko: `총 ${bytes.length}바이트. SNI \`${name}\`이 ASCII 그대로 보입니다. 오른쪽 열을 보세요.`, en: `${bytes.length} bytes total. The SNI \`${name}\` is plain ASCII; look at the right-hand column.` }))));
  };
  inp.addEventListener('input', render); ech.addEventListener('change', render);
  render();
  return { el: h('section.edu-widget', h('h3', t({ ko: 'ClientHello 바이트 만들기', en: 'Build a ClientHello, byte by byte' })),
    h('div.edu-widget-row', h('label.edu-field', h('span', t({ ko: '접속할 사이트(SNI)', en: 'Site to visit (SNI)' })), inp), h('label.edu-check', ech, h('span', t({ ko: 'ECH(암호화된 ClientHello) 사용', en: 'Use ECH (Encrypted Client Hello)' })))),
    out) };
}

/* ---------------------------------------------------------- IDS vs IPS signature matcher */
const SIGS = [
  { sid: 1000001, msg: 'BadCat C2 beacon', content: '/beacon', buf: 'http.uri' },
  { sid: 1000002, msg: 'BadCat user agent', content: 'BadCat/', buf: 'http.user_agent' },
  { sid: 1000003, msg: 'Path traversal attempt', content: '../', buf: 'http.uri' },
];
const PAYLOADS = [
  'GET /beacon?id=cat42 HTTP/1.1\nHost: c2.badcat.example\nUser-Agent: BadCat/0.1',
  'GET /index.html HTTP/1.1\nHost: www.example.com\nUser-Agent: Mozilla/5.0',
  'GET /../../etc/passwd HTTP/1.1\nHost: www.example.com\nUser-Agent: curl/8.5',
];
export function matchSigs(payload) {
  const [reqLine, ...hdrs] = payload.split('\n');
  const uri = (reqLine.split(' ')[1] || '');
  const ua = (hdrs.find((x) => /^user-agent:/i.test(x)) || '').replace(/^user-agent:\s*/i, '');
  return SIGS.filter((s) => (s.buf === 'http.uri' ? uri : ua).includes(s.content));
}
export function sigMatch(lang) {
  const t = (o) => L(o, lang);
  let mode = 'ids';
  const ta = h('textarea.edu-input.edu-sig-ta', { rows: 3, spellcheck: 'false', 'aria-label': 'payload' }, PAYLOADS[0]);
  const out = h('div.edu-sig-out', { 'aria-live': 'polite' });
  const modeBtns = ['ids', 'ips'].map((m) => h('button.edu-seg-btn', { type: 'button', role: 'radio', 'aria-checked': String(m === mode), class: m === mode ? 'is-on' : '', onclick: () => { mode = m; modeBtns.forEach((b, i) => { const on = ['ids', 'ips'][i] === m; b.classList.toggle('is-on', on); b.setAttribute('aria-checked', String(on)); }); run(); } }, m.toUpperCase()));
  async function run() {
    const hits = matchSigs(ta.value);
    const pipe = mode === 'ids'
      ? [{ k: 'nic', l: { ko: 'NIC', en: 'NIC' } }, { k: 'fw', l: { ko: '방화벽(통과)', en: 'firewall (pass)' } }, { k: 'srv', l: { ko: '서버 도착', en: 'server' }, ok: true }]
      : [{ k: 'nic', l: { ko: 'NIC', en: 'NIC' } }, { k: 'q', l: 'NFQUEUE' }, { k: 'sur', l: 'Suricata' }, { k: 'srv', l: hits.length ? { ko: '버려짐', en: 'dropped' } : { ko: '서버 도착', en: 'server' }, ok: !hits.length, deny: !!hits.length }];
    const chain = h('ol.edu-sig-pipe', pipe.map((p) => h('li', { class: [p.ok ? 'is-ok' : '', p.deny ? 'is-deny' : ''] }, t(p.l))));
    out.replaceChildren(chain,
      mode === 'ids' ? h('p.edu-muted', t({ ko: 'IDS는 복사본(af-packet/미러 포트)을 봅니다. 원본 패킷은 이미 서버로 갔습니다.', en: 'An IDS inspects a copy (af-packet / mirror port). The original packet is already on its way to the server.' })) : h('p.edu-muted', t({ ko: 'IPS는 패킷을 nftables `queue`로 큐에 넣고, Suricata가 accept/drop 판정을 돌려줄 때까지 기다립니다.', en: 'An IPS queues the packet with nftables `queue` and waits until Suricata returns an accept/drop verdict.' })),
      hits.length ? h('ul.edu-sig-hits', hits.map((s) => h('li', h('code', `${mode === 'ids' ? 'alert' : 'drop'} http any any -> any any (msg:"${s.msg}"; ${s.buf}; content:"${s.content}"; sid:${s.sid};)`),
        h('span', { class: mode === 'ids' ? 'is-warn' : 'is-deny' }, mode === 'ids' ? t({ ko: '경보만 기록 (eve.json "alert")', en: 'alert logged only (eve.json "alert")' }) : t({ ko: '차단 (eve.json alert, action "blocked")', en: 'blocked (eve.json alert, action "blocked")' })))))
        : h('p', t({ ko: '일치하는 시그니처 없음 → 정상 통과', en: 'No signature matched → passes normally' })));
    if (!reducedMotion()) { [...chain.children].forEach((li) => li.classList.add('is-wait')); for (const li of chain.children) { await sleep(180); li.classList.remove('is-wait'); } }
  }
  ta.addEventListener('input', run);
  run();
  return { el: h('section.edu-widget', h('h3', t({ ko: '시그니처 매칭: IDS vs IPS', en: 'Signature matching: IDS vs IPS' })),
    h('div.edu-widget-row', h('div.edu-seg', { role: 'radiogroup', 'aria-label': 'mode' }, modeBtns), h('div.edu-chips', PAYLOADS.map((p, i) => h('button.edu-chip-btn', { type: 'button', onclick: () => { ta.value = p; run(); } }, [t({ ko: '비콘', en: 'beacon' }), t({ ko: '정상', en: 'normal' }), t({ ko: '경로 조작', en: 'traversal' })][i])))),
    ta, h('p.edu-muted', t({ ko: '규칙: http.uri에 "/beacon" 또는 "../", http.user_agent에 "BadCat/"', en: 'Rules: http.uri contains "/beacon" or "../"; http.user_agent contains "BadCat/"' })), out) };
}

/* ---------------------------------------------------------- WireGuard cryptokey routing */
const PEERS = [
  { name: 'laptop-kim', key: 'kIm…=', allowed: ['10.99.0.2/32'] },
  { name: 'branch-busan', key: 'bUs…=', allowed: ['10.99.0.3/32', '192.168.50.0/24'] },
  { name: 'phone-lee', key: 'lEe…=', allowed: ['10.99.0.4/32'] },
];
export function cryptoRoute(dst) { const all = PEERS.flatMap((p) => p.allowed.map((a) => ({ dst: a, peer: p }))); return lpm(all, dst).best; }
export function cryptoKey(lang) {
  const t = (o) => L(o, lang);
  const outIn = h('input.edu-input', { value: '192.168.50.7', 'aria-label': 'destination' });
  const outRes = h('p.edu-ck-res', { 'aria-live': 'polite' });
  const peerSel = h('select.edu-input', PEERS.map((p) => h('option', { value: p.name }, p.name)));
  const srcIn = h('input.edu-input', { value: '10.99.0.3', 'aria-label': 'inner source' });
  const inRes = h('p.edu-ck-res', { 'aria-live': 'polite' });
  const table = h('table.edu-table', h('thead', h('tr', h('th', 'peer'), h('th', 'public key'), h('th', 'AllowedIPs'))), h('tbody', PEERS.map((p) => h('tr', { dataset: { peer: p.name } }, h('td', p.name), h('td', h('code', p.key)), h('td', h('code', p.allowed.join(', ')))))));
  const mark = (name, cls) => table.querySelectorAll('tbody tr').forEach((tr) => { tr.classList.remove('is-ok', 'is-deny'); if (tr.dataset.peer === name) tr.classList.add(cls); });
  const goOut = () => {
    const best = ip2n(outIn.value) == null ? null : cryptoRoute(outIn.value.trim());
    if (!best) { outRes.replaceChildren(...rich(t({ ko: '어떤 피어의 AllowedIPs에도 없음 → wg0에서 보낼 곳이 없어 **버려집니다** (ICMP 도달 불가).', en: 'Not in any peer’s AllowedIPs → wg0 has nowhere to send it; **dropped** (ICMP unreachable).' }))); mark('', ''); return; }
    mark(best.peer.name, 'is-ok');
    outRes.replaceChildren(...rich(t({ ko: `가장 긴 일치 \`${best.dst}\` → 피어 **${best.peer.name}**의 공개키로 암호화해서 그 피어의 엔드포인트로 보냅니다.`, en: `Longest match \`${best.dst}\` → encrypt with **${best.peer.name}**’s key and send to that peer’s endpoint.` })));
  };
  const goIn = () => {
    const p = PEERS.find((x) => x.name === peerSel.value);
    const okSrc = p.allowed.some((a) => inPrefix(srcIn.value.trim(), a));
    mark(p.name, okSrc ? 'is-ok' : 'is-deny');
    inRes.replaceChildren(...rich(okSrc
      ? t({ ko: `복호화 성공 + 안쪽 출발지 \`${srcIn.value}\`가 ${p.name}의 AllowedIPs 안 → **받아들임**.`, en: `Decrypted, and inner source \`${srcIn.value}\` is inside ${p.name}’s AllowedIPs → **accepted**.` })
      : t({ ko: `복호화는 됐지만 안쪽 출발지 \`${srcIn.value}\`는 ${p.name}에게 허락된 주소가 아님 → **버림**. 키로 피어를 확인하고, AllowedIPs로 출발지를 검사합니다.`, en: `Decrypted, but inner source \`${srcIn.value}\` is not allowed for ${p.name} → **dropped**. The key identifies the peer; AllowedIPs checks the source.` })));
  };
  outIn.addEventListener('input', goOut); peerSel.addEventListener('change', goIn); srcIn.addEventListener('input', goIn);
  goOut(); goIn();
  return { el: h('section.edu-widget', h('h3', t({ ko: '암호키 라우팅 (WireGuard)', en: 'Cryptokey routing (WireGuard)' })), table,
    h('div.edu-ck-grid',
      h('div', h('h4', t({ ko: '보낼 때: 목적지 → 피어', en: 'Sending: destination → peer' })), h('label.edu-field', h('span', t({ ko: '목적지 IP', en: 'Destination IP' })), outIn), outRes),
      h('div', h('h4', t({ ko: '받을 때: 피어 → 출발지 검사', en: 'Receiving: peer → source check' })), h('label.edu-field', h('span', t({ ko: '보낸 피어(키)', en: 'Sending peer (key)' })), peerSel), h('label.edu-field', h('span', t({ ko: '안쪽 패킷 출발지', en: 'Inner packet source' })), srcIn), inRes))) };
}

/* ---------------------------------------------------------- application identification */
const FLOWS = [
  { id: 'web', label: { ko: '일반 웹 (www.example.com)', en: 'Plain web (www.example.com)' }, port: 'tcp/443', dns: 'www.example.com', sni: 'www.example.com', dpi: 'TLS → HTTP/2 web', truth: { ko: '웹 브라우징', en: 'web browsing' } },
  { id: 'chat', label: { ko: '메신저 (chat.meowtalk.example)', en: 'Messenger (chat.meowtalk.example)' }, port: 'tcp/443', dns: 'chat.meowtalk.example', sni: 'chat.meowtalk.example', dpi: 'TLS, MeowTalk handshake pattern', truth: { ko: '메신저', en: 'messenger' } },
  { id: 'p2p', label: { ko: 'P2P (임의 포트)', en: 'P2P (random port)' }, port: 'udp/51413', dns: { ko: '(없음: IP로 직접)', en: '(none: direct IP)' }, sni: { ko: '(TLS 아님)', en: '(not TLS)' }, dpi: 'BitTorrent handshake "\\x13BitTorrent protocol"', truth: { ko: 'P2P 파일 공유', en: 'P2P file sharing' } },
  { id: 'ech', label: { ko: 'ECH 쓰는 영상 앱', en: 'Video app using ECH' }, port: 'tcp/443', dns: 'video.streamcat.example (DoH ⇒ 안 보임/hidden)', sni: 'public.example (outer)', dpi: { ko: '암호화됨: 패킷 크기·타이밍 통계만', en: 'encrypted: only size/timing statistics' }, truth: { ko: '영상 스트리밍', en: 'video streaming' } },
  { id: 'mal', label: { ko: '악성코드 비콘', en: 'Malware beacon' }, port: 'tcp/80', dns: 'c2.badcat.example', sni: { ko: '(HTTP 평문)', en: '(plain HTTP)' }, dpi: 'HTTP GET /beacon, UA "BadCat/0.1"', truth: { ko: 'C2 통신', en: 'C2 traffic' } },
];
const METHODS = [
  { k: 'port', l: { ko: '포트 번호', en: 'Port number' }, judge: { web: 'HTTPS?', chat: 'HTTPS?', p2p: '?', ech: 'HTTPS?', mal: 'HTTP' }, good: ['mal'] },
  { k: 'dns', l: { ko: 'DNS 이름', en: 'DNS name' }, judge: { web: 'web', chat: 'messenger', p2p: '?', ech: '?', mal: 'C2!' }, good: ['web', 'chat', 'mal'] },
  { k: 'sni', l: { ko: 'TLS SNI', en: 'TLS SNI' }, judge: { web: 'web', chat: 'messenger', p2p: '—', ech: '?', mal: '—' }, good: ['web', 'chat'] },
  { k: 'dpi', l: { ko: 'DPI (페이로드·패턴)', en: 'DPI (payload / patterns)' }, judge: { web: 'web', chat: 'messenger', p2p: 'P2P', ech: { ko: '추정', en: 'guess' }, mal: 'C2!' }, good: ['web', 'chat', 'p2p', 'mal'] },
];
export function appId(lang) {
  const t = (o) => L(o, lang);
  const out = h('div.edu-appid-out', { 'aria-live': 'polite' });
  const btns = FLOWS.map((f) => h('button.edu-chip-btn', { type: 'button', onclick: () => sel(f) }, t(f.label)));
  function sel(f) {
    btns.forEach((b, i) => b.classList.toggle('is-on', FLOWS[i] === f));
    out.replaceChildren(h('table.edu-table', h('thead', h('tr', h('th', t({ ko: '방법', en: 'Method' })), h('th', t({ ko: '보이는 것', en: 'What it sees' })), h('th', t({ ko: '판정', en: 'Verdict' })))),
      h('tbody', METHODS.map((m) => { const good = m.good.includes(f.id); return h('tr', { class: good ? 'is-ok' : 'is-warn' }, h('td', t(m.l)), h('td', h('code', t(f[m.k]))), h('td', t(m.judge[f.id]))); }))),
    h('p', ...rich(t({ ko: `실제 앱: **${t(f.truth)}**. 한 가지 방법으로는 부족하고, 여러 단서를 합쳐야 합니다.`, en: `Actually: **${t(f.truth)}**. No single method is enough; combine the clues.` }))));
  }
  sel(FLOWS[0]);
  return { el: h('section.edu-widget', h('h3', t({ ko: '애플리케이션 식별: 방법마다 볼 수 있는 값', en: 'App identification: what each method can see' })), h('div.edu-chips', btns), out) };
}
