/* Interactive lesson widgets: subnet calculator, tcpdump line reader, log line reader. */
import { h, L } from './dom.js';

/* ---------------------------------------------------------- subnet */
const ipToInt = (s) => {
  const p = s.trim().split('.');
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || +x > 255)) return null;
  return ((+p[0] << 24) >>> 0) + (+p[1] << 16) + (+p[2] << 8) + +p[3];
};
const intToIp = (n) => [24, 16, 8, 0].map((b) => (n >>> b) & 255).join('.');
const bin = (n) => [24, 16, 8, 0].map((b) => ((n >>> b) & 255).toString(2).padStart(8, '0')).join('.');

export function subnetCalc(text) {
  const m = String(text).trim().match(/^([\d.]+)\s*\/\s*(\d{1,2})$/);
  if (!m) return null;
  const ip = ipToInt(m[1]); const pre = +m[2];
  if (ip == null || pre > 32) return null;
  const mask = pre === 0 ? 0 : (0xffffffff << (32 - pre)) >>> 0;
  const net = (ip & mask) >>> 0; const bc = (net | (~mask >>> 0)) >>> 0;
  const total = 2 ** (32 - pre);
  const usable = pre >= 31 ? total : total - 2;
  const first = pre >= 31 ? net : net + 1; const last = pre >= 31 ? bc : bc - 1;
  const priv = [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16]].some(([a, p]) => ((ip & ((0xffffffff << (32 - p)) >>> 0)) >>> 0) === ipToInt(a));
  const doc = [['192.0.2.0', 24], ['198.51.100.0', 24], ['203.0.113.0', 24]].some(([a, p]) => ((ip & ((0xffffffff << (32 - p)) >>> 0)) >>> 0) === ipToInt(a));
  return { ip: intToIp(ip), pre, mask: intToIp(mask), net: intToIp(net), bc: intToIp(bc), first: intToIp(first), last: intToIp(last), usable, ipBin: bin(ip), maskBin: bin(mask), priv, doc };
}

export function subnetWidget(lang) {
  const t = (o) => L(o, lang);
  const input = h('input.edu-input', { value: '192.168.10.10/24', 'aria-label': 'CIDR', spellcheck: 'false' });
  const out = h('div.edu-subnet-out');
  const render = () => {
    const r = subnetCalc(input.value);
    if (!r) { out.replaceChildren(h('p.edu-muted', t({ ko: '예: 172.16.10.10/24 형식으로 입력하세요.', en: 'Type something like 172.16.10.10/24.' }))); return; }
    const pre = r.pre;
    const bits = (b) => h('code.edu-bits', [...b].map((c, i) => {
      const idx = [...b.slice(0, i)].filter((x) => x !== '.').length;
      return c === '.' ? '.' : h('span', { class: idx < pre ? 'is-net' : 'is-host' }, c);
    }));
    out.replaceChildren(
      h('div.edu-bitrow', h('span', t({ ko: '주소', en: 'Address' })), bits(r.ipBin)),
      h('div.edu-bitrow', h('span', t({ ko: '마스크', en: 'Mask' })), bits(r.maskBin)),
      h('dl.edu-ev-kv',
        h('dt', t({ ko: '네트워크', en: 'Network' })), h('dd', h('code', `${r.net}/${pre}`)),
        h('dt', t({ ko: '마스크', en: 'Mask' })), h('dd', h('code', r.mask)),
        h('dt', t({ ko: '브로드캐스트', en: 'Broadcast' })), h('dd', h('code', pre >= 31 ? '—' : r.bc)),
        h('dt', t({ ko: '호스트 범위', en: 'Host range' })), h('dd', h('code', `${r.first} – ${r.last}`)),
        h('dt', t({ ko: '쓸 수 있는 호스트', en: 'Usable hosts' })), h('dd', h('code', r.usable.toLocaleString())),
        h('dt', t({ ko: '종류', en: 'Kind' })), h('dd', r.priv ? t({ ko: 'RFC 1918 사설 주소 (인터넷에 나갈 때 NAT 필요)', en: 'RFC 1918 private (needs NAT to reach the Internet)' }) : r.doc ? t({ ko: 'RFC 5737 문서용 주소', en: 'RFC 5737 documentation range' }) : t({ ko: '공인/기타', en: 'public / other' }))),
      h('p.edu-legend', h('span.is-net', t({ ko: '네트워크 비트', en: 'network bits' })), h('span.is-host', t({ ko: '호스트 비트', en: 'host bits' }))));
  };
  input.addEventListener('input', render);
  render();
  const presets = ['192.168.10.10/24', '172.16.10.10/12', '10.1.2.3/8', '203.0.113.1/24', '192.168.10.77/25', '10.99.0.2/32'];
  return h('section.edu-widget',
    h('h3', t({ ko: '서브넷 계산기', en: 'Subnet calculator' })),
    h('div.edu-widget-row', input, h('div.edu-chips', presets.map((p) => h('button.edu-chip-btn', { onclick: () => { input.value = p; render(); } }, p)))),
    out);
}

/* ---------------------------------------------------------- tcpdump line reader */
export function parseTcpdump(line) {
  const m = line.match(/^(\S+(?:\s\d\d:\d\d:\S+)?)\s+(?:(\S+)\s+(In|Out|P|M)\s+)?IP6?\s+(\S+?)\.(\d+)\s+>\s+(\S+?)\.(\d+):\s*(?:Flags \[([^\]]+)\])?(.*)$/);
  if (!m) return null;
  const rest = m[9] || '';
  return { time: m[1], iface: m[2], dir: m[3], src: m[4], sport: m[5], dst: m[6], dport: m[7], flags: m[8], seq: (rest.match(/seq ([\d:]+)/) || [])[1], ack: (rest.match(/ack (\d+)/) || [])[1], len: (rest.match(/length (\d+)/) || [])[1] };
}
const FLAG = { S: { ko: 'SYN: 연결 요청', en: 'SYN: open request' }, 'S.': { ko: 'SYN-ACK: 요청 수락', en: 'SYN-ACK: accept' }, '.': { ko: 'ACK: 확인', en: 'ACK: acknowledge' }, 'P.': { ko: 'PSH-ACK: 데이터 전달', en: 'PSH-ACK: data' }, 'F.': { ko: 'FIN-ACK: 닫기', en: 'FIN-ACK: close' }, R: { ko: 'RST: 거절/강제 종료', en: 'RST: refuse/abort' }, 'R.': { ko: 'RST-ACK: 거절', en: 'RST-ACK: refuse' } };

export function lineReader(lang, sampleLines, kind = 'tcpdump') {
  const t = (o) => L(o, lang);
  const box = h('div.edu-reader');
  const parts = h('dl.edu-ev-kv');
  const sel = (line) => {
    if (kind === 'tcpdump') {
      const p = parseTcpdump(line);
      if (!p) { parts.replaceChildren(h('dt', '?'), h('dd', t({ ko: '이 줄은 해석하지 못했습니다.', en: 'Could not parse this line.' }))); return; }
      parts.replaceChildren(
        h('dt', t({ ko: '시각', en: 'Time' })), h('dd', h('code', p.time)),
        p.iface ? [h('dt', t({ ko: '인터페이스/방향', en: 'Interface / dir' })), h('dd', h('code', `${p.iface} ${p.dir}`), ' ', p.dir === 'In' ? t({ ko: '(받음)', en: '(received)' }) : t({ ko: '(보냄)', en: '(sent)' }))] : null,
        h('dt', t({ ko: '출발지', en: 'Source' })), h('dd', h('code', `${p.src} : ${p.sport}`)),
        h('dt', t({ ko: '목적지', en: 'Destination' })), h('dd', h('code', `${p.dst} : ${p.dport}`)),
        p.flags ? [h('dt', t({ ko: '플래그', en: 'Flags' })), h('dd', h('code', `[${p.flags}]`), ' ', t(FLAG[p.flags] || { ko: '', en: '' }))] : null,
        p.seq ? [h('dt', 'seq / ack'), h('dd', h('code', `${p.seq}${p.ack ? ' / ' + p.ack : ''}`))] : null,
        p.len != null ? [h('dt', t({ ko: '데이터 길이', en: 'Payload length' })), h('dd', h('code', p.len))] : null);
    } else {
      const kv = Object.fromEntries([...line.matchAll(/\b([A-Z]+)=(\S*)/g)].map((m) => [m[1], m[2]]));
      const tag = (line.match(/FAC:([A-Z0-9]+):([ADR])/) || []);
      const act = { A: 'accept', D: 'drop', R: 'reject' }[tag[2]];
      parts.replaceChildren(
        h('dt', t({ ko: '규칙', en: 'Rule' })), h('dd', h('code', tag[0] || '?'), ' ', tag[1] ? (tag[1].startsWith('P') ? t({ ko: `정책 ${tag[1].slice(1)}`, en: `policy ${tag[1].slice(1)}` }) : tag[1] === 'FWD' ? t({ ko: 'forward 기본 규칙', en: 'forward default' }) : tag[1] === 'IN' ? t({ ko: 'input 기본 규칙', en: 'input default' }) : tag[1]) : '', act ? ` → ${act}` : ''),
        h('dt', t({ ko: '들어온/나갈 인터페이스', en: 'In / out interface' })), h('dd', h('code', `${kv.IN || '-'} → ${kv.OUT || '(local)'}`)),
        h('dt', t({ ko: '출발지 → 목적지', en: 'Source → destination' })), h('dd', h('code', `${kv.SRC}${kv.SPT ? ':' + kv.SPT : ''} → ${kv.DST}${kv.DPT ? ':' + kv.DPT : ''}`)),
        h('dt', t({ ko: '프로토콜 / 길이', en: 'Protocol / length' })), h('dd', h('code', `${kv.PROTO || '?'} / ${kv.LEN || '?'}`)),
        kv.SYN !== undefined || /\bSYN\b/.test(line) ? [h('dt', 'TCP'), h('dd', t({ ko: 'SYN = 새 연결 시도', en: 'SYN = new connection attempt' }))] : null);
    }
  };
  const list = h('ol.edu-lines');
  const setLines = (lines) => {
    list.replaceChildren(...lines.map((ln, i) => h('li', h('button', { class: i === 0 ? 'is-on' : '', onclick: (e) => { [...list.querySelectorAll('button')].forEach((b) => b.classList.remove('is-on')); e.currentTarget.classList.add('is-on'); sel(ln); } }, ln))));
    if (lines[0]) sel(lines[0]);
  };
  setLines(sampleLines);
  box.append(list, parts);
  return { el: h('section.edu-widget', h('h3', kind === 'tcpdump' ? t({ ko: 'tcpdump 한 줄 읽기', en: 'Read a tcpdump line' }) : t({ ko: '로그 한 줄 읽기', en: 'Read a log line' })), h('p.edu-muted', t({ ko: '줄을 눌러 각 필드의 뜻을 확인하세요.', en: 'Click a line to decode its fields.' })), box), setLines };
}

export const TCPDUMP_SAMPLE = [
  '08:08:25.526117 ens34 In  IP 192.168.10.10.54302 > 203.0.113.50.80: Flags [S], seq 587085358, win 64240, length 0',
  '08:08:25.526130 ens33 Out IP 203.0.113.1.54302 > 203.0.113.50.80: Flags [S], seq 587085358, win 64240, length 0',
  '08:08:25.526301 ens33 In  IP 203.0.113.50.80 > 203.0.113.1.54302: Flags [S.], seq 1200, ack 587085359, win 65160, length 0',
  '08:08:25.526910 ens34 In  IP 192.168.10.10.54302 > 203.0.113.50.80: Flags [P.], seq 1:75, ack 1, win 502, length 74',
  '08:08:31.100020 ens34 In  IP 192.168.10.10.51000 > 203.0.113.50.22: Flags [S], seq 99, win 64240, length 0',
];
export const LOG_SAMPLE = [
  'kernel: FAC:P90:D IN=ens35 OUT=ens34 SRC=172.16.10.10 DST=192.168.10.10 LEN=60 PROTO=TCP SPT=40412 DPT=22 SYN',
  'kernel: FAC:FWD:D IN=ens34 OUT=ens33 SRC=192.168.10.10 DST=203.0.113.50 LEN=60 PROTO=TCP SPT=51000 DPT=22 SYN',
  'kernel: FAC:P30:A IN=ens33 OUT=ens35 SRC=203.0.113.50 DST=172.16.10.10 LEN=60 PROTO=TCP SPT=46360 DPT=8080 SYN',
  'kernel: FAC:IN:D IN=ens33 OUT= SRC=203.0.113.50 DST=203.0.113.1 LEN=60 PROTO=TCP SPT=47000 DPT=8080 SYN',
];
