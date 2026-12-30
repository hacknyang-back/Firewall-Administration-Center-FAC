/* Two parts of unit 06.
 *   swap   two policies in one order and in the other: what happens to HTTPS, HTTP and SSH (stored, tests/academy/ex06.py)
 *   ask    choose a packet; FAC's own simulator (POST /api/simulate) goes through the policies of the practice configuration.
 *          Only reads: nothing is applied and no policy is changed. */
import { h, rich } from './dom.js';
import { makeKit } from './kit.js';

const W = {
  a: { ko: '① 모두 허용 ② HTTPS 차단', en: '1. allow all, 2. block HTTPS' }, b: { ko: '① HTTPS 차단 ② 모두 허용', en: '1. block HTTPS, 2. allow all' },
  svc: { ko: '접속', en: 'Connection' }, same: { ko: 'FAC 시뮬레이터의 답도 세 접속 모두 같았습니다.', en: 'FAC’s simulator gave the same answer for all three.' }, real: { ko: '실제 패킷', en: 'Real packet' }, by: { ko: '정한 정책', en: 'Decided by' },
  pass: { ko: '지나감', en: 'passes' }, no: { ko: '막힘', en: 'blocked' }, order: { ko: '정책 순서', en: 'Order of the policies' },
  src: { ko: '출발지', en: 'Source' }, dst: { ko: '목적지', en: 'Destination' }, proto: { ko: '프로토콜', en: 'Protocol' }, port: { ko: '목적지 포트', en: 'Destination port' },
  go: { ko: '어느 정책에 맞나 보기', en: 'Which policy matches?' }, busy: { ko: '확인하는 중…', en: 'Checking…' },
  no1: { ko: '순서', en: 'Order' }, pol: { ko: '정책', en: 'Policy' }, act: { ko: '동작', en: 'Action' }, res: { ko: '결과와 까닭', en: 'Result and reason' },
  hit: { ko: '맞음. 여기서 정해집니다', en: 'matches; this one decides' }, skip: { ko: '보지 않음. 위에서 이미 정해졌습니다', en: 'not looked at; already decided above' },
  off: { ko: '꺼져 있음', en: 'switched off' }, def: { ko: '기본 동작', en: 'Default action' }, defHit: { ko: '맞는 정책이 없어 여기서 정해집니다', en: 'no policy matched; this one decides' },
  local: { ko: '목적지가 방화벽 자신입니다. 이 정책 표가 아니라 INPUT 규칙이 정합니다.', en: 'The destination is the firewall itself. The INPUT rules decide, not this table.' },
  other: { ko: '정책을 보기 전에 정해졌습니다: ', en: 'Decided before the policies: ' }, nat: { ko: '먼저 목적지가 바뀌었습니다(DNAT): ', en: 'The destination was changed first (DNAT): ' },
  part: { ko: '이 예측에 들어 있지 않은 것: ', en: 'Not part of this prediction: ' },
  note: { ko: '시뮬레이터의 예측이며 패킷을 보내지 않습니다. 실습용 구성을 읽기만 하고 바꾸지 않습니다.', en: 'This is the simulator’s prediction; no packet is sent. The practice configuration is only read, not changed.' },
};
const HOSTS = [
  { id: 'pc', ip: '192.168.10.10', in_if: 'ens34', label: { ko: '사무실 PC', en: 'office PC' } },
  { id: 'dmz', ip: '172.16.10.10', in_if: 'ens35', label: { ko: 'DMZ 웹 서버', en: 'DMZ web server' } },
  { id: 'web', ip: '203.0.113.50', in_if: 'ens33', label: { ko: '인터넷 서버', en: 'Internet server' } },
];
const FW = { id: 'fw', ip: '203.0.113.1', label: { ko: '방화벽의 바깥 주소', en: 'outside address of the firewall' } };
const mark = (ok, t) => h('b', { class: 'ac-verdict is-' + (ok ? 'ok' : 'deny') }, (ok ? '✓ ' : '✕ ') + t(ok ? W.pass : W.no));

export function swap({ t, ev }, b) {
  const rows = [['https', 'HTTPS (tcp 443)'], ['http', 'HTTP (tcp 80)'], ['ssh', 'SSH (tcp 22)']];
  const root = h('div.ac-swap');
  const show = (n) => {
    const f = ev && ev[b.of[n].ex] && ev[b.of[n].ex].facts;
    if (!f) { root.replaceChildren(h('p.edu-callout.is-warn', b.of[n].ex)); return; }
    root.replaceChildren(
      h('div.edu-seg', { role: 'group', 'aria-label': t(W.order) }, [W.a, W.b].map((w, k) => h('button.edu-seg-btn', { type: 'button', class: k === n ? 'is-on' : '', 'aria-pressed': String(k === n), onclick: () => { show(k); root.querySelectorAll('.edu-seg-btn')[k].focus(); } }, t(w)))),
      h('div.ac-tablebox', h('table.edu-table.ac-table', h('thead', h('tr', [W.svc, W.real, W.by].map((w) => h('th', t(w))))),
        h('tbody', rows.map(([k, name]) => h('tr', h('th', { scope: 'row' }, name), h('td', { 'data-h': t(W.real) }, mark(f[k][0] === 'pass', t)), h('td', { 'data-h': t(W.by) }, h('code', f[k][1]))))))),
      h('p.ac-p', { 'aria-live': 'polite' }, rich(t(b.of[n].learn)), f.agree ? h('span.edu-muted', ' ' + t(W.same)) : null));
  };
  show(0);
  return root;
}

/** the simulator's reason in the reader's language */
function why(e, t) {
  const m = (re) => e.why.match(re);
  let r;
  if (e.why === 'disabled') return t(W.off);
  if ((r = m(/^(source|destination) zone (\S+) ≠ (\S+)$/))) return t(r[1] === 'source' ? { ko: `출발지 존이 다름 (${r[2]} ≠ ${r[3]})`, en: `other source zone (${r[2]} ≠ ${r[3]})` } : { ko: `목적지 존이 다름 (${r[2]} ≠ ${r[3]})`, en: `other destination zone (${r[2]} ≠ ${r[3]})` });
  if ((r = m(/^(source|destination) (\S+) not in/))) return t(r[1] === 'source' ? { ko: `출발지 주소가 들어 있지 않음 (${r[2]})`, en: `source address not included (${r[2]})` } : { ko: `목적지 주소가 들어 있지 않음 (${r[2]})`, en: `destination address not included (${r[2]})` });
  if ((r = m(/^service (\w+)\/(\w+) not in/))) { const s = r[1] === 'icmp' ? 'icmp' : `${r[1]} ${r[2]}`; return t({ ko: `서비스가 들어 있지 않음 (${s})`, en: `service not included (${s})` }); }
  return e.why;
}

export function ask({ t, ctx }) {
  const kit = makeKit(ctx, { labId: 'academy-06' });
  const pick = (label, opts) => { const s = h('select.edu-input', opts.map(([v, l]) => h('option', { value: v }, l))); return [h('label.ac-field', h('span', t(label)), s), s]; };
  const name = (x) => `${t(x.label)} ${x.ip}`;
  const [f1, src] = pick(W.src, HOSTS.map((x) => [x.id, name(x)]));
  const [f2, dst] = pick(W.dst, [HOSTS[2], HOSTS[1], HOSTS[0], FW].map((x) => [x.id, name(x)]));
  const [f3, proto] = pick(W.proto, [['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP (ping)']]);
  const port = h('input.edu-input', { type: 'number', min: 1, max: 65535, value: 22 });
  const out = h('div.ac-asked', { 'aria-live': 'polite' });
  proto.addEventListener('change', () => { port.disabled = proto.value === 'icmp'; });
  let turn = 0;
  const go = h('button.edu-btn.is-primary', { type: 'button', onclick: async () => {
    const mine = ++turn, from = HOSTS.find((x) => x.id === src.value), to = [...HOSTS, FW].find((x) => x.id === dst.value);
    if (proto.value !== 'icmp' && !port.reportValidity()) return;
    go.disabled = true; go.textContent = t(W.busy);
    try {
      const [cfg, r] = await Promise.all([kit.config(), kit.simulate({ src: from.ip, dst: to.ip, proto: proto.value, dport: proto.value === 'icmp' ? undefined : +port.value, in_if: from.in_if })]);
      if (mine === turn) out.replaceChildren(...answer(cfg, r));
    } catch (e) { out.replaceChildren(h('p.edu-callout.is-warn', String((e && e.message) || e))); } finally { go.disabled = false; go.textContent = t(W.go); }
  } }, t(W.go));

  function answer(cfg, r) {
    const seen = ((r.steps.find((s) => s.evaluated) || {}).evaluated) || [];
    const dnat = r.steps.find((s) => s.stage === 'dnat' && s.changed);
    const skipped = (r.not_evaluated || []).length ? h('p.edu-callout.is-warn', t(W.part) + r.not_evaluated.join(', ')) : null;
    const head = [dnat ? h('p.ac-p', t(W.nat), h('code', `${r.original.dst}:${r.original.dport} → ${r.final.dst}:${r.final.dport}`)) : null];
    if (r.verdict === 'local') return [...head, h('p.edu-callout', t(W.local))].filter(Boolean);
    if (!r.steps.some((s) => s.evaluated)) return [...head, h('p.edu-callout', t(W.other) + r.reason)].filter(Boolean);
    const hit = seen.findIndex((e) => e.match);
    return [...head, mark(r.verdict === 'accept', t), h('div.ac-tablebox', h('table.edu-table.ac-table', h('thead', h('tr', [W.no1, W.pol, W.act, W.res].map((w) => h('th', t(w))))),
      h('tbody', cfg.policies.map((p, n) => h('tr', { class: n === hit ? 'is-ok' : '' }, h('th', { scope: 'row' }, String(n + 1)), h('td', { 'data-h': t(W.pol) }, `${p.id} ${p.name}`), h('td', { 'data-h': t(W.act) }, h('code', p.action)),
        h('td', { 'data-h': t(W.res) }, n === hit ? h('b', '● ' + t(W.hit)) : seen[n] ? why(seen[n], t) : h('span.edu-muted', t(W.skip))))),
      h('tr', { class: hit < 0 ? 'is-ok' : '' }, h('th', { scope: 'row' }, '–'), h('td', { 'data-h': t(W.pol) }, t(W.def)), h('td', { 'data-h': t(W.act) }, h('code', cfg.settings.default_forward_policy || 'drop')), h('td', { 'data-h': t(W.res) }, hit < 0 ? h('b', '● ' + t(W.defHit)) : h('span.edu-muted', t(W.skip))))))), skipped].filter(Boolean);
  }
  return h('div.ac-ask', h('div.ac-fields', f1, f2, f3, h('label.ac-field', h('span', t(W.port)), port), go), h('p.edu-muted', t(W.note)), out);
}
