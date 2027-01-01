/* Parts of the course pages that are more than text and commands. (c, b) -> element; c = { t, lang, ev, ctx }.
 *   readers   which rule each reading command shows (unit 03)
 *   compare   my prediction | simulator | real packet | evidence (unit 15). It judges nothing itself: the columns are the answers
 *             of FAC's simulator and of the kernel, stored by tests/academy/evidence.py or read now from the Practice Lab.
 *   score     the grading of docs/verification/v0.6.0/score.json
 *   swap, ask  the order of policies (unit 06), in academy-policy.js */
import { h, rich } from './dom.js';
import { makeKit, baselineOk, ENGINE_SECTIONS } from './kit.js';
import { BASELINE } from './content/baseline.js';
import { CASES } from './content/academy/cases.js';
import { SCORE } from './content/academy/score.js';
import { swap, ask } from './academy-policy.js';
import { plan, triage, predict } from './academy-plan.js';

const W = {
  yes: { ko: '보임', en: 'shown' }, no: { ko: '안 보임', en: 'not shown' },
  mine: { ko: '내 예상', en: 'My prediction' }, sim: { ko: '시뮬레이터', en: 'Simulator' }, real: { ko: '실제 패킷', en: 'Real packet' }, evid: { ko: '증거', en: 'Evidence' },
  pass: { ko: '지나감', en: 'passes' }, blocked: { ko: '응답 미확인', en: 'no verified reply' },
  q1: { ko: '이 접속은?', en: 'This connection' }, q2: { ko: '무엇 때문에?', en: 'Because of' }, open: { ko: '결과 열기', en: 'Open the results' },
  locked: { ko: '예상을 고르면 열립니다', en: 'Opens after your prediction' },
  stored: { ko: '저장한 실제 결과', en: 'Stored real result' }, live: { ko: '지금 Lab에서 읽은 결과', en: 'Read from the Lab just now' },
  run: { ko: '지금 Lab에서 다시 보내기', en: 'Send it again in the Lab now' }, busy: { ko: '보내는 중…', en: 'Sending…' }, back: { ko: '저장한 결과 보기', en: 'Show the stored result' },
  build: { ko: '실습망 만들기', en: 'Build the practice network' }, noLab: { ko: '실습 네트워크가 없습니다. 만들까요? 실습망 안에서만 적용하고 실제 장비의 방화벽은 그대로입니다.', en: 'There is no practice network. Build it? Rules are applied only inside it; the firewall of the machine stays as it is.' },
  notNow: { ko: '여기는 저장 기록입니다. 실험실에서 재현하세요. ', en: 'Stored here. Reproduce it in the classroom. ' },
  good: { ko: '예상이 맞았습니다.', en: 'Your prediction was right.' }, half: { ko: '결과는 맞았지만 까닭이 다릅니다.', en: 'Right result, different reason.' }, bad: { ko: '예상과 다릅니다. 까닭을 아래에서 확인하세요.', en: 'Different from your prediction. See why below.' },
  rules: { ko: '오른 카운터', en: 'Counters that moved' }, none: { ko: '하나도 오르지 않음', en: 'none moved' }, ses: { ko: '세션(conntrack)', en: 'Session (conntrack)' }, nat: { ko: 'NAT', en: 'NAT' }, srv: { ko: '서버 응답', en: 'Server answer' }, log: { ko: '로그', en: 'Log' },
  nolog: { ko: '저장한 결과에는 없음. 격리된 네임스페이스에서는 커널 로그를 읽지 못합니다', en: 'not in the stored result: an isolated namespace cannot read the kernel log' },
  noLine: { ko: '이 접속의 로그 줄 없음', en: 'no log line for this connection' }, noNat: { ko: '바뀐 기록 없음', en: 'no change recorded' }, noSes: { ko: '없음', en: 'none' }, noSrv: { ko: '없음', en: 'none' },
  skip: { ko: '시뮬레이터가 보지 않은 것: ', en: 'Not checked by the simulator: ' }, tab: { ko: '경우', en: 'Case' }, ex: { ko: '명령과 전체 결과', en: 'Commands and full output' },
  ok0: { ko: '접속 성공 (종료 코드 0)', en: 'connected (exit code 0)' },
  by: { ko: '정한 정책: ', en: 'Decided by policy: ' },
  differ: { ko: '시뮬레이터와 실제가 다릅니다.', en: 'The simulator and reality differ.' },
};

function readers({ t, ev }, b) {
  const f = ev && ev[b.ex] && ev[b.ex].facts;
  if (!f) return h('p.edu-callout.is-warn', b.ex);
  const rows = [[22, 'iptables-nft'], [25, 'nft'], [23, 'iptables-legacy']];
  const cols = [['nft_ruleset', 'nft list ruleset'], ['iptables_nft', 'iptables-nft -S'], ['iptables_legacy', 'iptables-legacy -S']];
  return h('div.ac-tablebox', h('table.edu-table.ac-table', h('thead', h('tr', h('th', t({ ko: '넣은 도구', en: 'Added with' })), cols.map(([, c]) => h('th', h('code', c))))),
    h('tbody', rows.map(([p, tool]) => h('tr', h('th', { scope: 'row' }, h('code', tool), ` ${t({ ko: '(포트', en: '(port' })} ${p})`), cols.map(([k, name]) => { const on = f[k].includes(p); return h('td', { 'data-h': name }, h('b', { class: 'ac-tag is-' + (on ? 'ok' : 'off') }, (on ? '✓ ' : '✕ ') + t(on ? W.yes : W.no))); }))))));
}

/* one answer in one shape, whether stored or read now */
function stored(x, n) {
  const r = x.data.cases[n];
  const [src, dest] = r.to.split(' -> '), [dst, port] = dest.split(':');
  const ct = x.steps.filter((s) => s.cmd.startsWith('conntrack -L')).flatMap((s) => s.out.split('\n'))
    .map(tuple).filter((s) => s && s.orig.src === src && s.orig.dst === dst && s.orig.dport === port);
  const peer = (() => { try { return JSON.parse(r.real.said); } catch { return {}; } })();
  const same = ct.filter((s) => s.reply.dst === peer.seen_src && s.reply.dport === String(peer.seen_sport));
  return { sim: r.sim, pass: r.real.pass, said: r.real.said, hits: r.hits, ct: r.real.pass && same.length === 1 ? same[0] : null };
}
function tuple(line) {
  if (!line) return null;
  const v = (k) => [...line.matchAll(new RegExp(` ${k}=(\\S+)`, 'g'))].map((m) => m[1]);
  const [s, d, sp, dp] = ['src', 'dst', 'sport', 'dport'].map(v);
  return { orig: { src: s[0], dst: d[0], sport: sp[0], dport: dp[0] }, reply: { src: s[1], dst: d[1], sport: sp[1], dport: dp[1] } };
}

function compare(c, b) {
  const { t, ev } = c;
  const picked = {};
  const tabs = h('div.ac-tabs', { role: 'tablist' });
  const stage = h('div.ac-case');
  const root = h('div.ac-compare', tabs, stage);
  let busy = false;
  let live = 0;                                                  // a late answer of the Lab belongs to the case it was asked for
  const btns = CASES.map((k, n) => h('button.edu-chip-btn', { type: 'button', role: 'tab', onclick: () => show(n) }, `${n + 1}. ${t(k.title)}`));
  tabs.append(...btns);

  function show(n, now) {
    live += 1;
    const k = CASES[n], x = ev && ev[k.ex], p = picked[n];
    btns.forEach((e, j) => { e.classList.toggle('is-on', j === n); e.setAttribute('aria-selected', String(j === n)); });
    if (!x) { stage.replaceChildren(h('p.edu-callout.is-warn', k.ex)); return; }
    const r = now || stored(x, k.n || 0);
    stage.replaceChildren(...[
      h('p.ac-p', rich(t(k.set))), h('p.ac-pkt', h('code', x.data.cases[k.n || 0].to.replace('->', '→')), h('span.edu-muted', ' TCP')),
      h('div.ac-four', mine(n, k, p, r), ...(p && p.open ? answers(r, k, !!now) : [W.sim, W.real, W.evid].map((w) => h('div.ac-col.is-locked', h('h3', t(w)), h('p', t(W.locked)))))),
      p && p.open ? after(n, k, p, r, !!now) : null].filter(Boolean));
  }

  function mine(n, k, p = {}, r) {
    const group = (label, items, key) => h('fieldset', h('legend', t(label)), items.map((o, j) => h('label', h('input', { type: 'radio', name: `ac-${n}-${key}`, checked: p[key] === j, disabled: !!p.open, onchange: () => { picked[n] = { ...picked[n], [key]: j }; go.disabled = picked[n].res == null || picked[n].why == null; } }), ' ', ...rich(t(o)))));
    const go = h('button.edu-btn.is-primary', { type: 'button', disabled: p.res == null || p.why == null, onclick: () => { picked[n] = { ...picked[n], open: true }; show(n); } }, t(W.open));
    return h('div.ac-col.is-mine', h('h3', t(W.mine)), group(W.q1, [W.pass, W.blocked], 'res'), group(W.q2, k.why, 'why'), p.open ? null : go);
  }

  const verdict = (ok) => h('p.ac-verdict', { class: ok ? 'is-ok' : 'is-deny' }, (ok ? '✓ ' : '✕ ') + t(ok ? W.pass : W.blocked));
  function answers(r, k, now) {
    const src = h('p.ac-src', t(now ? W.live : W.stored));
    const hits = Object.entries(r.hits);
    const nat = r.ct && (r.ct.orig.dst !== r.ct.reply.src || r.ct.orig.dport !== r.ct.reply.sport ? `${r.ct.orig.dst}:${r.ct.orig.dport} → ${r.ct.reply.src}:${r.ct.reply.sport}`
      : r.ct.orig.src !== r.ct.reply.dst ? `${r.ct.orig.src} → ${r.ct.reply.dst}` : null);
    return [
      h('div.ac-col', h('h3', t(W.sim)), h('b.ac-verdict', r.sim.verdict), h('p.ac-small', r.sim.policy ? [h('b', t(W.by)), r.sim.policy] : r.sim.reason),
        (r.sim.not_evaluated || []).length ? h('p.ac-small.is-warn', h('b', t(W.skip)), r.sim.not_evaluated.join(', ')) : null, src.cloneNode(true)),
      h('div.ac-col', h('h3', t(W.real)), verdict(r.pass), h('p.ac-small', h('code', r.pass ? t(W.ok0) : r.said)), src.cloneNode(true)),
      h('div.ac-col.is-evid', h('h3', t(W.evid)), h('dl.ac-ev',
        h('dt', t(W.rules)), h('dd', hits.length ? hits.map(([id, v]) => h('code', `${id} +${v}`)) : h('b', t(W.none))),
        h('dt', t(W.nat)), h('dd', nat ? h('code', nat) : t(W.noNat)),
        h('dt', t(W.ses)), h('dd', r.ct ? h('code', `${r.ct.orig.src}:${r.ct.orig.sport} → ${r.ct.orig.dst}:${r.ct.orig.dport}`) : t(W.noSes)),
        h('dt', t(W.log)), h('dd', now ? (r.log ? h('code', r.log) : t({ ko: '개별 요청 귀속 불가', en: 'No per-request attribution' })) : t(W.nolog)),
        h('dt', t(W.srv)), h('dd', r.pass ? h('code', server(r.said)) : t(W.noSrv))), src),
    ];
  }

  function after(n, k, p, r, now) {
    const right = (p.res === 0) === r.pass, both = right && p.why === k.answer;
    const say = h('div', { 'aria-live': 'polite' });
    const go = k.live ? h('button.edu-btn.ac-send', { type: 'button', disabled: busy, onclick: () => sendNow(n, k, say) }, t(busy ? W.busy : W.run)) : null;
    return h('div.ac-after', h('p.ac-p', now ? t({ ko: '실측과 예상을 대조하세요. 카운터는 다른 통신과 공유합니다. 저장 예시의 해설은 아래와 같습니다. ', en: 'Compare the measurement with your prediction. Counters are shared. Stored case explanation follows. ' }) : h('b', t(both ? W.good : right ? W.half : W.bad)), ' ', r.pass !== (r.sim.verdict === 'accept') ? h('b', t(W.differ) + ' ') : null, ...rich(t(k.learn))),
      h('div.ac-row', go, now ? h('button.edu-btn.is-ghost', { type: 'button', onclick: () => show(n) }, t(W.back)) : null, k.stored ? h('p.edu-muted', t(W.notNow) + t(k.stored)) : null), say);
  }

  /* one at a time: a second send would change the configuration under the first one, and both would show a wrong result */
  function setBusy(on) {
    busy = on;
    const b = root.querySelector('.ac-send');            // the button of the case that is open now
    if (b) { b.disabled = on; b.textContent = t(on ? W.busy : W.run); }
  }

  async function sendNow(n, k, say) {
    if (busy) return;
    const kit = makeKit(c.ctx, { labId: 'academy-15' });
    const mark = live;
    setBusy(true); say.replaceChildren();
    try {
      if (!(await kit.labStatus()).up) {
        const make = h('button.edu-btn.is-primary', { type: 'button', onclick: async () => { make.disabled = true; setBusy(true); try { await kit.createLab(); setBusy(false); await sendNow(n, k, say); } catch (e) { setBusy(false); say.replaceChildren(h('p.edu-callout.is-warn', String(e.message || e))); } } }, t(W.build));
        say.replaceChildren(h('div.edu-callout', h('p', t(W.noLab)), make));
        return;
      }
      const r = await kit.withTempConfig(async (cfg, kk) => {
        const now = await kk.config();
        if (!baselineOk(now)) await kk.api.put('/config', { ...now, ...BASELINE });
        const base = await kk.config();
        for (const e of ENGINE_SECTIONS) if (base[e] && base[e].enabled) base[e].enabled = false;
        await kk.api.put('/config', base);
        if (k.live.change) await k.live.change(cfg, kk);
      }, async () => {
        const sim = await kit.simulate({ src: k.live.ip, dst: k.live.dst, proto: 'tcp', dport: k.live.port, in_if: k.live.in_if });
        const pr = await kit.probe(k.live.src, 'tcp', k.live.dst, k.live.port);
        const hit = sim.steps.flatMap((s) => s.evaluated || []).find((e) => e.match);
        if (hit) sim.policy = `${hit.policy} ${hit.name}`;
        return { sim, pass: pr.reached, said: pr.reached ? JSON.stringify(pr.reply || {}) : String(pr.error || ''), hits: pr.hits, ct: pr.reached ? pr.ct : null };
      });
      if (mark === live && root.isConnected) show(n, r);
    } catch (e) {
      say.replaceChildren(h('p.edu-callout.is-warn', String((e && e.message) || e)));
    } finally { setBusy(false); }
  }
  show(0);
  return root;
}
function server(said) { try { const j = JSON.parse(said); return `${j.server || '?'}:${j.port || '?'}` + (j.seen_src ? ` (${j.seen_src})` : ''); } catch { return said.slice(0, 80); } }

function score({ t }) {
  const rows = [
    [{ ko: '샌 것(막아야 하는데 지나감)', en: 'Leaked (should be blocked, passed)' }, 'leaked'], [{ ko: '잘못 막은 것', en: 'Wrongly blocked' }, 'wrongly_stopped'],
    [{ ko: '규칙을 잘못 말한 것', en: 'Named the wrong rule' }, 'wrong_rule'], [{ ko: '커널이 통째로 거절한 구성', en: 'Configurations the kernel refused' }, 'refused'],
  ];
  return h('div.ac-tablebox', h('table.edu-table.ac-table.ac-score', h('thead', h('tr', h('th', t({ ko: `구성 ${SCORE.cases}개, 패킷 ${SCORE.packets.toLocaleString('en')}개`, en: `${SCORE.cases} configurations, ${SCORE.packets.toLocaleString('en')} packets` })), h('th', 'v0.5.1'), h('th', 'v0.6.0'))),
    h('tbody', rows.map(([l, k]) => h('tr', h('th', { scope: 'row' }, t(l)), h('td', { 'data-h': 'v0.5.1' }, String(SCORE.old[k])), h('td', { 'data-h': 'v0.6.0' }, String(SCORE.now[k])))))));
}

export const WIDGETS = { readers, compare, score, swap, ask, plan, triage, predict };
