/* Units 14, 16 and 19.
 *   plan    requirements in words; the reader turns each one into a policy, then opens the model answer next to it
 *   triage  "the Internet does not work": one check after the other, marked as fine or not; what is not fine says what to do next
 *   predict allow or block for each connection first; then the stored result of the real packets next to it
 * They only keep what the reader chose while the page is open. Nothing is sent, nothing is applied, and no lab counts as done. */
import { h, rich } from './dom.js';

const W = {
  src: { ko: '출발지 존', en: 'From zone' }, dst: { ko: '목적지 존', en: 'To zone' }, svc: { ko: '서비스', en: 'Service' }, act: { ko: '동작', en: 'Action' }, log: { ko: '로그', en: 'Log' },
  pick: { ko: '고르기', en: 'choose' }, open: { ko: '답과 견주기', en: 'Compare with the answer' }, first: { ko: '먼저 네 칸을 고릅니다', en: 'Choose all four first' },
  same: { ko: '모범 답과 같습니다.', en: 'Same as the model answer.' }, other: { ko: '다른 칸: ', en: 'Different: ' }, answer: { ko: '모범 답', en: 'Model answer' },
  inLab: { ko: '실습망에서 확인 가능', en: 'can be tried in the practice network' }, paper: { ko: '설계만 (실습망에 없는 존)', en: 'on paper only (zone not in the practice network)' },
  good: { ko: '정상', en: 'fine' }, bad: { ko: '이상', en: 'not fine' }, what: { ko: '확인할 것', en: 'Check' }, cmd: { ko: '명령', en: 'Command' }, ok: { ko: '정상이면', en: 'Fine if' }, mark: { ko: '표시', en: 'Mark' },
  none: { ko: '하나씩 확인하고 표시합니다. 순서는 바꿔도 됩니다.', en: 'Check one after the other and mark it. The order is up to you.' },
  left: { ko: '남은 확인: ', en: 'Still to check: ' }, all: { ko: '모두 정상입니다. 서버와 응용 프로그램의 로그를 봅니다.', en: 'All fine. Look at the logs of the server and the application.' }, reset: { ko: '표시 지우기', en: 'Clear the marks' },
  conn: { ko: '접속', en: 'Connection' }, mine: { ko: '내 예상', en: 'My prediction' }, real: { ko: '실제 패킷 (저장한 결과)', en: 'Real packet (stored result)' }, pass: { ko: '지나감', en: 'passes' }, blocked: { ko: '막힘', en: 'blocked' },
  see: { ko: '실제 결과와 견주기', en: 'Compare with the real result' }, todo: { ko: '여덟 개를 모두 예상한 뒤 열립니다', en: 'Opens after all predictions' }, hit: { ko: '예상과 같음', en: 'as predicted' }, miss: { ko: '예상과 다름', en: 'not as predicted' },
};

export function plan({ t }, b) {
  const label = (key, v) => t(b[key].find(([id]) => id === v)[1]);
  return h('ol.ac-plan', b.needs.map((n) => {
    const out = h('div.ac-plan-out', { 'aria-live': 'polite', hidden: true });
    const sel = {};
    const field = (key, list) => {
      sel[key] = h('select.edu-input', { 'aria-label': t(W[key]), onchange: check }, h('option', { value: '' }, `${t(W[key])}: ${t(W.pick)}`), b[list].map(([id, l]) => h('option', { value: id }, t(l))));
      return sel[key];
    };
    const go = h('button.edu-btn', { type: 'button', disabled: true, title: t(W.first), onclick: () => {
      const wrong = ['src', 'dst', 'svc', 'act'].filter((k) => sel[k].value !== n[k]);
      out.hidden = false;
      out.replaceChildren(h('p', h('b', wrong.length ? t(W.other) + wrong.map((k) => t(W[k])).join(', ') : '✓ ' + t(W.same))),
        h('p', t(W.answer) + ': ', h('b', `${label('zones', n.src)} → ${label('zones', n.dst)}, ${label('services', n.svc)}, ${label('actions', n.act)}`), ` · ${t(W.log)}: ${t(n.log)} · ${t(n.lab ? W.inLab : W.paper)}`),
        h('p', rich(t(n.why))));
    } }, t(W.open));
    function check() { go.disabled = Object.values(sel).some((s) => !s.value); if (!go.disabled) go.removeAttribute('title'); out.hidden = true; }
    return h('li', h('p', rich(t(n.q))), h('div.ac-plan-row', field('src', 'zones'), field('dst', 'zones'), field('svc', 'services'), field('act', 'actions'), go), out);
  }));
}

export function triage({ t }, b) {
  const marks = b.rows.map(() => null);
  const out = h('div.ac-triage-out', { 'aria-live': 'polite' });
  const buttons = [];
  const show = () => {
    const bad = b.rows.filter((_, n) => marks[n] === 'bad'), left = marks.filter((m) => !m).length;
    out.replaceChildren(...(bad.length ? bad.map((r) => h('p.edu-callout.is-warn', h('b', '✕ ' + t(r.what) + ': '), ...rich(t(r.next)))) : [h('p.edu-callout', left === marks.length ? t(W.none) : left ? t(W.left) + left : '✓ ' + t(W.all))]));
    buttons.forEach(([n, v, el]) => { el.classList.toggle('is-on', marks[n] === v); el.setAttribute('aria-pressed', String(marks[n] === v)); });
  };
  const btn = (n, v) => { const el = h('button.edu-seg-btn', { type: 'button', onclick: () => { marks[n] = marks[n] === v ? null : v; show(); } }, (v === 'good' ? '✓ ' : '✕ ') + t(W[v])); buttons.push([n, v, el]); return el; };
  const root = h('div.ac-triage', h('div.ac-tablebox', h('table.edu-table.ac-table', h('thead', h('tr', [W.what, W.cmd, W.ok, W.mark].map((w) => h('th', t(w))))),
    h('tbody', b.rows.map((r, n) => h('tr', h('th', { scope: 'row' }, `${n + 1}. ${t(r.what)}`), h('td', { 'data-h': t(W.cmd) }, h('code', r.cmd)), h('td', { 'data-h': t(W.ok) }, rich(t(r.good))),
      h('td', { 'data-h': t(W.mark) }, h('div.edu-seg', { role: 'group', 'aria-label': t(r.what) }, btn(n, 'good'), btn(n, 'bad')))))))),
  out, h('button.edu-btn', { type: 'button', onclick: () => { marks.fill(null); show(); } }, t(W.reset)));
  show();
  return root;
}

export function predict(c, b) {
  const { t } = c, facts = c.ev?.[b.ex]?.facts || {};
  const mine = b.rows.map(() => null), cells = [], buttons = [];
  const go = h('button.edu-btn.is-primary', { type: 'button', disabled: true, title: t(W.todo), onclick: () => { cells.forEach((el, n) => {
    const real = facts[b.rows[n].fact];
    el.replaceChildren(...(real ? [h('b.ac-verdict' + (real === 'pass' ? '.is-ok' : '.is-deny'), (real === 'pass' ? '✓ ' : '✕ ') + t(W[real])), h('span.edu-muted', ` · ${t(mine[n] === real ? W.hit : W.miss)}`), h('div.ac-small', rich(t(b.rows[n].why)))] : ['-']));
  }); } }, t(W.see));
  const btn = (n, v) => { const el = h('button.edu-seg-btn', { type: 'button', 'aria-pressed': 'false', onclick: () => {
    mine[n] = v; cells.forEach((x) => x.replaceChildren('…'));
    buttons.forEach(([m, w, x]) => { x.classList.toggle('is-on', mine[m] === w); x.setAttribute('aria-pressed', String(mine[m] === w)); });
    go.disabled = mine.some((x) => !x); if (!go.disabled) go.removeAttribute('title');
  } }, (v === 'pass' ? '✓ ' : '✕ ') + t(W[v])); buttons.push([n, v, el]); return el; };
  return h('div.ac-predict', h('div.ac-tablebox', h('table.edu-table.ac-table', h('thead', h('tr', [W.conn, W.mine, W.real].map((w) => h('th', t(w))))),
    h('tbody', b.rows.map((r, n) => { const cell = h('td', { 'data-h': t(W.real), 'aria-live': 'polite' }, '…'); cells.push(cell);
      return h('tr', h('th', { scope: 'row' }, `${n + 1}. `, ...rich(t(r.q))), h('td', { 'data-h': t(W.mine) }, h('div.edu-seg', { role: 'group', 'aria-label': `${n + 1}` }, btn(n, 'pass'), btn(n, 'blocked'))), cell); })))), go);
}
