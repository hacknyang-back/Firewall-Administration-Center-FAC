/* Firewall Academy - the course in order (#/academy, #/academy/<NN>).
 *
 * A unit (content/academy/uNN.js) is data: see content/academy/index.js for the fields. Everything that looks like a terminal comes
 * from content/academy/evidence/<NN>.json, which tests/academy/evidence.py measured; a unit only names the example.
 * Lessons, labs, glossary and diagrams are the existing ones: a unit links to them and repeats nothing. */
import { h, L, rich, store, cat, ensureCss } from './dom.js';
import { diagramPlayer, diagramTabs } from './diagram.js';
import { PARTS, UNITS, ROLES } from './content/academy/index.js';
import { doesOf, optionsOf } from './content/academy/commands.js';
import { WIDGETS } from './academy-widgets.js';
import { LESSONS } from './content/lessons.js';
import { GLOSSARY } from './content/glossary.js';
import { LABS } from './content/labs.js';
import { labProgress, isComplete } from './progress.js';

const S = {
  title: { ko: '방화벽 교육 과정', en: 'Firewall Academy' },
  lead: { ko: '내가 적은 정책이 정말 그대로 동작하는지 증명하는 법을 배웁니다. 결과를 예상하고, 실제 패킷을 보내고, 커널에서 확인합니다.', en: 'Learn to prove that the policy you wrote really does what you wrote: predict, send a real packet, check in the kernel.' },
  ask: { ko: '끝까지 배우면 답할 수 있는 것', en: 'What you can answer at the end' },
  unit: { ko: '단원', en: 'Unit' }, soon: { ko: '준비 중', en: 'in preparation' }, min: { ko: '분', en: 'min' },
  can: { ko: '이 단원을 마치면', en: 'After this unit' }, why: { ko: '무엇이고 왜 필요한가', en: 'What it is and why you need it' },
  big: { ko: '크게 보기', en: 'Large view' }, small: { ko: '끝내기 (Esc)', en: 'Close (Esc)' }, step: { ko: '← → 로 단계 이동', en: '← → to step' },
  does: { ko: '이 명령이 하는 일', en: 'What this command does' }, says: { ko: '이 결과가 말해 주는 것', en: 'What this result tells you' },
  prep: { ko: '준비하고 확인한 다른 명령', en: 'Other commands of this example' }, opts: { ko: '옵션 풀이', en: 'Options explained' }, full: { ko: '결과 전체 보기', en: 'Full output' },
  noOut: { ko: '(출력 없음)', en: '(no output)' }, exit: { ko: '종료 코드', en: 'exit code' },
  copy: { ko: '복사', en: 'Copy' }, copied: { ko: '복사했습니다. 실행은 되지 않았습니다.', en: 'Copied. Nothing was run.' }, noCopy: { ko: '복사하지 못했습니다. 글자를 끌어서 복사하세요.', en: 'Copy failed. Select the text instead.' },
  stored: { ko: '저장한 실제 결과', en: 'Stored real result' }, vary: { ko: '카운터·포트·시각은 실행할 때마다 달라질 수 있음', en: 'counters, ports and times differ on every run' },
  lines: { ko: '일부 줄만 표시', en: 'some lines left out' },
  mistake: { ko: '자주 하는 실수', en: 'A common mistake' }, tryit: { ko: '해 보기', en: 'Try it' }, interview: { ko: '면접에서 이렇게 물으면', en: 'If you are asked in an interview' },
  answer: { ko: '답 보기', en: 'Show the answer' }, right: { ko: '맞습니다. ', en: 'Right. ' }, wrong: { ko: '아닙니다. ', en: 'No. ' }, proof: { ko: '근거: 실제 결과', en: 'Evidence: real result' },
  next: { ko: 'FAC에서 이어서', en: 'Continue in FAC' }, screens: { ko: '관리 화면', en: 'Screens' }, lessons: { ko: '레슨', en: 'Lessons' }, labs: { ko: '실습', en: 'Labs' }, terms: { ko: '용어', en: 'Terms' },
  more: { ko: '보충', en: 'More' }, refs: { ko: '공식 자료', en: 'Official documentation' }, deep: { ko: '더 깊이: 원문 표준', en: 'Deeper: the standards' },
  solved: { ko: '푼 문제', en: 'answered' }, labDone: { ko: '실습 완료', en: 'labs done' },
  notRun: { ko: '실행하지 않음', en: 'Not run' }, sample: { ko: '교육용 예시', en: 'Teaching example' }, roles: { ko: '레슨, 실습, 관리 화면은 어떻게 다른가', en: 'How do lessons, labs and screens differ?' },
  lost: { ko: '이 단원의 결과 파일을 읽지 못했습니다.', en: 'The results of this unit could not be loaded.' },
};
const AT = { fw: { ko: '방화벽', en: 'firewall' }, pc: { ko: 'LAN PC', en: 'LAN PC' }, web: { ko: '인터넷 서버', en: 'Internet server' }, dmz: { ko: 'DMZ 서버', en: 'DMZ server' }, road: { ko: '원격 PC', en: 'remote PC' } };
const WHERE = {
  box: { ko: '격리된 네임스페이스', en: 'isolated namespace' }, tri: { ko: '격리된 네임스페이스 세 개(PC, 방화벽, 서버)', en: 'three isolated namespaces (PC, firewall, server)' },
  lab: { ko: 'FAC와 Practice Lab', en: 'FAC and the Practice Lab' },
};
let players = [];
const stopAll = () => { players.forEach((p) => p.stop()); players = []; };

export async function renderAcademy(el, ctx) {
  ensureCss();
  stopAll();
  const lang = ctx.lang === 'en' ? 'en' : 'ko';
  const t = (o) => L(o, lang);
  const root = h('div.edu.edu-learn.ac', { lang });
  el.replaceChildren(root);
  const id = (ctx.params || [])[0];
  if (id === 'lab') {
    const { classroom } = await import('./classroom.js');
    if (!ctx.isCurrent || ctx.isCurrent()) return classroom(root, ctx);
    return null;
  }
  const u = UNITS.find((x) => x.id === id && x.ready);
  if (!u) { indexPage(root, t); return null; }
  const [mod, ev] = await Promise.all([import(`./content/academy/u${u.id}.js`), evidence(u.id)]);
  if (ctx.isCurrent && !ctx.isCurrent()) return null;
  const off = unitPage(root, { ctx, t, lang, ev }, { ...u, ...mod.default });
  return () => { off(); stopAll(); };
}

async function evidence(id) {
  try {
    const r = await fetch(`/js/edu/content/academy/evidence/${id}.json`);
    return r.ok ? (await r.json()).examples : null;
  } catch { return null; }
}

/* ------------------------------------------------------------ index */
const answers = (id) => (store.get('academy', {})[id] || {});
const labsOf = (u) => (u.labs || []).map((id) => LABS.find((x) => x.id === id)).filter(Boolean);

const roomLink = (t) => h('a.edu-btn.is-ghost', { href: '#/academy/lab' }, t({ ko: '실험실 · CLI와 대조', en: 'Lab · compare with CLI' }));

function indexPage(root, t) {
  root.append(
    h('header.edu-hero.is-learn',
      h('div.edu-hero-cat', cat('idle', 92)),
      h('div.edu-hero-text', h('h1', t(S.title)), h('p.edu-lead', t(S.lead)), roomLink(t))),
    h('details.ac-fold', h('summary', t(S.ask)), h('ul', t({
      ko: ['이 패킷은 어디에서, 어떤 규칙 때문에 지나가거나 막히는가?', 'ufw, iptables, nft, FAC는 서로 어떤 관계인가?', '회사의 요구사항을 어떻게 정책 표로 바꾸는가?', '접속이 안 될 때 방화벽 탓인지 아닌지 무엇으로 아는가?', '정책이 그대로 적용됐다는 것을 무엇으로 보이는가?'],
      en: ['Where, and because of which rule, does this packet pass or stop?', 'How do ufw, iptables, nft and FAC relate?', 'How do company requirements become a policy table?', 'A connection fails: how do you know whether it is the firewall?', 'What shows that the policy was applied as written?'],
    }, 1).map((x) => h('li', x)))),
    h('div.ac-parts', PARTS.map((p) => h('section.edu-track',
      h('header', h('h2', `PART ${p.id}`), h('p', t(p.title))),
      h('ol.edu-lesson-list', UNITS.filter((u) => u.part === p.id).map((u) => {
        const labs = labsOf(u), ld = labs.filter(isComplete).length, n = Object.keys(answers(u.id)).length;
        const body = [h('span.edu-ll-no', u.id), h('span.edu-ll-body', h('strong', t(u.title)), h('span', t(u.can))),
          h('span.edu-ll-min', u.ready ? [`${u.minutes}′`, u.tries ? h('small', `${t(S.solved)} ${n}/${u.tries}`) : null, labs.length ? h('small', `${t(S.labDone)} ${ld}/${labs.length}`) : null] : t(S.soon))];
        return h('li', { class: u.ready ? '' : 'is-soon' }, u.ready ? h('a', { href: '#/academy/' + u.id }, body) : h('div.ac-soon', body));
      }))))),
    h('details.ac-fold', h('summary', t(S.roles)), table({ cols: ROLES.cols, rows: ROLES.rows }, t)));
}

/* ------------------------------------------------------------ unit */
function unitPage(root, c, u) {
  const { t } = c;
  const prereq = ['', '01', '01', '', '03, 04', '05', '04, 06', '05, 06', '04, 05', '06, 07',
    '04, 06', '04, 06', '04', '06, 08', '05–08', '04–08, 15', '05, 07, 08', '06, 15', '04–08, 14–16'][Number(u.id) - 1];
  const ready = UNITS.filter((x) => x.ready);
  const k = ready.findIndex((x) => x.id === u.id);
  const part = PARTS.find((p) => p.id === u.part);
  const present = presenter(root, c);
  c.present = present;
  const near = (x, back) => x ? h('a.edu-btn.is-ghost', { href: '#/academy/' + x.id }, back ? `‹ ${x.id} ${t(x.title)}` : `${x.id} ${t(x.title)} ›`) : h('span');
  root.append(
    h('nav.edu-crumbs', h('a', { href: '#/academy' }, '‹ ' + t(S.title)), roomLink(t),
      h('details', h('summary', `PART ${part.id} · ` + t({ ko: '선수 단원 · 3분 발표', en: 'Prerequisites · 3-minute report' })),
        h('b', prereq || '—'), h('p', t({
          ko: '예상과 근거 45초 · 반례와 명령 출력 75초 · 복구 후 재측정과 미확인 항목 60초. 저장 예제는 실행 위치·명령·출력·종료 코드를 짚고 직접 측정과 구분하세요.',
          en: 'Prediction and reasons (45 s), counterexample and command output (75 s), retest after reset and unknowns (60 s). For saved evidence name the node, command, output and exit code. Identify what you measured yourself.',
        })))),
    h('div.edu-lesson',
      h('article.edu-lesson-main.ac-unit', { dataset: { unit: u.id } },
        h('header.ac-head', h('p.ac-no', `${t(S.unit)} ${u.id} · ${u.minutes}${t(S.min)}`), h('h1', t(u.title)),
          h('p.ac-can', h('b', t(S.can)), ' ', ...rich(t(u.can)))),
        c.ev || !u.evidence ? null : h('p.edu-callout.is-warn', t(S.lost)),
        h('section.edu-block', h('h2', t(S.why)), h('p.ac-p', rich(t(u.why)))),
        u.blocks.map((b) => block(b, c)),
        h('section.edu-block.ac-mistake', h('h2', t(S.mistake)), h('p.ac-p', h('b', ...rich(t(u.mistake.h)))), h('p.ac-p', rich(t(u.mistake.p)))),
        tries(u, c),
        links(u, c),
        u.more && u.more.length ? h('section.edu-block', h('h2', t(S.more)), u.more.map((b) => block({ t: 'fold', ...b }, c))) : null,
        refs(u, t),
        h('footer.edu-lesson-foot', near(ready[k - 1], true), near(ready[k + 1]))),
      h('aside.edu-lesson-side.ac-side', h('div.edu-side-card', PARTS.map((p) => h('details', { open: p.id === u.part }, h('summary', `PART ${p.id} · ${t(p.title)}`),
        h('ul.edu-side-list', UNITS.filter((x) => x.part === p.id).map((x) => h('li', { class: x.id === u.id ? 'is-on' : '' },
          x.ready ? h('a', { href: '#/academy/' + x.id }, `${x.id} ${t(x.title)}`) : h('span.edu-muted', `${x.id} ${t(x.title)} (${t(S.soon)})`))))))))));
  return present.off;
}

/** Large view for a classroom. It takes the place of the page inside <main>, so the pinned banners (apply, time left, AI) stay above it. */
function presenter(root, { t }) {
  let on = null;
  const key = (e) => {
    if (!on || e.ctrlKey || e.metaKey || e.altKey || document.querySelector('[aria-modal="true"]')) return;      // a dialog above it (search) keeps its keys
    if (e.key === 'Escape') { e.preventDefault(); close(); }
    if (e.key === 'ArrowRight' && on.fig) { e.preventDefault(); e.stopPropagation(); on.fig.next(); }
    if (e.key === 'ArrowLeft' && on.fig) { e.preventDefault(); e.stopPropagation(); on.fig.prev(); }
  };
  document.addEventListener('keydown', key, true);
  const scroller = () => { let e = root; while (e && e !== document.body && !(e.scrollHeight > e.clientHeight && /auto|scroll/.test(getComputedStyle(e).overflowY))) e = e.parentElement; return e || document.scrollingElement; };
  function open(node, title, fig) {
    if (on) close();
    const sc = scroller(), top = sc.scrollTop;
    const mark = document.createComment('large view');
    node.replaceWith(mark);
    const box = h('section.ac-present', { 'aria-label': title }, h('div.ac-present-bar', h('strong', title), fig ? h('span.edu-muted', t(S.step)) : null, h('button.edu-btn', { onclick: () => close() }, t(S.small))), node);
    root.classList.add('is-present');
    root.appendChild(box);
    on = { node, mark, box, fig, sc, top };
    sc.scrollTop = 0;
    box.querySelector('button').focus({ preventScroll: true });
  }
  function close() {
    if (!on) return;
    const o = on; on = null;
    o.mark.replaceWith(o.node); o.box.remove(); root.classList.remove('is-present');
    o.sc.scrollTop = o.top;
  }
  return { open, off: () => { document.removeEventListener('keydown', key, true); } };
}

const withBig = (node, title, c, fig) => h('div.ac-big', h('button.edu-btn.is-small.ac-bigbtn', { onclick: () => c.present.open(node, title, fig) }, t2(c, S.big)), node);
const t2 = (c, o) => c.t(o);

/* ------------------------------------------------------------ blocks */
function block(b, c) {
  const { t } = c;
  const title = b.h ? h('h2', rich(t(b.h))) : null;
  const says = b.after ? h('p.ac-p', rich(t(b.after))) : null;
  switch (b.t) {
    case 'text': return h('section.edu-block', title, paras(b.p, t));
    case 'table': return h('section.edu-block', title, b.p ? paras(b.p, t) : null, table(b, t), says);
    case 'fig': {
      const fig = b.tabs ? diagramTabs(b.tabs, c.lang) : diagramPlayer(b.spec, c.lang);
      players.push(fig);
      return h('section.edu-block', title, b.p ? paras(b.p, t) : null, withBig(fig.el, t(b.h || b.spec.title), c, fig), says);
    }
    case 'cmd': return h('section.edu-block', title, b.p ? paras(b.p, t) : null, command({ ...b, h: null }, c), says);
    case 'pair': return h('section.edu-block', title, b.p ? paras(b.p, t) : null, h('div.ac-pair', b.of.map((x) => command(x, c))), says);
    case 'fold': return h('details.ac-fold', h('summary', rich(t(b.h))), b.p ? paras(b.p, t) : null, (b.of || []).map((x) => block(x, c)));
    case 'notrun': return h('section.edu-block', title, notRun(b, t));
    case 'widget': {
      const w = WIDGETS[b.name](c, b);
      return h('section.edu-block', title, b.p ? paras(b.p, t) : null, b.big ? withBig(w, t(b.h), c, null) : w, says);
    }
    default: throw new Error('unknown block ' + b.t);
  }
}
const paras = (p, t) => (Array.isArray(p) ? p : [p]).map((x) => h('p.ac-p', rich(t(x))));

export function table(b, t) {
  const cell = (x) => (x && x.tag ? h('b', { class: 'ac-tag is-' + x.tag }, rich(t(x))) : rich(t(x)));
  return h('div.ac-tablebox', h('table.edu-table.ac-table', h('thead', h('tr', b.cols.map((x) => h('th', rich(t(x)))))),
    h('tbody', b.rows.map((r) => { const cells = r.of || r; return h('tr', { class: r.tone ? 'is-' + r.tone : '' }, cells.map((x, n) => h(n ? 'td' : 'th', { scope: n ? null : 'row', 'data-h': t(b.cols[n]).replace(/`/g, '') }, cell(x)))); }))));
}

function copyBtn(text, { t, ctx }) {
  return h('button.ac-copy', { type: 'button', onclick: async () => {
    let done = true;
    try { await navigator.clipboard.writeText(text); } catch {          // plain http in a classroom: no clipboard API
      const ta = h('textarea.ac-hidden', text);
      document.body.appendChild(ta); ta.select();
      try { done = document.execCommand('copy'); } catch { done = false; }
      ta.remove();
    }
    if (ctx.toast) ctx.toast(t(done ? S.copied : S.noCopy), done ? 'ok' : 'error');
  } }, t(S.copy));
}

function termStep(s, b, c) {
  const { t } = c;
  const lines = s.out ? s.out.split('\n') : [];
  const re = b.show && new RegExp(b.show), hl = b.hl && new RegExp(b.hl);
  const draw = (ls) => ls.map((x) => h('span', { class: hl && hl.test(x) ? 'is-hl' : '' }, x.replace(/\t/g, '  ') + '\n'));
  const hit = re ? lines.filter((x) => re.test(x)) : lines;
  const some = hit.length ? hit : lines;                         // a filter meant for another step must not turn a result into "no output"
  const cut = some.length < lines.length;
  return h('div.ac-step',
    s.when ? h('p.ac-when', rich(t(s.when))) : null,
    h('p.ac-does', h('b', t(S.does)), ' ', ...rich(t(doesOf(s.cmd)))),
    h('div.edu-term.ac-term',
      h('div.ac-cmd', h('span.edu-term-ps', `${t(AT[s.at])}#`), h('code', s.cmd), copyBtn(s.cmd, c)),
      h('pre.ac-out', some.length ? draw(some) : h('span.is-none', t(S.noOut))),
      s.rc ? h('p.ac-rc', `${t(S.exit)} ${s.rc}`) : null),
    cut ? h('details.ac-mini', h('summary', t(S.full)), h('pre.edu-code', draw(lines))) : null);
}

/** one measured example. b: { ex, h?, says, tone?, show?, hl?, only? (indexes of the steps to show), when? { index: text over that step } } */
function command(b, c) {
  const { t, ev } = c;
  const x = ev && ev[b.ex];
  if (!x) return h('p.edu-callout.is-warn', `${t(S.lost)} (${b.ex})`);
  const shown = x.steps.map((s, n) => (b.when && b.when[n] ? { ...s, when: b.when[n] } : s)).filter((s, n) => !s.fold && (!b.only || b.only.includes(n)));
  const prep = x.steps.filter((s, n) => s.fold || (b.only && !b.only.includes(n)));
  const seen = new Set();
  const opts = shown.flatMap((s) => optionsOf(s.cmd)).filter(([k]) => !seen.has(k) && seen.add(k));
  return h('div.ac-ex', { class: b.tone ? 'is-' + b.tone : '', id: 'ex-' + b.ex, dataset: { ex: b.ex } },
    b.h ? h('h3', b.tone ? h('span.ac-mark', { 'aria-hidden': 'true' }, b.tone === 'ok' ? '✓' : '✕') : null, ' ', rich(t(b.h))) : null,
    shown.map((s) => termStep(s, b, c)),
    b.says ? h('p.ac-says', h('b', t(S.says)), ' ', ...rich(t(b.says))) : null,
    h('div.ac-foot',
      prep.length ? h('details.ac-mini', h('summary', `${t(S.prep)} (${prep.length})`), prep.map((s) => termStep(s, {}, c))) : null,
      opts.length ? h('details.ac-mini', h('summary', t(S.opts)), h('dl.ac-opts', opts.map(([k, v]) => [h('dt', h('code', k)), h('dd', t(v))]))) : null,
      h('p.ac-meta', h('b', t(S.stored)), ` ${b.ex} · ${x.on.date} · ${t(WHERE[x.env])} · ${x.on.os} · nft ${x.on.nft}`, x.vary ? ` · ${t(S.vary)}` : '', shown.some((s) => s.cut) ? ` · ${t(S.lines)}` : '')));
}

function notRun(b, t) {
  return h('div.ac-ex.is-notrun', h('p.ac-does', h('b', t(S.does)), ' ', ...rich(t(b.does))), h('div.edu-term.ac-term', h('div.ac-cmd', h('span.edu-term-ps', '#'), h('code', b.cmd))),
    h('p.ac-says', h('b', t(b.sample ? S.sample : S.notRun)), ' ', ...rich(t(b.why))));
}

/* ------------------------------------------------------------ exercises */
function tries(u, c) {
  const { t } = c;
  const save = (n, v) => { const a = store.get('academy', {}); a[u.id] = { ...(a[u.id] || {}), [n]: v }; store.set('academy', a); };
  const proof = (q) => (q.proof ? h('p.ac-proof', t(S.proof) + ' ', h('button.ac-link', { type: 'button', onclick: () => {
    const el = document.getElementById('ex-' + q.proof);
    if (!el) return;
    for (let p = el.parentElement; p; p = p.parentElement) if (p.tagName === 'DETAILS') p.open = true;
    el.scrollIntoView({ block: 'center' }); el.classList.add('is-found'); setTimeout(() => el.classList.remove('is-found'), 1600);
  } }, q.proof)) : null);
  return h('section.edu-block.edu-quiz.ac-tries', h('h2', t(S.tryit)), h('ol', u.tryit.map((q, n) => {
    if (!q.options) {
      return h('li.edu-quiz-q.is-open', h('p', h('span.ac-label', t(S.interview)), ' ', ...rich(t(q.q))),
        h('details.ac-mini', { ontoggle: (e) => { if (e.target.open) save(n, true); } }, h('summary', t(S.answer)), h('p.ac-p', rich(t(q.why))), proof(q)));
    }
    const fb = h('div.edu-quiz-fb', { hidden: true, 'aria-live': 'polite' });
    const btns = q.options.map((o, k) => h('button.edu-quiz-opt', { type: 'button', onclick: () => {
      save(n, k);
      btns.forEach((b, j) => { b.classList.toggle('is-right', j === q.answer); b.classList.toggle('is-wrong', j === k && k !== q.answer); b.setAttribute('aria-pressed', String(j === k)); });
      fb.hidden = false;
      fb.className = 'edu-quiz-fb ' + (k === q.answer ? 'is-ok' : 'is-bad');
      fb.replaceChildren(h('p', h('b', t(k === q.answer ? S.right : S.wrong)), ...rich(t(q.why))), ...[proof(q)].filter(Boolean));
    } }, rich(t(o))));
    return h('li.edu-quiz-q', h('p', rich(t(q.q))), h('div.edu-quiz-opts', btns), fb);
  })));
}

/* ------------------------------------------------------------ links and sources */
function links(u, { t, ctx }) {
  const col = (name, items) => (items.length ? h('div', h('h3', t(name)), h('ul', items)) : null);
  const labs = labsOf(u);
  return h('section.edu-block', h('h2', t(S.next)), h('div.ac-links',
    col(S.labs, labs.map((x) => h('li', h('a', { href: '#/easy/' + x.id }, t(x.title)), isComplete(x) ? ' ✓' : labProgress.of(x.id).done.length ? ` ${labProgress.of(x.id).done.length}/${x.steps.length}` : ''))),
    col(S.lessons, (u.lessons || []).map((id) => LESSONS.find((x) => x.id === id)).filter(Boolean).map((x) => h('li', h('a', { href: '#/learn/' + x.id }, t(x.title))))),
    col(S.screens, (u.screens || []).map((x) => h('li', h('a', { href: '#/' + x.page }, ctx.t('page.' + x.page)), x.what ? h('span.edu-muted', ' ', ...rich(t(x.what))) : null))),
    col(S.terms, (u.terms || []).map((id) => GLOSSARY.find((x) => x.id === id)).filter(Boolean).map((x) => h('li', h('a', { href: '#/learn/glossary/' + x.id }, t(x.term)))))));
}

function refs(u, t) {
  const list = (rs) => h('ul', rs.map((r) => h('li', h('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer' }, r.title), r.what ? h('span.edu-muted', rich(t(r.what))) : null)));
  return h('section.edu-block.edu-refs', h('h2', t(S.refs)), list(u.refs), u.deep && u.deep.length ? h('details.ac-mini', h('summary', t(S.deep)), list(u.deep)) : null);
}
