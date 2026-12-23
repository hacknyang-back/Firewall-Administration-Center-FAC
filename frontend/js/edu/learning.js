/* Learning Center - curriculum, lessons, glossary (#/learn, #/learn/<id>, #/learn/glossary). */
import { h, L, rich, store, cat, ensureCss } from './dom.js';
import { diagramPlayer } from './diagram.js';
import { makeKit } from './kit.js';
import { subnetWidget, lineReader, TCPDUMP_SAMPLE, LOG_SAMPLE } from './widgets.js';
import { lpmGame, tokenBucket, helloBuilder, sigMatch, cryptoKey, appId } from './widgets2.js';
import { tlsSni } from './pcap.js';
import { engineLive, ENGINE_LIVE_KINDS } from './live2.js';
import { LESSONS, TRACKS } from './content/lessons.js';
import { GLOSSARY } from './content/glossary.js';
import { LABS } from './content/labs.js';
import { UI } from './content/ui.js';

const doneMap = () => store.get('lessons', {});
let activePlayer = null;

export async function renderLearningCenter(el, ctx) {
  ensureCss();
  if (activePlayer) { activePlayer.stop(); activePlayer = null; }
  const lang = ctx.lang === 'en' ? 'en' : 'ko';
  const t = (o) => L(o, lang);
  const id = (ctx.params || [])[0];
  const root = h('div.edu.edu-learn', { lang });
  el.replaceChildren(root);
  if (id === 'glossary') return glossaryPage(root, ctx, t, lang, (ctx.params || [])[1] || '');
  if (id) {
    const ls = LESSONS.find((x) => x.id === id);
    if (ls) { lessonPage(root, ctx, ls, t, lang); return () => { if (activePlayer) activePlayer.stop(); }; }
    root.appendChild(h('p.edu-empty', { role: 'status' }, t(UI.notFound) + ': ' + id));
  }
  indexPage(root, ctx, t, lang);
}

/* ------------------------------------------------------------ index */
function indexPage(root, ctx, t, lang) {
  const done = doneMap();
  const n = LESSONS.filter((x) => done[x.id]).length;
  let k = 0;
  root.append(
    h('header.edu-hero.is-learn',
      h('div.edu-hero-cat', cat('idle', 92)),
      h('div.edu-hero-text', h('h1', t(UI.learnTitle)), h('p.edu-lead', t(UI.learnLead))),
      h('div.edu-trail',
        h('div.edu-trail-head', h('span', t(UI.completed)), h('strong', `${n} / ${LESSONS.length}`)),
        h('a.edu-btn.is-ghost', { href: '#/learn/glossary' }, t(UI.glossary) + ` (${GLOSSARY.length})`))),
    h('div.edu-tracks', TRACKS.map((tr) => {
      const items = LESSONS.filter((x) => x.track === tr.id);
      return h('section.edu-track',
        h('header', h('h2', t(tr.title)), h('p', t(tr.lead))),
        h('ol.edu-lesson-list', items.map((ls) => {
          k += 1;
          return h('li', { class: done[ls.id] ? 'is-done' : '' },
            h('a', { href: '#/learn/' + ls.id },
              h('span.edu-ll-no', String(k)),
              h('span.edu-ll-body', h('strong', t(ls.title)), h('span', t(ls.summary))),
              h('span.edu-ll-min', done[ls.id] ? '✓' : `${ls.minutes}′`)));
        })));
    })),
  );
}

/* ------------------------------------------------------------ lesson */
function lessonPage(root, ctx, ls, t, lang) {
  const idx = LESSONS.indexOf(ls);
  const track = TRACKS.find((x) => x.id === ls.track);
  const trackLessons = LESSONS.filter((x) => x.track === ls.track);
  const done = doneMap();
  const prev = LESSONS[idx - 1], next = LESSONS[idx + 1];
  const player = ls.diagram ? diagramPlayer(ls.diagram, lang) : null;
  activePlayer = player;

  const doneBtn = h('button.edu-btn', { class: done[ls.id] ? 'is-ghost' : 'is-primary', onclick: () => {
    const d = doneMap(); d[ls.id] = !d[ls.id]; store.set('lessons', d);
    doneBtn.className = 'edu-btn ' + (d[ls.id] ? 'is-ghost' : 'is-primary');
    doneBtn.textContent = d[ls.id] ? '✓ ' + t(UI.completed) : t(UI.markDone);
  } }, done[ls.id] ? '✓ ' + t(UI.completed) : t(UI.markDone));

  const capReader = ls.widget === 'tcpdump' ? lineReader(lang, TCPDUMP_SAMPLE, 'tcpdump') : ls.widget === 'logline' ? lineReader(lang, LOG_SAMPLE, 'log') : null;
  const widgets = [ls.widget, ...(ls.widgets || [])].filter(Boolean).map((w) => {
    if (w === 'tcpdump' || w === 'logline') return capReader.el;
    const make = WIDGETS[w];
    const w2 = make ? make(lang) : null;
    return w2 && w2.el ? w2.el : w2;
  }).filter(Boolean);

  const labs = (ls.labs || []).map((id) => LABS.find((x) => x.id === id)).filter(Boolean);
  const terms = (ls.terms || []).map((id) => GLOSSARY.find((x) => x.id === id)).filter(Boolean);

  root.append(
    h('nav.edu-crumbs', h('a', { href: '#/learn' }, '‹ ' + t(UI.learnTitle)), h('span', t(track.title))),
    h('div.edu-lesson',
      h('article.edu-lesson-main',
        h('header.edu-lesson-head',
          h('h1', t(ls.title)),
          h('p.edu-oneliner', h('span.edu-oneliner-cat', cat('idle', 34)), h('span', rich(t(ls.summary))))),
        player ? h('section.edu-block', h('h2', t(UI.diagram)), player.el) : null,
        ls.sections.map((sec) => h('section.edu-block.edu-prose', h('h2', t(sec.h)), h('p', rich(t(sec.p))))),
        widgets.map((w) => h('section.edu-block', w)),
        ls.live && ls.live.length ? liveBlock(ls, ctx, t, lang, capReader) : null,
        quizBlock(ls, t, lang),
        h('section.edu-block.edu-refs', h('h2', t(UI.refs)),
          h('ul', ls.refs.map((r) => h('li', h('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer' }, r.title), h('span.edu-url', r.url.replace(/^https:\/\//, '')))))),
        h('footer.edu-lesson-foot',
          prev ? h('a.edu-btn.is-ghost', { href: '#/learn/' + prev.id }, '‹ ' + t(prev.title)) : h('span'),
          doneBtn,
          next ? h('a.edu-btn.is-ghost', { href: '#/learn/' + next.id }, t(next.title) + ' ›') : h('span'))),
      h('aside.edu-lesson-side',
        h('div.edu-side-card',
          h('strong', t(track.title)),
          h('ol.edu-side-list', trackLessons.map((x) => h('li', { class: [x.id === ls.id ? 'is-on' : '', done[x.id] ? 'is-done' : ''] }, h('a', { href: '#/learn/' + x.id }, t(x.title)))))),
        labs.length ? h('div.edu-side-card.is-lab',
          h('strong', t(UI.doLab)),
          labs.map((lab) => h('a.edu-side-lab', { href: '#/easy/' + lab.id }, h('span', t(lab.title)), h('small', `${lab.minutes} ${t(UI.minutes)}`)))) : null,
        terms.length ? h('div.edu-side-card',
          h('strong', t(UI.terms)),
          h('dl.edu-side-terms', terms.map((g) => [h('dt', h('a', { href: '#/learn/glossary/' + g.id }, t(g.term))), h('dd', rich(t(g.def)))]))) : null)),
  );
}

const WIDGETS = { subnet: subnetWidget, lpm: lpmGame, bucket: tokenBucket, hello: helloBuilder, sig: sigMatch, cryptokey: cryptoKey, appid: appId };

/* ------------------------------------------------------------ live */
const LAB_KINDS = new Set(['probe', 'simulate', 'sessions', 'routes', 'counters', 'capture', 'http', 'dns', 'tls', 'bulk', 'sni-capture', 'temp-dns-block', 'temp-c2-block', ...ENGINE_LIVE_KINDS]);
const TEMP_NOTE = { ko: '임시 변경: 결과를 보여 준 뒤 원래 후보 설정으로 되돌리고 다시 적용했습니다.', en: 'Temporary change: after the result, the previous candidate config was restored and re-applied.' };

function liveBlock(ls, ctx, t, lang, capReader) {
  const kit = makeKit(ctx, { labId: 'lesson-' + ls.id });
  const out = h('div.edu-live-out', { 'aria-live': 'polite' });
  const run = async (lv, btn) => {
    btn.disabled = true;
    out.replaceChildren(h('div.edu-skeleton'));
    try {
      if (LAB_KINDS.has(lv.kind)) {
        const st = await kit.labStatus();
        if (!st.up) {
          const b = h('button.edu-btn.is-primary', { onclick: async () => { b.disabled = true; b.textContent = t(UI.running); try { await kit.createLab(); await kit.apply(); run(lv, btn); } catch (e) { out.replaceChildren(errBox(e, t)); } } }, t({ ko: '실습망 만들고 적용하기', en: 'Build the lab and apply' }));
          out.replaceChildren(h('div.edu-callout', h('p', t({ ko: '이 동작은 실습 네트워크가 필요합니다. 지금 만들까요? (fac-fw 네임스페이스에만 적용되고 호스트 방화벽은 그대로입니다)', en: 'This needs the practice network. Build it now? (Applies to the fac-fw namespace only; the host firewall is untouched.)' })), b));
          btn.disabled = false; return;
        }
        const c = await kit.counters();
        if (!c['fac:sys:fwd-default']) await kit.apply();
      }
      const { out: view, cmds } = await kit.track(() => liveRun(kit, lv, t, lang, capReader, (node) => out.replaceChildren(node)));
      out.replaceChildren(...[cmdList(cmds, t), view].filter(Boolean));
    } catch (e) { out.replaceChildren(errBox(e, t)); }
    btn.disabled = false;
  };
  return h('section.edu-block.edu-live',
    h('h2', t(UI.tryLive)), h('p.edu-muted', t(UI.tryLiveLead)),
    h('div.edu-live-btns', ls.live.map((lv) => { const b = h('button.edu-btn', { onclick: () => run(lv, b) }, h('span.edu-live-ps', '>_'), t(lv.label)); return b; })),
    out);
}

function errBox(e, t) { return h('div.edu-error', h('strong', t(UI.errorTitle)), h('pre', String((e && e.message) || e))); }
function cmdList(cmds, t) {
  if (!cmds.length) return null;
  return h('div.edu-term', h('div.edu-term-head', h('span.edu-term-dots', h('i'), h('i'), h('i')), h('span', t(UI.cliTitle))),
    h('div.edu-term-body', cmds.slice(0, 14).map((c) => h('div.edu-term-line', { class: c.rc ? 'is-err' : '' }, h('span.edu-term-ps', '#'), h('span', c.cmd)))));
}

async function liveRun(k, lv, t, lang, capReader, show) {
  const api = k.api;
  switch (lv.kind) {
    case 'probe': return k.view.probe(await k.probe(lv.src, lv.proto, lv.dst, lv.port));
    case 'simulate': {
      const r = await k.simulate(lv.body);
      const ev = (r.steps.find((s) => s.evaluated) || {}).evaluated;
      return h('div', k.view.sim(r), lv.showEval && ev ? h('table.edu-table', h('thead', h('tr', h('th', 'policy'), h('th', 'match'), h('th', 'why'))),
        h('tbody', ev.map((e) => h('tr', { class: e.match ? 'is-ok' : '' }, h('td', `${e.policy} ${e.name}`), h('td', e.match ? '✓' : '✗'), h('td', e.why))))) : null);
    }
    case 'compile': {
      const c = await k.compile();
      const re = new RegExp(lv.match);
      return k.view.rules(c.script, (l) => re.test(l));
    }
    case 'services': {
      const s = await api.get('/compile/services');
      const v = s[lv.key];
      return h('pre.edu-code', Array.isArray(v) ? v.join('\n') : v);
    }
    case 'sessions': {
      const ss = await k.sessions();
      return ss.length ? h('div.edu-ev', ss.slice(0, 8).map((c) => k.view.tuple(c))) : h('p.edu-muted', t({ ko: '추적 중인 세션이 없습니다. 먼저 연결을 만들어 보세요.', en: 'No tracked sessions. Make a connection first.' }));
    }
    case 'routes': {
      const rs = await api.get('/routes?target=lab');
      return h('pre.edu-code', (Array.isArray(rs) ? rs : rs.routes || []).map((r) => typeof r === 'string' ? r : [r.dst || r.destination, r.gateway ? 'via ' + r.gateway : '', r.dev ? 'dev ' + r.dev : '', r.prefsrc ? 'src ' + r.prefsrc : '', r.protocol ? 'proto ' + r.protocol : ''].filter(Boolean).join(' ')).join('\n'));
    }
    case 'counters': {
      const c = await k.counters();
      const re = new RegExp(lv.match || '.');
      return h('div.edu-chips', Object.entries(c).filter(([key]) => re.test(key)).map(([key, v]) => h('span.edu-chip', h('code', key), h('b', `${v.packets} pkts`))));
    }
    case 'capture': {
      const capP = api.post('/capture', { iface: 'any', filter: lv.filter || '', count: 30, seconds: 3, target: 'lab' });
      await new Promise((r) => setTimeout(r, 900));
      const p = await k.probe('fac-lan', 'tcp', '203.0.113.50', 80).catch(() => null);
      const cap = await capP;
      if (!cap.ok) throw new Error(cap.error || 'tcpdump');
      const lines = (cap.packets || []).map((x) => x.raw).filter(Boolean);
      if (capReader && lines.length) capReader.setLines(lines);
      return h('div', h('p.edu-muted', t({ ko: `실제로 잡힌 ${lines.length}줄 — 위 해부 도구에 넣었습니다.`, en: `${lines.length} real lines captured — loaded into the reader above.` })),
        h('pre.edu-code', lines.join('\n') || cap.stderr || '(empty)'), p ? k.view.probe(p) : null);
    }
    case 'http': return k.view.result(await k.http(lv.src, lv.ip, { host: lv.host, path: lv.path, ua: lv.ua, port: lv.port }));
    case 'dns': return k.view.result(await k.dns(lv.src, lv.name));
    case 'tls': return k.view.result(await k.tls(lv.src, lv.ip, lv.sni, lv.port || 443));
    case 'bulk': return k.view.result(await k.bulk(lv.src, lv.ip, lv.seconds || 3));
    case 'sni-capture': {
      const { pcap, result } = await k.captureWhile('ens34', 'tcp port 443', () => k.tls('fac-lan', '203.0.113.63', 'chat.meowtalk.example'), { count: 12, seconds: 4 });
      const hit = pcap.packets.map((p) => ({ p, sni: tlsSni(p) })).find((x) => x.sni);
      if (!hit) return h('div', h('p.edu-muted', t({ ko: `캡처된 패킷 ${pcap.packets.length}개 중 ClientHello를 찾지 못했습니다. 다시 시도해 보세요.`, en: `No ClientHello among ${pcap.packets.length} captured packets. Try again.` })), result && result.tool ? k.view.result(result) : null);
      const { p, sni } = hit;
      return h('div.edu-stack',
        h('p', rich(t({ ko: `방화벽 LAN 인터페이스(ens34)에서 잡은 패킷 ${pcap.packets.length}개 중 ClientHello 하나에서 SNI **${sni.name}**를 꺼냈습니다. 주황색으로 강조된 바이트가 평문 호스트 이름입니다.`, en: `Out of ${pcap.packets.length} packets captured on the firewall LAN interface (ens34), one ClientHello carried the SNI **${sni.name}**. The orange-highlighted bytes are the cleartext host name.` }))),
        k.view.hex(p.frame, [{ off: sni.recordOff, len: 5, cls: 'is-rec' }, { off: sni.extOff, len: 9, cls: 'is-ext' }, { off: sni.nameOff, len: sni.nameLen, cls: 'is-sni' }], Math.max(sni.recordOff, sni.nameOff - 64), Math.min(p.payloadEnd, sni.nameOff + sni.nameLen + 32)),
        result && result.tool ? k.view.result(result) : null);
    }
    case 'temp-dns-block': {
      const r = await k.withTempConfig(
        (c) => c.addPolicy({ id: 6, name: 'Edu-Block-DNS', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['any'], service: ['DNS'], action: 'drop', log: false }, 0),
        () => k.dns('fac-lan', 'www.example.com'));
      return h('div.edu-stack', k.view.result(r), h('p.edu-muted', t(TEMP_NOTE)));
    }
    case 'temp-c2-block': {
      const r = await k.withTempConfig(async (c) => {
        await c.addAddress({ name: 'EDU_BADCAT', type: 'host', value: ['203.0.113.66'] });
        await c.addPolicy({ id: 8, name: 'Edu-Block-C2', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['EDU_BADCAT'], service: ['any'], action: 'drop', log: true }, 0);
      }, () => k.http('fac-lan', '203.0.113.66', { host: 'c2.badcat.example', path: '/beacon?id=cat42', ua: 'BadCat/0.1' }));
      return h('div.edu-stack', k.view.result(r), h('p.edu-muted', t(TEMP_NOTE)));
    }
    case 'ids': return k.view.json(await api.get('/ids/status'));
    case 'fwlog': {
      const r = await api.get('/logs/firewall?target=lab&limit=20');
      const ents = (r.entries || r.lines || r.events || (Array.isArray(r) ? r : []));
      if (!ents.length) return h('div', h('p.edu-muted', t({ ko: '읽을 수 있는 커널 로그가 없습니다(컨테이너/네임스페이스 환경에서는 커널 로그 접근이 막혀 있을 수 있습니다). 위의 예시 로그로 해부 연습을 해 보세요.', en: 'No readable kernel log (containers/namespaces may block kernel log access). Practise with the sample lines above.' })), k.view.json(r));
      return h('table.edu-table', h('thead', h('tr', ['rule', 'action', 'in→out', 'src', 'dst', 'dpt'].map((x) => h('th', x)))),
        h('tbody', ents.slice(0, 20).map((e) => h('tr', { class: e.action === 'accept' ? 'is-ok' : 'is-deny' }, h('td', e.rule), h('td', e.action), h('td', `${e.in || ''}→${e.out || ''}`), h('td', e.src), h('td', e.dst), h('td', e.dpt || '')))));
    }
    default: return (await engineLive(k, lv, t, lang, show)) || h('p', '?');
  }
}

/* ------------------------------------------------------------ quiz */
function quizBlock(ls, t, lang) {
  const key = 'quiz.' + ls.id;
  const saved = store.get(key, {});
  const score = h('span.edu-quiz-score');
  const upd = () => { const s = store.get(key, {}); const n = ls.quiz.filter((q, i) => s[i] === q.answer).length; score.textContent = `${t(UI.quizScore)} ${n} / ${ls.quiz.length}`; };
  const qs = ls.quiz.map((q, qi) => {
    const fb = h('p.edu-quiz-fb', { hidden: saved[qi] == null });
    const opts = q.options.map((o, oi) => h('button.edu-quiz-opt', {
      onclick: () => {
        const s = store.get(key, {}); s[qi] = oi; store.set(key, s);
        mark(oi); upd();
      },
    }, t(o)));
    function mark(oi) {
      opts.forEach((b, j) => { b.classList.toggle('is-right', oi != null && j === q.answer); b.classList.toggle('is-wrong', j === oi && oi !== q.answer); b.setAttribute('aria-pressed', j === oi ? 'true' : 'false'); });
      fb.hidden = false;
      fb.className = 'edu-quiz-fb ' + (oi === q.answer ? 'is-ok' : 'is-bad');
      fb.replaceChildren(h('b', oi === q.answer ? (lang === 'ko' ? '정답. ' : 'Correct. ') : (lang === 'ko' ? '다시 생각해 봐요. ' : 'Not quite. ')), ...rich(t(q.why)));
    }
    if (saved[qi] != null) setTimeout(() => mark(saved[qi]));
    return h('li.edu-quiz-q', h('p', rich(t(q.q))), h('div.edu-quiz-opts', opts), fb);
  });
  upd();
  return h('section.edu-block.edu-quiz', h('div.edu-quiz-head', h('h2', t(UI.quiz)), score), h('ol', qs));
}

/* ------------------------------------------------------------ glossary */
function glossaryPage(root, ctx, t, lang, focus) {
  const other = lang === 'ko' ? 'en' : 'ko';
  const input = h('input.edu-input.is-search', { type: 'search', placeholder: t(UI.glossarySearch), 'aria-label': t(UI.glossarySearch) });
  const list = h('dl.edu-gloss');
  const empty = h('p.edu-empty', { hidden: true }, t(UI.noResults));
  const sorted = [...GLOSSARY].sort((a, b) => L(a.term, lang).localeCompare(L(b.term, lang), lang));
  const rows = sorted.map((g) => {
    const lsn = LESSONS.find((x) => x.id === g.lesson);
    const hay = [g.term.ko, g.term.en, g.def.ko, g.def.en, g.id].join(' ').toLowerCase();
    const node = [h('dt', { id: 'g-' + g.id, class: g.id === focus ? 'is-focus' : '' }, h('span', L(g.term, lang)), L(g.term, other) !== L(g.term, lang) ? h('small', L(g.term, other)) : null),
      h('dd', { class: g.id === focus ? 'is-focus' : '' }, h('span', rich(L(g.def, lang))), lsn ? h('a.edu-pill', { href: '#/learn/' + lsn.id }, t(lsn.title)) : null)];
    return { hay, node };
  });
  const render = () => {
    const q = input.value.trim().toLowerCase();
    const shown = rows.filter((r) => !q || r.hay.includes(q));
    list.replaceChildren(...shown.flatMap((r) => r.node));
    empty.hidden = shown.length > 0;
  };
  input.addEventListener('input', render);
  render();
  root.append(
    h('nav.edu-crumbs', h('a', { href: '#/learn' }, '‹ ' + t(UI.learnTitle)), h('span', `${GLOSSARY.length}`)),
    h('header.edu-gloss-head', h('h1', t(UI.glossary)), input),
    list, empty);
  if (focus) setTimeout(() => document.getElementById('g-' + focus)?.scrollIntoView({ block: 'center' }), 50);
}
