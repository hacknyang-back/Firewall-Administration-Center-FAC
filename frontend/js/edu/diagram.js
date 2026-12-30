/* Frame-based animated SVG diagram player.
 *
 * spec = {
 *   w, h,                                   // viewBox
 *   boxes: [{ id, x, y, w, h, label, sub, kind, tone }],   // label/sub: string | {ko,en}
 *   lines: [[x1, y1, x2, y2, 'dash'?, id?]],        // frame.on: [ids] lights lines
 *   frames: [{ cap, pkt: {x, y, text, tone} | null, hl: [ids], deny: [ids], ok: [ids],
 *              subs: { id: text }, marks: [{ x, y, text, tone }] }],
 * }
 *   table: { title, cols: [..] }            // optional side panel (state table, header fields...)
 *   frame.table: { rows: [[..]], hl: [rowIdx], changed: [[r, c]], note }   // panel content for this frame
 *   notes: [[x, y, text]]                   // fixed small text
 *   pick: true                              // a map: every frame has a name; its button, or the box with `go: frame`, shows it
 * Controls: restart / previous / play-pause / next, a scrubber (range input),
 * keyboard (←/→ step, Space play/pause, Home/End) and clickable frame dots.
 * The packet glides between frames with a CSS transition (disabled for
 * prefers-reduced-motion). */
import { h, s, L, rich, reducedMotion } from './dom.js';
import { UI } from './content/ui.js';

const CW = 6.7; // approx. mono glyph width at 11px

export function diagramPlayer(spec, lang) {
  const t = (o) => L(o, lang);
  const svg = s('svg.edu-dg', { viewBox: `0 0 ${spec.w} ${spec.h}`, role: 'img', 'aria-label': t(spec.title || UI.diagram) });
  const lineEls = {};
  (spec.lines || []).forEach(([x1, y1, x2, y2, st, id]) => { const el = s('line.edu-dg-line', { x1, y1, x2, y2, class: st === 'dash' ? 'is-dash' : '' }); if (id) lineEls[id] = el; svg.appendChild(el); });
  (spec.notes || []).forEach(([x, y, text]) => svg.appendChild(s('text.edu-dg-sub', { x, y }, t(text))));
  const boxEls = {}, subEls = {}, baseSub = {};
  for (const b of spec.boxes || []) {
    const hasSub = b.sub != null;
    const g = s('g.edu-dg-box', { class: ['kind-' + (b.kind || 'node'), b.tone ? 'tone-' + b.tone : ''], transform: `translate(${b.x} ${b.y})` },
      s('rect', { width: b.w, height: b.h, rx: b.kind === 'hook' ? b.h / 2 : 9 }),
      s('text.edu-dg-label', { x: b.kind === 'row' ? 12 : b.w / 2, y: hasSub ? b.h / 2 - 3 : b.h / 2 + 4, 'text-anchor': b.kind === 'row' ? 'start' : 'middle' }, t(b.label)));
    if (hasSub) {
      const st = s('text.edu-dg-sub', { x: b.kind === 'row' ? 12 : b.w / 2, y: b.h / 2 + 13, 'text-anchor': b.kind === 'row' ? 'start' : 'middle' }, t(b.sub));
      g.appendChild(st); subEls[b.id] = st; baseSub[b.id] = b.sub;
    }
    if (b.go != null) { g.classList.add('is-pick'); g.addEventListener('click', () => { stop(); go(b.go); }); }
    boxEls[b.id] = g; svg.appendChild(g);
  }
  const marks = s('g.edu-dg-marks');
  const pktRect = s('rect', { rx: 9, height: 20, y: -10 });
  const pktText = s('text', { y: 4, 'text-anchor': 'middle' });
  const pkt = s('g.edu-dg-pkt', { class: reducedMotion() ? 'no-anim' : '' }, pktRect, pktText);
  svg.append(marks, pkt);

  const cap = h('p.edu-dg-cap', { 'aria-live': 'polite' });
  const tbl = spec.table ? h('div.edu-dg-table') : null;
  const scrub = h('input.edu-dg-scrub', { type: 'range', min: 0, max: spec.frames.length - 1, value: 0, step: 1, 'aria-label': t({ ko: '장면 이동', en: 'Scrub frames' }),
    oninput: () => { stop(); go(+scrub.value); } });
  const counter = h('span.edu-dg-count');
  const dots = h('div', { class: spec.pick ? 'edu-dg-picks' : 'edu-dg-dots' }, spec.frames.map((f, i) => h('button', { class: spec.pick ? 'edu-chip-btn' : '', 'aria-label': spec.pick ? null : `${i + 1}`, onclick: () => { stop(); go(i); } }, spec.pick ? t(f.name) : null)));
  let i = 0, timer = null;

  function go(n) {
    i = Math.max(0, Math.min(spec.frames.length - 1, n));
    const f = spec.frames[i];
    for (const [id, g] of Object.entries(boxEls)) {
      g.classList.toggle('is-hl', (f.hl || []).includes(id));
      g.classList.toggle('is-deny', (f.deny || []).includes(id));
      g.classList.toggle('is-ok', (f.ok || []).includes(id));
    }
    for (const [id, el] of Object.entries(lineEls)) el.classList.toggle('is-on', (f.on || []).includes(id));
    for (const [id, el] of Object.entries(subEls)) {
      const v = f.subs && f.subs[id] != null ? f.subs[id] : baseSub[id];
      el.textContent = t(v);
      el.classList.toggle('is-changed', !!(f.subs && f.subs[id] != null));
    }
    if (f.pkt) {
      const txt = t(f.pkt.text || '');
      const w = Math.max(28, [...txt].reduce((n, ch) => n + (ch.charCodeAt(0) > 0x1100 && ch.charCodeAt(0) < 0xFFEF && !/[→←↔✓✗…|]/.test(ch) ? 11.5 : CW), 0) + 18);
      pktRect.setAttribute('width', w); pktRect.setAttribute('x', -w / 2);
      pktText.textContent = txt;
      pkt.setAttribute('class', 'edu-dg-pkt' + (reducedMotion() ? ' no-anim' : '') + (f.pkt.tone ? ' tone-' + f.pkt.tone : ''));
      const px = Math.max(w / 2 + 2, Math.min(spec.w - w / 2 - 2, f.pkt.x));
      pkt.style.transform = `translate(${px}px, ${f.pkt.y}px)`;
      pkt.style.opacity = '1';
    } else pkt.style.opacity = '0';
    marks.replaceChildren(...(f.marks || []).map((m) => s('g.edu-dg-mark', { class: m.tone ? 'tone-' + m.tone : '', transform: `translate(${m.x} ${m.y})` },
      s('text', { 'text-anchor': m.anchor || 'middle' }, t(m.text)))));
    cap.replaceChildren(...rich(t(f.cap)));
    counter.textContent = `${i + 1} / ${spec.frames.length}`;
    [...dots.children].forEach((d, k) => { d.classList.toggle('is-on', k === i); if (spec.pick) d.setAttribute('aria-pressed', String(k === i)); });
    prevB.disabled = i === 0; nextB.disabled = i === spec.frames.length - 1;
    scrub.value = String(i);
    if (tbl) renderTable(f.table || {});
  }
  function renderTable(ft) {
    const rows = ft.rows || [];
    const changed = new Set((ft.changed || []).map(([r, c]) => r + ':' + c));
    tbl.replaceChildren(
      h('div.edu-dg-table-h', t(spec.table.title)),
      h('table', h('thead', h('tr', spec.table.cols.map((c) => h('th', t(c))))),
        h('tbody', rows.length ? rows.map((row, r) => h('tr', { class: [(ft.hl || []).includes(r) ? 'is-hl' : '', (ft.deny || []).includes(r) ? 'is-deny' : '', (ft.ok || []).includes(r) ? 'is-ok' : ''] },
          row.map((cell, c) => h('td', { class: changed.has(r + ':' + c) ? 'is-changed' : '' }, t(cell)))))
          : h('tr', h('td.edu-dg-empty', { colspan: spec.table.cols.length }, t({ ko: '(비어 있음)', en: '(empty)' }))))),
      ...(ft.note ? [h('p.edu-dg-table-note', rich(t(ft.note)))] : []));
  }
  function stop() { clearInterval(timer); timer = null; playB.textContent = '▶'; playB.setAttribute('aria-label', t(UI.play)); }
  function play() {
    if (i === spec.frames.length - 1) go(0);
    playB.textContent = '❚❚'; playB.setAttribute('aria-label', t(UI.pause));
    timer = setInterval(() => { if (i >= spec.frames.length - 1) stop(); else go(i + 1); }, 2600);
  }
  const restartB = h('button.edu-dg-btn', { onclick: () => { stop(); go(0); }, 'aria-label': t(UI.restart), title: t(UI.restart) }, '↺');
  const prevB = h('button.edu-dg-btn', { onclick: () => { stop(); go(i - 1); }, 'aria-label': t(UI.prev), title: t(UI.prev) }, '‹');
  const playB = h('button.edu-dg-btn.is-play', { onclick: () => (timer ? stop() : play()), 'aria-label': t(UI.play), title: t(UI.play) }, '▶');
  const nextB = h('button.edu-dg-btn', { onclick: () => { stop(); go(i + 1); }, 'aria-label': t(UI.next), title: t(UI.next) }, '›');

  const el = h('figure.edu-dg-wrap', { tabindex: '0', 'aria-label': t(spec.title || UI.diagram), class: tbl ? 'has-table' : '' },
    h('div.edu-dg-body', h('div.edu-dg-stage', svg), tbl),
    h('figcaption.edu-dg-panel',
      spec.pick ? dots : h('div.edu-dg-ctrl', restartB, prevB, playB, nextB, counter, scrub, dots),
      cap));
  el.addEventListener('keydown', (e) => {
    if (e.target === scrub) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); stop(); go(i + 1); }
    if (e.key === 'ArrowLeft') { e.preventDefault(); stop(); go(i - 1); }
    if (e.key === 'Home') { e.preventDefault(); stop(); go(0); }
    if (e.key === 'End') { e.preventDefault(); stop(); go(spec.frames.length - 1); }
    if (e.key === ' ' && e.target === el) { e.preventDefault(); timer ? stop() : play(); }
  });
  go(0);
  return { el, stop, next: () => { stop(); go(i + 1); }, prev: () => { stop(); go(i - 1); } };
}

/** several diagrams behind one row of buttons (e.g. the three packet paths). items: [{ label, spec }] */
export function diagramTabs(items, lang) {
  const players = items.map((x) => diagramPlayer(x.spec, lang));
  const btns = items.map((x, n) => h('button.edu-chip-btn', { role: 'tab', onclick: () => show(n) }, L(x.label, lang)));
  const stage = h('div');
  const el = h('div.edu-dg-tabs', h('div.edu-dg-tablist', { role: 'tablist' }, btns), stage);
  let on = 0;
  function show(n) { players[on].stop(); on = n; btns.forEach((b, k) => { b.classList.toggle('is-on', k === n); b.setAttribute('aria-selected', String(k === n)); }); stage.replaceChildren(players[n].el); }
  show(0);
  return { el, stop: () => players.forEach((p) => p.stop()), next: () => players[on].next(), prev: () => players[on].prev() };
}
