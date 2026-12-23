/* Education area - tiny DOM helpers (self-contained so the edu modules do not
 * depend on the admin shell's internals). */
const SVG_NS = 'http://www.w3.org/2000/svg';

// Text never becomes a handler or a script address (the same rule as h() in core.js).
const inert = (k, v) => (/^on/i.test(k) && typeof v !== 'function')
  || (/^(xlink:)?href$/i.test(k) && /^(java|vb)script:/i.test(String(v).replace(/[\0-\x20\s]/g, '')));

function build(ns, tag, attrs, children) {
  let name = tag, id = null; const classes = [];
  const m = tag.match(/^([a-zA-Z0-9-]*)((?:[.#][\w-]+)*)$/);
  if (m) {
    name = m[1] || 'div';
    (m[2].match(/[.#][\w-]+/g) || []).forEach((p) => (p[0] === '.' ? classes.push(p.slice(1)) : (id = p.slice(1))));
  }
  const el = ns ? document.createElementNS(ns, name) : document.createElement(name);
  if (id) el.setAttribute('id', id);
  if (classes.length) el.setAttribute('class', classes.join(' '));
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false || inert(k, v)) continue;
      if (k === 'class') {
        const extra = Array.isArray(v) ? v.filter(Boolean).join(' ') : v;
        if (!extra) continue;
        const cur = el.getAttribute('class');
        el.setAttribute('class', cur ? cur + ' ' + extra : extra);
      } else if (k === 'style' && typeof v === 'object') {
        for (const [sk, sv] of Object.entries(v)) {
          if (sv == null) continue;
          if (sk.startsWith('--')) el.style.setProperty(sk, sv); else el.style[sk] = sv;
        }
      } else if (k === 'dataset') {
        Object.entries(v).forEach(([dk, dv]) => { if (dv != null) el.dataset[dk] = dv; });
      } else if (k.startsWith('on') && typeof v === 'function') {
        el.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (k === 'html') {
        el.innerHTML = v;
      } else if (!ns && (k === 'value' || k === 'checked' || k === 'disabled')) {
        el[k] = v;
      } else {
        el.setAttribute(k, v === true ? '' : String(v));
      }
    }
  }
  const add = (c) => {
    if (c === null || c === undefined || c === false || c === true) return;
    if (Array.isArray(c)) return c.forEach(add);
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  };
  children.forEach(add);
  return el;
}

function norm(attrs, children) {
  if (attrs == null || typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs)) {
    if (attrs !== undefined && attrs !== null) children.unshift(attrs);
    attrs = {};
  }
  return [attrs, children];
}

/** HTML element builder: h('div.card', {onclick}, 'text', child) */
export function h(tag, attrs, ...children) { [attrs, children] = norm(attrs, children); return build(null, tag, attrs, children); }
/** SVG element builder */
export function s(tag, attrs, ...children) { [attrs, children] = norm(attrs, children); return build(SVG_NS, tag, attrs, children); }

/** pick a bilingual value: {ko, en} | string */
export function L(v, lang) {
  if (v == null) return '';
  if (typeof v === 'string' || typeof v === 'number') return String(v);
  return v[lang] ?? v.en ?? v.ko ?? '';
}

/** tiny inline markup: **bold**, `code` -> nodes */
export function rich(text) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    out.push(t[0] === '*' ? h('strong', t.slice(2, -2)) : h('code.edu-ic', t.slice(1, -1)));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export const store = {
  get(k, d) { try { const v = localStorage.getItem('fac.edu.' + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('fac.edu.' + k, JSON.stringify(v)); } catch { /* ignore */ } },
  del(k) { try { localStorage.removeItem('fac.edu.' + k); } catch { /* ignore */ } },
};

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const reducedMotion = () => window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/** make sure edu.css is loaded even if the shell did not link it */
export function ensureCss() {
  if (document.querySelector('link[data-edu-css]') || [...document.styleSheets].some((x) => (x.href || '').endsWith('/css/edu.css'))) return;
  document.head.appendChild(h('link', { rel: 'stylesheet', href: '/css/edu.css', 'data-edu-css': '1' }));
}

/** HackNyang FAC Aegis cat (inline so it can be animated). Same shapes as img/hacknyang-cat.svg (test_brand.py keeps them equal);
 *  the shield stays still while the head moves. */
export const CAT_HEAD = 'M120 70 Q132 64 144 76 L246 160 Q322 146 398 160 L498 76 Q510 64 524 72 Q546 150 540 250 Q548 360 480 440 Q420 492 320 490 Q200 494 130 440 Q76 380 86 270 Q76 170 104 90 Z';
export function cat(mood = 'idle', size = 56) {
  const eye = (cx) => (mood === 'sad'
    ? s('path', { d: `M${cx - 24} 290 L${cx + 24} 354 M${cx + 24} 290 L${cx - 24} 354`, stroke: '#F87171', 'stroke-width': 14, 'stroke-linecap': 'round', fill: 'none' })
    : mood === 'happy'
      ? s('path', { d: `M${cx - 28} 345 Q${cx} 288 ${cx + 28} 345`, fill: 'none', stroke: '#4ADE80', 'stroke-width': 14, 'stroke-linecap': 'round' })
      : s('ellipse.edu-cat-eye', { cx, cy: 322, rx: 27, ry: 40, fill: '#F0585C' }));
  return s('svg', { viewBox: '0 0 128 112', width: size, height: size * 112 / 128, class: ['edu-cat', 'is-' + mood], 'aria-hidden': 'true' },
    s('g', { transform: 'translate(-18.9 -11.5) scale(.2226)' },
      s('g.edu-cat-head',
        s('path', { d: CAT_HEAD, fill: '#B1BAC2', stroke: '#7B848C', 'stroke-width': 6, 'stroke-linejoin': 'round' }),
        s('path.edu-cat-earl', { d: 'M136 118 L212 182 L126 234 Z', fill: '#F5503F' }),
        s('path.edu-cat-earr', { d: 'M506 118 L430 182 L516 234 Z', fill: '#F5503F' }),
        s('path', { d: 'M272 480 L322 432 L372 480 Z', fill: '#C4CDD4' }),
        s('rect', { x: 134, y: 243, width: 356, height: 165, rx: 82, fill: '#060D15' }),
        eye(220), eye(408)),
      s('path', { d: 'M548 283 Q600 318 658 322 L658 400 Q652 492 548 540 Q444 492 440 400 L440 332 Q498 320 548 283 Z', fill: '#FFFFFF' }),
      s('path', { d: 'M548 308 Q590 336 636 342 L636 400 Q632 474 548 514 Q464 474 460 400 L460 346 Q508 338 548 308 Z', fill: '#EE3640' }),
      s('path', { d: 'M548 368 V452 M506 410 H590', stroke: '#FFFFFF', 'stroke-width': 34, 'stroke-linecap': 'round', fill: 'none' })));
}

/** paw glyph used for difficulty */
export function paw(filled = true) {
  return s('svg', { viewBox: '0 0 24 24', width: 14, height: 14, class: ['edu-paw', filled ? 'on' : 'off'], 'aria-hidden': 'true' },
    s('ellipse', { cx: 12, cy: 16, rx: 5.5, ry: 4.5 }),
    s('circle', { cx: 5, cy: 10, r: 2.4 }), s('circle', { cx: 9.5, cy: 6, r: 2.4 }),
    s('circle', { cx: 14.5, cy: 6, r: 2.4 }), s('circle', { cx: 19, cy: 10, r: 2.4 }));
}
