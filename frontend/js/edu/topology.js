/* Practice-lab topology diagram (SVG). Nodes light up, packets travel along
 * the real path of a probe (including the "Internet site" they asked for) and
 * stop at the firewall when they are dropped. The rule that decided the
 * connection is pinned next to the firewall.
 *
 *   createTopology(lang) -> { el, setUp, clear, mark, path(nodes, sites), animate({...}) } */
import { s, h, L, sleep, reducedMotion } from './dom.js';

export const NODES = {
  'fac-wan': { x: 230, y: 136, ip: '203.0.113.50', name: { ko: '인터넷 (fac-wan)', en: 'Internet (fac-wan)' }, icon: 'globe' },
  'fac-fw': { x: 230, y: 268, ip: '', name: { ko: 'FAC 방화벽', en: 'FAC firewall' }, icon: 'fw' },
  'fac-lan': { x: 96, y: 410, ip: '192.168.10.10', name: { ko: 'LAN 클라이언트', en: 'LAN client' }, icon: 'pc' },
  'fac-dmz': { x: 364, y: 410, ip: '172.16.10.10', name: { ko: 'DMZ 웹서버', en: 'DMZ web server' }, icon: 'srv' },
};
/* "Internet sites" hosted on fac-wan (backend lab.SITES) + the lab DNS server */
export const SITE_CHIPS = [
  { id: 'dns', ip: '203.0.113.50', port: 53, label: 'dns .50' },
  { id: 'www', ip: '203.0.113.60', label: 'www .60' },
  { id: 'ads', ip: '203.0.113.61', label: 'ads .61' },
  { id: 'video', ip: '203.0.113.62', label: 'video .62' },
  { id: 'chat', ip: '203.0.113.63', label: 'chat .63' },
  { id: 'p2p', ip: '203.0.113.64', label: 'p2p .64' },
  { id: 'update', ip: '203.0.113.65', label: 'update .65' },
  { id: 'malware', ip: '203.0.113.66', label: 'malware .66', tone: 'deny' },
].map((c, i) => ({ ...c, x: 16 + (i % 4) * 108, y: 12 + Math.floor(i / 4) * 30, w: 100, h: 24 }));

const LINKS = [
  { to: 'fac-wan', ifn: 'ens33', ip: '203.0.113.1', zone: 'WAN', lx: 242, ly: 196, anchor: 'start' },
  { to: 'fac-lan', ifn: 'ens34', ip: '192.168.10.1', zone: 'LAN', lx: 8, ly: 326, anchor: 'start' },
  { to: 'fac-dmz', ifn: 'ens35', ip: '172.16.10.1', zone: 'DMZ', lx: 452, ly: 326, anchor: 'end' },
];

/** which lab node owns an IP */
export function nodeOfIp(ip) {
  if (!ip) return null;
  if (ip === '203.0.113.1' || ip === '192.168.10.1' || ip === '172.16.10.1') return 'fac-fw';
  if (ip.startsWith('192.168.10.')) return 'fac-lan';
  if (ip.startsWith('172.16.10.')) return 'fac-dmz';
  if (ip.startsWith('203.0.113.')) return 'fac-wan';
  return null;
}
/** site chip id for an IP (and port: .50:53 is the DNS server) */
export function siteOfIp(ip, port) {
  if (ip === '203.0.113.50') return String(port) === '53' ? 'dns' : null;
  const c = SITE_CHIPS.find((x) => x.ip === ip);
  return c ? c.id : null;
}

function icon(kind) {
  const st = { fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' };
  if (kind === 'globe') return s('g', st, s('circle', { cx: 0, cy: 0, r: 10 }), s('path', { d: 'M-10 0 H10 M0 -10 C6 -5 6 5 0 10 C-6 5 -6 -5 0 -10' }));
  if (kind === 'pc') return s('g', st, s('rect', { x: -10, y: -8, width: 20, height: 13, rx: 2 }), s('path', { d: 'M-5 9 H5 M0 5 V9' }));
  if (kind === 'srv') return s('g', st, s('rect', { x: -9, y: -10, width: 18, height: 8, rx: 2 }), s('rect', { x: -9, y: 1, width: 18, height: 8, rx: 2 }), s('path', { d: 'M-5 -6 h1 M-5 5 h1' }));
  return s('image', { href: '/img/aegis-176.png', x: -14, y: -14, width: 28, height: 28 });
}

export function createTopology(lang) {
  const nodeEls = {}, linkEls = {}, chipEls = {};
  const layer = s('g.edu-topo-fx');
  const ruleTag = s('g.edu-topo-rule', { transform: `translate(${NODES['fac-fw'].x} ${NODES['fac-fw'].y + 44})` });
  const svg = s('svg.edu-topo', { viewBox: '0 0 460 450', role: 'img', 'aria-label': lang === 'ko' ? '실습 네트워크 구성도' : 'Practice lab topology' });
  const status = h('p.edu-sr', { 'aria-live': 'polite' });
  const fw = NODES['fac-fw'];
  const wan = NODES['fac-wan'];

  // sites cluster on fac-wan
  svg.appendChild(s('rect.edu-topo-cloud', { x: 8, y: 4, width: 444, height: 72, rx: 14 }));
  svg.appendChild(s('line.edu-topo-link.is-thin', { x1: wan.x, y1: 76, x2: wan.x, y2: wan.y - 29 }));
  for (const c of SITE_CHIPS) {
    const g = s('g.edu-topo-site', { transform: `translate(${c.x} ${c.y})`, class: c.tone ? 'tone-' + c.tone : '', dataset: { site: c.id } },
      s('rect', { width: c.w, height: c.h, rx: 7 }),
      s('text', { x: c.w / 2, y: 16, 'text-anchor': 'middle' }, c.label));
    chipEls[c.id] = g; svg.appendChild(g);
  }
  for (const l of LINKS) {
    const n = NODES[l.to];
    const line = s('line.edu-topo-link', { x1: fw.x, y1: fw.y, x2: n.x, y2: n.y });
    linkEls[l.to] = line;
    svg.appendChild(line);
    svg.appendChild(s('text.edu-topo-if', { x: l.lx, y: l.ly, 'text-anchor': l.anchor },
      s('tspan.edu-topo-zone', { x: l.lx, dy: 0 }, l.zone + ' '), s('tspan', l.ifn),
      s('tspan', { x: l.lx, dy: 15 }, l.ip)));
  }
  for (const [id, n] of Object.entries(NODES)) {
    const isFw = id === 'fac-fw';
    const w = isFw ? 176 : 172, hgt = isFw ? 60 : 58;
    const g = s('g.edu-topo-node', { transform: `translate(${n.x} ${n.y})`, class: isFw ? 'is-fw' : '', dataset: { node: id } },
      s('rect.edu-topo-box', { x: -w / 2, y: -hgt / 2, width: w, height: hgt, rx: isFw ? 16 : 12 }),
      s('g.edu-topo-icon', { transform: `translate(${-w / 2 + 22} 0)` }, icon(n.icon)),
      s('text.edu-topo-name', { x: -w / 2 + 44, y: n.ip ? -3 : 5 }, L(n.name, lang)),
      n.ip ? s('text.edu-topo-ip', { x: -w / 2 + 44, y: 15 }, n.ip) : null,
      s('circle.edu-topo-lamp', { cx: w / 2 - 12, cy: -hgt / 2 + 12, r: 4 }));
    nodeEls[id] = g;
    svg.appendChild(g);
  }
  svg.appendChild(ruleTag);
  svg.appendChild(layer);

  const center = (id) => {
    if (NODES[id]) return NODES[id];
    const c = SITE_CHIPS.find((x) => x.id === id);
    return c ? { x: c.x + c.w / 2, y: c.y + c.h / 2 } : null;
  };

  const api = {
    el: h('div.edu-topo-wrap', svg, status),
    setUp(up) { svg.classList.toggle('is-up', !!up); },
    clear() {
      Object.values(nodeEls).forEach((g) => g.classList.remove('is-hot', 'is-ok', 'is-deny'));
      Object.values(linkEls).forEach((x) => x.classList.remove('is-hot'));
      Object.values(chipEls).forEach((x) => x.classList.remove('is-hot', 'is-ok', 'is-deny'));
      layer.replaceChildren(); ruleTag.replaceChildren();
    },
    mark(id, cls) { (nodeEls[id] || chipEls[id])?.classList.add(cls); },
    /** static highlight of a lab's traffic path: nodes + site chips */
    path(nodes = [], sites = []) {
      Object.entries(nodeEls).forEach(([id, g]) => g.classList.toggle('is-path', nodes.includes(id)));
      Object.entries(linkEls).forEach(([id, l]) => l.classList.toggle('is-path', nodes.includes(id)));
      Object.entries(chipEls).forEach(([id, g]) => g.classList.toggle('is-path', sites.includes(id)));
    },
    showRule(rule, ok) {
      ruleTag.replaceChildren();
      if (!rule) return;
      const w = rule.length * 7.2 + 18;
      ruleTag.append(s('rect', { x: -w / 2, y: 0, width: w, height: 20, rx: 6, class: ok ? 'is-ok' : 'is-deny' }), s('text', { x: 0, y: 14, 'text-anchor': 'middle' }, rule));
    },
    /** animate a probe: from/to node ids, optional site chip, ok?, label strings, deciding rule */
    async animate({ from, to, site, ok, passed = ok, label, replyLabel, rule }) {
      api.clear();
      if (!NODES[from]) return;
      const fast = reducedMotion();
      status.textContent = `${label || ''}: ${ok ? (lang === 'ko' ? '통과' : 'passed') : (lang === 'ko' ? '차단/실패' : 'blocked/failed')}${rule ? ' (' + rule + ')' : ''}`;
      const pkt = s('g.edu-topo-pkt', s('circle', { r: 7 }), s('text', { x: 12, y: -10 }, label || ''));
      layer.appendChild(pkt);
      nodeEls[from].classList.add('is-hot');
      const move = async (a, b, ms) => {
        const A = center(a), B = center(b);
        if (!A || !B) return;
        if (fast) { pkt.setAttribute('transform', `translate(${B.x} ${B.y})`); return; }
        const t0 = performance.now();
        await new Promise((res) => {
          const tick = (t) => {
            const k = Math.min(1, (t - t0) / ms), e = k < .5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
            pkt.setAttribute('transform', `translate(${A.x + (B.x - A.x) * e} ${A.y + (B.y - A.y) * e})`);
            k < 1 ? requestAnimationFrame(tick) : res();
          };
          requestAnimationFrame(tick);
        });
      };
      const hop = (n) => linkEls[n]?.classList.add('is-hot');
      hop(from);
      await move(from, 'fac-fw', 650);
      api.showRule(rule, ok || passed);
      if (!ok && !passed) {
        pkt.classList.add('is-dead');
        pkt.querySelector('text').textContent = '';
        nodeEls['fac-fw'].classList.add('is-deny');
        const fwp = NODES['fac-fw'];
        layer.appendChild(s('g.edu-topo-x', { transform: `translate(${fwp.x + 100} ${fwp.y})` },
          s('circle', { r: 13 }), s('path', { d: 'M-5 -5 L5 5 M5 -5 L-5 5' })));
        return;
      }
      if (!to || to === 'fac-fw') { nodeEls['fac-fw'].classList.add('is-ok'); return; }
      hop(to);
      await move('fac-fw', to, 650);
      if (site && chipEls[site]) { await move(to, site, 380); chipEls[site].classList.add(ok ? 'is-ok' : 'is-hot'); }
      if (!ok) { // got past the firewall, but no answer came back (e.g. no NAT, nothing listening)
        nodeEls[to].classList.add('is-deny'); pkt.classList.add('is-dead'); pkt.querySelector('text').textContent = '?';
        return;
      }
      nodeEls[to].classList.add('is-ok');
      await sleep(fast ? 0 : 200);
      pkt.classList.add('is-reply');
      if (replyLabel) pkt.querySelector('text').textContent = replyLabel;
      if (site && chipEls[site]) await move(site, to, 380);
      await move(to, 'fac-fw', 520);
      await move('fac-fw', from, 520);
      nodeEls[from].classList.add('is-ok');
      pkt.querySelector('text').textContent = '';
    },
  };
  return api;
}
