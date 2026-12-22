/* Live network topology - the primary FAC visual (Dashboard + Network > Topology).
 *
 * WAN zones sit left of the firewall, every other zone is stacked on the right, and for the
 * Practice Lab the simulated "Internet sites" (203.0.113.60-66) hang off the WAN side.
 * Each interface link carries two lanes (into / out of the firewall); flow particles move along
 * them with density and speed following the live bit rate, link thickness is log-scaled.
 * Session counts per zone come from conntrack aggregated client-side (netmodel.js).
 * Drawn on the dark "scope" surface in both themes. Particles stop under prefers-reduced-motion
 * (static rates stay visible) and while the tab is hidden.
 *
 * Usage
 *   const topo = createTopology({ compact:false, onSelect: (sel) => ... });
 *   topo.update({ cfg, ifaces, lab, rates, sessions });      // any subset; structure re-lays out only when needed
 *   el.append(topo.el); ... topo.destroy();
 *   // or let it fetch + poll by itself:
 *   const t = await mountLiveTopology(ctx, { compact:true, onSelect });   // ctx = page ctx (onCleanup)
 * onSelect receives { type:'zone'|'link'|'site'|'firewall', zone?, iface?, site? }.
 */
import { h, t, registerStrings } from '../core.js';
import { api, target } from '../api.js';
import { zoneModel, sessionPair, appOf } from './netmodel.js';
import { live } from './live.js';
import { fmtBps } from './ui.js';

registerStrings('ko', {
  'tp.fw': 'FAC 방화벽', 'tp.engines': 'nftables · conntrack · NAT', 'tp.sessions': '세션 {n}', 'tp.sites': '인터넷 사이트', 'tp.sitesSub': 'fac-wan에서 시뮬레이션',
  'tp.missing': '대상에 없음', 'tp.unassigned': '존 미지정', 'tp.in': '방화벽으로', 'tp.out': '방화벽에서', 'tp.hosts': '호스트', 'tp.legendIn': '들어오는 흐름', 'tp.legendOut': '나가는 흐름',
  'tp.legendScale': '선 굵기 = 처리량(로그)', 'tp.legendClick': '존·링크를 누르면 해당 세션으로 이동', 'tp.active': '활성', 'tp.local': '방화벽 자신',
  'tp.aria': 'WAN, LAN, DMZ 실시간 토폴로지', 'tp.noIf': '인터페이스 정보를 불러오지 못했습니다',
});
registerStrings('en', {
  'tp.fw': 'FAC firewall', 'tp.engines': 'nftables · conntrack · NAT', 'tp.sessions': '{n} sessions', 'tp.sites': 'Internet sites', 'tp.sitesSub': 'simulated on fac-wan',
  'tp.missing': 'not on target', 'tp.unassigned': 'No zone', 'tp.in': 'into firewall', 'tp.out': 'out of firewall', 'tp.hosts': 'hosts', 'tp.legendIn': 'inbound flow', 'tp.legendOut': 'outbound flow',
  'tp.legendScale': 'line width = throughput (log)', 'tp.legendClick': 'click a zone or link to open its sessions', 'tp.active': 'active', 'tp.local': 'firewall itself',
  'tp.aria': 'Live WAN, LAN, DMZ topology', 'tp.noIf': 'Interface data could not be loaded',
});

const reduce = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
const lw = (bps) => 1.5 + Math.min(5.5, Math.max(0, Math.log10((bps || 0) + 1) - 2) * 0.85);
const pcount = (bps) => (bps > 800 ? Math.min(7, Math.max(1, Math.round(Math.log10(bps) - 2.4))) : 0);
const SAMPLES = 48;              // points per lane; particles move between them
const FRAME_MS = 1000 / 30;     // 30 drawings a second are smooth for dots; 60 doubled the work
const pspeed = (bps) => 0.12 + Math.min(0.5, Math.max(0, Math.log10((bps || 0) + 1) - 3) * 0.07);   // path fraction / second

function sig(m) {
  return JSON.stringify([m.compact, (m.cfg?.zones || []).map((z) => [z.name, z.role, z.interfaces]), m.ifNames, (m.hosts || []).map((x) => x.id), (m.sites || []).length]);
}

export function createTopology({ compact = false, onSelect } = {}) {
  const el = h('div.topo2', { class: compact ? 'compact' : null });
  const svgHost = h('div.topo2-stage');
  const legend = h('div.topo2-legend',
    h('span', h('i.lg-in'), t('tp.legendIn')), h('span', h('i.lg-out'), t('tp.legendOut')), h('span', h('i.lg-w'), t('tp.legendScale')),
    onSelect ? h('span.faint', t('tp.legendClick')) : null);
  el.append(svgHost, legend);
  let model = { compact }, lastSig = '', refs = null, raf = 0, lastT = 0, destroyed = false;

  function build() {
    const m = model;
    const zm = m.zm;
    const zones = zm.zones;
    const CARD_W = compact ? 232 : 240;
    const W = compact ? 880 : 1180;
    const sitesW = !compact && m.sites?.length ? 190 : 0;
    const leftX = 16 + (sitesW ? sitesW + 40 : 0);
    // interfaces per side
    const fwIfs = m.ifNames.filter((n) => n !== 'lo');
    // configured in a zone but absent on the target (e.g. ens33-35 on a VM with only ens32)
    const missing = (n) => m.ifNames.length > 0 && !fwIfs.includes(n);
    const sideOf = (n) => (zm.zoneOfIf(n)?.role === 'wan' ? 'L' : 'R');
    const groups = { L: [], R: [] };
    const seenZ = new Set();
    // zone cards: one card per zone (with all its interfaces); interfaces without zone -> own card
    zones.forEach((z) => {
      const ifs = z.interfaces.filter((i) => fwIfs.includes(i) || !m.ifNames.length);
      groups[z.role === 'wan' ? 'L' : 'R'].push({ zone: z, ifs: ifs.length ? ifs : z.interfaces });
      seenZ.add(z.name);
    });
    fwIfs.filter((n) => !zm.zoneOfIf(n)).slice(0, compact ? 2 : 4).forEach((n) => groups[sideOf(n)].push({ zone: null, ifs: [n] }));
    const maxPorts = Math.max(1, ...['L', 'R'].map((sd) => groups[sd].reduce((a, gg) => a + gg.ifs.length, 0)));
    const fwW = 200, fwH = Math.max(118, 76 + maxPorts * 17);
    const hostsOf = (ifs) => (m.hosts || []).filter((x) => ifs.includes(x.iface));
    const cardH = (g) => 70 + Math.min(compact ? 2 : 3, hostsOf(g.ifs).length) * (compact ? 30 : 34) + (g.ifs.length - 1) * 16;
    const colH = (arr) => arr.reduce((a, g) => a + cardH(g), 0) + Math.max(0, arr.length - 1) * 18;
    const H = Math.max(compact ? 430 : 360, fwH + 60, colH(groups.L) + 40, colH(groups.R) + 40, sitesW ? (m.sites.length * 34 + 70) : 0);
    const fwX = compact ? (W - fwW) / 2 - 10 : leftX + CARD_W + (W - leftX - CARD_W - CARD_W - 16 - fwW) / 2, fwY = H / 2 - fwH / 2;
    const rightX = W - CARD_W - 16;

    const svg = h('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': t('tp.aria'), preserveAspectRatio: 'xMidYMid meet' });
    const defs = h('defs',
      h('pattern', { id: 'tp-grid', width: 22, height: 22, patternUnits: 'userSpaceOnUse' }, h('circle', { cx: 1, cy: 1, r: 1, fill: 'var(--scope-grid)' })),
      h('linearGradient', { id: 'tp-fw', x1: 0, y1: 0, x2: 0, y2: 1 }, h('stop', { offset: 0, 'stop-color': '#1A2633' }), h('stop', { offset: 1, 'stop-color': '#0F1720' })));
    svg.append(defs, h('rect', { x: 0, y: 0, width: W, height: H, fill: 'url(#tp-grid)' }));
    const gLinks = h('g.tp-links'), gParts = h('g.tp-parts'), gNodes = h('g.tp-nodes');
    svg.append(gLinks, gParts, gNodes);

    const links = [];
    const zoneRefs = {};
    function placeColumn(arr, side) {
      let y = H / 2 - colH(arr) / 2;
      arr.forEach((g) => {
        const ch = cardH(g);
        const x = side === 'L' ? leftX : rightX;
        const z = g.zone;
        const color = z ? z.scolor : 'var(--sz-custom)';
        const key = z ? z.name : g.ifs[0];
        const sess = h('text.tp-sess', { x: x + CARD_W - 12, y: y + 22, 'text-anchor': 'end' }, '');
        const rate = h('text.tp-rate', { x: x + 14, y: y + 58 + (g.ifs.length - 1) * 16 }, '');
        const card = h('g.tp-zone', { tabindex: onSelect ? 0 : null, role: onSelect ? 'button' : null, 'aria-label': key, dataset: { zone: key } },
          h('rect.tp-card', { x, y, width: CARD_W, height: ch, rx: 10, class: !z || g.ifs.every(missing) ? 'dashed' : null }),
          h('rect', { x, y: y + 8, width: 3, height: ch - 16, rx: 1.5, fill: color }),
          h('text.tp-z', { x: x + 14, y: y + 22 }, z ? z.name : t('tp.unassigned'), h('tspan.tp-role', { dx: 8 }, z ? z.role.toUpperCase() : '')),
          sess,
          ...g.ifs.map((n, k) => h('text.tp-if', { x: x + 14, y: y + 40 + k * 16 - (g.ifs.length > 1 ? 0 : 0) }, '')),
          rate,
          ...hostsOf(g.ifs).slice(0, compact ? 2 : 3).map((ho, k) => {
            const hy = y + 68 + (g.ifs.length - 1) * 16 + k * (compact ? 30 : 34);
            return h('g.tp-host', h('rect', { x: x + 10, y: hy, width: CARD_W - 20, height: compact ? 26 : 30, rx: 6 }),
              h('circle', { cx: x + 22, cy: hy + (compact ? 13 : 15), r: 3.5, fill: color }),
              h('text.tp-h1', { x: x + 32, y: hy + (compact ? 17 : 13) }, compact && ho.label.length > 15 ? ho.label.slice(0, 14) + '…' : ho.label),
              compact ? h('text.tp-h2', { x: x + CARD_W - 18, y: hy + 17, 'text-anchor': 'end' }, ho.ip)
                : h('text.tp-h2', { x: x + 32, y: hy + 25 }, `${ho.ip}${ho.services?.length ? '  ·  ' + ho.services.slice(0, 2).join(' ') + (ho.services.length > 2 ? ' …' : '') : ''}`));
          }));
        // interface label texts
        const ifTexts = [...card.querySelectorAll('text.tp-if')];
        g.ifs.forEach((n, k) => { ifTexts[k].textContent = missing(n) ? `${n}  · ${t('tp.missing')}` : `${n}  ${(zm.addrs[n] || [])[0] || ''}`; ifTexts[k].classList.toggle('missing', missing(n)); ifTexts[k].setAttribute('y', y + 40 + k * 16); });
        if (onSelect) {
          const go = () => onSelect({ type: 'zone', zone: z?.name, iface: g.ifs[0] });
          card.addEventListener('click', go);
          card.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
        }
        gNodes.append(card);
        zoneRefs[key] = { sess, rate, g };
        const yCard = y;
        // one link per interface: FW port -> card edge
        g.ifs.forEach((n, k) => {
          // ports sit below the name/subtitle block so their labels never overlap it
          const py = fwY + 66 + ((links.filter((l) => l.side === side).length + 0.5) * (fwH - 76)) / Math.max(1, (side === 'L' ? groups.L : groups.R).reduce((a, gg) => a + gg.ifs.length, 0));
          const px = side === 'L' ? fwX : fwX + fwW;
          const cx = side === 'L' ? x + CARD_W : x;
          const cy = yCard + 22 + Math.min(ch - 30, 18 + k * 16);
          const dx = (px - cx) * 0.5;
          const d = `M${cx},${cy} C${cx + dx},${cy} ${px - dx},${py} ${px},${py}`;
          const off = 4.5;
          const dIn = `M${cx},${cy - off} C${cx + dx},${cy - off} ${px - dx},${py - off} ${px},${py - off}`;
          const dOut = `M${px},${py + off} C${px - dx},${py + off} ${cx + dx},${cy + off} ${cx},${cy + off}`;
          const miss = missing(n) ? ' missing' : '';
          const base = h('path.tp-link', { d, stroke: color, class: (z?.role === 'vpn' ? 'vpn' : '') + miss || null });   // VPN: dashed (secondary encoding vs WAN blue)
          const lin = h('path.tp-lane', { d: dIn, stroke: color, class: (z?.role === 'vpn' ? 'vpn' : '') + miss || null });
          const lout = h('path.tp-lane.out', { d: dOut, stroke: color, class: (z?.role === 'vpn' ? 'vpn' : '') + miss || null });
          const hit = h('path.tp-hit', { d, tabindex: -1 });
          if (onSelect) hit.addEventListener('click', () => onSelect({ type: 'link', zone: z?.name, iface: n }));
          const port = h('g.tp-port', { class: miss.trim() || null }, h('circle', { cx: px, cy: py, r: 5, fill: 'var(--scope-bg)', stroke: color, 'stroke-width': 2 }),
            h('text.tp-portlbl', { x: side === 'L' ? px + 10 : px - 10, y: py + 4, 'text-anchor': side === 'L' ? 'start' : 'end' }, n));
          gLinks.append(base, lin, lout, hit);
          links.push({ side, iface: n, zone: z?.name, color, lin, lout, port, gParts, rx: 0, tx: 0, parts: [], len: [0, 0] });
        });
        y += ch + 18;
      });
    }
    placeColumn(groups.L, 'L');
    placeColumn(groups.R, 'R');

    // Firewall node (visor with cat ears)
    const fw = h('g.tp-fw', { tabindex: onSelect ? 0 : null, role: onSelect ? 'button' : null, 'aria-label': t('tp.fw') },
      h('path.tp-ear', { d: `M${fwX + 22},${fwY + 2} L${fwX + 38},${fwY - 18} L${fwX + 54},${fwY + 2}Z` }),
      h('path.tp-ear', { d: `M${fwX + fwW - 54},${fwY + 2} L${fwX + fwW - 38},${fwY - 18} L${fwX + fwW - 22},${fwY + 2}Z` }),
      h('rect.tp-fwbody', { x: fwX, y: fwY, width: fwW, height: fwH, rx: 18, fill: 'url(#tp-fw)' }),
      h('text.tp-prompt', { x: fwX + 18, y: fwY + 40 }, '>_'),
      h('text.tp-fwname', { x: fwX + 54, y: fwY + 36 }, t('tp.fw')),
      h('text.tp-fwsub', { x: fwX + 54, y: fwY + 54 }, m.lab?.up && (m.forceLab || target.get() === 'lab') ? 'fac-fw · netns' : t('tp.engines')));
    const fwSess = h('text.tp-fwsess', { x: fwX + fwW / 2, y: fwY + fwH - 30, 'text-anchor': 'middle' }, '');
    const fwRate = h('text.tp-fwrate', { x: fwX + fwW / 2, y: fwY + fwH - 12, 'text-anchor': 'middle' }, '');
    fw.append(fwSess, fwRate);
    if (onSelect) fw.addEventListener('click', () => onSelect({ type: 'firewall' }));
    gNodes.append(fw, ...links.map((l) => l.port));

    // Internet sites column (lab)
    const siteRefs = {};
    if (sitesW) {
      const sx = 16, sy0 = H / 2 - (m.sites.length * 34 + 30) / 2;
      gNodes.append(h('text.tp-z', { x: sx, y: sy0 + 4 }, t('tp.sites')), h('text.tp-h2', { x: sx, y: sy0 + 20 }, t('tp.sitesSub')));
      m.sites.forEach((s, i) => {
        const y = sy0 + 32 + i * 34;
        const dot = h('circle.tp-sitedot', { cx: sx + 8, cy: y + 14, r: 4 });
        const g = h('g.tp-site', { dataset: { site: s.ip } }, h('rect', { x: sx, y, width: sitesW, height: 28, rx: 6 }), dot,
          h('text.tp-h1', { x: sx + 18, y: y + 12 }, s.name.length > 24 ? s.name.slice(0, 23) + '…' : s.name),
          h('text.tp-h2', { x: sx + 18, y: y + 23 }, `${s.ip} · ${s.category}`));
        if (onSelect) g.addEventListener('click', () => onSelect({ type: 'site', site: s }));
        gNodes.append(g);
        siteRefs[s.ip] = g;
      });
      const wanCard = groups.L[0];
      if (wanCard) {
        const yMid = H / 2;
        gLinks.append(h('path.tp-bracket', { d: `M${sx + sitesW + 4},${sy0 + 32} h10 V${sy0 + 32 + m.sites.length * 34 - 6} h-10 M${sx + sitesW + 14},${yMid} H${leftX}` }));
      }
    }
    svgHost.replaceChildren(svg);
    refs = { links, zoneRefs, fwSess, fwRate, siteRefs, svg };
  }

  function paintLive() {
    if (!refs) return;
    const m = model;
    const rates = m.rates || {};
    let totIn = 0;
    refs.links.forEach((l) => {
      const r = rates[l.iface] || {};
      l.rx = r.rx_bps || 0; l.tx = r.tx_bps || 0;
      totIn += l.rx;
      l.lin.setAttribute('stroke-width', lw(l.rx)); l.lout.setAttribute('stroke-width', lw(l.tx));
      l.lin.classList.toggle('idle', l.rx < 800); l.lout.classList.toggle('idle', l.tx < 800);
      syncParticles(l, 0, l.rx); syncParticles(l, 1, l.tx);
    });
    // per zone rate + sessions
    const zm = m.zm;
    const perZone = {};
    const sessions = m.sessions || [];
    sessions.forEach((s) => {
      const p = sessionPair(s, zm);
      perZone[p.from] = (perZone[p.from] || 0) + 1;
      if (p.to !== p.from) perZone[p.to] = (perZone[p.to] || 0) + 1;
    });
    Object.entries(refs.zoneRefs).forEach(([key, zr]) => {
      const rx = zr.g.ifs.reduce((a, n) => a + (rates[n]?.rx_bps || 0), 0), tx = zr.g.ifs.reduce((a, n) => a + (rates[n]?.tx_bps || 0), 0);
      zr.rate.textContent = zr.g.ifs.every((n) => m.ifNames.length && !m.ifNames.includes(n)) ? '' : `↓ ${fmtBps(rx)}   ↑ ${fmtBps(tx)}`;
      zr.sess.textContent = t('tp.sessions', { n: perZone[key] || 0 });
    });
    refs.fwSess.textContent = t('tp.sessions', { n: sessions.length });
    refs.fwRate.textContent = `Σ ${fmtBps(totIn)}`;
    // active sites
    const active = new Set(sessions.flatMap((s) => [s.orig?.dst, s.reply?.src]));
    Object.entries(refs.siteRefs).forEach(([ip, g]) => g.classList.toggle('active', active.has(ip)));
    if (!raf && !reduce()) { lastT = performance.now(); raf = requestAnimationFrame(frame); }
  }

  function syncParticles(l, lane, bps) {
    const want = reduce() ? 0 : pcount(bps);
    const arr = l.parts[lane] || (l.parts[lane] = []);
    const path = lane ? l.lout : l.lin;
    if (!l.len[lane]) {
      try { l.len[lane] = path.getTotalLength(); } catch { l.len[lane] = 0; }
      // the lane's shape, read once: reading it in every frame forced a layout per particle (about 250 layouts a second)
      l.pts = l.pts || [null, null];
      l.pts[lane] = l.len[lane] ? Array.from({ length: SAMPLES + 1 }, (_, i) => { const p = path.getPointAtLength((l.len[lane] * i) / SAMPLES); return [p.x, p.y]; }) : null;
    }
    while (arr.length < want) {
      const c = h('circle.tp-p', { r: 2.6, fill: l.color, class: lane ? 'out' : null });
      l.gParts.append(c);
      arr.push({ c, f: arr.length / Math.max(1, want) + Math.random() * 0.1 });
    }
    while (arr.length > want) arr.pop().c.remove();
    arr.speed = pspeed(bps);
  }

  function frame(now) {
    raf = 0;
    if (destroyed || !el.isConnected) return;
    if (now - lastT < FRAME_MS - 2) { raf = requestAnimationFrame(frame); return; }
    const dt = Math.min(0.1, (now - lastT) / 1000);
    lastT = now;
    let moving = 0;
    if (document.visibilityState !== 'hidden') {
      refs?.links.forEach((l) => [0, 1].forEach((lane) => {
        const arr = l.parts[lane], pts = l.pts?.[lane];
        if (!arr || !arr.length || !pts) return;
        moving += arr.length;
        arr.forEach((p) => {
          p.f = (p.f + dt * arr.speed) % 1;
          const x = p.f * SAMPLES, i = Math.floor(x), k = x - i, a = pts[i], b = pts[Math.min(SAMPLES, i + 1)];
          p.c.setAttribute('cx', (a[0] + (b[0] - a[0]) * k).toFixed(1)); p.c.setAttribute('cy', (a[1] + (b[1] - a[1]) * k).toFixed(1));
          p.c.setAttribute('opacity', (Math.sin(p.f * Math.PI) * 0.9 + 0.1).toFixed(2));
        });
      }));
    } else moving = 1;
    // nothing moves (no traffic): no frames at all until the next sample brings particles (paint() starts the loop again)
    if (moving) raf = requestAnimationFrame(frame);
  }

  function update(patch) {
    Object.assign(model, patch);
    const m = model;
    if (!m.cfg) return;
    if (patch.cfg || patch.ifaces || patch.lab || !m.zm) {
      m.zm = zoneModel(m.cfg, m.ifaces || [], m.lab);
      const labOn = m.lab?.up && (m.forceLab || target.get() === 'lab');
      const fwNode = labOn ? m.lab.topology.nodes.find((n) => n.role === 'firewall') : null;
      m.ifNames = fwNode ? fwNode.interfaces.map((i) => i.name) : (m.ifaces || []).map((i) => i.name).filter((n) => n !== 'lo');
      m.hosts = labOn ? fwNode.interfaces.map((i) => {
        const n = m.lab.topology.nodes.find((x) => x.id === i.peer);
        return n ? { id: n.id, label: n.label, ip: n.ip, services: n.services, iface: i.name } : null;
      }).filter(Boolean) : [];
      m.sites = labOn ? (m.lab.topology.nodes.find((n) => n.role === 'sites')?.sites || []) : [];
    }
    const s = sig(m);
    if (s !== lastSig) { lastSig = s; build(); }
    paintLive();
  }

  return {
    el, update,
    destroy() { destroyed = true; cancelAnimationFrame(raf); raf = 0; },
    model: () => model,
  };
}

/** Fetches config/interfaces/lab once, then follows live throughput + sessions until ctx cleanup. */
export async function mountLiveTopology(ctx, { compact = false, onSelect } = {}) {
  const topo = createTopology({ compact, onSelect });
  ctx.onCleanup(() => topo.destroy());
  const tq = '?target=' + target.get();
  const [cfg, ifaces, lab] = await Promise.all([api.get('/config'), api.get('/interfaces' + tq).catch(() => []),
    target.get() === 'lab' ? api.get('/lab').catch(() => null) : null]);
  topo.update({ cfg, ifaces, lab });
  ctx.onCleanup(live.subscribe('throughput', (d) => topo.update({ rates: d.rates })));
  ctx.onCleanup(live.subscribe('sessions', (d) => topo.update({ sessions: d.sessions })));
  return topo;
}
export { appOf };
