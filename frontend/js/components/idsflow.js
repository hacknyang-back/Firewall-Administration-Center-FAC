/* IDS/IPS process visualization: the six stations of the Suricata pipeline with live counters, an
 * animated token track and an honest IDS-vs-inline-IPS mode panel. Data: GET /api/security/ids/pipeline.
 *
 * Usage
 *   const flow = idsFlow({ onStage: (id) => ... });
 *   el.append(flow.el);
 *   flow.update(pipeline, { nfqueue: capability.nfqueue, configuredMode: status.configured.mode });
 *   flow.destroy();
 *
 * Stations: capture -> decode -> detect -> alert -> respond -> enforce. Every number is the engine's own
 * counter (Suricata stats via EVE / unix socket, FAC event store, nft rule counters). Deltas between polls
 * drive the token track: packet tokens enter at capture and fade after detect (passed); alert deltas carry
 * pink tokens to "alert"; block deltas carry red tokens through "respond" into "enforce".
 * Motion stops under prefers-reduced-motion and while the tab is hidden; counters stay.
 */
import { h, t, registerStrings } from '../core.js';
import { icon } from './icons.js';
import { fmtCompact, fmtBytes } from './ui.js';
const put = (el, ...k) => el.replaceChildren(...k.flat().filter((x) => x != null && x !== false));
const reduce = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

registerStrings('ko', {
  'idf.capture': '수집', 'idf.decode': '디코드', 'idf.detect': '탐지', 'idf.alert': '경보', 'idf.respond': '대응', 'idf.enforce': '차단 집행',
  'idf.captureIds': 'AF_PACKET 복사본', 'idf.captureIps': 'NFQUEUE 인라인', 'idf.decodeSub': '패킷 → 프로토콜', 'idf.detectSub': '규칙 매칭', 'idf.alertSub': 'EVE → 이벤트 저장소',
  'idf.respondSub': '능동 대응', 'idf.enforceSub': 'nft 차단 세트',
  'idf.packets': '패킷', 'idf.drops': '커널 드롭', 'idf.bytes': '바이트', 'idf.invalid': '잘못된 패킷', 'idf.rules': '로드된 규칙', 'idf.failed': '실패', 'idf.flows': '활성 플로우',
  'idf.alerts1h': '경보(1시간)', 'idf.appHits': '앱 탐지', 'idf.engineAlerts': '엔진 누적', 'idf.blocks1h': '격리(1시간)', 'idf.blocksActive': '격리 중', 'idf.arOn': '능동 대응 켜짐', 'idf.arOff': '능동 대응 꺼짐',
  'idf.dropped': '차단된 패킷', 'idf.appDrops': '앱 규칙 적중', 'idf.ifaces': '감시 인터페이스',
  'idf.modeIds': 'IDS: 복사본 검사', 'idf.modeIps': 'IPS: 인라인 검사', 'idf.modeIdsText': '패킷은 방화벽을 그대로 지나가고, Suricata는 복사본을 봅니다. 첫 공격 패킷은 통과하지만 경보 직후 능동 대응이 공격자 주소(fac_block)나 PC와 서버의 짝(fac_cut)을 세트에 넣어 이후 트래픽을 막습니다.',
  'idf.modeIpsText': '정책에서 IPS를 켠 연결은 NFQUEUE로 Suricata를 거친 뒤에만 지나갑니다. drop 규칙에 걸린 패킷은 그 자리에서 버려집니다.',
  'idf.active': '사용 중', 'idf.nfqMissing': '이 커널에는 nft queue 모듈이 없어 인라인 IPS를 쓸 수 없습니다 → IDS + 능동 대응으로 동작 (VMware에서 검증)', 'idf.nfqOk': 'NFQUEUE 사용 가능',
  'idf.fallback': 'IPS를 설정했지만 NFQUEUE가 없어 IDS로 동작 중', 'idf.stopped': '엔진이 실행 중이 아닙니다', 'idf.fwPath': '방화벽 forward 경로', 'idf.copy': '복사', 'idf.gate': 'fac_block·fac_cut 차단',
  'idf.verdict': '판정', 'idf.suricata': 'Suricata', 'idf.inflight': '최근 변화', 'idf.since': '직전 조회 대비',
});
registerStrings('en', {
  'idf.capture': 'Capture', 'idf.decode': 'Decode', 'idf.detect': 'Detect', 'idf.alert': 'Alert', 'idf.respond': 'Respond', 'idf.enforce': 'Enforce',
  'idf.captureIds': 'AF_PACKET copy', 'idf.captureIps': 'NFQUEUE inline', 'idf.decodeSub': 'packets → protocols', 'idf.detectSub': 'rule matching', 'idf.alertSub': 'EVE → event store',
  'idf.respondSub': 'active response', 'idf.enforceSub': 'nft block sets',
  'idf.packets': 'packets', 'idf.drops': 'kernel drops', 'idf.bytes': 'bytes', 'idf.invalid': 'invalid', 'idf.rules': 'rules loaded', 'idf.failed': 'failed', 'idf.flows': 'active flows',
  'idf.alerts1h': 'alerts (1 h)', 'idf.appHits': 'app hits', 'idf.engineAlerts': 'engine total', 'idf.blocks1h': 'quarantined (1 h)', 'idf.blocksActive': 'quarantined now', 'idf.arOn': 'active response on', 'idf.arOff': 'active response off',
  'idf.dropped': 'packets dropped', 'idf.appDrops': 'app rule hits', 'idf.ifaces': 'monitored interfaces',
  'idf.modeIds': 'IDS: inspect a copy', 'idf.modeIps': 'IPS: inspect inline', 'idf.modeIdsText': 'Packets keep crossing the firewall while Suricata inspects a copy. The first attack packet gets through; right after the alert, active response puts the attacker (fac_block) or the pair of a PC and a server (fac_cut) into a set and later traffic is dropped.',
  'idf.modeIpsText': 'Connections of policies with IPS on pass only after Suricata returns a verdict through NFQUEUE. A packet that matches a drop rule is discarded on the spot.',
  'idf.active': 'active', 'idf.nfqMissing': 'This kernel has no nft queue module, so inline IPS is unavailable → running IDS + active response (verify on VMware)', 'idf.nfqOk': 'NFQUEUE available',
  'idf.fallback': 'IPS is configured, but without NFQUEUE the engine runs as IDS', 'idf.stopped': 'The engine is not running', 'idf.fwPath': 'firewall forward path', 'idf.copy': 'copy', 'idf.gate': 'fac_block / fac_cut drop',
  'idf.verdict': 'verdict', 'idf.suricata': 'Suricata', 'idf.inflight': 'recent change', 'idf.since': 'since last poll',
});

export const IDS_STAGES = ['capture', 'decode', 'detect', 'alert', 'respond', 'enforce'];
const ICON = { capture: 'capture', decode: 'layers', detect: 'inspect', alert: 'alert', respond: 'bolt', enforce: 'shield' };
const sum = (o) => Object.values(o || {}).reduce((a, b) => a + (Number(b) || 0), 0);

/* ------------------------------------------------------------------ mode diagrams */
function modeDiagram(kind) {
  // small schematic: the forward path line and how Suricata relates to it
  const W = 300, H = 74;
  const g = [];
  if (kind === 'ids') {
    g.push(h('line', { x1: 8, y1: 20, x2: 292, y2: 20, class: 'md-path' }),
      h('path', { d: 'M70,20 L70,52', class: 'md-copy' }),
      h('rect', { x: 40, y: 50, width: 96, height: 20, rx: 5, class: 'md-box' }),
      h('text', { x: 88, y: 64, 'text-anchor': 'middle', class: 'md-t' }, t('idf.suricata')),
      h('path', { d: 'M136,60 L214,60 L214,28', class: 'md-ar' }),
      h('rect', { x: 196, y: 12, width: 36, height: 16, rx: 3, class: 'md-gate' }),
      h('text', { x: 242, y: 50, class: 'md-t2' }, t('idf.respond')),
      h('text', { x: 76, y: 42, class: 'md-t2' }, t('idf.copy')));
  } else {
    g.push(h('path', { d: 'M8,20 L100,20 L112,52 L188,52 L200,20 L292,20', class: 'md-path' }),
      h('rect', { x: 104, y: 44, width: 92, height: 22, rx: 5, class: 'md-box' }),
      h('text', { x: 150, y: 59, 'text-anchor': 'middle', class: 'md-t' }, 'NFQUEUE'),
      h('text', { x: 206, y: 46, class: 'md-t2' }, t('idf.verdict')),
      h('path', { d: 'M150,66 L150,72', class: 'md-drop' }));
  }
  return h('svg.md-svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: H, role: 'img', 'aria-label': kind === 'ids' ? t('idf.modeIds') : t('idf.modeIps') },
    h('defs', h('marker', { id: 'mdarr-' + kind, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' }, h('path', { d: 'M0,0 L10,5 L0,10 z', class: 'md-head' }))),
    g);
}

/* ------------------------------------------------------------------ component */
export function idsFlow({ onStage } = {}) {
  const stations = {};
  const row = h('ol.idf-row');
  IDS_STAGES.forEach((id, i) => {
    const big = h('span.idf-big');
    const delta = h('span.idf-delta');
    const lines = h('div.idf-lines');
    const sub = h('span.idf-sub');
    const b = h(onStage ? 'button.idf-st' : 'div.idf-st', { type: onStage ? 'button' : null, dataset: { stage: id }, onclick: onStage ? () => onStage(id) : null },
      h('span.idf-n', String(i + 1)),
      h('span.idf-head', h('span.idf-ic', icon(ICON[id])), h('span.idf-name', t('idf.' + id))),
      sub, h('span.idf-num', big, delta), lines);
    stations[id] = { b, big, delta, lines, sub };
    row.append(h('li', b));
  });
  const track = h('div.idf-track', { 'aria-hidden': 'true' });
  const trackSvg = h('svg', { width: '100%', height: 30 });
  track.append(trackSvg);
  const banner = h('div.idf-banner');
  const modes = h('div.idf-modes');
  const el = h('div.idsflow', banner, h('div.idf-rail', track, row), modes);

  let prev = null, tokens = [], raf = null, W = 0, lastDraw = 0;
  const ro = new ResizeObserver(() => { W = track.clientWidth; drawTrack(); });
  ro.observe(track);

  const cx = (i) => ((i + 0.5) / IDS_STAGES.length) * W;
  function drawTrack() {
    W = track.clientWidth || W;
    if (!W) return;
    const base = [h('line', { x1: cx(0), x2: cx(5), y1: 15, y2: 15, class: 'idf-line' })];
    IDS_STAGES.forEach((id, i) => base.push(h('circle', { cx: cx(i), cy: 15, r: 5, class: 'idf-dot', dataset: { stage: id } })));
    trackSvg.replaceChildren(...base, ...tokens.map((tk) => tk.node));
  }

  // token: { from, to, color, start, dur, node }
  function spawn(kind, n, delay = 0) {
    if (reduce() || document.visibilityState === 'hidden') return;
    const plan = kind === 'pkt' ? [0, 2.2] : kind === 'alert' ? [0, 3] : [0, 5];
    for (let k = 0; k < n; k++) {
      const node = h('circle', { r: kind === 'pkt' ? 3 : 4.5, class: 'idf-tok k-' + kind, cy: 15, cx: -10 });
      tokens.push({ kind, from: plan[0], to: plan[1], start: performance.now() + delay + k * (kind === 'pkt' ? 140 : 380), dur: kind === 'pkt' ? 1500 : kind === 'alert' ? 2100 : 3200, node });
    }
    drawTrack();
    if (!raf) raf = requestAnimationFrame(step);
  }
  function step(now) {
    raf = null;
    if (!el.isConnected) { tokens = []; return; }
    tokens = tokens.filter((tk) => {
      const p = (now - tk.start) / tk.dur;
      if (p < 0) { tk.node.setAttribute('cx', -10); return true; }
      if (p >= 1) { tk.node.remove(); return false; }
      const pos = tk.from + (tk.to - tk.from) * easeInOut(p);
      tk.node.setAttribute('cx', (((pos + 0.5) / IDS_STAGES.length) * W).toFixed(1));
      tk.node.setAttribute('opacity', tk.kind === 'pkt' && p > 0.75 ? ((1 - p) / 0.25).toFixed(2) : '1');
      return true;
    });
    if (tokens.length) raf = requestAnimationFrame(step);
    lastDraw = now;
  }
  const easeInOut = (x) => (x < 0.5 ? 2 * x * x : 1 - Math.pow(-2 * x + 2, 2) / 2);

  function line(label, value, cls) { return h('div.idf-l', { class: cls || null }, h('span', label), h('b', value)); }

  function update(p, { nfqueue, configuredMode } = {}) {
    if (!p) return;
    const S = Object.fromEntries((p.stages || []).map((s) => [s.id, s]));
    const cap = S.capture || {}, dec = S.decode || {}, det = S.detect || {}, al = S.alert || {}, rs = S.respond || {}, en = S.enforce || {};
    const ips = p.mode === 'ips';
    const enfPk = sum(en.set_counters);
    const appPk = Object.entries(en.app_counters || {}).filter(([k]) => k !== 'fac:app:jump').reduce((a, [, v]) => a + (Number(v) || 0), 0);
    const cur = { pkt: dec.packets ?? cap.packets ?? 0, alerts: (al.engine_alerts ?? 0), alerts1h: al.alerts_1h ?? 0, blocks: rs.blocks_1h ?? 0, enf: enfPk };
    const vals = {
      capture: [cap.packets, [line(t('idf.drops'), fmtCompact(cap.drops ?? 0), cap.drops ? 'warn' : null), h('div.idf-ifs', (cap.interfaces || []).map((x) => h('span', x)))]],
      decode: [dec.packets, [line(t('idf.bytes'), fmtBytes(dec.bytes)), line(t('idf.invalid'), fmtCompact(dec.invalid ?? 0))]],
      detect: [det.rules_loaded, [line(t('idf.failed'), fmtCompact(det.rules_failed ?? 0), det.rules_failed ? 'warn' : null), line(t('idf.flows'), fmtCompact(det.flows_active ?? 0))]],
      alert: [al.alerts_1h, [line(t('idf.appHits'), fmtCompact(al.app_hits_1h ?? 0)), line(t('idf.engineAlerts'), fmtCompact(al.engine_alerts ?? 0))]],
      respond: [rs.blocks_active, [line(rs.active_response ? t('idf.arOn') : t('idf.arOff'), rs.active_response ? '●' : '○', rs.active_response ? 'ok' : 'warn'), line(t('idf.blocks1h'), fmtCompact(rs.blocks_1h ?? 0))]],
      enforce: [enfPk, Object.entries(en.set_counters || {}).map(([k, v]) => line(k.replace('fac:ips:', ''), fmtCompact(v))).concat(appPk ? [line(t('idf.appDrops'), fmtCompact(appPk))] : [])],
    };
    const subs = { capture: ips ? t('idf.captureIps') : (cap.label || t('idf.captureIds')), decode: t('idf.decodeSub'), detect: t('idf.detectSub'), alert: t('idf.alertSub'),
      respond: t('idf.respondSub'), enforce: t('idf.enforceSub') };
    const unit = { capture: t('idf.packets'), decode: t('idf.packets'), detect: t('idf.rules'), alert: t('idf.alerts1h'), respond: t('idf.blocksActive'), enforce: t('idf.dropped') };
    IDS_STAGES.forEach((id) => {
      const s = stations[id];
      const [v, ls] = vals[id];
      s.big.textContent = v == null ? '–' : fmtCompact(v);
      s.big.title = unit[id];
      s.sub.textContent = subs[id];
      put(s.lines, h('div.idf-unit', unit[id]), ls);
      s.b.classList.toggle('idle', !p.running);
    });
    // deltas -> tokens
    if (prev && p.running) {
      const dp = Math.max(0, cur.pkt - prev.pkt), da = Math.max(0, cur.alerts - prev.alerts, cur.alerts1h - prev.alerts1h), db = Math.max(0, cur.blocks - prev.blocks), de = Math.max(0, cur.enf - prev.enf);
      const mark = (id, d) => { const s = stations[id]; s.delta.textContent = d ? '+' + fmtCompact(d) : ''; if (d) { s.b.classList.remove('pulse'); void s.b.offsetWidth; s.b.classList.add('pulse'); } };
      mark('capture', Math.max(0, (cap.packets ?? 0) - (prev.cap ?? 0))); mark('decode', dp); mark('alert', da); mark('respond', db); mark('enforce', de); mark('detect', 0);
      if (dp) spawn('pkt', Math.min(7, Math.ceil(Math.log2(dp + 1))));
      if (da) spawn('alert', Math.min(4, da), 300);
      if (db || de) spawn('block', Math.min(3, Math.max(db, de ? 1 : 0)), 700);
    }
    prev = { ...cur, cap: cap.packets ?? 0 };
    // banner + modes
    const nfqOk = nfqueue ? !!nfqueue.available : null;
    const fallback = configuredMode === 'ips' && p.mode !== 'ips';
    put(banner,
      !p.running ? h('div.idf-warn', icon('alert'), t('idf.stopped')) : null,
      fallback ? h('div.idf-warn', icon('alert'), t('idf.fallback')) : null);
    put(modes,
      h('div.idf-mode', { class: !ips ? 'on' : null, dataset: { mode: 'ids' } },
        h('div.idf-mode-h', h('b', t('idf.modeIds')), !ips ? h('span.idf-pill', t('idf.active')) : null), modeDiagram('ids'), h('p', t('idf.modeIdsText'))),
      h('div.idf-mode', { class: [ips ? 'on' : null, nfqOk === false ? 'na' : null], dataset: { mode: 'ips' } },
        h('div.idf-mode-h', h('b', t('idf.modeIps')), ips ? h('span.idf-pill', t('idf.active')) : null,
          nfqOk === true ? h('span.capb.ok', h('span.capb-i', '✓'), t('idf.nfqOk')) : null),
        modeDiagram('ips'), h('p', nfqOk === false ? t('idf.nfqMissing') : t('idf.modeIpsText'))));
  }

  return {
    el, update,
    destroy() { ro.disconnect(); if (raf) cancelAnimationFrame(raf); tokens = []; },
    pulse: (kind = 'pkt', n = 3) => spawn(kind, n),
  };
}
