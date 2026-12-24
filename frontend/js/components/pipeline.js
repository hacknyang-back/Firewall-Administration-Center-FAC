/* Packet flow & policy evaluation visualizer (netfilter pipeline) + IDS/IPS inspection mini-visual.
 *
 * createPipeline({ policies, onStage })
 *   -> { el, setResult(sim), overlay(probe), clear(), replay(), select(stageKey) }
 *   sim     = POST /api/simulate response { verdict, reason, steps:[{stage,hook,rule,detail,packet,changed,evaluated,verdict,out_if}], original, final }
 *   probe   = POST /api/lab/probe response { result:{ok,reply,error,ms}, rule_hits:[{rule,chain,packets}], conntrack:[...] }
 *   policies (optional) = cfg.policies, so the forward ladder can show rules never evaluated (after the first match)
 *   The stage rail animates stage by stage (520 ms each; instant under prefers-reduced-motion).
 *   overlay() marks every stage whose kernel counter moved ("measured") and flags mismatches between
 *   the prediction and the real rule hits (e.g. predicted #30 but the kernel hit #90).
 *
 * compareProbe(sim, probe) -> { measured:{stage: rule}, mismatches:[{stage, predicted, measured, text}] }  (pure)
 *
 * inspectionFlow()  -> { el, update({ queued, alerts, blocked, passed, engine:'running'|'stopped'|'missing', last }) }
 *   packet -> AF_PACKET copy (IDS) | NFQUEUE (inline IPS, only when status.configured.effective_mode == 'ips')
 *   -> Suricata inspect -> verdict (pass / alert / drop); a token runs when counts change.
 */
import { h, t, registerStrings } from '../core.js';
import { icon } from './icons.js';
import { natViz } from './natviz.js';
import { endpoint } from './eventfeed.js';
const put = (el, ...k) => el.replaceChildren(...k.flat().filter((x) => x != null && x !== false));

registerStrings('ko', {
  'pl.ingress': '수신', 'pl.conntrack': '연결 추적', 'pl.dnat': 'DNAT', 'pl.routing': '라우팅', 'pl.filter': '필터 정책', 'pl.snat': 'SNAT', 'pl.egress': '송신',
  'pl.ladder': 'forward 정책 평가 (첫 일치 우선)', 'pl.skip': '건너뜀', 'pl.match': '일치', 'pl.notEval': '평가 안 함', 'pl.notEvalWhy': '앞에서 이미 일치',
  'pl.defaultDrop': '기본 정책: 차단', 'pl.measured': '실측', 'pl.predicted': '예측', 'pl.mismatch': '불일치', 'pl.agree': '예측과 실측이 일치합니다',
  'pl.mismatchText': '예측 {p}, 커널 {m}', 'pl.verdictLocal': '방화벽 자신(INPUT)', 'pl.idle': '패킷을 보내면 여기서 단계별로 따라갑니다.',
  'pl.realOk': '실제 연결 성공', 'pl.realFail': '실제 연결 실패', 'pl.predAcceptFail': '허용으로 예측했지만 실제 연결은 실패했습니다', 'pl.predDropOk': '차단으로 예측했지만 실제로 연결되었습니다',
  'pl.noHit': '카운터 변화 없음', 'pl.ctTuple': '커널 conntrack 튜플', 'pl.notReached': '도달하지 않음',
  'if.packet': '패킷', 'if.queue': 'NFQUEUE', 'if.inspect': 'Suricata 검사', 'if.verdict': '판정', 'if.pass': '통과', 'if.alert': '경보', 'if.drop': '차단',
  'if.copy': 'AF_PACKET 복사본', 'if.engineRunning': '엔진 실행 중', 'if.engineStopped': '엔진 중지: 페일오픈', 'if.engineMissing': '엔진 미설치: 페일오픈',
});
registerStrings('en', {
  'pl.ingress': 'Ingress', 'pl.conntrack': 'Conntrack', 'pl.dnat': 'DNAT', 'pl.routing': 'Routing', 'pl.filter': 'Filter policy', 'pl.snat': 'SNAT', 'pl.egress': 'Egress',
  'pl.ladder': 'Forward policy evaluation (first match wins)', 'pl.skip': 'skip', 'pl.match': 'match', 'pl.notEval': 'not evaluated', 'pl.notEvalWhy': 'an earlier rule matched',
  'pl.defaultDrop': 'Default policy: drop', 'pl.measured': 'measured', 'pl.predicted': 'predicted', 'pl.mismatch': 'mismatch', 'pl.agree': 'Prediction and kernel agree',
  'pl.mismatchText': 'predicted {p}, kernel {m}', 'pl.verdictLocal': 'Firewall itself (INPUT)', 'pl.idle': 'Send a packet to follow it here, stage by stage.',
  'pl.realOk': 'Real connection succeeded', 'pl.realFail': 'Real connection failed', 'pl.predAcceptFail': 'Predicted accept, but the real connection failed', 'pl.predDropOk': 'Predicted drop, but the real connection went through',
  'pl.noHit': 'no counter moved', 'pl.ctTuple': 'Kernel conntrack tuple', 'pl.notReached': 'not reached',
  'if.packet': 'Packet', 'if.queue': 'NFQUEUE', 'if.inspect': 'Suricata inspect', 'if.verdict': 'Verdict', 'if.pass': 'pass', 'if.alert': 'alert', 'if.drop': 'drop',
  'if.copy': 'AF_PACKET copy', 'if.engineRunning': 'engine running', 'if.engineStopped': 'engine stopped: fail-open', 'if.engineMissing': 'engine not installed: fail-open',
});

export const STAGES = [
  ['ingress', 'ingress', 'iif'], ['conntrack', 'conntrack', 'prerouting'], ['dnat', 'dnat', 'prerouting'], ['routing', 'routing', 'fib'],
  ['filter', 'filter', 'forward'], ['snat', 'snat', 'postrouting'], ['egress', 'egress', 'oif']];
const reduce = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
const polId = (rule) => (rule && /^fac:pol:(\d+)/.exec(rule)?.[1]) || null;
const ruleLabel = (r) => (!r ? '–' : r.replace(/^fac:pol:/, '#').replace(/^fac:nat:/, 'NAT #').replace(/^fac:sys:/, ''));

export function compareProbe(sim, probe) {
  const hits = (probe?.rule_hits || []).filter((x) => x.packets > 0);
  const measured = {};
  hits.forEach((x) => {
    if (/^fac:nat:/.test(x.rule)) measured[x.chain === 'postrouting' ? 'snat' : 'dnat'] = x.rule;
    else if (/^fac:pol:/.test(x.rule) && (x.chain === 'forward' || x.chain === 'input')) measured.filter = measured.filter || x.rule;
    else if (/fwd-default|in-default/.test(x.rule)) measured.filter = measured.filter || x.rule;
    else if (x.rule === 'fac:sys:est' || x.rule === 'fac:sys:in-est') measured.conntrack = x.rule;
  });
  const mismatches = [];
  const step = (k) => sim?.steps?.find((s) => s.stage === k);
  ['dnat', 'filter', 'snat'].forEach((k) => {
    const p = step(k)?.rule || (k === 'filter' && sim?.verdict === 'drop' && !step(k)?.rule ? 'fac:sys:fwd-default' : null);
    const m = measured[k] || null;
    if (k === 'snat' && p && /masq|nat/.test(p) && !m) return;   // SNAT counters only move on the first packet of new flows
    if ((p || m) && p !== m && !(k === 'filter' && !p && !m)) mismatches.push({ stage: k, predicted: p, measured: m, text: t('pl.mismatchText', { p: ruleLabel(p), m: m ? ruleLabel(m) : t('pl.noHit') }) });
  });
  const ok = probe?.result?.ok;
  if (sim && ok != null) {
    if (sim.verdict === 'accept' && !ok) mismatches.push({ stage: 'egress', text: t('pl.predAcceptFail') });
    if ((sim.verdict === 'drop' || sim.verdict === 'reject') && ok) mismatches.push({ stage: 'filter', text: t('pl.predDropOk') });
  }
  return { measured, mismatches };
}

export function createPipeline({ policies = null, onStage } = {}) {
  let sim = null, probe = null, cmp = null, sel = null, timer = null, shown = 0;
  const rail = h('ol.pl-rail');
  const stageEls = STAGES.map(([k, ic, hook]) => {
    const meta = h('span.pl-meta');
    const badges = h('span.pl-badges');
    const b = h('button.pl-node', { type: 'button', 'aria-label': t('pl.' + k), onclick: () => select(k) },
      h('span.pl-ic', icon(ic)), h('span.pl-name', t('pl.' + k)), h('span.pl-hook', hook), meta, badges);
    const li = h('li.pl-stage', { dataset: { stage: k } }, b);
    li._meta = meta; li._badges = badges;
    rail.append(li);
    return li;
  });
  const capsule = h('div.pl-capsule', { 'aria-hidden': 'true' });
  const railWrap = h('div.pl-railwrap', rail, capsule);
  const verdict = h('div.pl-verdict');
  const ladder = h('div.pl-ladder');
  const detail = h('div.pl-detail');
  const nat = h('div.pl-nat');
  const real = h('div.pl-real');
  const el = h('div.pipeline2', h('div.pl-top', railWrap, verdict), h('div.pl-body', h('div.pl-left', ladder), h('div.pl-right', detail, nat, real)));

  const stepOf = (k) => sim?.steps?.find((s) => s.stage === k);

  function paintStages() {
    STAGES.forEach(([k], i) => {
      const li = stageEls[i];
      const st = stepOf(k);
      const reached = !!st && i < shown;
      li.className = 'pl-stage';
      if (sim && !st && i < shown) li.classList.add('skipped');
      if (reached) li.classList.add('lit');
      if (reached && st.changed) li.classList.add('changed');
      if (reached && st.verdict) li.classList.add('v-' + st.verdict);
      if (sel === k) li.classList.add('sel');
      const mm = cmp?.mismatches.find((x) => x.stage === k);
      if (mm) li.classList.add('mismatch');
      if (cmp?.measured[k]) li.classList.add('measured');
      li._meta.textContent = !sim ? '' : !st ? t('pl.notReached') : st.rule ? ruleLabel(st.rule) : st.out_if ? '→ ' + st.out_if : k === 'conntrack' ? (st.detail.match(/state (\w+)/)?.[1] || '') : k === 'ingress' ? st.detail.match(/on (\S+)/)?.[1] || '' : '';
      put(li._badges, cmp?.measured[k] ? h('span.pl-b.m', { title: cmp.measured[k] }, t('pl.measured')) : null, mm ? h('span.pl-b.x', t('pl.mismatch')) : null);
    });
    // capsule follows the last lit stage
    const last = Math.min(shown, STAGES.length) - 1;
    const target = stageEls[last];
    if (sim && target) {
      const st = stepOf(STAGES[last][0]) || sim.steps.at(-1);
      const p = st?.packet || sim.original;
      capsule.style.opacity = 1;
      capsule.classList.toggle('chg', !!st?.changed);
      put(capsule, h('b', (p.proto || '').toUpperCase()), ` ${endpoint(p.src, p.sport)} → ${endpoint(p.dst, p.dport)}`);
      const cw = capsule.offsetWidth || 260, rw = rail.offsetWidth || 800;
      const x = Math.max(0, Math.min(rw - cw, target.offsetLeft + target.offsetWidth / 2 - cw / 2));
      capsule.style.transform = `translateX(${x}px)`;
    } else { capsule.style.opacity = 0; }
  }

  function paintLadder() {
    const fst = stepOf('filter');
    const evals = fst?.evaluated || [];
    const all = policies ? policies.filter((p) => p.enabled !== false) : evals.map((e) => ({ id: e.policy, name: e.name }));
    const matchIdx = evals.findIndex((e) => e.match);
    const measuredPol = polId(cmp?.measured.filter);
    const reachedFilter = fst && STAGES.findIndex(([k]) => k === 'filter') < shown;
    put(ladder, h('div.pl-lhead', icon('filter'), t('pl.ladder')),
      h('ol.pl-rules', all.map((p, i) => {
        const e = evals.find((x) => x.policy === p.id);
        const state = !reachedFilter ? 'idle' : e ? (e.match ? 'match' : 'skip') : (matchIdx >= 0 ? 'ne' : 'idle');
        const isMeasured = measuredPol && String(p.id) === measuredPol;
        const mm = isMeasured && state !== 'match' && cmp?.mismatches.some((x) => x.stage === 'filter');
        return h('li.pl-rule', { class: [`s-${state}`, isMeasured ? 'measured' : null, mm ? 'mismatch' : null], style: { '--i': i } },
          h('span.pl-ix', String(i + 1)), h('span.pl-id', '#' + p.id), h('span.pl-rname', p.name),
          p.src_zone ? h('span.pl-zones', `${p.src_zone} → ${p.dst_zone}`) : null,
          p.action ? h('span.chip', { class: p.action }, t('action.' + p.action)) : null,
          h('span.pl-why', state === 'match' ? t('pl.match') : state === 'skip' ? e.why : state === 'ne' ? t('pl.notEvalWhy') : ''),
          isMeasured ? h('span.pl-b.m', t('pl.measured')) : null);
      }),
      h('li.pl-rule.default', { class: [reachedFilter && matchIdx < 0 && sim?.verdict === 'drop' ? 's-match' : 's-idle', cmp?.measured.filter && /default/.test(cmp.measured.filter) ? 'measured' : null] },
        h('span.pl-ix', '∞'), h('span.pl-id', '*'), h('span.pl-rname', t('pl.defaultDrop')), h('span.chip.drop', t('action.drop')),
        cmp?.measured.filter && /default/.test(cmp.measured.filter) ? h('span.pl-b.m', t('pl.measured')) : null)));
  }

  function paintDetail() {
    if (!sim) { put(detail, h('p.pl-idle', t('pl.idle'))); verdict.replaceChildren(); nat.replaceChildren(); return; }
    const done = shown >= STAGES.length;
    put(verdict, done ? h('div.pl-v', { class: 'v-' + sim.verdict },
      h('span.pl-vlbl', t('pl.predicted')), h('strong', sim.verdict === 'local' ? t('pl.verdictLocal') : t('action.' + sim.verdict)), h('span.pl-vwhy', sim.reason)) : null);
    const k = sel || 'filter';
    const st = stepOf(k);
    put(detail, h('div.pl-dhead', h('strong', t('pl.' + k)), st?.hook && st.hook !== '-' ? h('span.tag', 'hook ' + st.hook) : null, st?.rule ? h('span.tag', st.rule) : null),
      h('p', st ? st.detail : t('pl.notReached')));
    if (done) {
      const changed = sim.steps.some((s) => s.changed);
      put(nat, natViz({ before: sim.original, after: sim.final, stage: changed ? sim.steps.filter((s) => s.changed).map((s) => s.stage.toUpperCase()).join(' + ') : null, compact: true }));
    } else nat.replaceChildren();
  }

  function paintReal() {
    if (!probe) { real.replaceChildren(); return; }
    const r = probe.result || {};
    const ct = (probe.conntrack || [])[0];
    put(real, h('div.pl-realhead', h('span.chip', { class: r.ok ? 'ok' : 'bad' }, r.ok ? t('pl.realOk') : t('pl.realFail')),
      h('span.faint', r.error || (r.ms != null ? r.ms + ' ms' : '')), h('span.grow'),
      cmp && !cmp.mismatches.length ? h('span.chip.ok', t('pl.agree')) : null),
    cmp?.mismatches.length ? h('ul.pl-mm', cmp.mismatches.map((m) => h('li', icon('alert'), h('b', t('pl.' + m.stage)), ' ', m.text))) : null,
    ct ? h('div', h('div.pl-sub', t('pl.ctTuple')), natViz({ before: { ...ct.orig, proto: ct.proto }, after: { src: ct.reply.dst, sport: ct.reply.dport, dst: ct.reply.src, dport: ct.reply.sport, proto: ct.proto },
      stage: [ct.dnat ? 'DNAT' : null, ct.snat ? 'SNAT' : null].filter(Boolean).join(' + ') || null, compact: true })) : null);
  }

  function paint() { paintStages(); paintLadder(); paintDetail(); paintReal(); }
  function select(k) { sel = k; paint(); onStage && onStage(k, stepOf(k)); }

  function play() {
    clearInterval(timer);
    shown = 0; sel = null; paint();
    if (reduce()) { shown = STAGES.length; sel = stepOf('filter') ? 'filter' : null; paint(); return; }
    timer = setInterval(() => {
      shown++;
      const k = STAGES[Math.min(shown, STAGES.length) - 1][0];
      if (stepOf(k)) sel = k;
      paint();
      if (shown >= STAGES.length) { clearInterval(timer); sel = stepOf('filter') ? 'filter' : sel; paint(); }
    }, 480);
  }

  paint();
  return {
    el,
    setResult(s) { sim = s; probe = null; cmp = null; play(); },
    overlay(p) { probe = p; cmp = compareProbe(sim, p); shown = STAGES.length; paint(); },
    clear() { clearInterval(timer); sim = null; probe = null; cmp = null; shown = 0; paint(); },
    replay: play,
    select,
    destroy() { clearInterval(timer); },
    state: () => ({ sim, probe, cmp }),
  };
}

/* ------------------------------------------------------------------ IDS / IPS inspection mini-visual */
export function inspectionFlow() {
  const n = { queued: h('b'), alerts: h('b'), blocked: h('b'), passed: h('b') };
  const qLabel = h('span', t('if.copy'));
  const engine = h('span.if-engine');
  const token = h('span.if-token');
  const el = h('div.inspect-flow', { role: 'img', 'aria-label': `${t('if.packet')} → ${t('if.inspect')} → ${t('if.verdict')}` },
    h('div.if-track',
      h('div.if-node', icon('ingress'), h('span', t('if.packet'))),
      h('div.if-edge', qLabel, n.queued),
      h('div.if-node.core', icon('inspect'), h('span', t('if.inspect')), engine),
      h('div.if-edge'),
      h('div.if-out',
        h('div.if-v.pass', h('i'), t('if.pass'), n.passed),
        h('div.if-v.alert', h('i'), t('if.alert'), n.alerts),
        h('div.if-v.drop', h('i'), t('if.drop'), n.blocked)),
      token));
  let prev = null;
  return {
    el,
    update(d = {}) {
      // honest about the capture path: NFQUEUE only when the engine really runs inline (effective_mode ips)
      qLabel.textContent = d.mode === 'ips' ? t('if.queue') : t('if.copy');
      n.queued.textContent = d.queued ?? '–'; n.alerts.textContent = d.alerts ?? 0; n.blocked.textContent = d.blocked ?? 0; n.passed.textContent = d.passed ?? '–';
      engine.textContent = t(d.engine === 'running' ? 'if.engineRunning' : d.engine === 'stopped' ? 'if.engineStopped' : 'if.engineMissing');
      engine.className = 'if-engine ' + (d.engine === 'running' ? 'ok' : 'warn');
      const key = `${d.alerts}|${d.blocked}|${d.last || ''}`;
      if (prev !== null && key !== prev && !reduce()) {
        token.className = 'if-token run ' + (d.lastKind === 'block' ? 'to-drop' : d.lastKind === 'alert' ? 'to-alert' : 'to-pass');
        setTimeout(() => { token.className = 'if-token'; }, 1700);
      }
      prev = key;
    },
  };
}
