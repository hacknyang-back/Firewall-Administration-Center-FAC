// Validate / Apply / Confirm / Rollback workflow, shared by the top bar and the Configuration page.
//
// v0.2: every engine takes part (nftables, network, vpn, dns, ips, qos ...):
//   validateNow()     POST /api/validate -> per-engine results (engines[]) in a modal when anything fails/warns
//   applyDialog()     runs validation first and shows the per-engine checklist before the operator applies
//   apply result      per-engine step timeline (engine, ok, ms, commands, warnings); a failed engine shows the
//                     automatic restore of the engines applied before it
//   countdownModal()  confirm countdown with "+60 s" (POST /api/confirm/extend), confirm, roll back; the
//                     per-engine rollback results are shown after a manual or automatic rollback
//   engineResults(engines) / stepTimeline(steps) reusable renderers (Configuration page, network plan)
import { h, t, toast, registerStrings } from '../core.js';
import { api, target } from '../api.js';
import { openModal } from './overlay.js';
import { field, input } from './form.js';
import { refreshApply, onApply, getConfig, getApply } from '../state.js';
import { errMsg, codeBlock, btn, callout } from './ui.js';

registerStrings('ko', {
  'af.engines': '엔진별 검증 결과', 'af.steps': '엔진별 적용 단계', 'af.restored': '자동 복구된 엔진', 'af.rbResults': '엔진별 롤백 결과', 'af.extend': '+60초',
  'af.extended': '확인 시간을 60초 늘렸습니다', 'af.extendLate': '"+60초"에 답이 없습니다. 늘어났는지 알 수 없으니 화면의 남은 시간을 기준으로 하세요.', 'af.ok': '통과', 'af.fail': '실패', 'af.skip': '건너뜀', 'af.cmds': '실행 명령 {n}개', 'af.checking': '엔진 검증 중…',
  'af.blocked': '검증을 통과하지 못해 적용할 수 없습니다', 'af.applyFail': '{engine} 적용 실패: 앞서 적용한 엔진을 이전 상태로 되돌렸습니다', 'af.autoRb': '확인 시간이 지나 자동으로 롤백했습니다',
  'af.rbTitle': '롤백 결과', 'af.applyTitle': '적용 결과', 'af.total': '전체 {ms} ms', 'af.noEngines': '검증할 추가 엔진이 없습니다',
  'af.changes': '이번에 바뀌는 것', 'af.noChanges': '실행 중인 구성과 같습니다.', 'af.firstApply': '이 대상에 처음 적용합니다. 후보 구성 전체가 새로 들어갑니다.',
  'af.c.added': '추가', 'af.c.removed': '삭제', 'af.c.changed': '변경', 'af.c.moved': '순서 변경',
  'af.lost': '방화벽과 연결이 끊겼습니다. 확인하지 못하면 시간이 지난 뒤 FAC가 스스로 이전 구성으로 되돌립니다. 이 창을 열어 두세요.',
  'af.lostOver': '확인 시간이 지났습니다. 방화벽이 이전 구성으로 되돌리는 중일 수 있습니다. 다시 연결되면 결과를 보여 드립니다.',
});
registerStrings('en', {
  'af.engines': 'Validation per engine', 'af.steps': 'Apply steps per engine', 'af.restored': 'Engines restored automatically', 'af.rbResults': 'Rollback per engine', 'af.extend': '+60 s',
  'af.extended': 'Confirm window extended by 60 s', 'af.extendLate': 'There is no answer to "+60 s". It is not certain that the window was extended: go by the time left on the screen.', 'af.ok': 'passed', 'af.fail': 'failed', 'af.skip': 'skipped', 'af.cmds': '{n} commands', 'af.checking': 'Validating engines…',
  'af.blocked': 'Validation failed, so this cannot be applied', 'af.applyFail': '{engine} failed to apply: the engines applied before it were restored', 'af.autoRb': 'The confirm window expired and FAC rolled back automatically',
  'af.rbTitle': 'Rollback result', 'af.applyTitle': 'Apply result', 'af.total': 'total {ms} ms', 'af.noEngines': 'No additional engines to validate',
  'af.changes': 'What changes', 'af.noChanges': 'Same as the running configuration.', 'af.firstApply': 'First apply to this target: the whole candidate is new.',
  'af.c.added': 'added', 'af.c.removed': 'removed', 'af.c.changed': 'changed', 'af.c.moved': 'reordered',
  'af.lost': 'The connection to the firewall is lost. If you cannot confirm, FAC restores the previous configuration by itself when the time is up. Keep this window open.',
  'af.lostOver': 'The time is up. The firewall is probably restoring the previous configuration. The result appears here once it answers again.',
});

const tName = (tg) => t('target.' + tg);

/** What an apply would change: [{section, what: added|removed|changed|moved, names[]}] (running is null before the first apply) */
export function configChanges(running, candidate) {
  const out = [];
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  for (const [section, next] of Object.entries(candidate)) {
    const prev = running[section];
    if (same(prev, next)) continue;
    if (!Array.isArray(next)) {
      out.push({ section, what: 'changed', names: next && typeof next === 'object' ? Object.keys(next).filter((k) => !same(prev?.[k], next[k])) : [] });
      continue;
    }
    const key = (x) => String(x.id ?? x.name ?? x.destination ?? JSON.stringify(x));
    const label = (x) => (x.id != null ? `#${x.id} ${x.name || ''}`.trim() : key(x));
    const was = new Map((prev || []).map((x) => [key(x), x])), now = new Map(next.map((x) => [key(x), x]));
    const add = (what, list) => { if (list.length) out.push({ section, what, names: list.map(label) }); };
    add('added', next.filter((x) => !was.has(key(x))));
    add('removed', [...was].filter(([k]) => !now.has(k)).map(([, x]) => x));
    add('changed', next.filter((x) => was.has(key(x)) && !same(was.get(key(x)), x)));
    const order = (a, b) => [...a.keys()].filter((k) => b.has(k));
    if (section === 'policies' && !same(order(was, now), order(now, was))) out.push({ section, what: 'moved', names: [] });
  }
  return out;
}
function changeList(running, candidate) {
  if (!running) return h('p.faint.sm', t('af.firstApply'));
  const list = configChanges(running, candidate);
  if (!list.length) return h('p.faint.sm', t('af.noChanges'));
  return h('ul.chg-list', { dataset: { testid: 'change-list' } }, list.map((c) => h('li', { class: c.what === 'removed' ? 'bad' : null },
    h('b', c.section), ' ', t('af.c.' + c.what), c.names.length ? ': ' + c.names.slice(0, 12).join(', ') + (c.names.length > 12 ? ` +${c.names.length - 12}` : '') : '')));
}

/** Per-engine validation list: [{name, ok, errors[], warnings[]}] */
export function engineResults(engines = []) {
  if (!engines.length) return h('p.faint.sm', t('af.noEngines'));
  return h('div.eng-results', { dataset: { testid: 'eng-results' } }, engines.map((e) => {
    const warn = e.ok && (e.warnings || []).length;
    return h('div.eng-res', { class: e.ok ? (warn ? 'warn' : 'ok') : 'bad', dataset: { engine: e.name } },
      h('span.st', { 'aria-label': e.ok ? t('af.ok') : t('af.fail') }, e.ok ? (warn ? '!' : '✓') : '✕'),
      h('span.nm', e.name),
      h('div.msgs', (e.errors || []).map((x) => h('div.e', x)), (e.warnings || []).map((x) => h('div.w', x)),
        e.ok && !(e.warnings || []).length ? h('div.i', t('af.ok')) : null));
  }));
}

/** Per-engine apply / restore timeline: [{engine, ok, ms?, error?, commands?[], warnings?[], detail?}] */
export function stepTimeline(steps = []) {
  return h('ol.tl', { dataset: { testid: 'step-timeline' } }, steps.map((s) => {
    const cmds = (s.commands || []).map((c) => (Array.isArray(c) ? c.join(' ') : typeof c === 'string' ? c : c.cmd || JSON.stringify(c)));
    return h('li', { class: s.ok === false ? 'bad' : s.skipped ? 'skip' : null, dataset: { engine: s.engine } }, h('i'),
      h('div.tl-h', h('b', s.engine), h('span', s.ok === false ? t('af.fail') : s.skipped ? t('af.skip') : t('af.ok')), s.ms != null ? h('span', `${s.ms} ms`) : null),
      s.error ? h('div', { style: { color: 'var(--deny-ink)', fontSize: '12.5px' } }, s.error) : null,
      (s.warnings || []).map((w) => h('div', { style: { color: 'var(--warn-ink)', fontSize: '12px' } }, w)),
      cmds.length ? h('details', h('summary.sm.faint', t('af.cmds', { n: cmds.length })), h('ul.cmd-list', cmds.slice(0, 60).map((c) => h('li', c)))) : null);
  }));
}

export async function validateNow(tg = target.get()) {
  const r = await api.post('/validate', { target: tg });
  const warnEng = (r.engines || []).some((e) => (e.warnings || []).length && e.name !== 'nftables');
  if (r.ok) toast(t('apply.validated') + (r.warnings?.length ? ` (${r.warnings.length} warnings)` : ''), 'ok');
  if (!r.ok || warnEng) showValidation(r);
  return r;
}

function showValidation(r) {
  const m = openModal({
    title: r.ok ? t('af.engines') : t('apply.validateFail'), wide: true,
    body: h('div.stack', r.stage && !r.ok ? h('div.muted', `stage: ${r.stage}`) : null, engineResults(r.engines || []),
      !r.engines?.length && r.errors?.length ? codeBlock(r.errors.join('\n'), { lang: 'sh', wrap: true }) : null),
    footer: [h('button.btn.primary', { type: 'button', onclick: () => m.close() }, t('common.close'))],
  });
}

function showResult(title, ...body) {
  const m = openModal({ title, wide: true, body: h('div.stack', ...body), footer: [h('button.btn.primary', { type: 'button', onclick: () => m.close() }, t('common.close'))] });
  return m;
}

// One apply dialog at a time: a second click on "apply" while it is open brings nothing new
let applyOpen = null;
export function applyDialog(tg = target.get()) {
  if (!applyOpen) applyOpen = openApply(tg).finally(() => { applyOpen = null; });
  return applyOpen;
}
async function openApply(tg) {
  let timeoutDefault = 60;
  try { timeoutDefault = (await getConfig()).settings.confirm_timeout_sec; } catch { /* default */ }
  const msg = input('', { placeholder: t('apply.messagePh') });
  const to = input(timeoutDefault, { type: 'number', min: 0, max: 3600 });
  const valBox = h('div', h('p.faint.sm', t('af.checking')));
  const chgBox = h('div', h('p.faint.sm', t('common.loading')));
  Promise.all([api.get('/config/running?target=' + tg, { urgent: true }), api.get('/config', { urgent: true })])
    .then(([run, cand]) => chgBox.replaceChildren(changeList(run, cand)), (e) => chgBox.replaceChildren(h('p.faint.sm', errMsg(e))));
  return new Promise((resolve) => {
    let sent = false;
    const go = btn(t('apply.go') + ' → ' + tName(tg), {
      kind: tg === 'host' ? 'danger solid' : 'primary',
      onclick: async () => {
        go.disabled = true;
        let r;
        try { r = await api.post('/apply', { target: tg, message: msg.getValue(), confirm_timeout: to.getValue() }); } catch (e) { toast(errMsg(e), 'error'); go.disabled = false; return; }
        sent = true;
        m.close();
        await refreshApply();
        if (!r.ok) {
          if (r.validation) showValidation(r.validation);
          else showResult(t('af.applyTitle'), callout('bad', 'alert', h('p', r.failed_engine ? t('af.applyFail', { engine: r.failed_engine }) : (r.error || t('err.unknown')))),
            h('div.mini-h', t('af.steps')), stepTimeline(r.steps || []),
            (r.restored || []).length ? [h('div.mini-h', t('af.restored')), stepTimeline(r.restored)] : null);
          return resolve(r);
        }
        lastSteps = { steps: r.steps || [], ms: r.duration_ms };
        if (r.state === 'committed') {
          toast(t('apply.committed', { rev: r.revision }), 'ok');
          if ((r.steps || []).length > 1) showResult(t('af.applyTitle'), h('div.faint.sm', t('af.total', { ms: r.duration_ms ?? '–' })), stepTimeline(r.steps));
        } else { toast(t('apply.applied'), 'warn'); countdownModal(); }
        resolve(r);
      },
    });
    const m = openModal({
      title: t('apply.dialogTitle'), wide: true,
      // Esc or a click outside closes it too; without this the "one dialog at a time" lock would stay
      onClose: () => { if (!sent) resolve(null); },
      body: h('div.stack',
        tg === 'host' ? callout('warn', 'alert', h('p', h('strong', t('apply.hostWarnTitle'))), h('p', t('apply.hostWarn'))) : callout('info', 'lab', h('p', t('target.labBanner'))),
        h('div', h('div.mini-h', t('af.changes')), chgBox),
        h('div', h('div.mini-h', t('af.engines')), valBox),
        field(t('apply.message'), msg),
        field(t('apply.timeout'), to, { hint: t('apply.timeoutHint') })),
      footer: [h('button.btn', { type: 'button', onclick: () => { m.close(); resolve(null); } }, t('common.cancel')), go],
    });
    api.post('/validate', { target: tg }).then((v) => {
      valBox.replaceChildren(h('div.stack', { style: { gap: '8px' } }, engineResults(v.engines || []), !v.ok ? callout('bad', 'alert', h('p', t('af.blocked'))) : null,
        !v.engines?.length && v.errors?.length ? codeBlock(v.errors.join('\n'), { lang: 'sh', wrap: true }) : null));
      if (!v.ok) go.disabled = true;
    }).catch((e) => valBox.replaceChildren(callout('bad', 'alert', h('p', errMsg(e)))));
  });
}

let lastSteps = null;

// Extend, confirm and rollback act on the change that is pending when they are clicked, and name it (id). A second click on the same
// action (in the banner, the visor or the countdown) gets the answer of the first. Between different actions the later kind in this
// list is the stronger one: it never waits for a weaker one, so a "+60 s" without an answer holds back neither a confirm nor a
// rollback. A weaker one waits for a stronger one, because that decides. Their order is safe with the server: it takes one at a time
// and refuses whatever arrives for a change that is no longer pending.
const KINDS = ['extend', 'confirm', 'rollback'];
const flying = new Map();   // kind -> { id, run, stop }
const action = (kind, fn) => (arg, forId) => {
  // forId: the AI page names the change its card is about; an old card must not decide on the change that came after it
  const id = forId ?? getApply().pending?.id;
  const same = (k) => (flying.get(k)?.id === id ? flying.get(k) : null);
  if (same(kind)) return same(kind).run;
  if (kind !== 'extend') same('extend')?.stop.abort();   // more time is not needed any more: end it without a word
  const stronger = KINDS.slice(KINDS.indexOf(kind) + 1).map((k) => same(k)?.run).filter(Boolean);
  const stop = new AbortController();
  const run = (async () => {
    if (stronger.length) await Promise.allSettled(stronger);
    try { return await fn(id, arg, stop); } finally { if (flying.get(kind)?.stop === stop) flying.delete(kind); }
  })();
  flying.set(kind, { id, run, stop });
  return run;
};

export const confirmNow = action('confirm', async (id) => {
  let r;
  // only a connection made after the change proves that this browser still gets in; the server closes the older ones
  for (let i = 0; i < 10; i += 1) {
    r = await api.post('/confirm', { id });
    if (!r.retry) break;
    await new Promise((ok) => setTimeout(ok, 150));
  }
  await refreshApply();
  if (r.ok) toast(t('apply.committed', { rev: r.revision }), 'ok'); else toast(r.error || t('err.unknown'), 'error');
  return r;
});
export const rollbackNow = action('rollback', async (id) => {
  const r = await api.post('/rollback', { id });
  await refreshApply();
  if (r.ok) toast(t('apply.rolledBack'), 'warn'); else toast(r.error || t('err.unknown'), 'error');
  if ((r.results || []).length) showResult(t('af.rbTitle'), h('div.mini-h', t('af.rbResults')), stepTimeline(r.results));
  return r;
});
const EXTEND_WAIT_MS = 10000;
export const extendNow = action('extend', async (id, seconds, stop) => {
  let r, late = false;
  const limit = setTimeout(() => { late = true; stop.abort(); }, EXTEND_WAIT_MS);
  try { r = await api.post('/confirm/extend', { seconds, id }, { signal: stop.signal }); } catch (e) {
    if (!stop.signal.aborted) throw e;
    if (late) { toast(t('af.extendLate'), 'error'); refreshApply(); }   // it may still have arrived: the server's deadline is what counts
    return { ok: false };
  } finally { clearTimeout(limit); }
  await refreshApply();
  if (r.ok) toast(t('af.extended'), 'ok'); else toast(r.error || t('err.unknown'), 'error');
  return r;
});

export const secondsLeft = (p) => (p && p.deadline ? Math.max(0, Math.ceil(p.deadline - (Date.now() / 1000 + (window.__facSkew || 0)))) : null);

let openCountdown = null;
let seenEvent;   // undefined until the first status from the server arrives
// an automatic rollback (confirm window expired) shows its per-engine results once
onApply((st) => {
  if (!st || !st.now) return;
  const ev = st.last_event;
  const key = ev ? `${ev.type}:${ev.time}` : '';
  if (seenEvent === undefined) { seenEvent = key; return; }
  if (!ev || key === seenEvent) return;
  seenEvent = key;
  if (ev.type === 'rolled_back' && /timeout|restart/.test(ev.reason || '')) {
    toast(t('af.autoRb'), 'warn');
    if ((ev.results || []).length) showResult(t('af.rbTitle'), callout('warn', 'alert', h('p', t('af.autoRb'))), h('div.mini-h', t('af.rbResults')), stepTimeline(ev.results));
  }
});

export function countdownModal() {
  if (openCountdown) return;
  const num = h('div.big-count', '');
  const bar = h('i');
  let total = null;
  const confirmB = btn(t('pending.confirm'), { kind: 'primary', icon: 'check', onclick: async () => {
    confirmB.disabled = true;
    try { if ((await confirmNow()).ok) close(); } catch (e) { toast(errMsg(e), 'error'); }
    confirmB.disabled = false;
  } });
  const rbB = btn(t('pending.rollback'), { kind: 'danger', icon: 'refresh', onclick: async () => { close(); await rollbackNow().catch((e) => toast(errMsg(e), 'error')); } });
  const extB = btn(t('af.extend'), { sm: true, icon: 'plus', attrs: { 'data-testid': 'confirm-extend' }, onclick: async () => { try { if ((await extendNow(60)).ok) total = null; } catch (e) { toast(errMsg(e), 'error'); } } });
  const stepsBox = h('div');
  const lost = h('div', { role: 'alert' });
  const text = h('p.muted', { style: { margin: 0 } });
  let m, shown;
  const tick = (st) => {
    const p = st.pending;
    if (!p) { close(); return; }
    // another change can become the pending one while this is open (another tab): the buttons act on that one, so the text names it
    if (shown !== p.id) { shown = p.id; total = null; stepsBox.replaceChildren(); text.textContent = t('apply.confirmBody', { target: tName(p.target || target.get()) }); }
    const s = secondsLeft(p);
    const msg = !st.lost ? '' : s === 0 ? t('af.lostOver') : t('af.lost');
    if (lost.textContent !== msg) lost.replaceChildren(msg ? callout('bad', 'alert', h('p', msg)) : '');
    if (total == null && p.deadline) total = Math.max(1, p.deadline - p.started);
    num.textContent = s == null ? '∞' : s + 's';
    if (s != null) bar.style.width = Math.min(100, (s / total) * 100) + '%';
    extB.style.display = p.deadline ? '' : 'none';
    if (!stepsBox.firstChild && (p.steps || lastSteps?.steps || []).length)
      stepsBox.replaceChildren(h('details', h('summary.sm', t('af.steps') + ` (${(p.steps || lastSteps.steps).length})`), stepTimeline(p.steps || lastSteps.steps)));
  };
  m = openModal({
    title: t('apply.confirmTitle'), dismissable: false, focusSelf: true, keep: true,
    body: h('div', text, num,
      h('div.countbar', { style: { width: '100%' } }, bar), lost, h('div.extend-row', extB), stepsBox),
    footer: [rbB, confirmB],
    onClose: () => { openCountdown = null; off(); stop(); },
  });
  openCountdown = m;
  const off = onApply(tick);
  // the seconds move every second even when the server does not answer (the tick never waits for the read);
  // never two status reads at once, none while the tab is hidden (the server keeps the deadline)
  let reading = null;
  const stop = window.HN.every(1000, () => { tick(getApply()); reading ||= refreshApply().finally(() => { reading = null; }); });
  function close() { if (openCountdown) m.close(); }
}
/** The login ended: the countdown cannot be dismissed and would lie over the login screen. The banner shows the change after signing in. */
export function closeCountdown() { openCountdown?.close(); }
export { errMsg };
