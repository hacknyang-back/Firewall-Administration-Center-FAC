// System: configuration workflow (validate/apply/confirm/rollback + revisions), engines, admin, about.
import { h, t, registerStrings, toast } from '../core.js';
import { api, session, target } from '../api.js';
import { pageHead, panel, chip, fmtTime, btn, errorState, empty, callout, cliBox, codeBlock, errMsg, loading, CAT } from '../components/ui.js';
import { dataTable } from '../components/table.js';
import { confirmDialog, openModal } from '../components/overlay.js';
import { field, input } from '../components/form.js';
import { getConfig, invalidateConfig, onApply, refreshApply } from '../state.js';
import { validateNow, applyDialog, confirmNow, rollbackNow, secondsLeft, engineResults } from '../components/applyflow.js';

registerStrings('ko', {
  'cfg.desc': '후보 구성을 검증하고 적용합니다. 적용 후 확인하지 않으면 자동으로 이전 룰셋으로 돌아갑니다(원격 관리 중 잠김 방지).',
  'cfg.workflow': '변경 적용 절차', 'cfg.step1': '편집', 'cfg.step1t': '후보 구성에 저장됨', 'cfg.step2': '검증', 'cfg.step2t': 'nft -c 로 커널 검사', 'cfg.step3': '적용',
  'cfg.step3t': 'nft -f 로 원자적 로드', 'cfg.step4': '확인', 'cfg.step4t': '시간 안에 커밋, 아니면 롤백',
  'cfg.target': '대상', 'cfg.state': '현재 상태', 'cfg.clean': '실행 중인 구성과 같음', 'cfg.dirty': '적용되지 않은 변경 있음', 'cfg.pending': '{s}초 후 자동 롤백',
  'cfg.validate': '검증', 'cfg.apply': '적용…', 'cfg.confirm': '확인(커밋)', 'cfg.rollback': '롤백', 'cfg.discard': '변경 취소', 'cfg.discardConfirm': '후보 구성을 실행 중인 구성으로 되돌릴까요? 저장된 편집 내용이 사라집니다.',
  'cfg.discarded': '변경을 취소했습니다', 'cfg.disable': '방화벽 해제(비상)', 'cfg.disableConfirm': '{target}에서 inet fac 테이블을 삭제합니다. 모든 FAC 필터와 NAT가 즉시 사라집니다. 계속할까요?',
  'cfg.disabled': 'FAC 룰셋을 내렸습니다', 'cfg.disableText': '비상시 {target}에서 FAC 룰셋(inet fac 테이블)을 통째로 내립니다. 모든 필터와 NAT가 즉시 사라집니다.', 'cfg.revisions': '리비전', 'cfg.rev': '리비전', 'cfg.message': '메모', 'cfg.restore': '후보로 불러오기', 'cfg.restoreConfirm': '리비전 {rev}을 후보 구성으로 불러올까요? 적용하기 전까지 실제 방화벽에는 영향이 없습니다.',
  'cfg.restored': '리비전 {rev}을 후보로 불러왔습니다. 검토 후 적용하세요.', 'cfg.view': '보기', 'cfg.noRevs': '리비전이 없습니다', 'cfg.noRevsText': '구성을 적용하고 확인하면 리비전이 만들어집니다.',
  'cfg.lastEvent': '마지막 이벤트', 'cfg.export': 'JSON 내보내기', 'cfg.danger': '위험 구역', 'cfg.validationResult': '검증 결과',
  'eng.desc': 'FAC가 사용하는 리눅스 엔진과 도구의 설치 상태입니다.', 'eng.group': '분류', 'eng.binary': '바이너리', 'eng.path': '경로', 'eng.version': '버전',
  'eng.group.core': '핵심', 'eng.group.tools': '도구', 'eng.group.security': '보안', 'eng.group.visibility': '가시성', 'eng.group.services': '서비스', 'eng.group.vpn': 'VPN',
  'adm.desc': '관리자 계정과 세션입니다.', 'adm.user': '로그인 사용자', 'adm.auth': '인증', 'adm.authOff': '꺼짐 (FAC_AUTH=off, 개발용)', 'adm.authOn': '켜짐',
  'adm.changePw': '비밀번호 변경', 'adm.newPw': '새 비밀번호', 'adm.newPw2': '새 비밀번호 확인', 'adm.pwHint': '8자 이상', 'adm.pwMismatch': '두 비밀번호가 다릅니다', 'adm.pwShort': '8자 이상이어야 합니다', 'adm.curPw': '현재 비밀번호', 'adm.pwWrong': '현재 비밀번호가 다릅니다',
  'adm.pwChanged': '비밀번호를 변경했습니다', 'adm.logout': '로그아웃',
  'about.desc': 'HackNyang FAC Aegis에 대하여', 'about.tagline': '리눅스 차세대 방화벽 관리 콘솔이자, 방화벽이 실제로 어떻게 동작하는지 배우는 교육용 플랫폼입니다.',
  'about.version': '버전', 'about.engine': '데이터 플레인', 'about.credits': '만든 사람들', 'about.design': 'Product Design: HackNyang', 'about.license': '라이선스', 'about.api': 'REST API 문서',
  'about.principles': '설계 원칙', 'about.p1': '모든 GUI 동작은 실제 리눅스 명령으로 실행되고, 그 명령을 그대로 보여줍니다.', 'about.p2': '적용은 원자적이며 확인하지 않으면 자동 롤백됩니다.',
  'about.p3': '실습 랩에서 호스트를 건드리지 않고 안전하게 실험할 수 있습니다.',
});
registerStrings('en', {
  'cfg.desc': 'Validate and apply the candidate configuration. If you do not confirm after applying, the previous ruleset comes back automatically (no remote lock-out).',
  'cfg.workflow': 'Change workflow', 'cfg.step1': 'Edit', 'cfg.step1t': 'saved to the candidate', 'cfg.step2': 'Validate', 'cfg.step2t': 'kernel check with nft -c', 'cfg.step3': 'Apply',
  'cfg.step3t': 'atomic load with nft -f', 'cfg.step4': 'Confirm', 'cfg.step4t': 'commit in time, or it rolls back',
  'cfg.target': 'Target', 'cfg.state': 'Current state', 'cfg.clean': 'Same as running', 'cfg.dirty': 'Unapplied changes', 'cfg.pending': 'auto-rollback in {s}s',
  'cfg.validate': 'Validate', 'cfg.apply': 'Apply…', 'cfg.confirm': 'Confirm (commit)', 'cfg.rollback': 'Roll back', 'cfg.discard': 'Discard changes', 'cfg.discardConfirm': 'Reset the candidate to the running configuration? Your saved edits are lost.',
  'cfg.discarded': 'Changes discarded', 'cfg.disable': 'Disable firewall (emergency)', 'cfg.disableConfirm': 'This deletes the inet fac table on {target}. All FAC filtering and NAT stop immediately. Continue?',
  'cfg.disabled': 'FAC ruleset removed', 'cfg.disableText': 'In an emergency, remove the whole FAC ruleset (the inet fac table) from {target}. All filtering and NAT stop immediately.', 'cfg.revisions': 'Revisions', 'cfg.rev': 'Rev', 'cfg.message': 'Note', 'cfg.restore': 'Load into candidate', 'cfg.restoreConfirm': 'Load revision {rev} into the candidate? The live firewall is unchanged until you apply.',
  'cfg.restored': 'Revision {rev} loaded into the candidate. Review, then apply.', 'cfg.view': 'View', 'cfg.noRevs': 'No revisions yet', 'cfg.noRevsText': 'Applying and confirming a configuration creates a revision.',
  'cfg.lastEvent': 'Last event', 'cfg.export': 'Export JSON', 'cfg.danger': 'Danger zone', 'cfg.validationResult': 'Validation result',
  'eng.desc': 'Install state of the Linux engines and tools FAC uses.', 'eng.group': 'Group', 'eng.binary': 'Binary', 'eng.path': 'Path', 'eng.version': 'Version',
  'eng.group.core': 'Core', 'eng.group.tools': 'Tools', 'eng.group.security': 'Security', 'eng.group.visibility': 'Visibility', 'eng.group.services': 'Services', 'eng.group.vpn': 'VPN',
  'adm.desc': 'Administrator account and session.', 'adm.user': 'Signed in as', 'adm.auth': 'Authentication', 'adm.authOff': 'off (FAC_AUTH=off, development)', 'adm.authOn': 'on',
  'adm.changePw': 'Change password', 'adm.newPw': 'New password', 'adm.newPw2': 'Repeat new password', 'adm.pwHint': 'At least 8 characters', 'adm.pwMismatch': 'The passwords differ', 'adm.pwShort': 'Use at least 8 characters', 'adm.curPw': 'Current password', 'adm.pwWrong': 'The current password is wrong',
  'adm.pwChanged': 'Password changed', 'adm.logout': 'Sign out',
  'about.desc': 'About HackNyang FAC Aegis', 'about.tagline': 'A Linux next-generation firewall console, and a hands-on platform for learning how firewalls really work.',
  'about.version': 'Version', 'about.engine': 'Data plane', 'about.credits': 'Credits', 'about.design': 'Product Design: HackNyang', 'about.license': 'License', 'about.api': 'REST API docs',
  'about.principles': 'Principles', 'about.p1': 'Every GUI action runs real Linux commands and shows you those commands.', 'about.p2': 'Applies are atomic and roll back unless confirmed.',
  'about.p3': 'The Practice Lab lets you experiment safely without touching the host.',
});

/* ------------------------------------------------------------------ configuration */
export async function renderConfiguration(el, ctx) {
  el.append(pageHead(t('page.configuration'), t('cfg.desc')));
  const tg = target.get();
  const steps = h('ol', { style: { display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '0', margin: 0, padding: 0, listStyle: 'none' } },
    [1, 2, 3, 4].map((i) => h('li', { style: { padding: '4px 14px', borderLeft: i > 1 ? '1px solid var(--border)' : 'none' } },
      h('div.row', h('span.kbd', String(i)), h('strong', t('cfg.step' + i))), h('div.faint', { style: { fontSize: '12px', marginTop: '4px' } }, t('cfg.step' + i + 't')))));
  const state = h('div');
  const valOut = h('div');
  const actions = h('div.row.wrap',
    btn(t('cfg.validate'), { icon: 'check', attrs: { 'data-testid': 'cfg-validate' }, onclick: async () => {
      const r = await validateNow(tg);
      valOut.replaceChildren(panel(t('cfg.validationResult'), h('div.stack', h('div.row', r.ok ? chip('OK', 'ok') : chip('FAIL', 'bad'), h('span.muted', `stage: ${r.stage}`), r.rules != null ? h('span.faint', `rules: ${r.rules}`) : null),
        (r.engines || []).length ? engineResults(r.engines) : null,
        r.errors?.length && !(r.engines || []).length ? codeBlock(r.errors.join('\n'), { lang: 'sh', wrap: true }) : null,
        r.warnings?.length ? callout('warn', 'alert', r.warnings.map((w) => h('p', w))) : null,
        r.script ? h('details.cli', h('summary', h('span.prompt', '>_'), 'candidate.nft', h('span.caret', '›')), h('div.cli-body', codeBlock(r.script, { lines: true }))) : null,
        cliBox([(tg === 'lab' ? 'ip netns exec fac-fw ' : '') + 'nft -c -f candidate.nft']))));
    } }),
    btn(t('cfg.apply'), { kind: 'primary', icon: 'play', onclick: () => applyDialog(tg) }),
    btn(t('cfg.discard'), { kind: 'ghost', onclick: async () => {
      if (!(await confirmDialog({ title: t('cfg.discard'), text: t('cfg.discardConfirm'), confirmLabel: t('cfg.discard'), danger: true }))) return;
      await api.post('/config/discard?target=' + target.get()); invalidateConfig(); await refreshApply(); toast(t('cfg.discarded'), 'ok');
    } }),
    h('span.grow'),
    btn(t('cfg.export'), { onclick: () => api.download('/config', 'fac-candidate.json') }));
  const off = onApply((st) => {
    const p = st.pending;
    state.replaceChildren(h('dl.kv',
      h('dt', t('cfg.target')), h('dd', chip(t('target.' + tg), tg === 'host' ? 'warn' : 'info')),
      h('dt', t('cfg.state')), h('dd', p ? h('div.row', chip(t('visor.pending'), 'warn'), h('span.muted', t('cfg.pending', { s: secondsLeft(p) ?? '∞' })),
        btn(t('cfg.confirm'), { kind: 'primary', sm: true, onclick: confirmNow }), btn(t('cfg.rollback'), { kind: 'danger', sm: true, onclick: rollbackNow }))
        : st.dirty ? chip(t('cfg.dirty'), 'brand') : chip(t('cfg.clean'), 'ok')),
      h('dt', t('cfg.lastEvent')), h('dd', st.last_event ? `${st.last_event.type}${st.last_event.rev ? ' #' + st.last_event.rev : ''}${st.last_event.reason ? ' (' + st.last_event.reason + ')' : ''} · ${fmtTime(st.last_event.time)}` : '–')));
  });
  ctx.onCleanup(off);
  const revWrap = h('div', loading(3));
  const revs = dataTable({
    rows: [], sortKey: 'rev', sortDir: -1, emptyTitle: t('cfg.noRevs'), emptyText: t('cfg.noRevsText'), caption: t('cfg.revisions'),
    columns: [
      { key: 'rev', label: t('cfg.rev'), num: true, render: (r) => h('strong.mono', '#' + r.rev) },
      { key: 'time', label: t('common.time'), render: (r) => h('span.mono', { style: { fontSize: '12px' } }, fmtTime(r.time)) },
      { key: 'user', label: t('common.user') }, { key: 'target', label: t('cfg.target'), render: (r) => chip(t('target.' + r.target), r.target === 'host' ? 'warn' : 'info') },
      { key: 'message', label: t('cfg.message') },
      { key: 'act', label: h('span.sr-only', t('common.actions')), action: true, sort: false, render: (r) => h('div.row', { style: { gap: '4px', justifyContent: 'flex-end' } },
        btn(t('cfg.view'), { sm: true, kind: 'ghost', onclick: async () => {
          const c = await api.get('/revisions/' + r.rev);
          const m = openModal({ title: `${t('cfg.rev')} #${r.rev}`, wide: true, body: codeBlock(JSON.stringify(c, null, 2), { lang: 'none', maxHeight: '60vh' }), footer: [h('button.btn', { type: 'button', onclick: () => m.close() }, t('common.close'))] });
        } }),
        btn(t('cfg.restore'), { sm: true, onclick: async () => {
          if (!(await confirmDialog({ title: t('cfg.restore'), text: t('cfg.restoreConfirm', { rev: r.rev }), confirmLabel: t('cfg.restore') }))) return;
          await api.post(`/revisions/${r.rev}/restore`); invalidateConfig(); await refreshApply(); toast(t('cfg.restored', { rev: r.rev }), 'ok');
        } })) },
    ],
  });
  async function loadRevs() { try { revs.update(await api.get('/revisions')); revWrap.replaceChildren(revs.el); } catch (e) { revWrap.replaceChildren(errorState(e, loadRevs)); } }
  loadRevs();
  const offRev = onApply(() => loadRevs());
  ctx.onCleanup(offRev);
  el.append(h('div.stack', { style: { gap: '16px' } },
    panel(t('cfg.workflow'), steps),
    panel(t('cfg.state'), h('div.stack', state, actions)),
    valOut,
    panel(t('cfg.revisions'), revWrap, { flush: true }),
    panel(t('cfg.danger'), h('div.row', h('span.muted', { style: { maxWidth: '70ch' } }, t('cfg.disableText', { target: t('target.' + tg) })), h('span.grow'),
      btn(t('cfg.disable'), { kind: 'danger', icon: 'alert', onclick: async () => {
        if (!(await confirmDialog({ title: t('cfg.disable'), text: t('cfg.disableConfirm', { target: t('target.' + tg) }), confirmLabel: t('cfg.disable'), danger: true }))) return;
        const r = await api.post('/disable', { target: tg });
        toast(r.ok ? t('cfg.disabled') : r.error, r.ok ? 'warn' : 'error');
      } }))),
    cliBox([`${tg === 'lab' ? 'ip netns exec fac-fw ' : ''}nft -c -f candidate.nft`, `${tg === 'lab' ? 'ip netns exec fac-fw ' : ''}nft -f candidate.nft`, `${tg === 'lab' ? 'ip netns exec fac-fw ' : ''}nft delete table inet fac`])));
}

/* ------------------------------------------------------------------ engines */
export async function renderEngines(el) {
  el.append(pageHead(t('page.engines'), t('eng.desc')));
  const wrap = h('div', loading());
  el.append(wrap);
  try {
    const rows = await api.get('/engines');
    const table = dataTable({ rows, search: true, caption: t('page.engines'), columns: [
      { key: 'name', label: t('common.name'), render: (r) => h('strong', r.name) },
      { key: 'group', label: t('eng.group'), render: (r) => t('eng.group.' + r.group) },
      { key: 'installed', label: t('common.status'), sort: (r) => (r.installed ? 0 : 1), render: (r) => (r.installed ? chip(t('common.installed'), 'ok') : chip(t('common.notInstalled'), 'plain')) },
      { key: 'binary', label: t('eng.binary'), cls: 'mono' }, { key: 'path', label: t('eng.path'), cls: 'mono', render: (r) => r.path || '–' },
      { key: 'version', label: t('eng.version'), render: (r) => h('span.faint', { style: { fontSize: '12px' } }, r.version || '–') },
    ] });
    wrap.replaceChildren(h('div.stack', { style: { gap: '14px' } }, h('div.panel', table.el), cliBox(rows.filter((r) => r.installed).map((r) => `which ${r.binary}`))));
  } catch (e) { wrap.replaceChildren(errorState(e)); }
}

/* ------------------------------------------------------------------ admin */
export async function renderAdmin(el) {
  el.append(pageHead(t('page.admin'), t('adm.desc')));
  let me = {};
  try { me = await api.get('/me'); } catch { /* ignore */ }
  const p0 = input('', { type: 'password', autocomplete: 'current-password' });
  const p1 = input('', { type: 'password', autocomplete: 'new-password', minlength: 8 });
  const p2 = input('', { type: 'password', autocomplete: 'new-password', minlength: 8 });
  const err = h('div.err', { role: 'alert', style: { color: 'var(--deny-ink)', fontSize: '13px', minHeight: '18px' } });
  const save = btn(t('adm.changePw'), { kind: 'primary', onclick: async () => {
    err.textContent = '';
    if (p1.value.length < 8) { err.textContent = t('adm.pwShort'); return; }
    if (p1.value !== p2.value) { err.textContent = t('adm.pwMismatch'); return; }
    try { await api.post('/password', { current: p0.value, password: p1.value }); toast(t('adm.pwChanged'), 'ok'); p0.value = p1.value = p2.value = ''; }
    catch (e) { err.textContent = e.status === 403 ? t('adm.pwWrong') : e.status === 429 ? t('login.throttled') : errMsg(e); }
  } });
  el.append(h('div.grid.c2',
    panel(t('page.admin'), h('div.stack', h('dl.kv', h('dt', t('adm.user')), h('dd', h('strong', me.user || '–')), h('dt', t('adm.auth')), h('dd', me.auth ? chip(t('adm.authOn'), 'ok') : chip(t('adm.authOff'), 'warn'))),
      me.auth ? h('div', btn(t('adm.logout'), { icon: 'logout', onclick: async () => { await api.post('/logout').catch(() => {}); session.set(''); location.reload(); } })) : null)),
    panel(t('adm.changePw'), h('div.stack', me.auth ? field(t('adm.curPw'), p0) : null, field(t('adm.newPw'), p1, { hint: t('adm.pwHint') }), field(t('adm.newPw2'), p2), err, h('div', save)))));
}

/* ------------------------------------------------------------------ about */
export async function renderAbout(el) {
  let me = {};
  try { me = await api.get('/me'); } catch { /* ignore */ }
  el.append(pageHead(t('page.about'), t('about.desc')));
  el.append(h('div.grid.c2',
    h('section.panel', { style: { background: 'var(--nav-bg)', color: '#C9D1DA', border: 0, padding: '28px', display: 'flex', gap: '24px', alignItems: 'center' } },
      h('img', { src: CAT, alt: 'HackNyang FAC Aegis', style: { width: '120px', height: '105px', flex: 'none' } }),
      h('div', h('div', { style: { color: '#fff', fontSize: '24px', fontWeight: 700, letterSpacing: '-.02em' } }, 'HackNyang ', h('span', { style: { color: 'var(--brand-red)' } }, 'FAC'), ' Aegis', h('span', { style: { fontWeight: 500, color: '#8D98A5', fontSize: '16px' } }, ' (이지스)')),
        h('div', { style: { color: '#8D98A5', marginBottom: '10px' } }, t('app.full')),
        h('p', { style: { margin: 0, maxWidth: '48ch' } }, t('about.tagline')))),
    panel(null, h('dl.kv',
      h('dt', t('about.version')), h('dd.mono', me.version || '–'),
      h('dt', t('about.engine')), h('dd', 'nftables · conntrack · iproute2 · tc'),
      h('dt', t('about.credits')), h('dd', h('strong', t('about.design'))),
      h('dt', t('about.api')), h('dd', h('a', { href: 'api/openapi.json', target: '_blank', rel: 'noopener' }, '/api/openapi.json'))))),
  h('div', { style: { height: '16px' } }),
  panel(t('about.principles'), h('ul', { style: { margin: 0, paddingLeft: '18px', lineHeight: 1.9 } }, h('li', t('about.p1')), h('li', t('about.p2')), h('li', t('about.p3')))));
}
