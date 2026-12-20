// Firewall policies: ordered first-match table with live hit counters, drag/up-down reorder,
// enable toggle, and a create/edit drawer with zone/address/service pickers.
import { h, t, registerStrings, toast } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, chip, actionChip, tags, fmtCompact, fmtNum, fmtBytes, btn, iconBtn, errorState, empty, callout, cliBox, codeBlock, errMsg, loading, keepFocus } from '../components/ui.js';
import { icon } from '../components/icons.js';
import { openDrawer, confirmDialog } from '../components/overlay.js';
import { field, input, select, toggle, multiSelect, radioCards } from '../components/form.js';
import { getConfig, mutate, tq } from '../state.js';

registerStrings('ko', {
  'pol.desc': '포워딩 정책은 위에서 아래로 평가되며 처음 일치한 정책 하나만 적용됩니다(first match). 순서가 곧 의미입니다.',
  'pol.firstMatch': '첫 번째 일치 규칙', 'pol.firstMatchText': '패킷은 1번 행부터 차례로 비교됩니다. 일치하는 정책을 만나면 그 동작(허용/차단/거부)을 적용하고 평가를 끝냅니다. 어떤 정책에도 맞지 않으면 맨 아래 기본 정책이 적용됩니다.',
  'pol.add': '정책 추가', 'pol.seq': '순서', 'pol.from': '출발 존', 'pol.to': '도착 존', 'pol.src': '출발지 주소', 'pol.dst': '목적지 주소', 'pol.service': '서비스',
  'pol.action': '동작', 'pol.options': '옵션', 'pol.hits': '적중', 'pol.enabled': '사용', 'pol.id': 'ID', 'pol.idHint': '1~99999, 고유값. 로그와 카운터에 fac:pol:<ID>로 표시됩니다.',
  'pol.log': '로그 남기기', 'pol.logHint': '일치한 패킷을 커널 로그(FAC:P<ID>)에 기록합니다', 'pol.ips': 'IPS 검사 (Suricata NFQUEUE)',
  'pol.ipsHint': '허용된 트래픽을 Suricata로 넘겨 검사합니다. Suricata가 없으면 bypass로 그냥 통과(페일오픈)합니다.',
  'pol.position': '위치', 'pol.atEnd': '맨 아래(기본 정책 바로 위)', 'pol.atTop': '맨 위', 'pol.before': '#{id} {name} 앞',
  'pol.implicit': '기본 정책 (암묵적)', 'pol.implicitText': '위의 어떤 정책에도 일치하지 않은 포워딩 트래픽', 'pol.moveUp': '위로 이동', 'pol.moveDown': '아래로 이동',
  'pol.dragHint': '행을 끌어 순서를 바꾸거나 화살표 버튼을 사용하세요', 'pol.moved': '정책 순서를 변경했습니다', 'pol.toggled': '정책 #{id}을(를) {state}',
  'pol.empty': '정책이 없습니다', 'pol.emptyText': '정책이 없으면 모든 포워딩 트래픽이 기본 정책(차단)에 걸립니다. 첫 정책을 만들어 보세요.',
  'pol.compiled': '이 정책이 만드는 nftables 룰', 'pol.compiledNone': '저장 후 컴파일 결과가 표시됩니다', 'pol.basic': '기본', 'pol.match': '일치 조건', 'pol.then': '동작',
  'pol.liveCounters': '실시간 카운터: {target}', 'pol.notLoaded': '대상에 룰셋이 로드되지 않아 카운터가 0입니다', 'pol.hitsTitle': '{p}패킷 / {b}',
});
registerStrings('en', {
  'pol.desc': 'Forwarding policies are evaluated top to bottom and only the first match applies. Order is meaning.',
  'pol.firstMatch': 'First match wins', 'pol.firstMatchText': 'A packet is compared with row 1, then row 2, and so on. The first policy that matches decides (accept/drop/reject) and evaluation stops. If none match, the default policy at the bottom applies.',
  'pol.add': 'Add policy', 'pol.seq': 'Order', 'pol.from': 'From zone', 'pol.to': 'To zone', 'pol.src': 'Source', 'pol.dst': 'Destination', 'pol.service': 'Service',
  'pol.action': 'Action', 'pol.options': 'Options', 'pol.hits': 'Hits', 'pol.enabled': 'On', 'pol.id': 'ID', 'pol.idHint': '1-99999, unique. Shown as fac:pol:<ID> in logs and counters.',
  'pol.log': 'Log matches', 'pol.logHint': 'Writes matching packets to the kernel log (FAC:P<ID>)', 'pol.ips': 'IPS inspection (Suricata NFQUEUE)',
  'pol.ipsHint': 'Hands accepted traffic to Suricata. Without Suricata it passes through via bypass (fail-open).',
  'pol.position': 'Position', 'pol.atEnd': 'At the bottom (just above the default)', 'pol.atTop': 'At the top', 'pol.before': 'Before #{id} {name}',
  'pol.implicit': 'Default policy (implicit)', 'pol.implicitText': 'forwarded traffic that matched none of the policies above', 'pol.moveUp': 'Move up', 'pol.moveDown': 'Move down',
  'pol.dragHint': 'Drag rows to reorder, or use the arrow buttons', 'pol.moved': 'Policy order changed', 'pol.toggled': 'Policy #{id} {state}',
  'pol.empty': 'No policies yet', 'pol.emptyText': 'Without policies every forwarded packet falls to the default policy (drop). Create the first one.',
  'pol.compiled': 'nftables rules this policy produces', 'pol.compiledNone': 'The compiled rules appear after saving', 'pol.basic': 'Basics', 'pol.match': 'Match', 'pol.then': 'Then',
  'pol.liveCounters': 'Live counters: {target}', 'pol.notLoaded': 'No ruleset is loaded on the target, so counters read 0', 'pol.hitsTitle': '{p} packets / {b}',
});

export async function renderPolicies(el, ctx) {
  const tg = target.get();
  const addB = btn(t('pol.add'), { kind: 'primary', icon: 'plus', onclick: () => edit(null), attrs: { 'data-testid': 'add-policy' } });
  el.append(pageHead(t('page.policies'), t('pol.desc'), [addB]));
  const body = h('div', loading());
  el.append(body);
  let cfg, counters = { loaded: false, counters: {} }, compiled = [];
  let dragging = false;

  const tbody = h('tbody');
  const meta = h('span.faint', { style: { fontSize: '12px' } });
  const table = h('table.tbl', { 'aria-describedby': 'pol-fm' },
    h('caption.sr-only', t('page.policies')),
    h('thead', h('tr',
      h('th', { style: { width: '72px' } }, t('pol.seq')), h('th', t('pol.id')), h('th', t('common.name')), h('th', t('pol.from') + ' → ' + t('pol.to')),
      h('th', t('pol.src')), h('th', t('pol.dst')), h('th', t('pol.service')), h('th', t('pol.action')), h('th', t('pol.options')),
      h('th.num', t('pol.hits')), h('th', t('pol.enabled')), h('th', h('span.sr-only', t('common.actions'))))),
    tbody);

  function hitsCell(p, max) {
    const c = counters.counters[`fac:pol:${p.id}`] || { packets: 0, bytes: 0 };
    return h('div.hit', { title: t('pol.hitsTitle', { p: fmtNum(c.packets), b: fmtBytes(c.bytes) }) },
      h('div.bar', h('i', { class: p.action, style: { width: (max ? (c.packets / max) * 100 : 0) + '%' } })), h('span.n', fmtCompact(c.packets)));
  }

  function renderRows() {
    if (dragging) return;
    const pols = cfg.policies;
    const max = Math.max(1, ...pols.map((p) => counters.counters[`fac:pol:${p.id}`]?.packets || 0));
    const rows = pols.map((p, i) => {
      const tog = h('input', { type: 'checkbox', role: 'switch', checked: p.enabled, 'aria-label': `${t('pol.enabled')} #${p.id}` });
      tog.addEventListener('change', async () => {
        try { await mutate(api.put(`/config/policies/${p.id}`, { ...p, enabled: tog.checked })); toast(t('pol.toggled', { id: p.id, state: tog.checked ? t('common.enabled') : t('common.disabled') }), 'ok'); await reload(); }
        catch (e) { tog.checked = !tog.checked; toast(errMsg(e), 'error'); }
      });
      const tr = h('tr', { class: p.enabled ? null : 'disabled', draggable: 'true', dataset: { id: p.id, idx: i } },
        h('td', h('div.row', { style: { gap: '2px', flexWrap: 'nowrap' } }, h('span.handle', { title: t('pol.dragHint') }, icon('grip')), h('span.seq', i + 1),
          h('div.mv', h('button', { type: 'button', title: t('pol.moveUp'), 'aria-label': `${t('pol.moveUp')} #${p.id}`, disabled: i === 0, onclick: () => move(p, i - 1) }, icon('up')),
            h('button', { type: 'button', title: t('pol.moveDown'), 'aria-label': `${t('pol.moveDown')} #${p.id}`, disabled: i === pols.length - 1, onclick: () => move(p, i + 1) }, icon('down'))))),
        h('td.mono', p.id),
        h('td', h('strong', p.name), p.comment ? h('div.faint', { style: { fontSize: '12px', maxWidth: '240px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, p.comment) : null),
        h('td', h('div.row', { style: { gap: '4px', flexWrap: 'nowrap' } }, zoneTag(p.src_zone), h('span.faint', '→'), zoneTag(p.dst_zone))),
        h('td', tags(p.src)), h('td', tags(p.dst)), h('td', tags(p.service)),
        h('td', actionChip(p.action)),
        h('td', h('div.row', { style: { gap: '4px' } }, p.ips ? h('span.chip.ips', 'IPS') : null, p.log ? h('span.chip.info', 'LOG') : null, !p.ips && !p.log ? h('span.faint', '–') : null)),
        h('td.num', hitsCell(p, max)),
        h('td', h('label.switch', tog)),
        h('td.act', h('div.row', { style: { gap: '0' } },
          iconBtn('edit', t('common.edit') + ' ' + p.name, () => edit(p)), iconBtn('trash', t('common.delete') + ' ' + p.name, () => remove(p)))));
      wireDrag(tr, p);
      return tr;
    });
    const def = cfg.settings.default_forward_policy;
    const dc = counters.counters['fac:sys:fwd-default'] || { packets: 0, bytes: 0 };
    rows.push(h('tr', { style: { background: 'var(--surface-2)' } },
      h('td', h('span.seq', '∞')), h('td.mono.faint', '–'),
      h('td', { colspan: 5 }, h('strong', t('pol.implicit')), h('div.faint', { style: { fontSize: '12px' } }, t('pol.implicitText') + ' · fac:sys:fwd-default')),
      h('td', actionChip(def)), h('td', cfg.settings.log_denied ? h('span.chip.info', 'LOG') : null),
      h('td.num', h('div.hit', { title: t('pol.hitsTitle', { p: fmtNum(dc.packets), b: fmtBytes(dc.bytes) }) }, h('span.n', fmtCompact(dc.packets)))), h('td'), h('td')));
    tbody.replaceChildren(...(pols.length ? rows : [h('tr', h('td', { colspan: 12 }, empty(t('pol.empty'), t('pol.emptyText'), btn(t('pol.add'), { icon: 'plus', onclick: () => edit(null) }), { small: true }))), rows.at(-1)]));
    meta.textContent = t('pol.liveCounters', { target: t('target.' + tg) }) + (counters.loaded ? '' : ' · ' + t('pol.notLoaded'));
  }

  function zoneTag(z) { return z === 'any' ? h('span.tag.any', t('common.any')) : h('span.tag', { style: { fontFamily: 'var(--font-ui)', fontWeight: 600 } }, z); }

  let dragId = null;
  function wireDrag(tr, p) {
    tr.addEventListener('dragstart', (e) => { dragId = p.id; dragging = true; tr.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', String(p.id)); });
    tr.addEventListener('dragend', () => { dragging = false; tr.classList.remove('dragging'); tbody.querySelectorAll('.drag-over').forEach((x) => x.classList.remove('drag-over')); });
    tr.addEventListener('dragover', (e) => { e.preventDefault(); tr.classList.add('drag-over'); });
    tr.addEventListener('dragleave', () => tr.classList.remove('drag-over'));
    tr.addEventListener('drop', (e) => {
      e.preventDefault(); dragging = false;
      const from = cfg.policies.findIndex((x) => x.id === dragId);
      let to = cfg.policies.findIndex((x) => x.id === p.id);
      if (from < 0 || from === to) { renderRows(); return; }
      move(cfg.policies[from], to);
    });
  }

  async function move(p, to) {
    if (to < 0 || to >= cfg.policies.length) return;
    try { await mutate(api.post('/policies/move', { id: p.id, to_index: to })); toast(t('pol.moved'), 'ok'); await reload(); }
    catch (e) { toast(errMsg(e), 'error'); }
  }
  async function remove(p) {
    if (!(await confirmDialog({ title: t('confirm.delete', { name: `#${p.id} ${p.name}` }), text: t('confirm.deleteText'), confirmLabel: t('common.delete'), danger: true }))) return;
    try { await mutate(api.del(`/config/policies/${p.id}`)); toast(t('common.deleted'), 'ok'); await reload(); } catch (e) { toast(errMsg(e), 'error'); }
  }

  function edit(p) {
    const zones = ['any', ...cfg.zones.map((z) => z.name)];
    const nextId = (Math.floor(Math.max(0, ...cfg.policies.map((x) => x.id)) / 10) + 1) * 10;
    const addrOpts = cfg.addresses.map((a) => ({ value: a.name, desc: a.type === 'group' ? 'group' : a.value.join(', ').slice(0, 30) }));
    const svcOpts = cfg.services.map((s) => ({ value: s.name, desc: `${s.protocol}${s.ports.length ? '/' + s.ports.join(',') : ''}` }));
    const c = {
      id: input(p?.id ?? Math.min(nextId, 99999), { type: 'number', min: 1, max: 99999, class: 'input mono' }),
      name: input(p?.name, { required: true, maxlength: 64 }),
      enabled: toggle(t('common.enabled'), p ? p.enabled : true),
      src_zone: select(zones.map((z) => [z, z === 'any' ? t('common.any') : z]), p?.src_zone || 'any'),
      dst_zone: select(zones.map((z) => [z, z === 'any' ? t('common.any') : z]), p?.dst_zone || 'any'),
      src: multiSelect(addrOpts, p?.src || ['any'], { label: t('pol.src') }),
      dst: multiSelect(addrOpts, p?.dst || ['any'], { label: t('pol.dst') }),
      service: multiSelect(svcOpts, p?.service || ['any'], { label: t('pol.service') }),
      action: radioCards('pol-action', [['accept', t('action.accept')], ['drop', t('action.drop')], ['reject', t('action.reject')]], p?.action || 'accept'),
      log: toggle(t('pol.log'), p?.log || false), ips: toggle(t('pol.ips'), p?.ips || false),
      comment: input(p?.comment),
    };
    const pos = p ? null : select([['end', t('pol.atEnd')], ['0', t('pol.atTop')], ...cfg.policies.slice(1).map((x, i) => [String(i + 1), t('pol.before', { id: x.id, name: x.name })])], 'end');
    const errBox = h('div.callout.bad', { hidden: true, role: 'alert' });
    const rules = compiled.filter((r) => r.ref === `fac:pol:${p?.id}`).map((r) => `${r.chain}: ${r.text}`);
    const form = h('div.stack',
      errBox,
      h('div.form-grid',
        h('div.form-section', t('pol.basic')),
        field(t('pol.id'), c.id, { hint: t('pol.idHint') }), field(t('common.name'), c.name),
        pos ? field(t('pol.position'), pos, { full: true }) : null,
        h('div.form-section', t('pol.match')),
        field(t('pol.from'), c.src_zone), field(t('pol.to'), c.dst_zone),
        field(t('pol.src'), c.src, { full: true }), field(t('pol.dst'), c.dst, { full: true }), field(t('pol.service'), c.service, { full: true }),
        h('div.form-section', t('pol.then')),
        h('div.field.full', h('span.label', { id: 'pol-act-l' }, t('pol.action')), c.action),
        h('div.full', c.log, h('div.hint', { style: { margin: '2px 0 0 40px', fontSize: '12px', color: 'var(--text-3)' } }, t('pol.logHint'))),
        h('div.full', c.ips, h('div.hint', { style: { margin: '2px 0 0 40px', fontSize: '12px', color: 'var(--text-3)' } }, t('pol.ipsHint'))),
        field(t('common.comment'), c.comment, { full: true }), h('div.full', c.enabled)),
      p ? h('div', h('div.field', h('span.label', t('pol.compiled'))), rules.length ? codeBlock(rules.join('\n'), { wrap: true }) : h('div.faint', t('pol.compiledNone'))) : null);
    c.action.setAttribute('aria-labelledby', 'pol-act-l');
    const save = btn(p ? t('common.save') : t('common.create'), { kind: 'primary', attrs: { 'data-testid': 'drawer-save' }, onclick: async () => {
      const body = {
        id: c.id.getValue(), name: c.name.getValue(), enabled: c.enabled.getValue(), src_zone: c.src_zone.getValue(), dst_zone: c.dst_zone.getValue(),
        src: c.src.getValue(), dst: c.dst.getValue(), service: c.service.getValue(), action: c.action.getValue(), log: c.log.getValue(), ips: c.ips.getValue(),
        comment: c.comment.getValue(), schedule: p?.schedule ?? null,
      };
      if (!p && pos.value !== 'end') body.position = Number(pos.value);
      try {
        if (p) await mutate(api.put(`/config/policies/${p.id}`, body)); else await mutate(api.post('/config/policies', body));
      } catch (e) { errBox.textContent = errMsg(e); errBox.hidden = false; errBox.scrollIntoView({ block: 'nearest' }); return; }
      toast(t('common.saved'), 'ok'); d.close(); reload();
    } });
    const d = openDrawer({ title: p ? `${t('common.edit')}: #${p.id} ${p.name}` : t('pol.add'), body: form,
      footer: [h('span.left.faint', { style: { fontSize: '12px' } }, t('common.unsaved')), h('button.btn', { type: 'button', onclick: () => d.close() }, t('common.cancel')), save] });
  }

  async function loadCounters() {
    try { counters = await api.get('/counters' + tq()); } catch { counters = { loaded: false, counters: {} }; }
  }
  async function reload() {
    try {
      [cfg] = await Promise.all([getConfig(true), loadCounters()]);
      api.get('/compile').then((r) => { compiled = r.ok ? r.rules : []; }).catch(() => {});
    } catch (e) { body.replaceChildren(errorState(e, reload)); return; }
    if (!body.contains(table)) {
      body.replaceChildren(h('div.stack', { style: { gap: '14px' } },
        h('div', { id: 'pol-fm' }, callout('info', 'info', h('p', h('strong', t('pol.firstMatch'))), h('p', t('pol.firstMatchText')))),
        h('div.panel', h('div.tbl-toolbar', meta, h('span.grow'), h('span.faint', { style: { fontSize: '12px' } }, icon('grip'), ' ', t('pol.dragHint'))), h('div.table-wrap', table)),
        cliBox([`${tg === 'lab' ? 'ip netns exec fac-fw ' : ''}nft -j list table inet fac   # counters`, 'nft -c -f <candidate.nft>   # validate', 'nft -f <candidate.nft>      # apply'])));
      body.querySelector('.tbl-toolbar svg')?.setAttribute('style', 'width:13px;height:13px;vertical-align:-2px');
    }
    renderRows();
  }
  await reload();
  const iv = setInterval(async () => { if (document.visibilityState !== 'visible') return; await loadCounters(); keepFocus(tbody, renderRows); }, 4000);
  ctx.onCleanup(() => clearInterval(iv));
}
