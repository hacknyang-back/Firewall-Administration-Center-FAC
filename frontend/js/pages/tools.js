// Tools: packet capture (tcpdump), CLI console (real command history), ruleset viewer (live vs candidate diff).
import { h, t, registerStrings, toast } from '../core.js';
import { api, target } from '../api.js';
import { pageHead, panel, chip, fmtTime, btn, iconBtn, errorState, empty, callout, cliBox, codeBlock, copy, errMsg, loading, highlight } from '../components/ui.js';
import { dataTable } from '../components/table.js';
import { field, input, select, toggle } from '../components/form.js';
import { tq } from '../state.js';
import { endpoint } from '../components/eventfeed.js';

registerStrings('ko', {
  'cap.desc': 'tcpdump로 대상 인터페이스의 패킷을 잡아 표로 보여줍니다. 결과는 pcap 파일로 내려받아 Wireshark에서 열 수 있습니다.',
  'cap.iface': '인터페이스', 'cap.filter': 'BPF 필터', 'cap.filterHint': '예: tcp port 80, host 192.168.10.10, icmp', 'cap.count': '최대 패킷 수', 'cap.seconds': '최대 시간(초)',
  'cap.start': '캡처 시작', 'cap.running': '{s}초 동안 캡처 중…', 'cap.download': 'pcap 내려받기', 'cap.packets': '캡처된 패킷', 'cap.none': '잡힌 패킷이 없습니다',
  'cap.noneText': '필터를 넓히거나 시간을 늘려 보세요. 실습 랩에서 연결 테스트를 실행하면 트래픽이 생깁니다.', 'cap.dir': '방향', 'cap.flags': 'TCP 플래그', 'cap.info': '정보',
  'cli.desc': 'FAC가 실제로 실행한 모든 시스템 명령입니다. GUI의 모든 동작은 여기서 같은 명령으로 재현할 수 있습니다 ("CLI 연결").',
  'cli.cmd': '명령', 'cli.rc': '종료 코드', 'cli.dur': '소요', 'cli.output': '출력', 'cli.empty': '아직 실행된 명령이 없습니다', 'cli.emptyText': '구성을 검증하거나 적용하면 nft 명령이 기록됩니다.',
  'cli.copyAll': '모두 셸 스크립트로 복사', 'cli.filterFail': '실패만', 'cli.show': '출력 보기',
  'rs.desc': '대상에 실제로 로드된 룰셋(nft list table inet fac)과 후보 구성을 컴파일한 결과를 비교합니다.', 'rs.live': '실행 중 (커널)', 'rs.candidate': '후보 (컴파일 결과)',
  'rs.diff': '차이', 'rs.side': '나란히', 'rs.noLive': '대상에 inet fac 테이블이 없습니다', 'rs.readFail': '실행 중 룰셋을 읽지 못해 비교할 수 없습니다. 방화벽이 비어 있다는 뜻이 아닙니다.', 'rs.noLiveText': '구성을 적용하면 여기에 커널 룰셋이 표시됩니다.',
  'rs.compileErr': '컴파일 오류', 'rs.warnings': '경고', 'rs.identical': '실행 중인 룰과 후보 룰이 같습니다 (카운터 제외)', 'rs.changes': '+{a} / -{d} 줄', 'rs.view': '보기',
  'rs.diffNote': '카운터 값과 nft의 정규화 차이(집합 정렬 등)는 무시하고 비교합니다.',
});
registerStrings('en', {
  'cap.desc': 'Capture packets on a target interface with tcpdump and see them as a table. Download the pcap to open it in Wireshark.',
  'cap.iface': 'Interface', 'cap.filter': 'BPF filter', 'cap.filterHint': 'e.g. tcp port 80, host 192.168.10.10, icmp', 'cap.count': 'Max packets', 'cap.seconds': 'Max seconds',
  'cap.start': 'Start capture', 'cap.running': 'Capturing for up to {s}s…', 'cap.download': 'Download pcap', 'cap.packets': 'Captured packets', 'cap.none': 'No packets captured',
  'cap.noneText': 'Widen the filter or extend the time. A connection test in the Practice Lab creates traffic.', 'cap.dir': 'Dir', 'cap.flags': 'TCP flags', 'cap.info': 'Info',
  'cli.desc': 'Every system command FAC actually ran. Anything done in the GUI can be reproduced here with the same command ("CLI connection").',
  'cli.cmd': 'Command', 'cli.rc': 'Exit', 'cli.dur': 'Took', 'cli.output': 'Output', 'cli.empty': 'No commands run yet', 'cli.emptyText': 'Validating or applying the configuration records nft commands.',
  'cli.copyAll': 'Copy all as shell script', 'cli.filterFail': 'Failures only', 'cli.show': 'Show output',
  'rs.desc': 'Compare the ruleset loaded on the target (nft list table inet fac) with the compiled candidate configuration.', 'rs.live': 'Running (kernel)', 'rs.candidate': 'Candidate (compiled)',
  'rs.diff': 'Diff', 'rs.side': 'Side by side', 'rs.noLive': 'No inet fac table on the target', 'rs.readFail': 'The running ruleset could not be read, so it cannot be compared. This is not the same as an empty firewall.', 'rs.noLiveText': 'Apply the configuration and the kernel ruleset appears here.',
  'rs.compileErr': 'Compile error', 'rs.warnings': 'Warnings', 'rs.identical': 'Running and candidate rules are the same (counters ignored)', 'rs.changes': '+{a} / -{d} lines', 'rs.view': 'View',
  'rs.diffNote': 'Counter values and nft normalisation (set ordering etc.) are ignored when comparing.',
});

const nsp = () => (target.get() === 'lab' ? 'ip netns exec fac-fw ' : '');

/* ------------------------------------------------------------------ capture */
export async function renderCapture(el) {
  el.append(pageHead(t('page.capture'), t('cap.desc')));
  let ifaces = [];
  try { ifaces = (await api.get('/interfaces' + tq())).map((i) => i.name); } catch { /* optional */ }
  const c = { iface: select(['any', ...ifaces], 'any'), filter: input('', { class: 'input mono', placeholder: 'tcp port 80' }),
    count: input(50, { type: 'number', min: 1, max: 2000 }), seconds: input(8, { type: 'number', min: 1, max: 60 }) };
  const out = h('div');
  const start = btn(t('cap.start'), { kind: 'primary', icon: 'capture', attrs: { 'data-testid': 'cap-start' }, onclick: async () => {
    out.replaceChildren(callout('info', 'capture', h('p', t('cap.running', { s: c.seconds.getValue() }))));
    let r;
    try { r = await api.post('/capture', { iface: c.iface.getValue(), filter: c.filter.getValue(), count: c.count.getValue(), seconds: c.seconds.getValue(), target: target.get() }); }
    catch (e) { out.replaceChildren(errorState(e)); return; }
    if (!r.ok && r.error) { out.replaceChildren(callout('bad', 'alert', h('p', r.error))); return; }
    const tbl = dataTable({ rows: r.packets.map((p, i) => ({ n: i + 1, ...p })), search: true, emptyTitle: t('cap.none'), emptyText: t('cap.noneText'), caption: t('cap.packets'),
      toolbar: [h('span.grow'), r.pcap ? btn(t('cap.download'), { sm: true, onclick: () => api.download('/captures/' + encodeURIComponent(r.pcap), r.pcap) }) : null],
      columns: [
        { key: 'n', label: '#', num: true }, { key: 'time', label: t('common.time'), render: (p) => h('span.mono', { style: { fontSize: '12px' } }, (p.time || '').split(' ').pop()) },
        { key: 'iface', label: t('cap.iface'), cls: 'mono', render: (p) => p.iface || '–' }, { key: 'dir', label: t('cap.dir'), render: (p) => p.dir || '–' },
        { key: 'proto', label: t('common.protocol'), render: (p) => (p.proto ? chip(p.proto.toUpperCase(), { tcp: 'info', udp: 'nat', icmp: 'warn' }[p.proto] || 'plain') : '–') },
        { key: 'src', label: t('common.source'), cls: 'mono', render: (p) => endpoint(p.src, p.sport) },
        { key: 'dst', label: t('common.destination'), cls: 'mono', render: (p) => (p.dst ? `${p.dst}${p.dport ? ':' + p.dport : ''}` : '–') },
        { key: 'flags', label: t('cap.flags'), cls: 'mono', render: (p) => p.flags || '–' },
        { key: 'info', label: t('cap.info'), render: (p) => h('span.mono.faint', { style: { fontSize: '12px' } }, (p.info || p.raw || '').slice(0, 90)) },
      ] });
    out.replaceChildren(h('div.stack', { style: { gap: '14px' } }, panel(t('cap.packets'), tbl.el, { flush: true, sub: r.pcap }),
      r.stderr ? h('details.cli', h('summary', h('span.prompt', '>_'), 'tcpdump stderr'), h('div.cli-body', codeBlock(r.stderr, { lang: 'sh', wrap: true }))) : null,
      cliBox([r.command, r.pcap ? `tcpdump -nn -tttt -r ${r.pcap}` : null], { open: true })));
  } });
  el.append(h('div.stack', { style: { gap: '16px' } },
    panel(null, h('div.grid', { style: { gridTemplateColumns: '1fr 2fr .7fr .7fr auto', gap: '10px', alignItems: 'end' } },
      field(t('cap.iface'), c.iface), field(t('cap.filter'), c.filter), field(t('cap.count'), c.count), field(t('cap.seconds'), c.seconds), start),
    ), h('div.faint', { style: { fontSize: '12px', marginTop: '-8px' } }, t('cap.filterHint')), out));
}

/* ------------------------------------------------------------------ CLI console */
export async function renderCli(el, ctx) {
  el.append(pageHead(t('page.cli'), t('cli.desc')));
  const wrap = h('div', loading());
  el.append(wrap);
  let rows = [];
  const failTg = toggle(t('cli.filterFail'), false);
  const table = dataTable({
    rows: [], search: (r) => r.cmdline, emptyTitle: t('cli.empty'), emptyText: t('cli.emptyText'), caption: t('page.cli'),
    toolbar: [failTg, h('span.grow'), btn(t('cli.copyAll'), { icon: 'copy', sm: true, onclick: () => copy('#!/bin/sh\n# HackNyang FAC command history\n' + rows.slice().reverse().map((r) => r.cmdline).join('\n') + '\n') }),
      btn(t('common.refresh'), { icon: 'refresh', sm: true, onclick: () => load() })],
    columns: [
      { key: 'ts', label: t('common.time'), sort: (r) => r.ts, render: (r) => h('span.mono', { style: { fontSize: '12px', whiteSpace: 'nowrap' } }, fmtTime(r.ts).slice(11)) },
      { key: 'cmdline', label: t('cli.cmd'), render: (r) => h('div', { style: { display: 'flex', gap: '6px', alignItems: 'flex-start' } },
        h('code', { style: { fontSize: '12px', overflowWrap: 'anywhere', flex: 1 } }, h('span', { style: { color: 'var(--accent-ink)', fontWeight: 700 } }, '# '), r.cmdline),
        (r.stdout || r.stderr) ? h('details', { style: { fontSize: '12px' } }, h('summary', { style: { cursor: 'pointer', color: 'var(--text-2)', whiteSpace: 'nowrap' } }, t('cli.show')),
          h('pre.code.wrap', { style: { maxHeight: '240px', marginTop: '6px', maxWidth: '60vw' } }, (r.stdout || '') + (r.stderr ? '\n[stderr]\n' + r.stderr : ''))) : null) },
      { key: 'rc', label: t('cli.rc'), num: true, render: (r) => chip(String(r.rc), r.rc === 0 ? 'ok' : 'bad') },
      { key: 'duration_ms', label: t('cli.dur'), num: true, render: (r) => r.duration_ms + ' ms' },
      { key: 'cp', label: h('span.sr-only', t('common.copy')), action: true, sort: false, render: (r) => iconBtn('copy', t('common.copy'), () => copy(r.cmdline)) },
    ],
  });
  failTg.input.addEventListener('change', () => table.setFilter(failTg.getValue() ? (r) => r.rc !== 0 : null));
  async function load() {
    try { rows = await api.get('/cli/history?limit=500'); table.update(rows); if (!wrap.contains(table.el)) wrap.replaceChildren(h('div.panel', table.el)); }
    catch (e) { wrap.replaceChildren(errorState(e, load)); }
  }
  await load();
  ctx.every(5000, load);
}

/* ------------------------------------------------------------------ ruleset viewer */
const norm = (line) => line.replace(/counter packets \d+ bytes \d+/g, 'counter').replace(/\s+/g, ' ')
  .replace(/tcp flags & \(([a-z |]+)\) != (\w+)/, (_, mask, v) => `tcp flags != ${v} / ${mask.replace(/ \| /g, ',')}`).trim();
const isNoise = (l) => !l || l.startsWith('#') || /^table inet fac$|^delete table inet fac$/.test(l);
// Lines of a ruleset in one canonical form, so `nft list` output and the compiled script
// compare equal when only nft's printing differs:
// - nft prints a set declaration over several lines, the compiler on one line
// - set members are printed sorted
// - nft shortens `meta l4proto tcp th dport` to `tcp dport` and `meta l4proto icmp icmp type` to `icmp type`
// - nft prints `tcp flags & (fin | syn) != syn` as `tcp flags != syn / fin,syn`
// - nft drops `meta nfproto ipv4` when `ip saddr/daddr` already implies it (ipv6 likewise)
export function canonLines(text) {
  const folded = text.replace(/^(\s*set \S+ \{)\n((?:\s*(?:type|flags|timeout|size|policy|comment)\b[^\n]*\n)+)\s*\}/gm,
    (_, head, body) => head + ' ' + body.trim().split('\n').map((x) => x.trim().replace(/;$/, '') + ';').join(' ') + ' }');
  return folded.split('\n').map(norm).filter((l) => !isNoise(l)).map((l) => l
    .replace(/\{([^}]*)\}/g, (m, x) => (x.includes(';') ? m : '{ ' + x.split(',').map((y) => y.trim()).sort().join(', ') + ' }'))
    .replace(/meta l4proto icmp icmp type/, 'icmp type')
    .replace(/meta l4proto (tcp|udp) th (dport|sport)/g, '$1 $2')
    .replace(/meta nfproto ipv4 (?=.*\bip [sd]addr\b)/, '')
    .replace(/meta nfproto ipv6 (?=.*\bip6 [sd]addr\b)/, ''));
}

// Classic LCS line diff (small inputs: a few hundred lines).
export function lineDiff(a, b) {
  const n = a.length, m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const out = []; let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { out.push([' ', a[i]]); i++; j++; } else if (dp[i + 1][j] >= dp[i][j + 1]) { out.push(['-', a[i]]); i++; } else { out.push(['+', b[j]]); j++; }
  }
  while (i < n) out.push(['-', a[i++]]);
  while (j < m) out.push(['+', b[j++]]);
  return out;
}

export async function renderRuleset(el, ctx) {
  el.append(pageHead(t('page.ruleset'), t('rs.desc')));
  const wrap = h('div', loading());
  el.append(wrap);
  let mode = 'diff';
  async function load() {
    let live, comp;
    try { [live, comp] = await Promise.all([api.get('/ruleset' + tq()), api.get('/compile' + tq())]); } catch (e) { wrap.replaceChildren(errorState(e, load)); return; }
    const liveText = (live.text || '').trim();
    const candText = comp.ok ? comp.script : '';
    const d = lineDiff(canonLines(liveText), canonLines(candText));
    const adds = d.filter((x) => x[0] === '+').length, dels = d.filter((x) => x[0] === '-').length;
    const seg = h('div.seg', { role: 'group', 'aria-label': t('rs.view') }, [['diff', t('rs.diff')], ['side', t('rs.side')]].map(([v, l]) =>
      h('button', { type: 'button', 'aria-pressed': String(mode === v), onclick: () => { mode = v; load(); } }, l)));
    let view;
    const readErr = live.error ? callout('bad', 'alert', h('p', h('strong', t('rs.readFail'))), h('p.mono', live.error)) : null;
    if (mode === 'diff' && readErr) {
      view = readErr;  // a diff against a ruleset we could not read would claim every line is new
    } else if (mode === 'diff') {
      const pre = h('pre.code', { tabindex: 0, style: { maxHeight: '640px' } });
      pre.innerHTML = d.map(([k, l]) => `<span class="${k === '+' ? 'add' : k === '-' ? 'del' : ''}"><span class="ln">${k === ' ' ? '' : k}</span>${highlight(l)}</span>`).join('\n');
      view = h('div.stack', { style: { gap: '8px' } },
        h('div.row', !liveText ? chip(t('rs.noLive'), 'warn') : adds + dels === 0 ? chip(t('rs.identical'), 'ok') : chip(t('rs.changes', { a: adds, d: dels }), 'brand'),
          h('span.faint', { style: { fontSize: '12px' } }, t('rs.diffNote'))),
        h('div.legend', h('span', h('i', { style: { background: 'rgba(31,157,85,.5)' } }), '+ ' + t('rs.candidate')), h('span', h('i', { style: { background: 'rgba(214,69,69,.5)' } }), '- ' + t('rs.live'))),
        pre);
    } else {
      view = h('div.grid.c2',
        panel(t('rs.live'), liveText ? codeBlock(liveText, { lines: true }) : readErr || empty(t('rs.noLive'), t('rs.noLiveText'), null, { small: true }), { sub: nsp() + 'nft list table inet fac' }),
        panel(t('rs.candidate'), comp.ok ? codeBlock(candText, { lines: true }) : callout('bad', 'alert', h('p', h('strong', t('rs.compileErr'))), h('p', comp.error))));
    }
    wrap.replaceChildren(h('div.stack', { style: { gap: '14px' } },
      h('div.row', seg, h('span.grow'), btn(t('common.refresh'), { icon: 'refresh', sm: true, onclick: () => load() })),
      !comp.ok ? callout('bad', 'alert', h('p', h('strong', t('rs.compileErr'))), h('p', comp.error)) : null,
      comp.warnings?.length ? callout('warn', 'alert', h('p', h('strong', t('rs.warnings'))), comp.warnings.map((w) => h('p', w))) : null,
      view,
      cliBox([nsp() + 'nft list table inet fac', 'nft -c -f candidate.nft'])));
  }
  await load();
}
