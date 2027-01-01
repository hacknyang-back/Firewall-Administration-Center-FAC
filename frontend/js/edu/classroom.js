/* Terminal owns the experiment. The browser only asks for bounded, read-only Lab snapshots. */
import { h, cat } from './dom.js';

const recent = new Map();
const ip = { lan: '192.168.10.10', wan: '203.0.113.50', dmz: '172.16.10.10', fw: '203.0.113.1' };
const time = (s) => new Date(s * 1000).toISOString().slice(11, 23);
const fold = (title, ...children) => h('details.ac-fold', h('summary', title), ...children);
const pre = (v) => h('pre', typeof v === 'string' ? v : JSON.stringify(v, null, 2));
const code = (v) => h('code', v);
const link = (page, label) => h('a.edu-btn.is-ghost', { href: '#/' + page }, label);
const tuple = (v) => v ? `${v.src}:${v.sport} → ${v.dst}:${v.dport}` : '—';
const delta = (r) => Object.entries(r.hits || {}).map(([k, n]) => `${k} +${n}`).join(' · ') || (r.hits ? 'Δ 0' : '?');

export function classroom(root, ctx) {
  const word = (ko, en) => ctx.lang === 'en' ? en : ko;
  const unit = (id, label) => link('academy/' + id, id + ' ' + label);
  const out = h('div.cr-results'), state = h('div.cr-state'), log = h('div.cr-log');
  const note = h('p', { role: 'status' }), stamp = h('small.edu-muted');
  const manual = h('button.edu-btn', { onclick: () => read(true) }, word('다시 읽기', 'Refresh'));
  const select = (choices) => h('select.edu-input', choices.map(([value, label]) => h('option', { value }, label)));
  const field = (name, input) => h('label.ac-field', h('span', name), input);
  const hosts = (list) => list.map((v) => [v, v.toUpperCase() + ' · ' + ip[v]]);
  const from = select(hosts(['lan', 'wan', 'dmz'])), to = select(hosts(['wan', 'fw', 'dmz', 'lan']));
  const port = select(['9000', '80', '8080', '22'].map((p) => [p, 'TCP ' + p]));
  const mode = select([['new', word('새 연결', 'New')], ['open', word('열어 두기', 'Keep open')], ['again', word('기존 연결', 'Reuse')]]);
  const expect = select([['', word('예상 선택', 'Predict')], ['yes', 'HTTP 200'], ['no', word('응답 없음', 'No valid reply')]]);
  const command = code(''), arm = h('button.edu-btn.is-primary', { onclick: predict }, word('예상 기록', 'Predict first'));
  const fields = h('div.ac-fields', field(word('출발지', 'Source'), from), field(word('목적지', 'Destination'), to),
    field(word('서비스', 'Service'), port), field('TCP', mode), field(word('내 예상', 'Prediction'), expect), arm);
  let stopped = false, pending = false, epoch = 0, current, selection, version, shown;
  // Only six anonymous predictions, in this tab's memory. No address or command history.
  const predictions = recent;
  function change() {
    selection = null;
    if (mode.value !== 'new') { from.value = 'lan'; to.value = 'wan'; port.value = '9000'; }
    from.disabled = to.disabled = port.disabled = mode.value !== 'new';
    command.textContent = mode.value !== 'new' ? mode.value : `probe ${from.value} ${to.value} ${port.value}`;
    arm.disabled = !expect.value || !current?.active || from.value === to.value;
    note.textContent = '';
  }
  fields.addEventListener('change', change);
  function predict() {
    selection = { session: current.session, policy: current.policy, from: from.value, to: to.value, port: port.value,
      mode: mode.value, expect: expect.value, start: Date.now() / 1000 };
    note.textContent = word('예상을 기록했습니다. 별도 터미널에서 실행하세요.', 'Prediction noted. Run the command in your terminal.');
  }
  const path = (r) => {
    const sim = r.sim;
    const next = r.live !== 'loaded' ? word('커널과 적용본의 일치를 확인하지 못했습니다. 실제 규칙을 먼저 읽으세요.', 'Live match unverified. Read the actual rules first.') : !r.stable ? word('측정 중 정책이나 카운터가 바뀌었거나 읽지 못했습니다. 다시 측정하세요.', 'Policy or counter continuity unknown. Repeat.')
      : r.mode === 'again' ? word('열린 연결입니다. 최초 포트와 ESTABLISHED 규칙의 위치를 대조하세요.', 'Reused socket. Check its first port and where ESTABLISHED matches.')
      : sim.verdict === 'local' ? word('로컬 INPUT 규칙과 리스너를 확인하세요.', 'Check INPUT and the local listener.')
      : sim.verdict === 'accept' && !r.verified ? word('예상 허용과 응답이 다릅니다. PC 경로·이웃, 실제 규칙, 리스너와 반환 경로를 확인하세요.', 'Expected allow, no verified reply. Check route, neighbour, loaded rules, listener and return path.')
      : sim.verdict !== 'accept' && r.verified ? word('예상 밖의 응답입니다. 적용 버전과 실제 순서를 점검하세요.', 'Unexpected response. Inspect the live revision and rule order.')
      : word('결과가 같아도 원인은 미확정입니다. 한 조건을 바꾸고 같은 요청을 반복하세요.', 'Agreement alone cannot establish cause. Change one condition and repeat.');
    const mine = predictions.get(r.id);
    const real = r.verified ? 'HTTP 200 · ' + r.id : r.result.error || word('유효한 응답 미확인', 'No verified reply');
    const section = (label, value) => h('div.ac-col', h('h3', label), value);
    const ct = r.ct[0];
    const other = { again: 'new', new: 'again' }[r.mode];
    const paired = current.records.find((x) => x.mode === other && x.policy === r.policy && x.kernel === r.kernel &&
      x.src === r.src && x.dst === r.dst && x.port === r.port && x.stable && r.stable && x.result.sport !== r.result.sport);
    const compare = (x) => section(x.mode === 'again' ? word('기존 연결', 'Reuse') : word('새 연결', 'New'),
      h('div', code(time(x.end) + ' UTC · ' + x.id), h('p', 'TCP ', String(x.result.sport), ' · ', x.ct[0]?.state || '?'),
        code(delta(x)), h('p', x.verified ? 'HTTP 200' : word('응답 미확인', 'Reply unverified'))));
    return h('article.cr-trace', { dataset: { sample: r.id } },
      h('p.ac-small', time(r.start), ' – ', time(r.end), ' UTC · Lab ', current.session, ' · ', r.id, ' · ', r.policy, ' · ', r.mode, ' · nft ', r.kernel || '?', ' · ', r.live),
      h('h2', tuple(sim.original), ' / TCP'),
      h('div.ac-four', section(word('내 예상', 'My prediction'), mine ? (mine === 'yes' ? 'HTTP 200' : word('응답 없음', 'No valid reply')) : '—'),
        section(word('시뮬레이터 · NEW', 'Simulator · NEW'), sim.verdict),
        section(word('커널 · 공유 증분', 'Kernel · shared Δ'), code(delta(r))), section(word('응용 응답', 'Application'), real)),
      paired ? h('div.ac-four.cr-pair', [paired, r].sort((a, b) => a.end - b.end).map(compare)) : null,
      h('p.edu-callout', word('추정 · 다음 확인  ', 'Inference · next check  '), next),
      fold(word('① 출발지와 PC 경로 · 관측', '① Source route · observed'), code(`ip netns exec fac-${r.src} ip route get ${ip[r.dst]}`), pre(r.route ?? '?'),
        h('p', word('경로 조회만으로 도착을 알 수 없습니다.', 'A route lookup does not prove arrival.'))),
      fold(word('② 처리 지점 · 예상 경로', '② Hooks · predicted path'), h('ol', sim.steps.map((s) => h('li', h('b', s.stage, ' ', s.hook || ''), ' ', s.detail, ' ', code(s.rule || '')))),
        code('ip netns exec fac-fw nft list table inet fac'), pre(sim.not_evaluated)),
      fold(word('③ 세션 · 커널 기록', '③ Session · kernel record'), code(`ip netns exec fac-fw conntrack -L -p tcp --sport ${r.result.sport} --dport ${r.port}`),
        h('p', 'ORIG ', tuple(ct?.orig)), h('p', 'REPLY ', tuple(ct?.reply)), pre(r.ct_read ? r.ct : word('조회 불가', 'Unavailable')),
        h('p', word('REPLY는 응답 매칭용 튜플입니다. 응답 수신 증거는 별도로 확인하세요.', 'REPLY is a matching tuple. Verify reception separately.'))),
      fold(word('④ 서버 수신과 반환 · 관측', '④ Server and return · observed'),
        h('p', word('독립 수신 기록은 9000에서만 남습니다. 다른 포트는 응답에 담긴 값입니다.', 'Only port 9000 has a separate receipt. Other ports report the peer in the response.')),
        pre(r.receipt || '—'), pre(r.result), r.opened ? code('open · ' + r.opened) : null,
        h('p', word('응답이 와도 중간 홉은 미관측입니다. 시간 초과만으로 차단을 단정할 수 없습니다.', 'Intermediate hops are unobserved. A timeout alone cannot prove a drop.'))));
  };

  function render(s) {
    if (current?.session !== s.session) { selection = null; shown = version = null; }
    const old = current;
    current = s;
    stamp.textContent = 'Lab · ' + s.session + ' · ' + time(s.at) + ' UTC';
    if (!old || old.session !== s.session) change();
    const key = JSON.stringify([s.live, s.kernel, s.editing, s.draft, s.policy, s.pending, s.event, s.validated, s.route, s.listener, s.previous]);
    if (version !== key) {
      version = key;
      const labels = { duplicate: word('범위와 동작 중복', 'Same scope and action'), shadow: word('앞 규칙이 전부 포함', 'Covered by earlier rule'),
        partial: word('일부 겹침', 'Partial overlap'), unknown: word('영향 불명확', 'Unknown effect') };
      const expanded = [...state.querySelectorAll('details')].map((d) => d.open);
      state.replaceChildren(h('div.ac-row', h('b', 'inet fac · ' + s.live), code('LAN → WAN · ' + (s.route?.split(' dev ')[0] || '?')),
        h('span', 'TCP 9000 · ', s.listener == null ? '?' : s.listener ? 'LISTEN' : '—')),
      s.live !== 'loaded' || s.policy !== s.draft ? h('p.edu-callout.is-warn', word('차이 또는 확인 불가 · 저장본과 커널을 대조하세요. 자동 적용하지 않습니다.', 'Difference or unknown state. Compare draft and kernel. No automatic apply.')) : '',
      fold(word('정책 전후와 적용 상태', 'Policy changes and status'),
        h('p', word('작성 중 ', 'Editing '), code(s.editing || '—'), word(' · 저장 ', ' · saved '), code(s.draft), word(' · 검증 ', ' · validated '), code(s.validated || '—'),
          word(' · 적용 대상 버전 ', ' · intended live '), code(s.policy), word(' · 확정 ', ' · confirmed '), code(s.confirmed)),
        h('p', s.pending ? 'pending · ' + s.pending : [s.event?.type, s.event?.reason, s.event?.ok === false ? 'FAILED' : ''].join(' ')),
        h('ol', s.rules.map((r) => h('li', code(`#${r.id} ${r.src_zone} [${r.src}] → ${r.dst_zone} [${r.dst}] · ${r.service} · ${r.action}`)))),
        s.overlaps.map((x) => h('p', `#${x.first} → #${x.later} · ${x.actions.join(' / ')} · ${labels[x.kind]}`)),
        h('p', word('새 연결의 첫 일치 기준입니다. 자동 삭제하지 않습니다. 확정본 → 저장본 / 직전 적용 차이', 'First match for new flows. No auto-removal. Confirmed → saved / last apply')),
        code('inet fac · ' + (s.kernel || '?')), pre(s.changes), pre(s.previous),
        fold(word('저장 전 변경과 서비스 범위', 'Unsaved changes and service ranges'), pre(s.unsaved), pre(s.services))));
      state.querySelectorAll('details').forEach((d, i) => { d.open = !!expanded[i]; });
    }
    const newest = s.records[0];
    if (selection && (s.policy !== selection.policy || selection.session !== s.session)) {
      selection = null;
      note.textContent = word('정책이 달라졌습니다. 다시 예상하세요.', 'Policy changed. Predict again.');
    }
    if (newest && selection && newest.start >= selection.start && selection.policy === newest.policy &&
        newest.src === selection.from && newest.dst === selection.to && newest.port === selection.port && newest.mode === selection.mode) {
      predictions.set(newest.id, selection.expect);
      selection = null;
      note.textContent = word('예상과 대조했습니다. 성공 여부는 근거로 설명하세요.', 'Compared. Justify the result with evidence.');
    }
    const items = s.records.map((r) => r.id).join();
    if (shown === items) return;
    shown = items;
    for (const id of predictions.keys()) if (!s.records.some((r) => r.id === id)) predictions.delete(id);
    log.replaceChildren(...s.records.map((r) => h('button.edu-btn', { onclick: () => out.replaceChildren(path(r)) },
      time(r.end), ' ', r.mode, ' ', r.src, ' → ', r.dst, ':', r.port, ' · ', r.verified ? '200' : '—')));
    out.replaceChildren(newest ? path(newest) : h('p', word('측정 전 · 터미널에서 요청을 보내세요.', 'No samples yet. Send a request in the terminal.')));
  }
  async function read(force = false) {
    if (stopped || document.hidden || (pending && !force)) return;
    const mine = ++epoch;
    pending = true;
    manual.disabled = true;
    try {
      const cursor = current?.records[0] ? '?since=' + current.session + '.' + current.records[0].id : '';
      const s = await ctx.api.get('/lab/classroom' + cursor);
      if (stopped || mine !== epoch || !root.isConnected) return;
      if (!s.active) {
        stopped = true;
        board.replaceChildren(h('p.edu-callout', word('기록 학습 · 이 서버에는 전용 터미널이 없습니다. 단원 예제를 열거나 새 터미널에서 아래 명령으로 별도 FAC를 시작하세요.', 'Stored study · no classroom terminal on this server. Open the examples or start a separate FAC from the source folder.')), code('.venv/bin/python scripts/classroom.py'));
        return;
      }
      if (!s.records && current?.session === s.session) s.records = current.records;
      render(s);
    } catch {
      if (mine === epoch && !stopped) stamp.textContent = word('갱신 실패 · 이전 기록', 'Refresh failed · stale');
    } finally {
      if (mine === epoch) { pending = false; manual.disabled = false; }
    }
  }
  function visibility() {
    stamp.textContent = word('이전 기록 · 재확인 중', 'Stale · refreshing');
    if (document.hidden) { epoch++; pending = false; } else read(true);
  }
  const board = h('section.cr-board', h('div.ac-row', manual, stamp), state, fields,
    h('p', word('터미널에서  ', 'In the terminal  '), command), note, log, out);
  root.append(
    h('header.ac-row.cr-header', cat('idle', 48), h('h1', word('한 요청의 증거', 'Evidence for one request')),
      link('academy', word('과정으로', 'Course')), h('a.edu-btn.is-ghost', { href: '/student.html' }, word('익명 보고서', 'Anonymous report'))),
    board,
    fold(word('터미널 실험 · 한 번에 한 조건', 'Terminal experiments · one change at a time'),
      h('p', word('매번 예상하고 probe로 전후를 비교합니다. shell에서 ip netns exec로 독립 확인한 뒤 exit로 돌아옵니다. reset 뒤 정상 응답도 확인하세요.', 'Predict and probe before and after each change. Use shell and ip netns exec independently, then exit. Verify again after reset.')),
      pre('probe lan wan 9000\noff → on | bad-route → route | block → reset\nopen → block → again → probe lan wan 9000 → reset\nprobe lan wan 80 | probe wan fw 80\ndraft → check → apply → confirm / cancel / 20 s / interrupt → reset'),
      h('p', word('interrupt는 FAC 프로세스만 다시 시작합니다. 다시 로그인하세요.', 'Interrupt restarts the FAC process only. Log in again.'))),
    h('h2', word('저장 근거와 대조', 'Compare with stored measurements')),
    h('div.ac-row', unit('05', 'INPUT / OUTPUT / FORWARD'), unit('07', 'ESTABLISHED'), unit('08', 'NAT'), unit('09', 'IPv6'), unit('15', '06 · 08'), unit('18', 'Rollback'), unit('19', 'Project')),
    h('p', word('다른 화면은 현재 Lab입니다. 실험 당시와 시각·정책이 다를 수 있습니다.', 'Other views show the current Lab and may differ in time and revision.')),
    h('div.ac-row', ['topology', 'routes', 'simulator', 'ruleset', 'sessions', 'cli'].map((v) => link(v, ctx.t('page.' + v)))));
  change();
  document.addEventListener('visibilitychange', visibility);
  ctx.every(2000, () => read());
  read();
  return () => { stopped = true; epoch++; document.removeEventListener('visibilitychange', visibility); };
}
