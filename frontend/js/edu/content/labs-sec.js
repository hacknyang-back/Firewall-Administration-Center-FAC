/* Easy Center labs, tracks "Security services" (secsvc) and "Ops & safety"
 * (opsafe): the v0.2 engines - Suricata IDS + active response, DNS filter,
 * application control, WireGuard road warrior, HTB QoS, commit-confirmed
 * auto-rollback and the threat report. Every action is a REAL call through
 * k.eng (../engines.js) against the Practice Lab, every verify checks the real
 * result, and the standard cleanup step restores config AND engine state
 * (quarantine entries, Suricata, road-warrior client, pending applies). */
import { h, sleep } from '../dom.js';
import { ok, no, has, blocked, prepStep, cleanupStep, toolStep } from '../steps.js';
import { trace, eveCard, ruleMatch, htbBars, countdown, blockTable, tunnel, kv, mbit, PIPE, pipeTrace, alertList, dnsPath } from '../viz.js';
import { EDU_TAG } from '../kit.js';

const LAN = 'fac-lan';
const WAN = 'fac-wan';
const PUB = '203.0.113.1';
const ATTACKER = '203.0.113.50';
const C2 = '203.0.113.66';
/** the rule that stopped the C2 server: one PC cut off from it, or (name confirmed by the FAC resolver) blocked for everybody */
const c2Rule = (hits) => ['fac:ips:cut', 'fac:ips:block-dst'].find((r) => has(hits, r));
const needRun = no({ ko: '먼저 버튼을 눌러 실행하세요.', en: 'Run the action first.' });

/** custom step: run(k) -> {view, data}; verify(data, k) */
function step({ title, body, label, run, verify, guess, explain, admin, objective }) {
  return {
    title, body, guess, explain, admin, objective,
    action: { label, run },
    async verify(k, ev) { if (!ev) return needRun; return verify(ev.data, k); },
  };
}
const stack = (...xs) => h('div.edu-stack', xs.filter(Boolean));
const missing = (what) => no({ ko: `이 실습 환경에 ${what}이(가) 없습니다.`, en: `${what} is not available in this lab environment.` },
  { ko: 'install.sh로 설치했는지 확인하세요 (docs/USER_ACTIONS.md).', en: 'Check that install.sh installed it (docs/USER_ACTIONS.md).' });

/* ------------------------------------------------------------ shared views */
async function idsRunning(k) {
  const st = await k.eng.ids.status();
  return st.running ? ok({ ko: `Suricata ${st.version} 실행 중: 모드 **${st.mode}**, 규칙 ${st.rules_loaded}개, 감시 인터페이스 ${(st.configured.interfaces || []).join(', ')}.`, en: `Suricata ${st.version} is running: mode **${st.mode}**, ${st.rules_loaded} rules, watching ${(st.configured.interfaces || []).join(', ')}.` })
    : no({ ko: 'Suricata가 실행 중이 아닙니다.', en: 'Suricata is not running.' }, { ko: '적용 결과의 ips 단계 오류를 확인하세요.', en: 'Check the ips step of the apply result.' });
}
function idsEnableStep({ ar, threshold, title, body, explain }) {
  return step({
    title, body, explain,
    label: { ko: 'Suricata 켜고 적용', en: 'Enable Suricata + apply' },
    admin: { href: '#/ids', label: { ko: 'IDS/IPS 화면에서 보기', en: 'View in IDS/IPS' } },
    async run(k) {
      const cap = await k.eng.capability();
      if (!cap.suricata) return { view: h('p.edu-error', 'suricata not installed'), data: { missing: true } };
      const r = await k.eng.ids.enable({ mode: 'ids', activeResponse: !!ar, threshold: ar ? (threshold ?? 1) : 0, timeout: 600 });
      await sleep(800);
      const p = await k.eng.ids.pipeline();
      return { view: stack(k.view.applied(r), pipeTrace(k, p).el), data: { r, p } };
    },
    async verify(d, k) { return d.missing ? missing('Suricata') : idsRunning(k); },
  });
}

/* ================================================================== labs */
export const SEC_LABS = [
  /* ------------------------------------------------------------------ IDS detects an attack */
  {
    id: 'ids-detect', track: 'secsvc', difficulty: 2, minutes: 9, tone: 'warn',
    title: { ko: 'IDS가 공격을 찾다', en: 'The IDS detects an attack' },
    skills: { ko: ['Suricata', 'IDS', 'EVE JSON', '시그니처'], en: ['Suricata', 'IDS', 'EVE JSON', 'signatures'] },
    story: {
      ko: '공개 웹서버(DMZ)에 누군가 sqlmap으로 SQL 인젝션 도구를 돌리고 있다는 소문이 돌아요. 방화벽 정책은 웹 포트를 허용하니 패킷은 그냥 지나갑니다. 냥이는 Suricata를 켜서 "통과는 했지만 누가 무엇을 했는지"를 기록해 보기로 했어요.',
      en: 'Rumour has it someone is running sqlmap, an SQL-injection tool, against the public web server in the DMZ. The policy allows the web port, so the packets just pass. Nyang turns on Suricata to record who did what, even when the firewall lets it through.',
    },
    goal: { ko: 'Suricata(IDS 모드)를 켜고 sqlmap 요청이 EVE 경보(SID 9000001)로 남는 것을 확인', en: 'Turn on Suricata in IDS mode and see the sqlmap request recorded as EVE alert SID 9000001' },
    objectives: {
      ko: ['IDS 없이 공격 요청을 보내 기록이 없는 것 확인', 'Suricata를 IDS 모드로 켜고 검사 파이프라인 읽기', '같은 공격이 경보로 남는 것 확인', 'EVE 이벤트의 필드 해석하기'],
      en: ['Send the attack without an IDS and see no record', 'Turn Suricata on in IDS mode and read the pipeline', 'See the same attack become an alert', 'Read the fields of the EVE event'],
    },
    lessons: ['ids-ips', 'eve'],
    path: { nodes: ['fac-wan', 'fac-dmz'] },
    steps: [
      prepStep,
      step({
        title: { ko: 'IDS가 꺼져 있을 때의 공격', en: 'An attack with the IDS off' },
        body: { ko: '인터넷 호스트(203.0.113.50)가 공개 주소 203.0.113.1:80으로 User-Agent가 `sqlmap/1.7`인 요청을 보냅니다. DNAT 규칙 100이 DMZ 웹서버 172.16.10.10:8080으로 넘기고 정책 30이 허용합니다.', en: 'The Internet host (203.0.113.50) sends a request with User-Agent `sqlmap/1.7` to the public address 203.0.113.1:80. DNAT rule 100 forwards it to the DMZ web server 172.16.10.10:8080 and policy 30 allows it.' },
        label: { ko: '공격 요청 보내기', en: 'Send the attack request' },
        guess: { q: { ko: 'IDS가 꺼져 있을 때 이 요청은?', en: 'With no IDS running, this request…' }, options: [{ ko: '방화벽이 막는다', en: 'is blocked by the firewall' }, { ko: '통과하고 아무 기록도 없다', en: 'passes and leaves no record' }, { ko: '통과하지만 경보가 남는다', en: 'passes but raises an alert' }], answer: 1 },
        async run(k) {
          const last = await k.eng.lastAlertId();
          const p = await k.http(WAN, PUB, { ua: 'sqlmap/1.7', path: '/?id=1' });
          await sleep(1500);
          const alerts = (await k.eng.waitAlerts(last, { seconds: 1 })).filter((a) => a.sid === 9000001);
          return { view: stack(k.view.result(p), alertList(k, alerts)), data: { p, alerts } };
        },
        verify: (d) => (d.p.ok && !d.alerts.length
          ? ok({ ko: `HTTP ${d.p.http.status}. 공격은 서버에 닿았고 경보는 0개입니다. 정책은 "포트 8080 허용"만 알 뿐 내용을 보지 않습니다.`, en: `HTTP ${d.p.http.status}. The attack reached the server and there are 0 alerts. The policy only knows "port 8080 is allowed"; it never reads the content.` })
          : no({ ko: d.p.ok ? '경보가 이미 있습니다. 다른 실습이 Suricata를 켜 둔 것 같습니다.' : `요청 실패: ${d.p.error}`, en: d.p.ok ? 'An alert already exists; Suricata seems to be on from elsewhere.' : `Request failed: ${d.p.error}` }, { ko: '1단계 "준비하기"를 다시 실행하세요.', en: 'Run step 1 "Prepare" again.' })),
      }),
      idsEnableStep({
        ar: false,
        title: { ko: 'Suricata를 IDS 모드로 켜기', en: 'Turn Suricata on in IDS mode' },
        body: { ko: '설정 `ips.enabled = true`, `mode = ids`, 이번에는 능동 대응을 끄고 관찰만 합니다. 적용하면 FAC가 suricata.yaml과 규칙 파일을 만들고 `suricata -T`로 검증한 뒤 fac-fw 안에서 AF_PACKET으로 LAN/DMZ 인터페이스를 감시하게 실행합니다.', en: 'Config `ips.enabled = true`, `mode = ids`, active response off for now: we only observe. On apply FAC writes suricata.yaml and the rule files, checks them with `suricata -T` and starts Suricata inside fac-fw watching the LAN/DMZ interfaces with AF_PACKET.' },
        explain: { ko: 'IDS는 커널이 복사해 준 패킷 사본을 검사합니다. 그래서 Suricata가 느려도 트래픽은 기다리지 않지만, 막을 수도 없습니다. FAC는 외부(WAN)가 아니라 **내부 존 인터페이스**를 감시합니다. DNAT 뒤의 진짜 서버 주소와 SNAT 전의 진짜 클라이언트 주소를 보기 위해서입니다.', en: 'An IDS inspects a copy the kernel hands over, so traffic never waits for Suricata, but it cannot be stopped either. FAC watches the **inside zone interfaces**, not the WAN, to see the real server address after DNAT and the real client address before SNAT.' },
      }),
      step({
        title: { ko: '같은 공격을 다시', en: 'The same attack again' },
        body: { ko: '조금 전과 똑같은 sqlmap 요청을 보내고, 새 경보가 생길 때까지 `/api/security/alerts?since_id=`를 폴링합니다.', en: 'Send the identical sqlmap request and poll `/api/security/alerts?since_id=` until a new alert shows up.' },
        label: { ko: '공격 + 경보 기다리기', en: 'Attack + wait for the alert' },
        guess: { q: { ko: 'IDS가 켜진 지금은?', en: 'Now that the IDS is on…' }, options: [{ ko: '요청이 막힌다', en: 'the request is blocked' }, { ko: '요청은 통과하고 경보가 남는다', en: 'it passes and an alert is recorded' }], answer: 1 },
        async run(k) {
          const last = await k.eng.lastAlertId();
          const p = await k.http(WAN, PUB, { ua: 'sqlmap/1.7', path: '/?id=1' });
          const alerts = await k.eng.waitAlerts(last, { pred: (a) => a.sid === 9000001 });
          k.vars.alert = alerts.find((a) => a.sid === 9000001) || null;
          const tr = trace(PIPE, { lang: k.lang, title: { ko: '이 요청이 거친 순서', en: 'The steps this request went through' } });
          const view = stack(k.view.result(p), tr.el, alertList(k, alerts));
          setTimeout(() => tr.play([
            { id: 'capture', state: 'ok', value: 'ens35 copy', cap: k.t({ ko: '커널이 DMZ 인터페이스에서 사본을 Suricata에 넘깁니다.', en: 'The kernel hands a copy from the DMZ interface to Suricata.' }) },
            { id: 'decode', state: 'ok', value: 'HTTP/1.1', cap: k.t({ ko: 'TCP 스트림을 재조립하고 HTTP를 해석합니다.', en: 'The TCP stream is reassembled and HTTP is parsed.' }) },
            { id: 'detect', state: k.vars.alert ? 'warn' : 'ok', value: k.vars.alert ? 'SID 9000001' : 'no match', cap: k.t({ ko: '`http.user_agent` 안에서 "sqlmap/"을 찾았습니다.', en: '"sqlmap/" found inside `http.user_agent`.' }) },
            { id: 'alert', state: k.vars.alert ? 'warn' : null, value: k.vars.alert ? `#${k.vars.alert.id}` : '', cap: k.t({ ko: 'eve.json에 alert 이벤트가 남고 FAC가 1초 안에 읽어 들였습니다.', en: 'An alert event lands in eve.json and FAC ingests it within a second.' }) },
            { id: 'respond', state: 'skip', value: 'off', cap: k.t({ ko: '능동 대응은 꺼져 있으니 여기서 끝. 요청은 이미 서버에 닿았습니다.', en: 'Active response is off, so it ends here. The request had already reached the server.' }) },
          ]));
          return { view, data: { p, alert: k.vars.alert } };
        },
        verify: (d) => (d.p.ok && d.alert
          ? ok({ ko: `HTTP ${d.p.http.status} + 경보 **SID ${d.alert.sid}** "${d.alert.signature}" (심각도 ${d.alert.severity}, action ${d.alert.action}).`, en: `HTTP ${d.p.http.status} + alert **SID ${d.alert.sid}** "${d.alert.signature}" (severity ${d.alert.severity}, action ${d.alert.action}).` })
          : no({ ko: d.p.ok ? '12초 안에 경보가 오지 않았습니다.' : `요청 실패: ${d.p.error}`, en: d.p.ok ? 'No alert within 12 seconds.' : `Request failed: ${d.p.error}` }, { ko: '이전 단계에서 Suricata가 실행 중인지 확인하고 다시 보내 보세요.', en: 'Check that Suricata is running (previous step) and send it again.' })),
        explain: { ko: 'IDS는 **기록하는** 장치입니다. 요청은 이미 서버에 도착했고, 우리는 "누가 언제 무엇을"이라는 증거를 얻었습니다. 막으려면 다음 실습의 능동 대응이나 인라인 IPS가 필요합니다.', en: 'An IDS **records**. The request already reached the server; what we gained is evidence of who did what, when. Blocking needs active response (next lab) or an inline IPS.' },
      }),
      step({
        title: { ko: 'EVE 이벤트 읽기', en: 'Read the EVE event' },
        body: { ko: 'Suricata는 모든 판단을 EVE JSON 한 줄로 남깁니다. 방금 생긴 경보를 자세히 보고 규칙의 어느 부분이 실제 값과 일치했는지 확인하세요.', en: 'Suricata writes every decision as one line of EVE JSON. Open the alert you just caused and see which part of the rule matched the real value.' },
        label: { ko: '경보 자세히 보기', en: 'Show the alert fields' },
        guess: { q: { ko: '경보의 목적지(dest_ip)는?', en: 'The alert’s destination (dest_ip) is…' }, options: [{ ko: '203.0.113.1 (공개 주소)', en: '203.0.113.1 (public address)' }, { ko: '172.16.10.10 (DMZ 서버)', en: '172.16.10.10 (DMZ server)' }], answer: 1 },
        async run(k) {
          const a = k.vars.alert || ((await k.endpoint('GET', '/security/alerts?target=lab&sid=9000001&limit=1')).alerts || [])[0];
          if (!a) return { view: h('p.edu-muted', '—'), data: null };
          return { view: stack(eveCard(a, k.lang, { focus: ['dest_ip', 'alert.signature_id', 'alert.action', 'http.http_user_agent'] }), ruleMatch(9000001, a, k.lang)), data: a };
        },
        verify: (a) => (a && a.dst === '172.16.10.10' && a.src === ATTACKER
          ? ok({ ko: `src ${a.src} → dest ${a.dst}:${a.dport}. Suricata는 내부(ens35)에서 보았기 때문에 DNAT가 바꾼 **실제 서버 주소**가 찍혔습니다. action "${a.action}" = 탐지만 했다는 뜻입니다.`, en: `src ${a.src} → dest ${a.dst}:${a.dport}. Suricata looked from the inside (ens35), so it logged the **real server address** DNAT rewrote to. action "${a.action}" means detect only.` })
          : no({ ko: '경보를 찾지 못했습니다.', en: 'Alert not found.' }, { ko: '이전 단계를 다시 실행하세요.', en: 'Run the previous step again.' })),
        explain: { ko: '`flow_id`로 같은 연결의 http, flow 이벤트를 묶을 수 있고, `alert.source`는 규칙의 `target:dest_ip`로 정한 공격자 쪽입니다. 다음 실습에서 FAC는 conntrack에 이 주소가 연 연결이 있는지 확인하고 격리 목록에 넣습니다.', en: '`flow_id` ties together the http and flow events of the same connection, and `alert.source` is the attacker side chosen by the rule’s `target:dest_ip`. In the next lab FAC checks conntrack for a connection opened by this address, then blocks it.' },
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ active response */
  {
    id: 'active-response', track: 'secsvc', difficulty: 3, minutes: 11, tone: 'deny',
    title: { ko: '능동 대응: 공격자 격리', en: 'Active response quarantines the attacker' },
    skills: { ko: ['능동 대응', 'nft set', '반응형 vs 인라인 IPS', 'NFQUEUE'], en: ['active response', 'nft sets', 'reactive vs inline IPS', 'NFQUEUE'] },
    story: {
      ko: '경보만 쌓이면 밤에 난 경보를 아침에야 봅니다. 이번에는 차단 표시(`fac_action block`)가 있는 규칙이 경보를 내면 FAC가 conntrack에서 실제 연결을 확인하고 공격자 주소를 nftables 격리 세트(fac_block4)에 자동으로 넣게 합니다. 다만 첫 요청은 이미 지나간 뒤라는 점을 잘 보세요.',
      en: 'If alerts just pile up, a night-time alert is seen only in the morning. This time, when a rule marked `fac_action block` raises an alert, FAC checks the real connection in conntrack and automatically puts the attacker into the nftables quarantine set fac_block4. Watch closely: the first request has already gone through.',
    },
    goal: { ko: '규칙의 `fac_action block` 표시로 공격자를 자동 격리하고, 해제하면 다시 통하는 것까지 확인', en: 'Quarantine the attacker automatically by the rule’s `fac_action block` mark, then release it and see traffic flow again' },
    objectives: {
      ko: ['능동 대응을 켠 IDS 적용', '공격 → 경보 → 격리 세트 추가 확인', '같은 주소의 다음 요청이 fac:ips:block-src에서 막히는 것 확인', '격리를 풀고 정상화 확인, 반응형 vs 인라인 비교'],
      en: ['Apply the IDS with active response', 'Attack → alert → quarantine set entry', 'See the next request from that address drop at fac:ips:block-src', 'Release it, confirm recovery, compare reactive vs inline'],
    },
    lessons: ['ids-ips', 'eve'],
    path: { nodes: ['fac-wan', 'fac-dmz'] },
    steps: [
      prepStep,
      idsEnableStep({
        ar: true,
        title: { ko: '능동 대응을 켠 IDS', en: 'IDS with active response' },
        body: { ko: '`active_response.enabled = true`, 차단 시간 600초. 규칙 메타데이터 `fac_action block`이 차단 신호입니다. `severity_threshold = 1`은 표시가 없는 규칙에 쓰는 추가 조건이고 기본은 0(끔)입니다.', en: '`active_response.enabled = true`, block for 600 s. The rule metadata `fac_action block` is the block signal. `severity_threshold = 1` is an extra condition for rules without that mark; it is 0 (off) by default.' },
        explain: { ko: '"respond" 단계가 켜졌습니다. Suricata는 여전히 사본만 보고, 차단은 FAC가 경보를 읽은 뒤 커널의 nft 세트에 주소를 넣는 방식으로 합니다.', en: 'The "respond" stage is on. Suricata still only sees copies; blocking happens when FAC reads the alert and adds the address to an nft set in the kernel.' },
      }),
      step({
        title: { ko: '공격, 그리고 자동 격리', en: 'Attack, then automatic quarantine' },
        body: { ko: 'sqlmap 요청을 한 번 보내고, 경보와 격리 항목이 생길 때까지 기다립니다.', en: 'Send one sqlmap request, then wait for the alert and the quarantine entry.' },
        label: { ko: '공격 보내기', en: 'Send the attack' },
        guess: { q: { ko: '이 첫 공격 요청은 서버에 닿을까요?', en: 'Does this first attack request reach the server?' }, options: [{ ko: '닿는다 (HTTP 200)', en: 'Yes (HTTP 200)' }, { ko: '막힌다', en: 'No, it is blocked' }], answer: 0 },
        async run(k) {
          const last = await k.eng.lastAlertId();
          const p = await k.http(WAN, PUB, { ua: 'sqlmap/1.7', path: '/?id=1' });
          const alerts = await k.eng.waitAlerts(last, { pred: (a) => a.sid === 9000001 });
          const { entry, blocks } = await k.eng.waitBlock(ATTACKER);
          const alert = alerts.find((a) => a.sid === 9000001);
          const tr = trace([
            { id: 'atk', label: { ko: '공격', en: 'Attack' }, sub: 'sqlmap UA' },
            { id: 'eve', label: { ko: 'EVE 경보', en: 'EVE alert' }, sub: 'severity' },
            { id: 'dec', label: { ko: '판단', en: 'Decide' }, sub: 'decide_block' },
            { id: 'set', label: { ko: '격리 세트', en: 'Quarantine set' }, sub: 'fac_block4' },
            { id: 'drop', label: { ko: '다음 패킷 차단', en: 'Next packet dropped' }, sub: 'fac:ips:block-src' },
          ], { lang: k.lang, loop: true, title: { ko: '능동 대응 전체 과정 (실제 값)', en: 'Active response, full sequence (real values)' } });
          setTimeout(() => tr.play([
            { id: 'atk', state: p.ok ? 'warn' : 'deny', value: p.ok ? `HTTP ${p.http.status}` : p.error, cap: k.t({ ko: '첫 요청은 그대로 서버에 닿았습니다. 반응형은 첫 요청을 막지 못합니다.', en: 'The first request reached the server. A reactive response cannot stop the first request.' }) },
            { id: 'eve', state: alert ? 'warn' : null, value: alert ? `SID ${alert.sid} · sev ${alert.severity}` : '—' },
            { id: 'dec', state: entry ? 'info' : null, value: entry ? entry.reason : '—', cap: k.t({ ko: '규칙에 `fac_action block`이 있고 conntrack에 실제 연결이 있어서 막습니다(이유: rule-metadata). alert.source가 공격자입니다.', en: 'It blocks because the rule has `fac_action block` and conntrack has the real connection (reason: rule-metadata). alert.source is the attacker.' }) },
            { id: 'set', state: entry ? 'deny' : null, value: entry ? `${entry.ip} · ${entry.remaining}s` : '—', cap: k.t({ ko: '`nft add element inet fac fac_block4 { 203.0.113.50 timeout 600s }`', en: '`nft add element inet fac fac_block4 { 203.0.113.50 timeout 600s }`' }) },
            { id: 'drop', state: null, value: k.t({ ko: '다음 단계에서 확인', en: 'see next step' }) },
          ]));
          return { view: stack(k.view.result(p), tr.el, blockTable(blocks, k.lang, { highlight: ATTACKER })), data: { p, alert, entry } };
        },
        verify: (d) => (d.p.ok && d.alert && d.entry && d.entry.in_kernel
          ? ok({ ko: `첫 요청은 HTTP ${d.p.http.status}로 통과, 그 뒤 ${d.entry.ip}가 ${d.entry.set}에 들어갔습니다 (이유 ${d.entry.reason}, SID ${d.entry.sid}).`, en: `The first request passed with HTTP ${d.p.http.status}; then ${d.entry.ip} went into ${d.entry.set} (reason ${d.entry.reason}, SID ${d.entry.sid}).` })
          : no({ ko: !d.alert ? '경보가 없습니다.' : !d.entry ? '격리 항목이 생기지 않았습니다.' : '첫 요청 결과가 예상과 다릅니다.', en: !d.alert ? 'No alert.' : !d.entry ? 'No quarantine entry appeared.' : 'The first request behaved unexpectedly.' }, { ko: '이전 단계에서 능동 대응이 켜졌는지 확인하세요.', en: 'Check that active response is on (previous step).' })),
      }),
      step({
        title: { ko: '평범한 요청도 막힐까?', en: 'Is a harmless request blocked too?' },
        body: { ko: '같은 인터넷 호스트가 이번에는 평범한 브라우저처럼 요청합니다. 동시에 LAN 클라이언트도 DMZ 서버에 접속해 봅니다.', en: 'The same Internet host now asks like an ordinary browser. At the same time the LAN client also connects to the DMZ server.' },
        label: { ko: '두 요청 보내기', en: 'Send both requests' },
        guess: { q: { ko: '공격자의 평범한 요청은?', en: 'The attacker’s harmless request…' }, options: [{ ko: '통과 (내용이 깨끗하니까)', en: 'passes (the content is clean)' }, { ko: '차단 (주소가 격리됨)', en: 'is dropped (the address is quarantined)' }], answer: 1 },
        async run(k) {
          const p = await k.http(WAN, PUB, { ua: 'Mozilla/5.0', path: '/' });
          const q = await k.http(LAN, '172.16.10.10', { port: 8080, path: '/' });
          const b = await k.eng.blocks();
          return { view: stack(k.view.result(p), k.view.result(q), blockTable(b, k.lang, { highlight: ATTACKER })), data: { p, q } };
        },
        verify: (d) => (!d.p.reached && has(d.p.hits, 'fac:ips:block-src') && d.q.ok
          ? ok({ ko: `공격자 요청은 **fac:ips:block-src** 에서 +${d.p.hits['fac:ips:block-src']} 패킷 버려졌고, LAN → DMZ는 그대로 됩니다. 내용이 아니라 **주소**를 막았기 때문입니다.`, en: `The attacker’s request was dropped by **fac:ips:block-src** (+${d.p.hits['fac:ips:block-src']} packets) while LAN → DMZ still works: we blocked the **address**, not the content.` })
          : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }, { ko: '이전 단계에서 격리 항목이 생겼는지 확인하세요.', en: 'Check that the previous step created the quarantine entry.' })),
        explain: { ko: '격리 규칙은 `ct state established` 허용과 정책보다 **앞**에 있습니다. 그래서 이미 열려 있던 연결도 끊기고, 정책 30이 허용하더라도 먼저 버려집니다.', en: 'The quarantine rule is placed **before** the `ct state established` accept and the policies. Existing connections are cut too, and it drops traffic even though policy 30 allows it.' },
      }),
      step({
        title: { ko: '격리 해제', en: 'Release the quarantine' },
        body: { ko: '오탐이었다고 가정하고 `DELETE /api/security/blocks/203.0.113.50`로 격리를 풉니다. 그다음 평범한 요청을 다시 보냅니다.', en: 'Assume it was a false positive: release it with `DELETE /api/security/blocks/203.0.113.50`, then send the harmless request again.' },
        label: { ko: '해제하고 다시 요청', en: 'Release and retry' },
        async run(k) {
          const r = await k.eng.unblock(ATTACKER).catch((e) => ({ ok: false, error: String(e.message || e) }));
          const p = await k.http(WAN, PUB, { ua: 'Mozilla/5.0', path: '/' });
          const b = await k.eng.blocks();
          return { view: stack(k.view.json({ removed: (r.removed || []).map((x) => x.ip), ok: r.ok }), k.view.result(p), blockTable(b, k.lang)), data: { r, p, b } };
        },
        verify: (d) => (d.p.ok && !d.b.active.some((x) => x.ip === ATTACKER)
          ? ok({ ko: `HTTP ${d.p.http.status}. 세트에서 빠지자마자 다시 통합니다. 격리는 nft 세트 원소 하나를 넣고 빼는 일입니다. 규칙셋을 다시 올릴 필요가 없습니다.`, en: `HTTP ${d.p.http.status}. As soon as it left the set, traffic flows again. Quarantine is adding and removing one set element; no ruleset reload needed.` })
          : no({ ko: '아직 막혀 있습니다.', en: 'Still blocked.' }, { ko: '다시 눌러 보세요.', en: 'Try again.' })),
      }),
      step({
        title: { ko: '반응형 vs 인라인 IPS', en: 'Reactive vs inline IPS' },
        body: { ko: '지금까지는 **반응형**(경보 후 차단)이었습니다. 인라인 IPS는 커널이 패킷을 NFQUEUE로 Suricata에 넘기고 판정을 기다리므로 첫 패킷부터 막을 수 있습니다. 이 커널이 nft `queue`를 지원하는지 확인합니다.', en: 'So far it was **reactive** (block after the alert). An inline IPS has the kernel hand each packet to Suricata over NFQUEUE and wait for a verdict, so it can stop the very first packet. Check whether this kernel supports nft `queue`.' },
        label: { ko: 'NFQUEUE 지원 확인', en: 'Check NFQUEUE support' },
        async run(k) {
          const c = await k.endpoint('GET', '/security/capability');
          const st = await k.eng.ids.status();
          const nf = c.nfqueue || {};
          return {
            view: stack(kv([['NFQUEUE', nf.available ? 'available' : 'not available'], ['method', nf.method], ['detail', nf.detail || '—'], ['effective mode', st.configured && st.configured.effective_mode]]),
              h('p.edu-callout', { class: nf.available ? 'is-ok' : 'is-warn' }, k.t(nf.available
                ? { ko: '이 커널은 nft queue를 지원합니다. `mode: ips`로 바꾸고 정책에 IPS를 켜면 그 정책의 연결이 Suricata를 거칩니다.', en: 'This kernel supports nft queue. Switch to `mode: ips` and enable IPS on a policy: its connections then pass through Suricata.' }
                : { ko: '이 실습 커널에는 nft_queue가 없어 FAC가 자동으로 IDS + 능동 대응으로 동작합니다(적용은 실패하지 않고 경고만 남깁니다). 인라인 차단은 VMware의 우분투 22.04에서 확인했습니다(v0.2.1).', en: 'This lab kernel has no nft_queue, so FAC falls back to IDS + active response automatically (the apply does not fail, it warns). Inline blocking was checked on a VMware Ubuntu 22.04 VM (v0.2.1).' }))),
            data: { nf, st },
          };
        },
        verify: (d) => ok(d.nf.available
          ? { ko: 'NFQUEUE 사용 가능: 인라인 IPS를 쓸 수 있는 커널입니다.', en: 'NFQUEUE available: this kernel can run an inline IPS.' }
          : { ko: 'NFQUEUE 없음: 반응형 대응만 가능한 커널이라는 것을 확인했습니다.', en: 'No NFQUEUE: confirmed this kernel can only do reactive response.' }),
        explain: { ko: '반응형: 첫 요청은 통과, 지연 없음, Suricata가 멈춰도 트래픽 영향 없음. 인라인: `drop_sids`에 넣은 규칙은 첫 패킷부터 막습니다. 검사하는 패킷은 Suricata를 기다립니다. Suricata가 꺼지면 `bypass`가, 큐가 가득 차면 `fail-open`이 통과시킵니다(기본값). 운영에서는 둘을 섞습니다.', en: 'Reactive: the first request passes, no added latency, Suricata stalling never hurts traffic. Inline: rules in `drop_sids` drop from the first packet. Inspected packets wait for Suricata. If Suricata is off, `bypass` lets packets pass; if the queue is full, `fail-open` does (both on by default). Real deployments mix both.' },
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ C2 callback */
  {
    id: 'c2-callback', track: 'secsvc', difficulty: 2, minutes: 9, tone: 'deny',
    title: { ko: 'C2 접속 찾아 끊기', en: 'Find and cut the C2 connection' },
    skills: { ko: ['C2', 'DNS 경보', 'TLS SNI 경보', '연결 짝 차단'], en: ['C2', 'DNS alerts', 'TLS SNI alerts', 'cutting one pair'] },
    story: {
      ko: '회계팀 PC가 이상해요. 밤마다 c2.badcat.example에 접속을 시도한다는 제보가 들어왔습니다. 감염된 PC를 대신해 그 접속을 재현하고, Suricata가 DNS와 TLS 단계에서 무엇을 보는지, FAC가 무엇을 끊는지 확인합니다.',
      en: 'An accounting PC is acting up: it reportedly tries to reach c2.badcat.example every night. Replay that connection on its behalf, see what Suricata notices at the DNS and TLS stages, and find out what FAC cuts.',
    },
    goal: { ko: 'DNS/TLS SNI 경보로 C2 서버를 찾아 감염 PC와의 통신 끊기(fac:ips:cut)', en: 'Find the C2 server through DNS and TLS SNI alerts and cut the infected PC off from it (fac:ips:cut)' },
    objectives: {
      ko: ['IDS(능동 대응 포함) 켜기', 'C2 이름 질의가 경보만 남기는 것 확인', 'TLS SNI 접속이 PC와 C2 서버 사이의 차단으로 이어지는 것 확인', '다음 비콘이 fac:ips:cut에서 막히고 정상 웹은 되는 것 확인'],
      en: ['Turn on the IDS with active response', 'See the C2 name lookup raise an alert only', 'See the TLS SNI connection cut the PC off from the C2 server', 'See the next beacon drop at fac:ips:cut while normal web works'],
    },
    lessons: ['threat-intel', 'eve'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['dns', 'malware'] },
    steps: [
      prepStep,
      idsEnableStep({
        ar: true, threshold: 0,
        title: { ko: 'IDS + 능동 대응 켜기', en: 'IDS + active response on' },
        body: { ko: 'FAC 로컬 규칙 중 9000010(DNS), 9000011(TLS SNI), 9000012(HTTP Host)가 badcat.example을 찾습니다. 9000011과 9000012에는 `fac_action block`이 붙어 있습니다. 이번에는 심각도 임계값을 0(끔)으로 두고 규칙 메타데이터만 차단 신호로 씁니다.', en: 'Among the FAC local rules, 9000010 (DNS), 9000011 (TLS SNI) and 9000012 (HTTP Host) look for badcat.example. 9000011 and 9000012 carry `fac_action block`. This time the severity threshold is 0 (off): only the rule metadata triggers a block.' },
        explain: { ko: 'C2 탐지는 "어디로 가는지"를 보는 이그레스 문제입니다. 감염 PC가 먼저 연결을 여니 방화벽 입장에서는 정상적인 나가는 연결처럼 보입니다.', en: 'C2 detection is an egress problem: the infected PC opens the connection, so to the firewall it looks like a normal outbound connection.' },
      }),
      step({
        title: { ko: 'C2 이름 질의', en: 'Look up the C2 name' },
        body: { ko: 'LAN PC가 인터넷 DNS(203.0.113.50)에 `c2.badcat.example`을 묻습니다.', en: 'The LAN PC asks the Internet DNS (203.0.113.50) for `c2.badcat.example`.' },
        label: { ko: 'DNS 질의', en: 'Query DNS' },
        guess: { q: { ko: 'DNS 경보가 나면 FAC는 무엇을 막을까요?', en: 'When the DNS alert fires, what does FAC block?' }, options: [{ ko: 'DNS 서버', en: 'The DNS server' }, { ko: '아무것도 (경보만)', en: 'Nothing (alert only)' }, { ko: 'LAN PC', en: 'The LAN PC' }], answer: 1 },
        async run(k) {
          const last = await k.eng.lastAlertId();
          const p = await k.dns(LAN, 'c2.badcat.example', ATTACKER);
          const alerts = await k.eng.waitAlerts(last, { pred: (a) => a.sid === 9000010 });
          const b = await k.eng.blocks();
          return { view: stack(k.view.result(p), alertList(k, alerts), blockTable(b, k.lang)), data: { p, alerts, b } };
        },
        verify: (d) => (d.p.ok && d.alerts.some((a) => a.sid === 9000010) && !d.b.active.some((x) => x.ip === ATTACKER)
          ? ok({ ko: `답 ${d.p.dns.answers.join(', ')}, 경보 SID 9000010(심각도 1). FAC는 DNS 경보로는 아무것도 막지 않습니다. DNS 서버를 막으면 이름 조회가 모두 멈추기 때문입니다.`, en: `Answer ${d.p.dns.answers.join(', ')}, alert SID 9000010 (severity 1). FAC never blocks on a DNS alert, because blocking the DNS server would stop every lookup.` })
          : no({ ko: '경보가 없거나 DNS 서버가 격리되었습니다.', en: 'No alert, or the DNS server got quarantined.' }, { ko: '다시 질의해 보세요.', en: 'Query again.' })),
      }),
      step({
        title: { ko: 'TLS로 C2에 접속', en: 'Connect to the C2 over TLS' },
        body: { ko: '받은 주소 203.0.113.66:443으로 ClientHello(SNI `c2.badcat.example`)를 보냅니다. 내용은 암호화되지만 SNI는 평문입니다.', en: 'Send a ClientHello with SNI `c2.badcat.example` to the answer 203.0.113.66:443. The content is encrypted, the SNI is not.' },
        label: { ko: 'TLS 접속', en: 'Connect with TLS' },
        guess: { q: { ko: 'FAC는 무엇을 끊을까요?', en: 'What does FAC cut?' }, options: [{ ko: '감염된 LAN PC의 모든 통신', en: 'All traffic of the infected LAN PC' }, { ko: 'C2 서버로 가는 모두의 통신', en: 'Everybody’s traffic to the C2 server' }, { ko: '이 PC와 C2 서버 사이의 통신만', en: 'Only the traffic between this PC and the C2 server' }], answer: 2 },
        async run(k) {
          const last = await k.eng.lastAlertId();
          const p = await k.tls(LAN, C2, 'c2.badcat.example');
          const alerts = await k.eng.waitAlerts(last, { pred: (a) => a.sid === 9000011 });
          const { entry, blocks } = await k.eng.waitBlock(C2);
          return { view: stack(k.view.result(p), alertList(k, alerts), blockTable(blocks, k.lang, { highlight: C2 })), data: { p, alerts, entry, blocks } };
        },
        verify: (d) => (d.entry && !d.blocks.active.some((x) => x.ip === '192.168.10.10')
          ? ok(!d.entry.client ? { ko: `${d.entry.ip}(C2 서버)가 모두에게 막혔습니다(${d.entry.set}). FAC의 DNS 필터가 켜져 있어서, 이 이름이 정말 이 주소라는 것을 방화벽이 직접 확인했기 때문입니다.`, en: `${d.entry.ip} (the C2 server) is blocked for everybody (${d.entry.set}): FAC’s DNS filter is on, so the firewall itself confirmed that this name really has this address.` } : { ko: `${d.entry.client}(LAN PC)와 ${d.entry.ip}(C2 서버) 사이가 끊겼습니다. 규칙의 \`target:src_ip\`가 PC를 "피해자"로 표시했으므로 상대는 서버입니다. 세트 ${d.entry.set}에는 두 주소가 **짝**으로 들어갑니다.`, en: `${d.entry.client} (the LAN PC) is cut off from ${d.entry.ip} (the C2 server). The rule’s \`target:src_ip\` marks the PC as the victim, so the other side is the server. The set ${d.entry.set} holds the two addresses as a **pair**.` })
          : no({ ko: '차단 항목이 없습니다.', en: 'No block entry.' }, { ko: '다시 접속해 보세요.', en: 'Connect again.' })),
        explain: { ko: '왜 서버를 모두에게 막지 않을까요? SNI와 Host는 **PC가 적어 보낸 글자**일 뿐입니다. 내부 사용자가 정상 서버에 접속하면서 악성 이름을 적기만 해도, 서버 주소를 통째로 막으면 회사 전체가 그 서버를 못 씁니다. 그래서 FAC는 경보가 난 PC와 그 서버 사이만 끊습니다. 모두에게 막는 경우는 둘입니다. FAC의 DNS 필터가 그 이름의 주소를 직접 알려 준 적이 있거나, 사람이 위협 센터에서 확인하고 차단할 때입니다.', en: 'Why not block the server for everybody? SNI and Host are only **text the PC wrote**. If an inside user connects to a normal server and writes a bad name, blocking the address would take that server away from the whole company. So FAC cuts only the PC that raised the alert off from that server. It blocks the server for everybody in two cases: FAC’s own DNS filter handed out this address for that name, or a person checked it and blocked it in the threat centre.' },
      }),
      step({
        title: { ko: '다음 비콘', en: 'The next beacon' },
        body: { ko: '악성코드가 이번엔 HTTP로 같은 서버에 비콘을 보냅니다. 동시에 정상 사이트 www.example.com도 열어 봅니다.', en: 'The malware now beacons over HTTP to the same server. At the same time, open the normal site www.example.com.' },
        label: { ko: '비콘 + 정상 웹', en: 'Beacon + normal web' },
        async run(k) {
          const p = await k.http(LAN, C2, { host: 'malware.badcat.example', path: '/beacon', ua: 'BadCat/0.1' });
          const q = await k.http(LAN, '203.0.113.60', { host: 'www.example.com' });
          return { view: stack(k.view.result(p), k.view.result(q)), data: { p, q } };
        },
        verify: (d) => (!d.p.reached && c2Rule(d.p.hits) && d.q.ok
          ? ok({ ko: `비콘은 **${c2Rule(d.p.hits)}** 에서 버려졌고(+${d.p.hits[c2Rule(d.p.hits)]}), 정상 웹은 HTTP ${d.q.http.status}.`, en: `The beacon was dropped by **${c2Rule(d.p.hits)}** (+${d.p.hits[c2Rule(d.p.hits)]}), normal web got HTTP ${d.q.http.status}.` })
          : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }, { ko: '이전 단계의 차단이 살아 있는지 확인하세요.', en: 'Check the block from the previous step is still active.' })),
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ DNS filter */
  {
    id: 'dns-filter', track: 'secsvc', difficulty: 2, minutes: 10, tone: 'info',
    title: { ko: 'DNS 필터: 이름으로 막기', en: 'DNS filtering: block by name' },
    skills: { ko: ['DNS 필터', 'NXDOMAIN', 'DNS 리다이렉트', '허용 목록'], en: ['DNS filter', 'NXDOMAIN', 'DNS redirect', 'allowlist'] },
    story: {
      ko: '광고와 악성 도메인을 IP로 막으려니 주소가 매일 바뀝니다. 이번엔 방화벽에서 DNS 리졸버(dnsmasq)를 돌려 이름 단계에서 막아 봅니다. 사용자가 외부 DNS를 직접 지정해 우회하려 한다면? 그것도 시험해 봐요.',
      en: 'Blocking ads and malware by IP does not work well: the addresses change daily. This time run a DNS resolver (dnsmasq) on the firewall and block at the name stage. And what if a user points at an outside DNS server to get around it? Test that too.',
    },
    goal: { ko: '카테고리 차단(NXDOMAIN), 우회 시도 리다이렉트, 허용 목록 예외를 모두 실측', en: 'Measure category blocking (NXDOMAIN), redirection of a bypass attempt and an allowlist exception' },
    objectives: {
      ko: ['필터 없이 광고 도메인 해석 확인', 'ads + malware 카테고리로 DNS 필터 켜기', '차단 이름은 NXDOMAIN, 정상 이름은 주소', '외부 DNS 직접 질의도 fac:dns:redirect로 잡히는 것 확인', '허용 목록으로 예외 만들고 통계 읽기'],
      en: ['Resolve an ad domain without a filter', 'Enable the DNS filter with ads + malware', 'Blocked names get NXDOMAIN, normal names an address', 'A direct query to an outside server is caught by fac:dns:redirect', 'Make an allowlist exception and read the stats'],
    },
    lessons: ['dns', 'dns-deep'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['dns', 'ads'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: '필터가 없을 때', en: 'Without a filter' },
        body: { ko: 'LAN PC가 인터넷 DNS 203.0.113.50에 광고 도메인 `ads.tracker.example`을 묻습니다.', en: 'The LAN PC asks the Internet DNS 203.0.113.50 for the ad domain `ads.tracker.example`.' },
        label: { ko: 'DNS 질의', en: 'Query DNS' },
        tool: 'dns', args: { src: LAN, name: 'ads.tracker.example', server: ATTACKER },
        verify: (p) => (p.ok && p.dns.answers.includes('203.0.113.61')
          ? ok({ ko: '`ads.tracker.example` → 203.0.113.61. 필터가 없으니 광고 서버 주소가 그대로 나옵니다.', en: '`ads.tracker.example` → 203.0.113.61. No filter, so the ad server address comes back.' })
          : no({ ko: `응답: ${p.dns.rcode || p.error}`, en: `Answer: ${p.dns.rcode || p.error}` }, { ko: '"준비하기"를 다시 실행하세요.', en: 'Run "Prepare" again.' })),
      }),
      step({
        title: { ko: 'DNS 필터 켜기', en: 'Turn on the DNS filter' },
        body: { ko: '`dns_filter.enabled = true`, 카테고리 `ads`, `malware`, 강제 리다이렉트와 DoT 차단 켬. 적용하면 fac-fw 안에서 dnsmasq가 LAN/DMZ 인터페이스의 53번을 듣습니다.', en: '`dns_filter.enabled = true`, categories `ads` and `malware`, forced redirect and DoT blocking on. On apply, dnsmasq listens on port 53 of the LAN/DMZ interfaces inside fac-fw.' },
        label: { ko: '필터 켜고 적용', en: 'Enable + apply' },
        admin: { href: '#/dns', label: { ko: 'DNS 필터 화면', en: 'DNS filter page' } },
        async run(k) {
          const cap = await k.eng.capability();
          if (!cap.dnsmasq) return { view: h('p.edu-error', 'dnsmasq not installed'), data: { missing: true } };
          const r = await k.eng.dns.enable({ categories: ['ads', 'malware'] });
          const st = await k.eng.dns.status();
          return { view: stack(k.view.applied(r), kv([['running', String(st.running)], ['listen', (st.listen_interfaces || []).join(', ')], ['upstream', (st.upstream || []).join(', ')], ['blocked entries', st.blocked_entries], ['categories', (st.categories || []).join(', ')], ['redirect', String(st.enforcement && st.enforcement.redirect)]])), data: { st } };
        },
        verify: (d) => (d.missing ? missing('dnsmasq') : d.st.running && d.st.enabled
          ? ok({ ko: `dnsmasq 실행 중, 차단 항목 ${d.st.blocked_entries}개.`, en: `dnsmasq is running with ${d.st.blocked_entries} blocked entries.` })
          : no({ ko: 'DNS 필터가 실행 중이 아닙니다.', en: 'The DNS filter is not running.' }, { ko: '적용 결과의 dns 단계를 확인하세요.', en: 'Check the dns step of the apply result.' })),
      }),
      step({
        title: { ko: '차단 이름 vs 정상 이름', en: 'Blocked name vs normal name' },
        body: { ko: '`POST /api/dns/test`가 방화벽 리졸버(192.168.10.1)에 두 이름을 묻고, 필터가 어떤 규칙으로 판단했는지도 알려 줍니다.', en: '`POST /api/dns/test` asks the firewall resolver (192.168.10.1) for two names and also tells which filter rule decided.' },
        label: { ko: '두 이름 시험', en: 'Test both names' },
        guess: { q: { ko: '`ads.tracker.example`의 답은?', en: 'The answer for `ads.tracker.example`?' }, options: [{ ko: '203.0.113.61', en: '203.0.113.61' }, { ko: 'NXDOMAIN', en: 'NXDOMAIN' }, { ko: '응답 없음', en: 'No answer' }], answer: 1 },
        async run(k) {
          const a = await k.eng.dns.test('ads.tracker.example');
          const b = await k.eng.dns.test('www.example.com');
          const views = [a, b].map((x) => dnsPath(k, x));
          views.forEach((v, i) => setTimeout(() => v.play(), 200 + i * 2600));
          return { view: stack(...views.map((v) => v.el)), data: { a, b } };
        },
        verify: (d) => (d.a.result.rcode === 'NXDOMAIN' && d.a.expected.category === 'ads' && d.b.result.answers.includes('203.0.113.60')
          ? ok({ ko: `광고 이름은 NXDOMAIN(카테고리 ${d.a.expected.category}), www.example.com은 203.0.113.60. 이름 하나만 보고 판단했습니다.`, en: `The ad name got NXDOMAIN (category ${d.a.expected.category}); www.example.com got 203.0.113.60. The decision used nothing but the name.` })
          : no({ ko: `결과: ${d.a.result.rcode} / ${d.b.result.rcode}`, en: `Result: ${d.a.result.rcode} / ${d.b.result.rcode}` }, { ko: '필터가 실행 중인지 확인하세요.', en: 'Check the filter is running.' })),
        explain: { ko: 'NXDOMAIN은 "그런 이름은 없다"는 정상적인 DNS 대답이라 앱이 빨리 포기합니다. 연결을 막는 방화벽 정책과 달리 타임아웃을 기다리지 않습니다.', en: 'NXDOMAIN is a normal DNS answer ("no such name"), so apps give up quickly, unlike a dropped connection that waits for a timeout.' },
      }),
      toolStep({
        title: { ko: '우회 시도: 외부 DNS 직접 지정', en: 'Bypass attempt: use an outside DNS directly' },
        body: { ko: '사용자가 PC의 DNS를 인터넷 서버 203.0.113.50으로 바꿨다고 해 봅시다. 같은 광고 이름을 그 서버에 직접 묻습니다.', en: 'Suppose the user set the PC’s DNS to the Internet server 203.0.113.50 by hand. Ask that server directly for the same ad name.' },
        label: { ko: '203.0.113.50에 직접 질의', en: 'Query 203.0.113.50 directly' },
        guess: { q: { ko: '필터를 우회할 수 있을까요?', en: 'Does this bypass the filter?' }, options: [{ ko: '우회된다 (203.0.113.61)', en: 'Yes (203.0.113.61)' }, { ko: '여전히 NXDOMAIN', en: 'No, still NXDOMAIN' }], answer: 1 },
        tool: 'dns', args: { src: LAN, name: 'ads.tracker.example', server: ATTACKER },
        verify: (p) => (p.dns.rcode === 'NXDOMAIN' && has(p.hits, 'fac:dns:redirect')
          ? ok({ ko: `NXDOMAIN. **fac:dns:redirect** 카운터 +${p.hits['fac:dns:redirect']}: 방화벽이 53번 패킷을 자기 리졸버로 돌렸습니다. PC에는 203.0.113.50이 답한 것으로 보입니다.`, en: `NXDOMAIN. **fac:dns:redirect** +${p.hits['fac:dns:redirect']}: the firewall redirected the port-53 packet to its own resolver. To the PC the answer comes from 203.0.113.50.` })
          : no({ ko: `결과 ${p.dns.rcode || p.error}`, en: `Result ${p.dns.rcode || p.error}` }, { ko: '강제 리다이렉트(force_redirect)가 켜져 있어야 합니다.', en: 'force_redirect must be on.' })),
        explain: { ko: '평문 DNS(53번)는 이렇게 돌릴 수 있지만 DoT(853)와 DoH(443)는 암호화되어 돌릴 수 없습니다. 그래서 FAC는 853을 거부합니다. DoH는 관리자가 `doh_block_ips`에 적은 주소만 막습니다. 기본 목록은 비어 있고 이 실습도 넣지 않습니다. 모두 막지는 못하니 엔드포인트 정책과 함께 써야 합니다.', en: 'Plain DNS (53) can be redirected like this, but DoT (853) and DoH (443) are encrypted. FAC therefore rejects 853. DoH is blocked only for addresses in `doh_block_ips`. That list is empty by default and in this lab. This does not block everything; pair it with endpoint policy.' },
      }),
      step({
        title: { ko: '허용 목록 예외', en: 'An allowlist exception' },
        body: { ko: '마케팅팀이 광고 효과 측정을 위해 `ads.tracker.example`이 꼭 필요하다고 합니다. 허용 목록에 넣고 다시 적용한 뒤 시험합니다.', en: 'Marketing needs `ads.tracker.example` to measure campaigns. Put it on the allowlist, re-apply and test.' },
        label: { ko: '허용 목록 추가 + 시험', en: 'Allowlist + test' },
        async run(k) {
          await k.eng.setSection('dns_filter', (d) => { d.allowed_domains = ['ads.tracker.example']; });
          const r = await k.apply('edu dns allow');
          const tst = await k.eng.dns.test('ads.tracker.example');
          const tr = dnsPath(k, tst); setTimeout(() => tr.play(), 200);
          return { view: stack(k.view.applied(r), tr.el), data: tst };
        },
        verify: (t) => (t.result.rcode === 'NOERROR' && t.expected.allowed_by
          ? ok({ ko: `NOERROR ${t.result.answers.join(', ')}. allowed_by = ${t.expected.allowed_by}: 허용 목록이 카테고리 차단보다 먼저 적용됩니다.`, en: `NOERROR ${t.result.answers.join(', ')}. allowed_by = ${t.expected.allowed_by}: the allowlist is applied before the category block.` })
          : no({ ko: `결과 ${t.result.rcode}`, en: `Result ${t.result.rcode}` }, { ko: '다시 눌러 보세요.', en: 'Try again.' })),
      }),
      step({
        title: { ko: '필터 통계', en: 'Filter statistics' },
        body: { ko: 'dnsmasq 질의 로그를 FAC가 해석한 통계입니다. 대시보드의 DNS 위젯도 같은 데이터를 씁니다.', en: 'Statistics FAC parsed from the dnsmasq query log; the dashboard DNS widget uses the same data.' },
        label: { ko: '통계 보기', en: 'Show stats' },
        async run(k) {
          const s2 = await k.eng.dns.stats();
          return { view: stack(kv([['queries', s2.queries], ['blocked', s2.blocked], ['allowed', s2.allowed], ['block ratio', `${Math.round((s2.block_ratio || 0) * 100)} %`], ['by category', JSON.stringify(s2.by_category)]]),
            h('table.edu-table', h('thead', h('tr', ['time', 'client', 'name', 'status', 'category'].map((x) => h('th', x)))), h('tbody', (s2.recent || []).slice(0, 8).map((q) => h('tr', { class: q.status === 'blocked' ? 'is-deny' : '' }, h('td', q.time), h('td', q.client), h('td', h('code', q.name)), h('td', q.status), h('td', q.category || '—')))))), data: s2 };
        },
        verify: (s2) => (s2.queries > 0 && s2.blocked > 0
          ? ok({ ko: `질의 ${s2.queries}개 중 ${s2.blocked}개 차단.`, en: `${s2.blocked} of ${s2.queries} queries blocked.` })
          : no({ ko: '통계가 비어 있습니다.', en: 'Stats are empty.' })),
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ application control */
  {
    id: 'app-control', track: 'secsvc', difficulty: 2, minutes: 10, tone: 'warn',
    title: { ko: '애플리케이션 제어: 동영상 막기', en: 'Application control: block video' },
    skills: { ko: ['앱 식별', '포트 vs DNS vs SNI', '차단 vs 모니터'], en: ['app identification', 'port vs DNS vs SNI', 'block vs monitor'] },
    story: {
      ko: '업무 시간에 StreamCat 동영상이 회선을 많이 쓴다는 불만이 나왔습니다. 그런데 동영상도 웹도 똑같이 443번 포트를 씁니다. 포트로는 구별할 수 없는 두 앱을 FAC가 어떻게 나누는지 직접 확인해요.',
      en: 'Complaints: StreamCat video uses most of the uplink during work hours. But video and web both use port 443. See how FAC tells apart two apps a port cannot.',
    },
    goal: { ko: 'StreamCat만 차단하고 웹은 유지, 모니터 모드에서는 통과하며 집계', en: 'Block only StreamCat while the web keeps working; in monitor mode it passes and is counted' },
    objectives: {
      ko: ['동영상과 웹이 모두 되는 것 확인', '식별 단서(포트·DNS·SNI·IP) 비교', 'StreamCat 차단 규칙 적용 후 동영상만 실패', '모니터 모드로 바꿔 통과 + 집계 확인'],
      en: ['Confirm both video and web work', 'Compare the clues (port, DNS, SNI, IP)', 'Apply a StreamCat block: only video fails', 'Switch to monitor mode: it passes and is counted'],
    },
    lessons: ['app-id', 'tls-sni'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['video', 'www'] },
    steps: [
      prepStep,
      step({
        title: { ko: '지금은 둘 다 된다', en: 'Right now both work' },
        body: { ko: 'LAN PC가 동영상 사이트(SNI `video.streamcat.example`, 203.0.113.62:443)와 웹(www.example.com)에 접속합니다.', en: 'The LAN PC opens the video site (SNI `video.streamcat.example`, 203.0.113.62:443) and the web (www.example.com).' },
        label: { ko: '둘 다 접속', en: 'Open both' },
        async run(k) {
          const v = await k.tls(LAN, '203.0.113.62', 'video.streamcat.example');
          const w = await k.http(LAN, '203.0.113.60', { host: 'www.example.com' });
          return { view: stack(k.view.result(v), k.view.result(w)), data: { v, w } };
        },
        verify: (d) => (d.v.reached && d.w.ok ? ok({ ko: '동영상 TLS 연결과 웹 HTTP 200 모두 성공.', en: 'Video TLS connected and web returned HTTP 200.' }) : no({ ko: '하나가 실패했습니다.', en: 'One of them failed.' }, { ko: '"준비하기"를 다시 실행하세요.', en: 'Run "Prepare" again.' })),
      }),
      step({
        title: { ko: '무엇으로 앱을 알아볼까?', en: 'What identifies the app?' },
        body: { ko: 'FAC 앱 카탈로그의 StreamCat 항목과 방금 보낸 연결의 단서를 나란히 봅니다.', en: 'Compare StreamCat’s entry in the FAC app catalogue with the clues of the connection you just made.' },
        label: { ko: '단서 비교', en: 'Compare clues' },
        guess: { q: { ko: 'StreamCat과 일반 웹을 구별하지 **못하는** 단서는?', en: 'Which clue can **not** tell StreamCat from normal web?' }, options: [{ ko: '목적지 포트 443', en: 'Destination port 443' }, { ko: 'DNS 이름', en: 'The DNS name' }, { ko: 'TLS SNI', en: 'The TLS SNI' }], answer: 0 },
        async run(k) {
          const cat = await k.eng.apps.catalog();
          const sc = cat.apps.find((a) => a.id === 'streamcat');
          const web = cat.apps.find((a) => a.id === 'lab_web');
          const rows = [
            { label: { ko: '목적지 포트', en: 'Destination port' }, before: 'tcp/443', after: 'tcp/443' },
            { label: { ko: 'DNS 이름 (도메인 접미사)', en: 'DNS name (domain suffix)' }, before: (web.domains || []).join(', '), after: sc.domains.join(', ') },
            { label: 'TLS SNI', before: 'www.example.com', after: 'video.streamcat.example' },
            { label: { ko: '알려진 IP', en: 'Known IPs' }, before: (web.ips || []).join(', ') || '—', after: sc.ips.join(', ') },
          ];
          return { view: stack(k.view.compare(rows, [{ ko: '웹 (lab_web)', en: 'Web (lab_web)' }, { ko: 'StreamCat', en: 'StreamCat' }]), kv([['category', sc.category], ['risk', sc.risk], ['port_exclusive', String(sc.port_exclusive)]])), data: sc };
        },
        verify: (sc) => (sc && sc.domains.length ? ok({ ko: '포트는 같고 이름·SNI·IP가 다릅니다. FAC는 알려진 IP, DNS로 배운 주소, Suricata가 본 SNI와 Host를 함께 씁니다. 우분투 22.04와 24.04의 dnsmasq에는 DNS 학습 기능이 없습니다. 이 실습의 차단 규칙은 알려진 IP(203.0.113.62)로 맞습니다.', en: 'Same port, different name, SNI and IP. FAC uses known IPs, addresses learned from DNS, and the SNI and Host seen by Suricata. dnsmasq on Ubuntu 22.04 and 24.04 lacks DNS learning. In this lab the block matches the known IP (203.0.113.62).' }) : no({ ko: '카탈로그에 StreamCat이 없습니다.', en: 'StreamCat is missing from the catalogue.' })),
      }),
      step({
        title: { ko: 'StreamCat 차단', en: 'Block StreamCat' },
        body: { ko: '`app_control.rules = [{app: streamcat, action: block}]`을 적용하고 다시 두 곳에 접속합니다.', en: 'Apply `app_control.rules = [{app: streamcat, action: block}]` and open both again.' },
        label: { ko: '차단 규칙 적용 + 접속', en: 'Apply block + open both' },
        admin: { href: '#/appctrl', label: { ko: '앱 제어 화면', en: 'App control page' } },
        guess: { q: { ko: '차단된 동영상 접속은 어떻게 실패할까요?', en: 'How does the blocked video connection fail?' }, options: [{ ko: '한참 기다리다 타임아웃', en: 'Waits, then times out' }, { ko: '즉시 거부 (admin-prohibited)', en: 'Refused at once (admin-prohibited)' }], answer: 1 },
        async run(k) {
          const r = await k.eng.apps.set([{ app: 'streamcat', action: 'block' }]);
          const v = await k.tls(LAN, '203.0.113.62', 'video.streamcat.example');
          const w = await k.http(LAN, '203.0.113.60', { host: 'www.example.com' });
          return { view: stack(k.view.applied(r), k.view.result(v), k.view.result(w)), data: { v, w } };
        },
        verify: (d) => (!d.v.reached && has(d.v.hits, 'fac:app:streamcat') && d.w.ok
          ? ok({ ko: `동영상: ${d.v.error} (${d.v.ms} ms), **fac:app:streamcat** +${d.v.hits['fac:app:streamcat']}. 웹: HTTP ${d.w.http.status}.`, en: `Video: ${d.v.error} (${d.v.ms} ms), **fac:app:streamcat** +${d.v.hits['fac:app:streamcat']}. Web: HTTP ${d.w.http.status}.` })
          : no({ ko: '동영상이 아직 열리거나 웹이 막혔습니다.', en: 'Video still opens or the web is blocked.' }, { ko: '적용 결과를 확인하세요.', en: 'Check the apply result.' })),
        explain: { ko: '앱 차단은 `reject with icmpx admin-prohibited`라서 새 연결은 바로 실패합니다. 앱 규칙은 established 규칙보다 앞에 있습니다. 그래서 이미 열린 연결도 패킷이 막혀 멈추고, 앱은 조금 뒤에 알 수 있습니다.', en: 'App blocks use `reject with icmpx admin-prohibited`, so a new connection fails at once. App rules come before the established rule, so an open connection stops too because its packets are blocked; the app may notice a little later.' },
      }),
      step({
        title: { ko: '모니터 모드', en: 'Monitor mode' },
        body: { ko: '정책을 정하기 전에 실제 사용량부터 보고 싶다면 `action: monitor`. Suricata도 켜서 SNI/Host로 이름을 붙입니다.', en: 'Want to see real usage before deciding? Use `action: monitor`. Suricata is turned on too, to label flows by SNI/Host.' },
        label: { ko: '모니터로 바꾸고 접속', en: 'Switch to monitor + open' },
        guess: { q: { ko: '모니터 모드에서 동영상은?', en: 'In monitor mode, video…' }, options: [{ ko: '열리고 집계된다', en: 'opens and is counted' }, { ko: '여전히 막힌다', en: 'is still blocked' }], answer: 0 },
        async run(k) {
          await k.eng.setSection('ips', (s2) => { s2.enabled = true; s2.mode = 'ids'; s2.active_response = { ...s2.active_response, enabled: false }; });
          const r = await k.eng.apps.set([{ app: 'streamcat', action: 'monitor' }]);
          const last = await k.eng.lastAlertId();
          const v = await k.tls(LAN, '203.0.113.62', 'video.streamcat.example');
          const v2 = await k.http(LAN, '203.0.113.62', { host: 'video.streamcat.example' });
          const alerts = await k.eng.waitAlerts(last, { kind: 'app', pred: (a) => a.app === 'streamcat', seconds: 8 });
          return { view: stack(k.view.applied(r), k.view.result(v), k.view.result(v2), alertList(k, alerts)), data: { v, v2, alerts } };
        },
        verify: (d) => (d.v.reached && d.v2.ok && has(d.v2.hits, 'fac:app:streamcat')
          ? ok({ ko: `열렸고 **fac:app:streamcat** 카운터가 올라갔습니다(+${d.v2.hits['fac:app:streamcat']}). Suricata 앱 이벤트 ${d.alerts.length}개.`, en: `It opened and **fac:app:streamcat** counted it (+${d.v2.hits['fac:app:streamcat']}). ${d.alerts.length} Suricata app events.` })
          : no({ ko: '동영상이 열리지 않았습니다.', en: 'Video did not open.' }, { ko: '다시 눌러 보세요.', en: 'Try again.' })),
      }),
      step({
        title: { ko: '앱별 트래픽', en: 'Traffic per app' },
        body: { ko: '`/api/security/apps/stats`는 Suricata 이벤트(또는 conntrack)로 흐름을 앱에 묶어 보여 줍니다.', en: '`/api/security/apps/stats` attributes flows to apps from Suricata events (or conntrack).' },
        label: { ko: '앱 통계', en: 'App stats' },
        async run(k) {
          const st = await k.eng.apps.stats();
          const max = Math.max(1, ...st.apps.map((a) => a.hits || a.flows || 0));
          return { view: h('div.edu-appbars', h('p.edu-muted', `source: ${st.source}`), st.apps.slice(0, 8).map((a) => h('div.edu-appbar', { class: a.app === 'streamcat' ? 'is-hl' : '' }, h('span', a.name || a.app), h('i', { style: { '--w': `${((a.hits || a.flows || 0) / max) * 100}%` } }), h('code', `${a.flows ?? a.sessions ?? 0} flows · ${a.hits ?? 0} hits${a.action ? ' · ' + a.action : ''}`)))), data: st };
        },
        verify: (st) => (st.apps.some((a) => a.app === 'streamcat')
          ? ok({ ko: 'StreamCat이 이름(video.streamcat.example)과 함께 집계되었습니다.', en: 'StreamCat is counted, with its name (video.streamcat.example).' })
          : no({ ko: 'StreamCat 항목이 없습니다.', en: 'No StreamCat entry yet.' }, { ko: '이전 단계를 한 번 더 실행하세요.', en: 'Run the previous step once more.' })),
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ WireGuard road warrior */
  {
    id: 'vpn-road', track: 'secsvc', difficulty: 3, minutes: 11, tone: 'nat',
    title: { ko: 'WireGuard 재택 근무자', en: 'WireGuard road warrior' },
    skills: { ko: ['WireGuard', '암호키 라우팅', 'VPN 존 정책'], en: ['WireGuard', 'cryptokey routing', 'VPN zone policy'] },
    story: {
      ko: '디자이너 냥이가 집(203.0.113.80)에서 사내 PC(192.168.10.10)의 SSH에 접속해야 합니다. 인터넷에 SSH를 열 수는 없죠. WireGuard 터널을 만들고, 터널이 있을 때와 없을 때를 비교해요.',
      en: 'Designer Nyang must reach SSH on the office PC (192.168.10.10) from home (203.0.113.80). Opening SSH to the Internet is out of the question. Build a WireGuard tunnel and compare the results with and without it.',
    },
    goal: { ko: '터널을 통해 LAN에 도달하고, 서버가 터널 주소를 보며, 끊으면 다시 안 되는 것을 확인', en: 'Reach the LAN through the tunnel, see the server observe the tunnel address, and lose access when it is down' },
    objectives: {
      ko: ['터널 없이 LAN에 닿지 않는 것 확인', 'WireGuard 서버 + 피어 + VPN→LAN 정책 적용', '핸드셰이크 후 SSH 포트 도달, 서버가 본 출발지 확인', '연결을 끊고 다시 막히는 것 확인'],
      en: ['Confirm the LAN is unreachable without a tunnel', 'Apply WireGuard server + peer + a VPN→LAN policy', 'Handshake, reach the SSH port, check the source the server saw', 'Disconnect and see access disappear'],
    },
    lessons: ['vpn'],
    path: { nodes: ['fac-wan', 'fac-lan'] },
    steps: [
      prepStep,
      step({
        title: { ko: '터널 없이', en: 'Without a tunnel' },
        body: { ko: '집 PC(fac-road, 203.0.113.80)에서 192.168.10.10:22로 접속해 봅니다. 사설 주소라 인터넷에서는 경로조차 없습니다.', en: 'From the home PC (fac-road, 203.0.113.80) connect to 192.168.10.10:22. It is a private address: there is not even a route from the Internet.' },
        label: { ko: 'SSH 포트 시도', en: 'Try the SSH port' },
        async run(k) {
          const cap = await k.eng.capability();
          if (!cap.wireguard) return { view: h('p.edu-error', 'wireguard not available'), data: { missing: true } };
          const r = await k.eng.vpn.probe('tcp', '192.168.10.10', 22);
          return { view: k.view.json(r.result), data: r };
        },
        verify: (r) => (r.missing ? missing('WireGuard') : !r.result.ok
          ? ok({ ko: `실패: ${r.result.error}. 사설망에는 인터넷에서 접속할 수 없습니다.`, en: `Failed: ${r.result.error}. A private network cannot be reached from the Internet.` })
          : no({ ko: '터널 없이 닿았습니다. 이전 실습의 터널이 남아 있을 수 있습니다.', en: 'It reached without a tunnel; a tunnel from earlier may still be up.' }, { ko: '"실습 설정 되돌리기"를 누르세요.', en: 'Press "Reset lab config".' })),
      }),
      step({
        title: { ko: 'WireGuard 서버와 피어', en: 'WireGuard server and peer' },
        body: { ko: '`/api/vpn/lab/road/setup`이 WireGuard를 켜고 wg 인터페이스를 VPN 존에 넣고 피어 `lab-road`(키 쌍 생성)를 만듭니다. 그리고 정책 41 "VPN → LAN, SSH·PING 허용"을 추가해 적용합니다.', en: '`/api/vpn/lab/road/setup` enables WireGuard, puts the wg interface into a VPN zone and creates peer `lab-road` with a fresh key pair. Then add policy 41 "VPN → LAN, SSH and PING" and apply.' },
        label: { ko: '서버 구성 + 적용', en: 'Configure + apply' },
        admin: { href: '#/vpn', label: { ko: 'VPN 화면', en: 'VPN page' } },
        async run(k) {
          const s1 = await k.eng.vpn.setup();
          await k.cfg.addPolicy({ id: 41, name: 'Edu-VPN-to-LAN', src_zone: s1.zone || 'VPN', dst_zone: 'LAN', src: ['any'], dst: ['any'], service: ['SSH', 'PING'], action: 'accept', log: false });
          const r = await k.apply('edu vpn setup');
          const st = await k.eng.vpn.status();
          return { view: stack(k.view.applied(r), kv([['interface', `${st.interface} (${st.mode})`], ['listen', st.listen_port], ['public key', st.public_key], ['zone', st.in_zone], ['peer', `${s1.peer} ${s1.address}`]])), data: { s1, st } };
        },
        verify: (d) => (d.st.up && d.st.peers.some((p) => p.name === 'lab-road')
          ? ok({ ko: `${d.st.interface} 동작 중(${d.st.mode}), 피어 lab-road = ${d.s1.address}. 방화벽은 UDP ${d.st.listen_port}만 열면 됩니다.`, en: `${d.st.interface} is up (${d.st.mode}), peer lab-road = ${d.s1.address}. The firewall only has to open UDP ${d.st.listen_port}.` })
          : no({ ko: 'wg 인터페이스가 올라오지 않았습니다.', en: 'The wg interface is not up.' }, { ko: '적용 결과의 vpn 단계를 확인하세요.', en: 'Check the vpn step of the apply result.' })),
      }),
      step({
        title: { ko: '연결 (핸드셰이크)', en: 'Connect (handshake)' },
        body: { ko: '집 PC에서 FAC가 만든 클라이언트 설정으로 wg를 올립니다. 보낼 패킷이 있으면 핸드셰이크를 합니다. FAC가 만든 설정은 25초마다 확인 패킷을 보냅니다.', en: 'Bring up wg on the home PC with the client config FAC generated. A handshake happens when there is a packet to send. FAC’s client config sends a keepalive every 25 s.' },
        label: { ko: '연결', en: 'Connect' },
        async run(k) {
          const c = await k.eng.vpn.connect();
          await k.eng.vpn.probe('icmp', '192.168.10.10').catch(() => null);
          let st; let road;
          for (let i = 0; i < 8; i += 1) { st = await k.eng.vpn.status(); road = await k.eng.vpn.road(); if ((st.peers || []).some((p) => p.live && p.live.connected)) break; await sleep(700); }
          const live = ((st.peers || []).find((p) => p.name === 'lab-road') || {}).live || {};
          const tr = trace([
            { id: 'road', label: { ko: '집 PC', en: 'Home PC' }, sub: 'wgroad' },
            { id: 'enc', label: { ko: '암호화', en: 'Encrypt' }, sub: { ko: '서버 공개키', en: 'server pubkey' } },
            { id: 'udp', label: 'UDP 51820', sub: '203.0.113.1' },
            { id: 'dec', label: { ko: '복호화, 피어 확인', en: 'Decrypt, find peer' }, sub: 'wg0' },
            { id: 'aip', label: 'AllowedIPs', sub: { ko: '출발지 검사', en: 'source check' } },
            { id: 'pol', label: { ko: '정책', en: 'Policy' }, sub: 'VPN → LAN' },
          ], { lang: k.lang, title: { ko: '터널을 지나는 패킷', en: 'A packet through the tunnel' } });
          setTimeout(() => tr.play([
            { id: 'road', state: 'ok', value: '10.99.0.2 → 192.168.10.10' },
            { id: 'enc', state: 'info', value: 'Noise IK', cap: k.t({ ko: '첫 핸드셰이크: 시작 메시지 148바이트, 응답 92바이트, 1-RTT.', en: 'First handshake: 148-byte initiation, 92-byte response, one round trip.' }) },
            { id: 'udp', state: live.connected ? 'ok' : 'deny', value: live.endpoint || '—' },
            { id: 'dec', state: live.connected ? 'ok' : null, value: live.handshake_age != null ? `${live.handshake_age}s ago` : '—', cap: k.t({ ko: '어느 피어 키로 풀렸는지를 보고 보낸 피어를 알 수 있습니다.', en: 'The peer key that decrypted it says who sent it.' }) },
            { id: 'aip', state: 'ok', value: '10.99.0.2/32 ✓' },
            { id: 'pol', state: 'ok', value: 'fac:pol:41' },
          ]));
          return { view: stack(k.view.json({ ok: c.ok, mode: c.mode, interface: c.interface, error: c.error }), tunnel(st, road, k.lang), tr.el), data: { c, st, live } };
        },
        verify: (d) => (d.c.ok && d.live.connected
          ? ok({ ko: `핸드셰이크 ${d.live.handshake_age}초 전, 수신 ${d.live.rx_bytes} B / 송신 ${d.live.tx_bytes} B. 엔드포인트 ${d.live.endpoint}.`, en: `Handshake ${d.live.handshake_age} s ago, rx ${d.live.rx_bytes} B / tx ${d.live.tx_bytes} B, endpoint ${d.live.endpoint}.` })
          : no({ ko: `연결 실패: ${d.c.error || '핸드셰이크 없음'}`, en: `Connect failed: ${d.c.error || 'no handshake'}` }, { ko: '다시 눌러 보세요. 같은 컴퓨터에서 다른 실습이 VPN을 쓰고 있으면 충돌할 수 있습니다.', en: 'Try again. Another lab using the VPN on the same machine can collide.' })),
      }),
      step({
        title: { ko: '터널로 SSH 포트 도달', en: 'Reach SSH through the tunnel' },
        body: { ko: '같은 192.168.10.10:22 접속을 다시 시도합니다.', en: 'Try the same 192.168.10.10:22 connection again.' },
        label: { ko: 'SSH 포트 시도', en: 'Try the SSH port' },
        guess: { q: { ko: 'LAN 서버가 보는 출발지 주소는?', en: 'Which source address does the LAN server see?' }, options: [{ ko: '203.0.113.80 (집 공인 IP)', en: '203.0.113.80 (home public IP)' }, { ko: '10.99.0.2 (터널 주소)', en: '10.99.0.2 (tunnel address)' }, { ko: '203.0.113.1 (방화벽)', en: '203.0.113.1 (firewall)' }], answer: 1 },
        async run(k) {
          const r = await k.eng.vpn.probe('tcp', '192.168.10.10', 22);
          const hits = Object.fromEntries((r.rule_hits || []).map((x) => [x.rule, x.packets]));
          return { view: stack(k.view.json(r.result), h('div.edu-chips', Object.entries(hits).map(([a, b]) => k.view.chip(a, b)))), data: { r, hits } };
        },
        verify: (d) => (d.r.result.ok && d.r.result.reply && /^10\.99\./.test(d.r.result.reply.seen_src)
          ? ok({ ko: `연결 성공. 서버가 본 출발지 **${d.r.result.reply.seen_src}**: 터널 안 주소입니다. 정책 41이 VPN 존에서 온 이 연결을 허용했습니다.`, en: `Connected. The server saw **${d.r.result.reply.seen_src}**, the inside-the-tunnel address. Policy 41 allowed it from the VPN zone.` })
          : no({ ko: `실패: ${d.r.result.error}`, en: `Failed: ${d.r.result.error}` }, { ko: '이전 단계에서 핸드셰이크가 되었는지 확인하세요.', en: 'Check the handshake in the previous step.' })),
        explain: { ko: '암호키 라우팅: 집 PC는 "192.168.10.0/24는 FAC 피어로"라는 AllowedIPs로 암호화할 상대를 고르고, FAC는 복호화한 패킷의 출발지가 그 피어의 AllowedIPs(10.99.0.2/32)인지 확인합니다. 그 뒤엔 평범한 패킷처럼 존 정책을 받습니다.', en: 'Cryptokey routing: the home PC picks whom to encrypt to via AllowedIPs ("192.168.10.0/24 goes to the FAC peer"); FAC checks the decrypted source is inside that peer’s AllowedIPs (10.99.0.2/32). After that it is an ordinary packet subject to zone policy.' },
      }),
      step({
        title: { ko: '연결 끊기', en: 'Disconnect' },
        body: { ko: '집 PC에서 터널을 내리고 같은 접속을 시도합니다.', en: 'Bring the tunnel down on the home PC and try again.' },
        label: { ko: '끊고 다시 시도', en: 'Disconnect + retry' },
        guess: { q: { ko: '이제는?', en: 'Now?' }, options: [{ ko: '여전히 된다', en: 'Still works' }, { ko: '닿지 않는다', en: 'Unreachable' }], answer: 1 },
        async run(k) {
          await k.eng.vpn.disconnect();
          const r = await k.eng.vpn.probe('tcp', '192.168.10.10', 22);
          return { view: k.view.json(r.result), data: r };
        },
        verify: (r) => (!r.result.ok ? ok({ ko: `실패: ${r.result.error}. 터널이 없으면 LAN에 접속할 수 없습니다.`, en: `Failed: ${r.result.error}. Without the tunnel the LAN cannot be reached.` }) : no({ ko: '아직 닿습니다.', en: 'Still reachable.' })),
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ QoS */
  {
    id: 'qos-shaping', track: 'secsvc', difficulty: 2, minutes: 8, tone: 'info',
    title: { ko: 'QoS: 대역폭 조절', en: 'QoS: shape the bandwidth' },
    skills: { ko: ['tc HTB', 'rate/ceil', '클래스 통계'], en: ['tc HTB', 'rate/ceil', 'class statistics'] },
    story: {
      ko: '실습망의 가상 회선은 수 Gbit/s로 너무 빠릅니다. 실제 지사 회선 10 Mbit/s를 흉내 내 LAN 쪽 출구(ens34)에 HTB를 걸고, 다운로드 속도와 클래스 통계가 어떻게 바뀌는지 측정해요.',
      en: 'The lab’s virtual links run at several Gbit/s, far too fast. Emulate a 10 Mbit/s branch line with HTB on the LAN egress (ens34) and measure how the download speed and class statistics change.',
    },
    goal: { ko: '10 Mbit HTB를 적용해 실측 처리량이 한도 근처로 떨어지고, 제거하면 회복되는 것을 확인', en: 'Apply a 10 Mbit HTB tree, measure throughput near the limit, remove it and see it recover' },
    objectives: {
      ko: ['셰이핑 없는 기준 처리량 측정', 'ens34에 10 Mbit HTB(Web 클래스) 적용', '다운로드 중 클래스 통계를 실시간으로 읽기', '셰이핑을 지우고 회복 확인'],
      en: ['Measure the unshaped baseline', 'Apply a 10 Mbit HTB tree (Web class) on ens34', 'Read class stats live during a download', 'Remove shaping and confirm recovery'],
    },
    lessons: ['qos'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['www'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: '기준 처리량', en: 'Baseline throughput' },
        body: { ko: 'LAN PC가 www(203.0.113.60)에서 3초 동안 내려받습니다.', en: 'The LAN PC downloads from www (203.0.113.60) for 3 seconds.' },
        label: { ko: '3초 다운로드', en: '3 s download' },
        tool: 'bulk', args: { src: LAN, dst: '203.0.113.60', seconds: 3 },
        verify: (p, k) => { k.vars.before = p.bulk.mbps; return p.bulk.mbps > 50 ? ok({ ko: `${p.bulk.mbps} Mbit/s. 가상 이더넷(veth)은 CPU가 허락하는 만큼 빠릅니다.`, en: `${p.bulk.mbps} Mbit/s. Virtual Ethernet (veth) runs as fast as the CPU allows.` }) : no({ ko: `${p.bulk.mbps} Mbit/s: 이미 느립니다.`, en: `${p.bulk.mbps} Mbit/s: already slow.` }, { ko: '다른 셰이핑이 남아 있을 수 있습니다. "준비하기"를 다시 실행하세요.', en: 'Shaping may be left over. Run "Prepare" again.' }); },
      }),
      step({
        title: { ko: 'HTB 10 Mbit 적용', en: 'Apply a 10 Mbit HTB tree' },
        body: { ko: '`qos.interface = ens34`(LAN 쪽으로 나가는 다운로드 방향), 전체 10 Mbit, 클래스 Web(HTTP/HTTPS) rate 6 · ceil 10, 기본 클래스 1:99는 rate 1.', en: '`qos.interface = ens34` (egress towards the LAN = the download direction), total 10 Mbit, class Web (HTTP/HTTPS) rate 6 / ceil 10, default class 1:99 rate 1.' },
        label: { ko: 'QoS 적용', en: 'Apply QoS' },
        admin: { href: '#/qos', label: { ko: 'QoS 화면', en: 'QoS page' } },
        async run(k) {
          const r = await k.eng.qos.shape({ iface: 'ens34', mbit: 10 });
          const st = await k.eng.qos.stats();
          return { view: stack(k.view.applied(r), htbBars(st, k.lang)), data: st };
        },
        verify: (st) => (st.active && st.egress && st.egress.dev === 'ens34'
          ? ok({ ko: `ens34에 HTB 트리 적용 (leaf ${st.leaf}, 분류 ${st.classifier}).`, en: `HTB tree on ens34 (leaf ${st.leaf}, classifier ${st.classifier}).` })
          : no({ ko: 'QoS가 적용되지 않았습니다.', en: 'QoS is not active.' }, { ko: '적용 결과의 qos 단계를 확인하세요.', en: 'Check the qos step of the apply result.' })),
        explain: { ko: '셰이핑은 **나가는** 큐에서만 직접 됩니다. 다운로드 데이터는 WAN에서 들어와 ens34로 **나가므로** ens34에 걸어야 합니다. fq_codel이 없으면 sfq, 그것도 없으면 pfifo를 씁니다.', en: 'Shaping works on the **outgoing** queue. Download data enters from the WAN and **leaves** through ens34, so that is where it goes. Without fq_codel FAC uses sfq, and without that pfifo.' },
      }),
      step({
        title: { ko: '셰이핑 아래에서 다운로드', en: 'Download under shaping' },
        body: { ko: '같은 3초 다운로드를 하면서 1초마다 `GET /api/qos/stats`로 클래스 속도를 읽습니다.', en: 'Same 3 s download while reading class rates from `GET /api/qos/stats` every second.' },
        label: { ko: '다운로드 + 실시간 통계', en: 'Download + live stats' },
        guess: { q: { ko: '측정 속도는 대략?', en: 'Measured speed, roughly?' }, options: [{ ko: '6 Mbit/s (Web rate)', en: '6 Mbit/s (Web rate)' }, { ko: '10 Mbit/s (ceil까지 빌림)', en: '10 Mbit/s (borrows up to ceil)' }, { ko: '변화 없음', en: 'Unchanged' }], answer: 1 },
        async run(k) {
          const holder = h('div');
          const { p, samples } = await k.eng.qos.bulkWatch(3, (st) => holder.replaceChildren(htbBars(st, k.lang, { title: { ko: '다운로드 중 (1초마다 갱신)', en: 'During the download (updated every second)' } })));
          const webRate = (x) => ((x.egress.classes || []).find((c) => c.name === 'Web') || {}).rate_bps || 0;
          const last = samples.filter((x) => x.egress).sort((a, b) => webRate(b) - webRate(a))[0];
          if (last) holder.replaceChildren(htbBars(last, k.lang, { title: { ko: '다운로드 중 가장 바빴던 표본', en: 'Busiest sample during the download' } }));
          return { view: stack(k.view.result(p), holder), data: { p, last } };
        },
        verify: (d, k) => {
          const web = d.last && d.last.egress.classes.find((c) => c.name === 'Web');
          k.vars.after = d.p.bulk.mbps;
          return d.p.bulk.mbps > 2 && d.p.bulk.mbps < 12 && web && web.bytes > 0
            ? ok({ ko: `${d.p.bulk.mbps} Mbit/s, Web 클래스 ${mbit(web.rate_bps)} · overlimits ${web.overlimits}. rate 6을 넘어 ceil 10까지 빌려 썼습니다(다른 클래스가 한가하니까).`, en: `${d.p.bulk.mbps} Mbit/s, Web class ${mbit(web.rate_bps)}, overlimits ${web.overlimits}. It borrowed past its rate of 6 up to the ceil of 10 because no other class was busy.` })
            : no({ ko: `${d.p.bulk.mbps} Mbit/s`, en: `${d.p.bulk.mbps} Mbit/s` }, { ko: '이전 단계의 QoS 적용을 확인하세요.', en: 'Check the QoS apply in the previous step.' });
        },
      }),
      step({
        title: { ko: '셰이핑 제거', en: 'Remove the shaping' },
        body: { ko: '`qos.enabled = false`로 적용하면 FAC가 자신이 만든 qdisc를 지웁니다. 그리고 다시 측정합니다.', en: 'Apply `qos.enabled = false`: FAC deletes the qdisc it created. Then measure again.' },
        label: { ko: '끄고 다시 측정', en: 'Disable + measure' },
        async run(k) {
          await k.eng.setSection('qos', (q) => { q.enabled = false; });
          const r = await k.apply('edu qos off');
          const p = await k.bulk(LAN, '203.0.113.60', 3);
          return { view: stack(k.view.applied(r), k.view.result(p), k.view.compare([{ label: 'Mbit/s', before: k.vars.after, after: p.bulk.mbps }], [{ ko: '셰이핑', en: 'Shaped' }, { ko: '제거 후', en: 'Removed' }])), data: p };
        },
        verify: (p) => (p.bulk.mbps > 50 ? ok({ ko: `${p.bulk.mbps} Mbit/s로 회복.`, en: `Back to ${p.bulk.mbps} Mbit/s.` }) : no({ ko: `${p.bulk.mbps} Mbit/s: 아직 느립니다.`, en: `${p.bulk.mbps} Mbit/s: still slow.` })),
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ commit-confirmed + auto-rollback */
  {
    id: 'safe-rollback', track: 'opsafe', difficulty: 3, minutes: 10, tone: 'warn',
    title: { ko: '안전한 변경과 자동 롤백', en: 'Safe change and auto-rollback' },
    skills: { ko: ['commit confirmed', '자동 롤백', '변경 검증'], en: ['commit confirmed', 'auto-rollback', 'change verification'] },
    story: {
      ko: '원격지 방화벽의 라우팅을 바꾸다 실수하면 관리 접속까지 끊겨 직접 가서 고쳐야 합니다. FAC의 "적용 후 확인"은 정해진 시간 안에 확인하지 않으면 스스로 되돌아갑니다. 일부러 잘못된 경로를 넣어 보고, 자동으로 복구되는지 확인해요.',
      en: 'One routing mistake on a remote firewall and the management session is cut: someone must go there. FAC’s commit-confirmed rolls itself back unless you confirm in time. Push a wrong route on purpose and see it restored automatically.',
    },
    goal: { ko: '잘못된 경로가 서비스를 깨뜨리고, 확인하지 않으면 자동으로 되돌아가며, 좋은 변경은 연장 후 확정', en: 'A bad route breaks the service and rolls back when unconfirmed; a good change is extended and confirmed' },
    objectives: {
      ko: ['정상 상태 기록', '잘못된 경로를 20초 확인 시간으로 적용', '기술 검증은 통과하지만 서비스는 깨짐 확인', '기다려서 자동 롤백 후 복구 확인', '좋은 변경을 +60초 연장한 뒤 확정'],
      en: ['Record the healthy state', 'Apply a bad route with a 20 s confirm window', 'See the technical check pass while the service breaks', 'Wait for the auto-rollback and confirm recovery', 'Extend a good change by +60 s, then confirm it'],
    },
    lessons: ['change-mgmt', 'routing'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['www'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: '정상 상태', en: 'Healthy state' },
        body: { ko: '변경 전 서비스 점검: LAN PC → www.example.com (203.0.113.60).', en: 'Service check before the change: LAN PC → www.example.com (203.0.113.60).' },
        label: { ko: '서비스 점검', en: 'Check the service' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.60', host: 'www.example.com' },
        verify: (p) => (p.ok ? ok({ ko: `HTTP ${p.http.status}. 변경 전 기준을 남겼습니다.`, en: `HTTP ${p.http.status}. Baseline recorded.` }) : no({ ko: `실패: ${p.error}`, en: `Failed: ${p.error}` })),
      }),
      step({
        title: { ko: '변경 계획 보기', en: 'Look at the change plan' },
        body: { ko: '정적 경로 `203.0.113.0/25 via 172.16.10.10`을 후보 설정에 넣고 `POST /api/net/plan`으로 실행될 명령을 미리 봅니다. 게이트웨이를 잘못 적은 흔한 실수입니다.', en: 'Add the static route `203.0.113.0/25 via 172.16.10.10` to the candidate and preview the commands with `POST /api/net/plan`. A classic wrong-gateway typo.' },
        label: { ko: '경로 추가 + 계획', en: 'Add route + plan' },
        guess: { q: { ko: '이 경로를 적용하면?', en: 'If this route is applied…' }, options: [{ ko: '아무 영향 없다 (게이트웨이도 연결된 서브넷)', en: 'Nothing happens (the gateway is on a connected subnet)' }, { ko: 'LAN에서 203.0.113.0~127로 가는 연결이 끊긴다', en: 'LAN loses 203.0.113.0–127' }], answer: 1 },
        async run(k) {
          await k.eng.setSection('routes', (_r, cfg) => { cfg.routes = (cfg.routes || []).filter((x) => x.description !== EDU_TAG).concat([{ destination: '203.0.113.0/25', gateway: '172.16.10.10', interface: null, metric: 100, description: EDU_TAG, enabled: true }]); });
          const plan = await k.eng.netPlan();
          return { view: stack(kv([['ok', String(plan.ok)], ['errors', (plan.errors || []).join('; ') || '—'], ['warnings', (plan.warnings || []).join('; ') || '—']]), h('pre.edu-code', (plan.ops || []).map((o) => `# ${o.why}\n${o.cmd}`).join('\n'))), data: plan };
        },
        verify: (plan) => (plan.ok && (plan.ops || []).some((o) => o.op === 'route-add')
          ? ok({ ko: '검증 통과, 실행될 명령 1개. 게이트웨이가 연결된 서브넷에 있으니 문법상 문제는 없습니다. 문제는 **의미**입니다.', en: 'Validation passed, one command to run. The gateway is on a connected subnet, so it is syntactically fine. The problem is the **meaning**.' })
          : no({ ko: '계획에 경로 추가가 없습니다.', en: 'The plan has no route-add.' })),
      }),
      step({
        title: { ko: '20초 확인 시간으로 적용', en: 'Apply with a 20 s confirm window' },
        body: { ko: '`POST /api/apply {confirm_timeout: 20}`. 적용은 즉시 되지만 20초 안에 확인하지 않으면 이번에 바뀐 엔진이 모두 이전 상태로 돌아갑니다. 적용 직후 기술 검증(`/api/net/verify`)과 서비스 점검을 함께 합니다.', en: '`POST /api/apply {confirm_timeout: 20}`. It takes effect at once, but unless confirmed within 20 s every engine changed by this apply reverts. Right after, run the technical check (`/api/net/verify`) and the service check.' },
        label: { ko: '확인 대기 적용 + 점검', en: 'Apply pending + check' },
        async run(k) {
          const r = await k.eng.confirm.apply(20, 'edu bad route');
          const cd = countdown(r.deadline, k.lang, { total: 20 });
          const v = await k.eng.netVerify();
          const p = await k.http(LAN, '203.0.113.60', { host: 'www.example.com' });
          k.vars.cd = cd;
          return { view: stack(h('div.edu-cd-row', cd.el, k.view.applied({ revision: '—', state: r.state, steps: r.steps, warnings: r.warnings })), kv((v.checks || []).map((c) => [c.check, `${c.ok ? '✓' : '✗'} ${c.detail}`])), k.view.result(p)), data: { r, v, p } };
        },
        verify: (d) => (d.r.state === 'pending_confirm' && d.v.ok && blocked(d.p)
          ? ok({ ko: `기술 검증 ✓ (경로 설치, 게이트웨이 응답) 그런데 서비스는 ✗: ${d.p.error}. 판정 규칙 ${d.p.rule || '—'}. 트래픽이 DMZ로 잘못 가서 기본 차단에 걸렸습니다.`, en: `Technical check ✓ (route installed, gateway reachable) yet the service ✗: ${d.p.error}. Deciding rule ${d.p.rule || '—'}: traffic went to the DMZ and hit the default drop.` })
          : no({ ko: `상태 ${d.r.state}, 서비스 ${d.p.ok ? '정상' : '실패'}`, en: `State ${d.r.state}, service ${d.p.ok ? 'ok' : 'failed'}` }, { ko: '이미 확인 대기 중인 적용이 있으면 끝날 때까지 기다리세요.', en: 'If another apply is pending, wait for it to finish.' })),
        explain: { ko: '"경로가 설치되었다"와 "서비스가 된다"는 다른 질문입니다. 변경 검증은 항상 **사용자 관점의 점검**까지 포함해야 합니다.', en: '"The route is installed" and "the service works" are different questions. Change verification must always include a **user-level check**.' },
      }),
      step({
        title: { ko: '아무것도 하지 않기', en: 'Do nothing' },
        body: { ko: '원격지라 접속이 끊겼다고 상상하세요. 확인 버튼을 누를 수 없습니다. 타이머가 끝날 때까지 기다린 뒤 서비스를 다시 점검합니다.', en: 'Imagine the remote session was cut: you cannot press confirm. Wait for the timer to run out, then check the service again.' },
        label: { ko: '기다렸다가 점검', en: 'Wait, then check' },
        guess: { q: { ko: '타이머가 끝나면?', en: 'When the timer runs out…' }, options: [{ ko: '잘못된 경로가 그대로 남는다', en: 'the bad route stays' }, { ko: '자동으로 이전 상태로 돌아간다', en: 'everything reverts automatically' }], answer: 1 },
        async run(k) {
          const cd = k.vars.cd;
          const st = await k.eng.confirm.waitSettled(90, (s2) => { if (cd && s2.pending) cd.update(s2.pending.deadline); });
          if (cd) cd.done(st.last_event && st.last_event.type === 'rolled_back' ? '↺' : '✓', st.last_event && st.last_event.type === 'rolled_back' ? 'warn' : 'ok');
          const p = await k.http(LAN, '203.0.113.60', { host: 'www.example.com' });
          const ev = st.last_event || {};
          return { view: stack(cd ? cd.el : null, kv([['last event', ev.type], ['reason', ev.reason], ['engines restored', (ev.results || []).map((x) => `${x.engine}${x.ok ? ' ✓' : ' ✗'}`).join(', ')]]), k.view.result(p)), data: { st, p } };
        },
        verify: (d) => (d.st.last_event && d.st.last_event.type === 'rolled_back' && d.p.ok
          ? ok({ ko: `자동 롤백(${d.st.last_event.reason}) 후 HTTP ${d.p.http.status}. 네트워크·nftables·IPS 등 적용에 참여한 엔진이 모두 스냅샷으로 돌아갔습니다. 단, **후보 설정**에는 잘못된 경로가 아직 남아 있습니다.`, en: `Auto-rollback (${d.st.last_event.reason}), then HTTP ${d.p.http.status}. Every engine that took part (network, nftables, IPS…) went back to its snapshot. The **candidate** still holds the bad route, though.` })
          : no({ ko: '아직 롤백되지 않았거나 서비스가 복구되지 않았습니다.', en: 'Not rolled back yet, or the service did not recover.' }, { ko: '조금 더 기다렸다가 다시 누르세요.', en: 'Wait a little and press again.' })),
      }),
      step({
        title: { ko: '좋은 변경 + 연장', en: 'A good change + extend' },
        body: { ko: '후보에서 잘못된 경로를 지우고, 대신 무해한 경로 `198.51.100.0/24 via 203.0.113.50`(WAN 쪽 게이트웨이)을 넣어 15초 확인 시간으로 적용합니다. 점검이 오래 걸릴 것 같아 **+60초 연장**을 한 번 누릅니다.', en: 'Remove the bad route from the candidate, add a harmless `198.51.100.0/24 via 203.0.113.50` (gateway on the WAN side) and apply with 15 s to confirm. The checks may take a while, so press **+60 s** once.' },
        label: { ko: '적용 + 서비스 점검 + 연장', en: 'Apply + check + extend' },
        async run(k) {
          await k.eng.setSection('routes', (_r, cfg) => { cfg.routes = (cfg.routes || []).filter((x) => x.description !== EDU_TAG).concat([{ destination: '198.51.100.0/24', gateway: '203.0.113.50', interface: null, metric: 100, description: EDU_TAG, enabled: true }]); });
          const r = await k.eng.confirm.apply(15, 'edu good route');
          const cd = countdown(r.deadline, k.lang, { total: 75 });
          const p = await k.http(LAN, '203.0.113.60', { host: 'www.example.com' });
          const before = r.deadline;
          const x = await k.eng.confirm.extend(60);
          cd.update(x.deadline);
          k.vars.cd2 = cd;
          return { view: stack(h('div.edu-cd-row', cd.el, kv([['deadline before', new Date(before * 1000).toLocaleTimeString()], ['deadline after +60 s', new Date(x.deadline * 1000).toLocaleTimeString()]])), k.view.result(p)), data: { r, p, x, before } };
        },
        verify: (d) => (d.p.ok && d.x.ok && d.x.deadline - d.before >= 55
          ? ok({ ko: `서비스 정상(HTTP ${d.p.http.status}), 마감이 ${Math.round(d.x.deadline - d.before)}초 늦춰졌습니다.`, en: `Service fine (HTTP ${d.p.http.status}); the deadline moved by ${Math.round(d.x.deadline - d.before)} s.` })
          : no({ ko: '연장되지 않았거나 서비스가 실패했습니다.', en: 'Not extended, or the service failed.' }, { ko: '확인 대기 중인 적용이 있어야 연장할 수 있습니다.', en: 'Extending needs a pending apply.' })),
      }),
      step({
        title: { ko: '확정', en: 'Confirm' },
        body: { ko: '점검이 끝났으니 `POST /api/confirm`으로 확정합니다. 이제 실행 중 설정과 리비전이 됩니다. 커널의 규칙이 적용한 것과 다르면 FAC는 확정을 거부하고 타이머는 계속 갑니다.', en: 'Checks done: confirm with `POST /api/confirm`. It becomes the running config and a revision. If the rules in the kernel differ from what was applied, FAC refuses to confirm and the timer keeps running.' },
        label: { ko: '확정', en: 'Confirm' },
        async run(k) {
          const r = await k.eng.confirm.commit();
          if (k.vars.cd2) k.vars.cd2.done('✓', 'ok');
          const st = await k.eng.confirm.status();
          return { view: stack(k.vars.cd2 ? k.vars.cd2.el : null, kv([['state', r.state], ['revision', r.revision], ['pending', String(!!st.pending)]])), data: { r, st } };
        },
        verify: (d) => (d.r.ok && !d.st.pending
          ? ok({ ko: `리비전 ${d.r.revision}로 확정. 타이머는 취소되었습니다.`, en: `Committed as revision ${d.r.revision}; the timer was cancelled.` })
          : no({ ko: d.r.error || '확정 실패', en: d.r.error || 'Confirm failed' }, { ko: '시간이 지나 이미 롤백되었다면 이전 단계를 다시 하세요.', en: 'If it already rolled back, redo the previous step.' })),
        explain: { ko: '마지막 정리 단계에서 경로는 실습 시작 전 설정으로 되돌아갑니다(이번 적용은 확인 없이 즉시 확정). 운영에서도 "적용 → 사용자 관점 점검 → 확정"을 습관으로 만드세요.', en: 'The final cleanup puts the routes back to the pre-lab config (applied without a timer). In production, make "apply → user-level check → confirm" a habit.' },
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ threat report */
  {
    id: 'threat-report', track: 'opsafe', difficulty: 1, minutes: 7, tone: 'info',
    title: { ko: '위협 보고서 만들기', en: 'Build a threat report' },
    skills: { ko: ['분석', '보고서', '상위 공격자'], en: ['analytics', 'reports', 'top attackers'] },
    story: {
      ko: '팀장이 "지난 한 시간 동안 무슨 일이 있었는지 한 장으로 줘"라고 합니다. 실습망에서 공격과 C2 접속을 몇 번 일으킨 뒤 FAC가 만든 보고서로 답해 봐요.',
      en: 'The boss wants "what happened in the last hour, on one page". Cause a few attacks and a C2 connection in the lab, then answer with the report FAC builds.',
    },
    goal: { ko: '실제 이벤트로 1시간 보고서(JSON 요약 + 인쇄용 HTML)를 만들고 숫자를 해석', en: 'Produce a 1-hour report (JSON summary + printable HTML) from real events and read the numbers' },
    objectives: {
      ko: ['IDS를 켜고 공격·C2 이벤트 만들기', '보고서 요약에서 경보·차단·상위 서명 읽기', '인쇄용 HTML 보고서 열기'],
      en: ['Turn on the IDS and cause attack and C2 events', 'Read alerts, blocks and top signatures in the summary', 'Open the printable HTML report'],
    },
    lessons: ['logs', 'eve'],
    path: { nodes: ['fac-wan', 'fac-lan', 'fac-dmz'] },
    steps: [
      prepStep,
      idsEnableStep({
        ar: true, threshold: 0,
        title: { ko: 'IDS 켜기', en: 'Turn on the IDS' },
        body: { ko: '보고서에 담을 사건을 만들려면 센서부터 켭니다.', en: 'To have something to report, switch the sensor on first.' },
        explain: { ko: '분석 엔진은 10초마다 인터페이스 속도, 세션, 정책 적중, 앱 바이트를 표본으로 저장하고 경보·차단은 사건 표에 저장합니다.', en: 'The analytics sampler stores interface rates, sessions, policy hits and app bytes every 10 s; alerts and blocks go into the event table.' },
      }),
      step({
        title: { ko: '사건 만들기', en: 'Cause some incidents' },
        body: { ko: '웹 공격(sqlmap)과 C2 TLS 접속을 한 번씩 일으키고 분석 표본을 즉시 한 번 찍습니다.', en: 'Cause one web attack (sqlmap) and one C2 TLS connection, then take an analytics sample right away.' },
        label: { ko: '공격 + C2 + 표본', en: 'Attack + C2 + sample' },
        async run(k) {
          const last = await k.eng.lastAlertId();
          const a = await k.http(WAN, PUB, { ua: 'sqlmap/1.7', path: '/?id=1' });
          const b = await k.tls(LAN, C2, 'c2.badcat.example');
          const alerts = await k.eng.waitAlerts(last, { pred: (x) => x.sid === 9000011 });
          await k.eng.report.sample().catch(() => null);
          return { view: stack(k.view.result(a), k.view.result(b), alertList(k, alerts)), data: { alerts } };
        },
        verify: (d) => (d.alerts.length >= 2 ? ok({ ko: `경보 ${d.alerts.length}개 생성.`, en: `${d.alerts.length} alerts created.` }) : no({ ko: `경보 ${d.alerts.length}개`, en: `${d.alerts.length} alerts` }, { ko: '다시 실행하세요.', en: 'Run it again.' })),
      }),
      step({
        title: { ko: '요약 읽기', en: 'Read the summary' },
        body: { ko: '`GET /api/reports/summary?period=1h`: 합계, 심각도별 경보, 상위 서명·공격자·차단 대상.', en: '`GET /api/reports/summary?period=1h`: totals, alerts by severity, top signatures, attackers and blocked hosts.' },
        label: { ko: '요약 가져오기', en: 'Fetch the summary' },
        guess: { q: { ko: '감염된 PC 192.168.10.10이 "상위 공격자" 목록에 나올 수 있을까요?', en: 'Can the infected PC 192.168.10.10 appear in the "top attackers" list?' }, options: [{ ko: '예', en: 'Yes' }, { ko: '아니요', en: 'No' }], answer: 0 },
        async run(k) {
          const s2 = await k.eng.report.summary('1h');
          const top = (s2.top || {});
          const list = (xs) => h('ol.edu-toplist', (xs || []).slice(0, 5).map((x) => h('li', h('code', String(x.key)), h('b', String(x.count ?? x.value ?? '')))));
          return { view: stack(kv([['alerts', s2.totals.alerts], ['blocks', s2.totals.blocks], ['app hits', s2.totals.app_hits], ['sessions peak', s2.totals.sessions_peak], ['by severity', JSON.stringify(s2.alerts_by_severity)]]),
            h('div.edu-cols', h('div', h('h4', 'top signatures'), list(top.signatures)), h('div', h('h4', 'top attackers'), list(top.attackers)), h('div', h('h4', 'blocked'), list(top.blocked)))), data: s2 };
        },
        verify: (s2) => (s2.totals.alerts > 0 && (s2.top.signatures || []).length
          ? ok({ ko: `1시간 동안 경보 ${s2.totals.alerts}개, 차단 ${s2.totals.blocks}개. 1위 서명: ${s2.top.signatures[0].key}.`, en: `${s2.totals.alerts} alerts and ${s2.totals.blocks} blocks in the hour. Top signature: ${s2.top.signatures[0].key}.` })
          : no({ ko: '요약에 경보가 없습니다.', en: 'No alerts in the summary.' })),
        explain: { ko: '"상위 공격자"는 경보를 낸 패킷의 출발지(src)를 셉니다. 그래서 C2 경보에서는 감염된 PC가 목록에 나옵니다.', en: '"Top attackers" counts the source (src) of the packet that raised the alert, so for the C2 alert the infected PC is listed.' },
      }),
      step({
        title: { ko: '인쇄용 보고서', en: 'Printable report' },
        body: { ko: '`/api/reports/1h.html`은 스크립트 없는 독립 HTML입니다. 새 탭에서 열어 "인쇄 → PDF"로 공유할 수 있습니다.', en: '`/api/reports/1h.html` is self-contained HTML without scripts. Open it in a new tab and "print → PDF" to share.' },
        label: { ko: '보고서 만들기', en: 'Build the report' },
        async run(k) {
          const path = k.eng.report.htmlPath('1h', k.lang);
          const text = await (await k.api.blob(path)).text();
          return { view: stack(h('p', h('button.edu-btn.is-primary', { type: 'button', onclick: () => k.api.download(path) }, k.t({ ko: '보고서 새 탭에서 열기', en: 'Open the report in a new tab' })), ' ', h('button.edu-btn.is-ghost', { type: 'button', onclick: () => k.api.download(k.eng.report.csvPath('1h'), 'fac-report-lab-1h.csv') }, 'CSV')),
            h('iframe.edu-report-frame', { srcdoc: text, title: 'report', sandbox: '' })), data: { status: 200, size: text.length, html: /<html/i.test(text) } };
        },
        verify: (d) => (d.status === 200 && d.html ? ok({ ko: `HTML 보고서 ${Math.round(d.size / 1024)} KB.`, en: `HTML report, ${Math.round(d.size / 1024)} KB.` }) : no({ ko: `HTTP ${d.status}`, en: `HTTP ${d.status}` })),
      }),
      cleanupStep,
    ],
  },
];

