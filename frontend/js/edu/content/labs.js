/* Easy Center hands-on labs. Every action calls the REAL backend through the
 * lab kit (js/edu/kit.js); every verify() checks real results.
 *
 * step = { title, body, action:{label, run(k) -> {view, data}}, admin:{href,label},
 *          guess:{q, options[]}, verify(k, ev) -> {ok, msg, hint}, explain }
 * All strings are {ko, en}. */

import { ok, no, has, blocked, prepStep, cleanupStep, probeStep } from '../steps.js';
import { APP_LABS } from './labs-app.js';
import { OPS_LABS } from './labs-ops.js';
import { SEC_LABS } from './labs-sec.js';
import { ACADEMY_LABS } from './labs-academy.js';

async function addPolicy(k, pol, position) { return k.cfg.addPolicy(pol, position); }

/* ------------------------------------------------------------ labs */
const CORE_LABS = [
  {
    id: 'first-ping', difficulty: 1, minutes: 5, tone: 'ok',
    title: { ko: '실습망 만들고 첫 핑 보내기', en: 'Build the lab, send your first ping' },
    skills: { ko: ['네임스페이스', 'ICMP', 'conntrack'], en: ['namespaces', 'ICMP', 'conntrack'] },
    story: {
      ko: '냥이 보안관이 출근했어요. 오늘은 작은 회사 네트워크(LAN, DMZ, 인터넷)를 리눅스 네트워크 네임스페이스로 통째로 만들어 봅니다. 가상 PC에서 인터넷으로 진짜 핑을 보내고, 방화벽이 그 연결을 어떻게 기록하는지 확인해요.',
      en: 'Sheriff Nyang just clocked in. Today we build a tiny office network (LAN, DMZ, Internet) out of Linux network namespaces, ping the Internet from a virtual PC for real, and see how the firewall records that connection.',
    },
    goal: { ko: 'LAN → 인터넷 핑이 통과하고 conntrack에 세션이 생긴 것을 확인', en: 'See a LAN → Internet ping pass and a session appear in conntrack' },
    lessons: ['osi', 'conntrack'],
    steps: [
      {
        title: { ko: '실습 네트워크 만들기', en: 'Build the practice network' },
        body: {
          ko: '버튼을 누르면 서버가 `ip netns add`, `ip link add ... type veth` 명령으로 방화벽 1대와 호스트 4대를 만듭니다. 이 설치본의 정상 실습망은 그대로 씁니다. 공유 VM은 다른 사용자가 실습 중이면 중단하세요. 아래 터미널에 실제로 실행된 명령이 그대로 나옵니다.',
          en: 'The server runs `ip netns add` and `ip link add ... type veth` to create one firewall and four hosts. A healthy lab owned by this installation is reused. On a shared VM, stop if someone else is using it. The terminal below shows every command that actually ran.',
        },
        action: {
          label: { ko: '실습망 만들기', en: 'Build the lab' },
          async run(k) { await k.snapshot(); const r = await k.createLab(); k.topo && k.topo.setUp(true); return { view: k.view.notes([r.reused ? k.t({ ko: "기존 실습망을 확인했습니다.", en: "Verified the existing lab." }) : k.t({ ko: `명령 ${r.steps.length}개 실행, 실패 ${r.steps.filter((x) => !x.ok).length}개`, en: `${r.steps.length} commands, ${r.steps.filter((x) => !x.ok).length} failed` })]), data: r }; },
        },
        async verify(k) {
          const st = await k.labStatus();
          const all = Object.values(st.servers || {});
          const alive = all.filter(Boolean).length;
          return st.up && alive >= 3 && alive === all.length ? ok({ ko: `네임스페이스 5개와 서버 프로세스 ${alive}개가 살아 있습니다.`, en: `5 namespaces and ${alive} server processes are alive.` })
            : no({ ko: `실습망이 완전하지 않습니다 (서버 ${alive}/${all.length}).`, en: `Lab incomplete (${alive}/${all.length} servers).` }, { ko: 'root 권한과 iproute2가 필요합니다. 다시 눌러 보세요.', en: 'Needs root and iproute2. Try again.' });
        },
        explain: { ko: '네트워크 네임스페이스는 커널이 제공하는 "독립된 네트워크 스택"입니다. VM 없이도 인터페이스, 라우팅 테이블, 방화벽 규칙을 각자 따로 가집니다.', en: 'A network namespace is an isolated network stack inside the kernel: its own interfaces, routes and firewall rules, no VM needed.' },
      },
      {
        title: { ko: '방화벽 규칙 적용', en: 'Load the firewall rules' },
        body: {
          ko: 'FAC 설정을 nftables 규칙으로 컴파일하고 `nft -f`로 fac-fw 안에 원자적으로 적용합니다.',
          en: 'FAC compiles its config into an nftables ruleset and loads it atomically into fac-fw with `nft -f`.',
        },
        admin: { href: '#/policies', label: { ko: '관리 화면에서 정책 보기', en: 'View policies in admin' } },
        action: {
          label: { ko: '실습 방화벽에 적용', en: 'Apply to lab firewall' },
          async run(k) {
            const cfg = await k.config();
            const { baselineOk } = await import('../kit.js');
            if (!baselineOk(cfg)) { const { BASELINE } = await import('./baseline.js'); await k.api.put('/config', BASELINE); }
            const r = await k.apply(); return { view: k.view.notes([k.t({ ko: `커밋됨: 리비전 ${r.revision}`, en: `Committed: revision ${r.revision}` })]), data: r };
          },
        },
        async verify(k) {
          const c = await k.counters();
          return c['fac:pol:10'] ? ok({ ko: '정책 10의 카운터가 fac-fw에 있습니다.', en: 'Policy 10 counter exists in fac-fw.' }) : no({ ko: '규칙이 로드되지 않았습니다.', en: 'Rules are not loaded.' }, { ko: '다른 적용이 확인 대기 중이면 먼저 확정하거나 롤백하세요.', en: 'If another apply is pending confirmation, confirm or roll it back first.' });
        },
      },
      probeStep({
        title: { ko: 'LAN에서 인터넷으로 핑', en: 'Ping the Internet from the LAN' },
        body: { ko: 'fac-lan(192.168.10.10)에서 fac-wan(203.0.113.50)으로 `ping -c 1`을 보냅니다. 정책 10이 PING 서비스를 허용합니다.', en: 'fac-lan (192.168.10.10) sends `ping -c 1` to fac-wan (203.0.113.50). Policy 10 allows the PING service.' },
        label: { ko: '핑 보내기', en: 'Ping' },
        src: 'fac-lan', proto: 'icmp', dst: '203.0.113.50',
        verify: (p) => p.ok && has(p.hits, 'fac:pol:10') ? ok({ ko: '응답 성공! fac:pol:10 카운터가 올라갔습니다.', en: 'Reply received, and fac:pol:10 counted it.' })
          : no({ ko: p.ok ? '응답은 왔지만 정책 10 카운터가 안 보입니다.' : '응답이 없습니다.', en: p.ok ? 'Reply came back but policy 10 did not count it.' : 'No reply.' }, { ko: '2단계 적용을 다시 해 보세요.', en: 'Re-run step 2.' }),
      }),
      probeStep({
        title: { ko: '웹 접속과 conntrack 세션', en: 'A web connection and its conntrack session' },
        body: { ko: '이번엔 TCP 80으로 접속합니다. 방화벽은 이 연결을 conntrack 표에 기록합니다. 아래 "원래 방향/응답 방향" 두 줄이 바로 그 기록입니다.', en: 'Now connect on TCP 80. The firewall records the connection in its conntrack table: the "original / reply" lines below are that record.' },
        label: { ko: 'TCP 80 접속', en: 'Connect TCP 80' },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 80,
        verify: (p) => p.ok && p.ct && p.ct.orig.src === '192.168.10.10' ? ok({ ko: `세션 발견: ${p.ct.orig.src}:${p.ct.orig.sport} → ${p.ct.orig.dst}:${p.ct.orig.dport} (${p.ct.state})`, en: `Session found: ${p.ct.orig.src}:${p.ct.orig.sport} → ${p.ct.orig.dst}:${p.ct.orig.dport} (${p.ct.state})` })
          : no({ ko: 'conntrack에서 이 연결을 찾지 못했습니다.', en: 'Could not find this connection in conntrack.' }, { ko: 'conntrack 도구 또는 /proc/net/nf_conntrack가 필요합니다. 다시 시도해 보세요.', en: 'Needs the conntrack tool or /proc/net/nf_conntrack. Try again.' }),
        explain: { ko: 'TIME_WAIT는 TCP 연결이 정상 종료된 뒤 잠시 남아 있는 상태입니다. ASSURED는 TCP라면 연결 수립이 끝났다는 표시입니다. 표가 가득 차도 먼저 지워지지 않습니다.', en: 'TIME_WAIT is the short state after a clean TCP close. For TCP, ASSURED means the handshake finished. Such entries are not evicted early when the table is full.' },
      }),
    ],
  },

  {
    id: 'default-deny', difficulty: 1, minutes: 5, tone: 'deny',
    title: { ko: '기본 차단: 허용 안 한 건 다 막힌다', en: 'Default deny: if it is not allowed, it is dropped' },
    skills: { ko: ['기본 정책', 'nft 카운터', 'drop'], en: ['default policy', 'nft counters', 'drop'] },
    story: { ko: 'LAN의 개발자가 인터넷 서버에 SSH로 접속하려다 실패했다고 연락이 왔어요. 원인은 이렇습니다: 아무 정책에도 맞지 않은 패킷은 마지막 "기본 차단" 규칙이 응답 없이 버립니다.', en: 'A developer on the LAN cannot SSH to an Internet server. The cause is this: a packet that matches no policy reaches the final "default drop" rule and is discarded without an answer.' },
    goal: { ko: 'SSH가 막히고 fac:sys:fwd-default 카운터가 올라가는 것을 확인', en: 'See SSH blocked and the fac:sys:fwd-default counter rise' },
    lessons: ['policy', 'netfilter'],
    steps: [
      prepStep,
      {
        title: { ko: '차단 카운터 미리 읽기', en: 'Read the drop counter first' },
        body: { ko: '방화벽의 마지막 규칙 `counter drop comment "fac:sys:fwd-default"`의 현재 패킷 수를 기록해 둡니다.', en: 'Note the current packet count of the last rule, `counter drop comment "fac:sys:fwd-default"`.' },
        action: {
          label: { ko: '카운터 읽기', en: 'Read counter' },
          async run(k) { const c = await k.counters(); k.vars.before = c['fac:sys:fwd-default']?.packets ?? 0; return { view: k.view.notes([`fac:sys:fwd-default = ${k.vars.before} packets`]), data: k.vars.before }; },
        },
        async verify(k) { return k.vars.before != null ? ok({ ko: `기록함: ${k.vars.before}`, en: `Recorded: ${k.vars.before}` }) : no({ ko: '카운터를 읽지 못했습니다.', en: 'Counter not read.' }); },
      },
      probeStep({
        title: { ko: 'SSH 접속 시도', en: 'Try SSH' },
        body: { ko: 'fac-lan → 203.0.113.50 TCP 22. 정책 10은 HTTP/HTTPS/DNS/PING만 허용하므로 SSH는 어떤 정책에도 맞지 않습니다.', en: 'fac-lan → 203.0.113.50 TCP 22. Policy 10 only allows HTTP/HTTPS/DNS/PING, so SSH matches no policy.' },
        guess: { q: { ko: '어떻게 될까요?', en: 'What will happen?' }, options: [{ ko: '통과', en: 'Allowed' }, { ko: '차단', en: 'Blocked' }], answer: 1 },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 22,
        verify: (p) => !p.ok && has(p.hits, 'fac:sys:fwd-default') ? ok({ ko: `차단 확인: 기본 차단 규칙이 +${p.hits['fac:sys:fwd-default']} 패킷`, en: `Blocked: default drop +${p.hits['fac:sys:fwd-default']} packets` })
          : no({ ko: p.ok ? 'SSH가 통과했습니다. 허용 정책이 추가되어 있지 않나요?' : '차단됐지만 기본 차단 카운터가 아닌 다른 규칙이 막았습니다.', en: p.ok ? 'SSH passed. Is there an extra allow policy?' : 'Blocked, but by another rule.' }, { ko: '"준비하기"로 기본 설정을 다시 적용하세요.', en: 'Run "Prepare" to reload the baseline.' }),
        explain: { ko: 'drop은 아무 응답도 보내지 않습니다. 그래서 클라이언트는 SYN을 재전송하다 타임아웃됩니다. 이 시험 도구는 2초만 기다립니다. 보통의 리눅스 프로그램은 약 2분 동안 다시 시도합니다. 카운터가 1보다 큰 이유는 재전송된 SYN도 세기 때문입니다.', en: 'drop sends nothing back, so the client retransmits its SYN until it times out. This test tool waits only 2 s. A normal Linux program keeps trying for about 2 minutes. The counter exceeds 1 because retransmitted SYNs are counted too.' },
      }),
      {
        title: { ko: '막은 규칙 찾기', en: 'Find the rule that blocked it' },
        body: { ko: '컴파일된 nftables 스크립트에서 forward 체인의 마지막 줄을 봅니다. 하이라이트된 줄이 방금 패킷을 버린 규칙입니다.', en: 'Look at the last line of the forward chain in the compiled nftables script. The highlighted line is the rule that just dropped your packet.' },
        admin: { href: '#/ruleset', label: { ko: '관리 화면에서 룰셋 보기', en: 'See ruleset in admin' } },
        action: {
          label: { ko: '룰셋 컴파일 보기', en: 'Show compiled ruleset' },
          async run(k) { const c = await k.compile(); return { view: k.view.rules(c.script, (l) => l.includes('fac:sys:fwd-default')), data: c }; },
        },
        async verify(k, ev) {
          const sc = ev?.data?.script || '';
          return /counter drop comment "fac:sys:fwd-default"/.test(sc) ? ok({ ko: 'forward 체인 끝의 기본 차단 규칙을 확인했습니다.', en: 'Found the default drop at the end of the forward chain.' }) : no({ ko: '기본 차단 규칙이 보이지 않습니다.', en: 'Default drop rule not found.' }, { ko: '설정의 default_forward_policy가 drop인지 확인하세요.', en: 'Check settings.default_forward_policy is drop.' });
        },
      },
    ],
  },

  {
    id: 'first-policy', difficulty: 2, minutes: 8, tone: 'ok',
    title: { ko: '나의 첫 허용 정책', en: 'Write your first allow policy' },
    skills: { ko: ['서비스 객체', '정책', '적용'], en: ['service objects', 'policies', 'apply'] },
    story: { ko: '개발자의 SSH 요청을 승인했습니다. 냥이와 함께 서비스 객체를 만들고, 정책을 쓰고, 실제 방화벽에 적용한 다음, 정말 열렸는지 패킷으로 증명해요.', en: 'The SSH request was approved. With Nyang, create a service object, write a policy, apply it to the real firewall, and prove with a packet that it is open.' },
    goal: { ko: 'EDU_SSH 서비스 + 정책 15를 만들고 SSH가 통과하는 것을 확인', en: 'Create service EDU_SSH + policy 15 and watch SSH pass' },
    lessons: ['objects', 'policy'],
    steps: [
      prepStep,
      probeStep({
        title: { ko: '지금은 막혀 있는지 확인', en: 'Confirm it is blocked now' },
        body: { ko: '변경 전 상태를 먼저 측정합니다. 전후 비교가 없으면 변경이 효과가 있었는지 알 수 없습니다.', en: 'Measure before changing. Without a before/after comparison you cannot tell whether a change worked.' },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 22, expect: false,
      }),
      {
        title: { ko: '서비스 객체 EDU_SSH 만들기', en: 'Create the EDU_SSH service object' },
        body: { ko: '"tcp 22"에 이름을 붙입니다. 정책은 숫자 대신 이 이름을 씁니다. API: `POST /api/config/services`', en: 'Give "tcp 22" a name; policies refer to the name instead of raw numbers. API: `POST /api/config/services`' },
        admin: { href: '#/services', label: { ko: '관리 화면 서비스 메뉴에서 직접 만들기', en: 'Or create it in Services' } },
        action: {
          label: { ko: '서비스 만들기', en: 'Create service' },
          async run(k) {
            const cfg = await k.config();
            if (!cfg.services.some((x) => x.name === 'EDU_SSH')) await k.api.post('/config/services', { name: 'EDU_SSH', protocol: 'tcp', ports: ['22'], description: 'edu lab' });
            return { view: k.view.json({ name: 'EDU_SSH', protocol: 'tcp', ports: ['22'] }) };
          },
        },
        async verify(k) { const cfg = await k.config(); const sv = cfg.services.find((x) => x.name === 'EDU_SSH'); return sv && sv.protocol === 'tcp' && sv.ports.includes('22') ? ok({ ko: 'EDU_SSH = tcp/22 확인', en: 'EDU_SSH = tcp/22' }) : no({ ko: 'EDU_SSH 서비스가 없습니다.', en: 'EDU_SSH not found.' }, { ko: '이름은 정확히 EDU_SSH, 프로토콜 tcp, 포트 22', en: 'Name exactly EDU_SSH, protocol tcp, port 22' }); },
      },
      {
        title: { ko: '정책 15 작성', en: 'Write policy 15' },
        body: { ko: 'LAN → WAN, 출발지 LAN_NET, 목적지 any, 서비스 EDU_SSH, 동작 accept. 정책 10 바로 아래(2번째 자리)에 넣습니다. 그다음 컴파일 결과에서 정책 15가 어떤 nft 규칙이 되는지 봅니다.', en: 'LAN → WAN, source LAN_NET, destination any, service EDU_SSH, action accept, placed right below policy 10. Then look at the nft rule policy 15 compiles into.' },
        admin: { href: '#/policies', label: { ko: '정책 화면에서 직접 쓰기', en: 'Or write it in Policies' } },
        action: {
          label: { ko: '정책 추가 + 컴파일', en: 'Add policy + compile' },
          async run(k) {
            await addPolicy(k, { id: 15, name: 'Edu-LAN-SSH-Out', src_zone: 'LAN', dst_zone: 'WAN', src: ['LAN_NET'], dst: ['any'], service: ['EDU_SSH'], action: 'accept', comment: 'edu lab' }, 1);
            const c = await k.compile(); return { view: k.view.rules(c.script, (l) => l.includes('fac:pol:15')), data: c };
          },
        },
        async verify(k) { const c = await k.compile(); const r = (c.rules || []).find((x) => x.ref === 15); return r && /tcp dport 22/.test(r.text) && /accept/.test(r.text) ? ok({ ko: '정책 15 → `' + r.text + '`', en: 'Policy 15 → `' + r.text + '`' }) : no({ ko: '정책 15가 컴파일되지 않았습니다.', en: 'Policy 15 did not compile.' }, { ko: '존, 서비스 이름을 확인하세요.', en: 'Check zones and the service name.' }); },
        explain: { ko: '아직 커밋 전입니다. FAC는 "후보 설정"을 편집하고, 적용(apply)할 때만 커널에 반영합니다.', en: 'Nothing is live yet. FAC edits a candidate config; only apply pushes it into the kernel.' },
      },
      {
        title: { ko: '실습 방화벽에 적용', en: 'Apply to the lab firewall' },
        body: { ko: '`nft -c`로 커널 검증 후 `nft -f`로 한 번에 교체합니다. 실행된 명령이 아래에 나옵니다.', en: 'Kernel dry-run with `nft -c`, then atomic replace with `nft -f`. The executed commands appear below.' },
        action: { label: { ko: '적용', en: 'Apply' }, async run(k) { const r = await k.apply(); return { view: k.view.notes([k.t({ ko: `리비전 ${r.revision} 커밋`, en: `Revision ${r.revision} committed` })]), data: r }; } },
        async verify(k) { const c = await k.counters(); return c['fac:pol:15'] ? ok({ ko: 'fac-fw에 fac:pol:15가 올라갔습니다.', en: 'fac:pol:15 is live in fac-fw.' }) : no({ ko: 'fac:pol:15가 아직 없습니다.', en: 'fac:pol:15 not live yet.' }, { ko: '적용 오류 메시지를 확인하세요.', en: 'Check the apply error.' }); },
      },
      probeStep({
        title: { ko: '다시 SSH: 이번엔?', en: 'SSH again: now what?' },
        body: { ko: '똑같은 패킷을 다시 보냅니다. 이번엔 정책 15의 카운터가 올라가야 합니다.', en: 'Send the very same packet. This time policy 15 should count it.' },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 22,
        verify: (p) => p.ok && has(p.hits, 'fac:pol:15') ? ok({ ko: `통과! 서버가 본 출발지 ${p.reply?.seen_src} (마스커레이드 덕분)`, en: `Passed! Server saw ${p.reply?.seen_src} (thanks to masquerade)` })
          : no({ ko: p.ok ? '통과했지만 정책 15가 아닌 다른 규칙이 허용했습니다.' : '여전히 막혀 있습니다.', en: p.ok ? 'Passed, but via another rule.' : 'Still blocked.' }, { ko: '정책 순서와 적용 여부를 확인하세요.', en: 'Check order and that you applied.' }),
      }),
      cleanupStep,
    ],
  },

  {
    id: 'policy-order', difficulty: 2, minutes: 8, tone: 'warn',
    title: { ko: '정책 순서가 결과를 바꾼다', en: 'Policy order changes the outcome' },
    skills: { ko: ['first-match', '정책 이동', '섀도잉'], en: ['first match', 'reordering', 'shadowing'] },
    story: { ko: '보안팀이 "LAN에서 HTTP(80) 금지" 정책을 급하게 추가했어요. 그런데 위치에 따라 효과가 0이 될 수도 있습니다. 위에서 아래로, 처음 맞는 규칙이 적용되는 것을 확인합시다.', en: 'The security team rushed in a "no HTTP (80) from LAN" rule. Depending on where it sits, it may do nothing at all. Rules are read top to bottom and the first match is applied — let us check it.' },
    goal: { ko: '차단 정책을 위/아래로 옮기며 결과가 바뀌는 것 확인', en: 'Move a deny above/below an allow and watch the result flip' },
    lessons: ['policy'],
    steps: [
      prepStep,
      probeStep({ title: { ko: '현재: HTTP 통과', en: 'Now: HTTP passes' }, body: { ko: '정책 10이 HTTP를 허용합니다.', en: 'Policy 10 allows HTTP.' }, src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 80, expect: true }),
      {
        title: { ko: '맨 위에 차단 정책 5 넣기', en: 'Insert deny policy 5 at the top' },
        body: { ko: 'LAN → WAN, 서비스 HTTP, 동작 drop인 정책 5를 0번 자리(정책 10보다 위)에 넣고 적용합니다.', en: 'Insert policy 5 (LAN → WAN, HTTP, drop) at position 0, above policy 10, and apply.' },
        admin: { href: '#/policies', label: { ko: '정책 화면에서 순서 보기', en: 'See order in Policies' } },
        action: {
          label: { ko: '정책 5 삽입 + 적용', en: 'Insert policy 5 + apply' },
          async run(k) {
            await addPolicy(k, { id: 5, name: 'Edu-Block-HTTP', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['any'], service: ['HTTP'], action: 'drop', comment: 'edu lab' }, 0);
            await k.apply(); const c = await k.compile();
            return { view: k.view.rules(c.script.split('\n').filter((l) => /fac:pol:(5|10)"/.test(l)).join('\n'), (l) => l.includes('fac:pol:5"')), data: c };
          },
        },
        async verify(k) { const c = await k.compile(); const ids = (c.rules || []).filter((r) => r.kind === 'pol').map((r) => r.ref); return ids.indexOf(5) > -1 && ids.indexOf(5) < ids.indexOf(10) ? ok({ ko: '정책 5가 정책 10보다 위에 있습니다.', en: 'Policy 5 sits above policy 10.' }) : no({ ko: '정책 5가 위에 있지 않습니다.', en: 'Policy 5 is not above 10.' }); },
      },
      probeStep({
        title: { ko: 'HTTP 다시 시도', en: 'Try HTTP again' },
        body: { ko: '정책 10은 여전히 HTTP를 허용하지만, 그보다 먼저 정책 5가 맞습니다.', en: 'Policy 10 still allows HTTP, but policy 5 matches first.' },
        guess: { q: { ko: '결과는?', en: 'Result?' }, options: [{ ko: '통과 (정책 10)', en: 'Allowed (policy 10)' }, { ko: '차단 (정책 5)', en: 'Blocked (policy 5)' }], answer: 1 },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 80,
        verify: (p) => !p.ok && has(p.hits, 'fac:pol:5') ? ok({ ko: '정책 5가 먼저 맞아서 차단. 정책 10은 평가조차 안 됐습니다.', en: 'Policy 5 matched first; policy 10 was never reached.' }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }, { ko: '이전 단계의 적용이 성공했는지 보세요.', en: 'Check the previous apply succeeded.' }),
      }),
      {
        title: { ko: '정책 5를 정책 10 아래로 이동', en: 'Move policy 5 below policy 10' },
        body: { ko: '`POST /api/policies/move {id:5, to_index:1}` 후 적용하고, 다시 HTTP를 보냅니다.', en: '`POST /api/policies/move {id:5, to_index:1}`, apply, and send HTTP again.' },
        action: {
          label: { ko: '이동 + 적용 + 재시도', en: 'Move + apply + retry' },
          async run(k) { await k.api.post('/policies/move', { id: 5, to_index: 1 }); await k.apply(); const p = await k.probe('fac-lan', 'tcp', '203.0.113.50', 80); return { view: k.view.probe(p), data: p }; },
        },
        async verify(k, ev) { const p = ev?.data; return p && p.ok && has(p.hits, 'fac:pol:10') ? ok({ ko: '이제 정책 10이 먼저 맞아 통과. LAN_NET(192.168.10.0/24)의 HTTP는 정책 10이 먼저 허용하므로 정책 5까지 가지 않습니다. 이것을 섀도잉이라고 합니다.', en: 'Policy 10 accepts HTTP from LAN_NET (192.168.10.0/24) first, so it never reaches policy 5. This is called shadowing.' }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }); },
        explain: { ko: '실무에서는 섀도잉된 규칙을 주기적으로 찾아 지웁니다. 카운터가 계속 0인 정책이 후보입니다. 카운터는 적용할 때마다 0부터 다시 셉니다.', en: 'In practice you periodically look for shadowed rules; policies whose counters stay at 0 are the ones to check. Counters restart at 0 on every apply.' },
      },
      cleanupStep,
    ],
  },

  {
    id: 'masquerade', difficulty: 2, minutes: 10, tone: 'nat',
    title: { ko: 'SNAT/마스커레이드: 출발지 주소 바꾸기', en: 'SNAT / masquerade: rewriting the source address' },
    skills: { ko: ['SNAT', '마스커레이드', 'conntrack 튜플'], en: ['SNAT', 'masquerade', 'conntrack tuples'] },
    story: { ko: '192.168.x.x 같은 사설 주소는 인터넷에서 라우팅되지 않습니다. 방화벽이 출발지를 자기 공인 IP로 바꿔 줘야 응답이 돌아옵니다. NAT 200을 잠깐 끄면 무슨 일이 일어날까요?', en: 'Private addresses like 192.168.x.x are not routable on the Internet. The firewall must swap the source for its own public IP or replies cannot be routed back. What happens if we switch NAT 200 off?' },
    goal: { ko: 'NAT 켜고/끄고 서버가 본 출발지 IP 비교', en: 'Compare the source IP the server sees with and without NAT' },
    lessons: ['nat', 'conntrack'],
    steps: [
      prepStep,
      probeStep({
        title: { ko: 'NAT 켜진 상태로 접속', en: 'Connect with NAT on' },
        body: { ko: '보낸 쪽은 192.168.10.10인데, 서버는 누구를 봤을까요? 결과의 "서버가 본 출발지"를 보세요.', en: 'The sender is 192.168.10.10. Who did the server see? Check "Server saw source".' },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 80,
        verify: (p, k) => { k.vars.withNat = p; return p.ok && p.reply?.seen_src === '203.0.113.1' ? ok({ ko: '192.168.10.10 → 203.0.113.1 로 바뀌었습니다 (fac:nat:200).', en: '192.168.10.10 became 203.0.113.1 (fac:nat:200).' }) : no({ ko: `서버가 본 출발지: ${p.reply?.seen_src || '응답 없음'}`, en: `Server saw: ${p.reply?.seen_src || 'no reply'}` }, { ko: 'NAT 200이 켜져 있는지 확인하세요.', en: 'Check NAT 200 is enabled.' }); },
        explain: { ko: 'conntrack의 응답 방향 목적지(보라색)가 203.0.113.1입니다. 돌아오는 패킷은 이 값으로 들어오고, 커널이 자동으로 192.168.10.10으로 되돌려 줍니다.', en: 'The reply-direction destination (violet) is 203.0.113.1. Replies arrive there and the kernel rewrites them back to 192.168.10.10 automatically.' },
      }),
      {
        title: { ko: 'NAT 200 끄고 적용', en: 'Disable NAT 200 and apply' },
        body: { ko: '`PUT /api/config/nat/200` 으로 enabled=false로 바꾸고 적용합니다.', en: 'Set enabled=false with `PUT /api/config/nat/200`, then apply.' },
        admin: { href: '#/nat', label: { ko: 'NAT 화면에서 끄기', en: 'Toggle it in NAT' } },
        action: {
          label: { ko: 'NAT 200 끄기 + 적용', en: 'Disable NAT 200 + apply' },
          async run(k) { const cfg = await k.config(); const n = cfg.nat.find((x) => x.id === 200); await k.api.put('/config/nat/200', { ...n, enabled: false }); await k.apply(); const c = await k.compile(); return { view: k.view.rules(c.script.split('\n').filter((l) => /chain postrouting|masquerade|type nat hook postrouting/.test(l)).join('\n') || 'chain postrouting { (empty) }', () => false), data: c }; },
        },
        async verify(k) { const c = await k.counters(); return !c['fac:nat:200'] ? ok({ ko: 'fac-fw에서 마스커레이드 규칙이 사라졌습니다.', en: 'Masquerade rule is gone from fac-fw.' }) : no({ ko: '아직 fac:nat:200이 있습니다.', en: 'fac:nat:200 is still live.' }); },
      },
      probeStep({
        title: { ko: 'NAT 없이 접속', en: 'Connect without NAT' },
        body: { ko: '정책 10은 여전히 허용합니다. 패킷은 서버에 도착하지만, 서버는 192.168.10.10으로 가는 경로가 없습니다.', en: 'Policy 10 still allows it. The packet reaches the server, but the server has no route to 192.168.10.10.' },
        guess: { q: { ko: '결과는?', en: 'Result?' }, options: [{ ko: '통과', en: 'Allowed' }, { ko: '실패', en: 'Fails' }], answer: 1 },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 80,
        verify: (p, k) => (k.vars.noNat = p, !p.ok && has(p.hits, 'fac:pol:10')) ? ok({ ko: '방화벽은 통과시켰지만(fac:pol:10) 응답이 돌아오지 못했습니다. conntrack 응답 방향이 192.168.10.10 그대로입니다.', en: 'The firewall allowed it (fac:pol:10) but no reply came back; the conntrack reply direction still says 192.168.10.10.' }) : no({ ko: p.ok ? '통과했습니다. NAT가 아직 켜져 있나요?' : '정책 10 카운터가 안 보입니다.', en: p.ok ? 'It passed — is NAT still on?' : 'Policy 10 did not count it.' }),
        explain: { ko: '이것이 "허용했는데 왜 안 돼요?"의 대표 원인입니다. 필터와 NAT는 별개의 단계입니다.', en: 'This is the classic "I allowed it, why does it fail?" case. Filtering and NAT are separate stages.' },
      }),
      {
        title: { ko: '전후 비교', en: 'Before vs after' },
        body: { ko: '두 번의 접속을 나란히 놓고 IP:포트가 어디서 바뀌었는지 봅니다.', en: 'Put both attempts side by side and see where IP:port changed.' },
        action: {
          label: { ko: '비교 보기', en: 'Compare' },
          async run(k) {
            const a = k.vars.withNat, b = k.vars.noNat;
            const nr = k.t({ ko: '응답 없음', en: 'no reply' });
            const ctRep = (p) => (p && p.ct ? `${p.ct.reply.dst}:${p.ct.reply.dport}` : '—');
            return { view: k.view.compare([
              { label: { ko: '보낸 쪽 (LAN)', en: 'Sender (LAN)' }, before: a?.ct ? `${a.ct.orig.src}:${a.ct.orig.sport}` : '192.168.10.10', after: b?.ct ? `${b.ct.orig.src}:${b.ct.orig.sport}` : '192.168.10.10' },
              { label: { ko: '서버가 본 출발지', en: 'Source the server saw' }, before: a?.reply?.seen_src ? `${a.reply.seen_src}:${a.reply.seen_sport}` : nr, after: b?.reply?.seen_src ? `${b.reply.seen_src}:${b.reply.seen_sport}` : nr },
              { label: { ko: 'conntrack 응답 목적지', en: 'conntrack reply dst' }, before: ctRep(a), after: ctRep(b) },
              { label: { ko: '결과', en: 'Result' }, before: a ? (a.ok ? 'OK' : a.error) : '—', after: b ? (b.ok ? 'OK' : b.error) : '—' },
            ], [{ ko: 'NAT 켬', en: 'NAT on' }, { ko: 'NAT 끔', en: 'NAT off' }]), data: { a, b } };
          },
        },
        async verify(k) { return k.vars.withNat && k.vars.noNat ? ok({ ko: 'NAT가 바꾼 것은 출발지 주소 하나뿐인데, 그것이 성공과 실패를 갈랐습니다.', en: 'NAT changed just one field, the source address, and that made the difference between success and failure.' }) : no({ ko: '2단계와 4단계를 먼저 실행하세요.', en: 'Run steps 2 and 4 first.' }); },
      },
      cleanupStep,
    ],
  },

  {
    id: 'port-forward', difficulty: 2, minutes: 8, tone: 'nat',
    title: { ko: '포트포워딩(DNAT): 웹서버 공개하기', en: 'Port forwarding (DNAT): publish a web server' },
    skills: { ko: ['DNAT', '목적지 변환', 'conntrack'], en: ['DNAT', 'destination rewrite', 'conntrack'] },
    story: { ko: '인터넷 클라이언트는 203.0.113.1:80만 압니다. 실제 웹서버는 DMZ의 172.16.10.10:8080입니다. 방화벽이 목적지 주소를 바꿉니다.', en: 'Clients know only 203.0.113.1:80. The web server is 172.16.10.10:8080 in the DMZ. The firewall rewrites the destination.' },
    goal: { ko: 'WAN → 203.0.113.1:80이 DMZ 8080에 도달하고, conntrack에서 orig/reply 차이 확인', en: 'WAN → 203.0.113.1:80 reaches DMZ :8080; read the orig vs reply tuple' },
    lessons: ['nat', 'netfilter'],
    steps: [
      prepStep,
      {
        title: { ko: '시뮬레이터로 경로 예측', en: 'Predict the path with the simulator' },
        body: { ko: 'ens33으로 들어오는 203.0.113.50 → 203.0.113.1:80 패킷을 시뮬레이션합니다. prerouting의 DNAT 단계를 보세요.', en: 'Simulate 203.0.113.50 → 203.0.113.1:80 arriving on ens33. Watch the DNAT stage in prerouting.' },
        action: { label: { ko: '시뮬레이션', en: 'Simulate' }, async run(k) { const r = await k.simulate({ src: '203.0.113.50', dst: '203.0.113.1', proto: 'tcp', dport: 80, in_if: 'ens33' }); return { view: k.view.sim(r), data: r }; } },
        async verify(k, ev) { const r = ev?.data; return r && r.verdict === 'accept' && r.final.dst === '172.16.10.10' && r.final.dport === 8080 ? ok({ ko: '예측: 172.16.10.10:8080으로 변환 후 정책 30이 허용', en: 'Prediction: rewritten to 172.16.10.10:8080, accepted by policy 30' }) : no({ ko: '예측 결과가 다릅니다.', en: 'Unexpected prediction.' }); },
      },
      probeStep({
        title: { ko: '인터넷에서 진짜 접속', en: 'Connect from the Internet for real' },
        body: { ko: 'fac-wan에서 203.0.113.1:80으로 TCP 접속합니다. 누가 대답하나요?', en: 'fac-wan opens TCP to 203.0.113.1:80. Who answers?' },
        src: 'fac-wan', proto: 'tcp', dst: '203.0.113.1', port: 80,
        verify: (p) => p.ok && p.reply?.server === 'fac-dmz' && p.reply?.port === 8080 && p.ct && p.ct.orig.dst === '203.0.113.1' && p.ct.reply.src === '172.16.10.10'
          ? ok({ ko: `fac-dmz:8080이 응답! orig 목적지 ${p.ct.orig.dst}:${p.ct.orig.dport} ↔ reply 출발지 ${p.ct.reply.src}:${p.ct.reply.sport}`, en: `fac-dmz:8080 answered! orig dst ${p.ct.orig.dst}:${p.ct.orig.dport} ↔ reply src ${p.ct.reply.src}:${p.ct.reply.sport}` })
          : no({ ko: p.ok ? '응답은 왔지만 conntrack 튜플을 확인하지 못했습니다.' : '접속 실패', en: p.ok ? 'Got a reply but could not read the tuple.' : 'Connection failed.' }, { ko: 'NAT 100과 정책 30이 켜져 있는지 확인하세요.', en: 'Check NAT 100 and policy 30 are enabled.' }),
        explain: { ko: '서버는 출발지 203.0.113.50을 그대로 봤습니다(DNAT는 목적지만 바꿈). conntrack orig는 클라이언트가 보낸 주소, reply는 실제 서버가 응답한 주소입니다.', en: 'The server saw source 203.0.113.50 unchanged (DNAT only rewrites the destination). conntrack orig holds the addresses the client used; reply holds those of the real server.' },
      }),
      probeStep({
        title: { ko: '8080으로 직접 접속하면?', en: 'What about :8080 directly?' },
        body: { ko: '공개한 건 80번뿐입니다. 203.0.113.1:8080은 DNAT 규칙이 없으니 방화벽 자신(input 체인)에게 가는 패킷이 됩니다.', en: 'Only :80 was published. 203.0.113.1:8080 has no DNAT rule, so it targets the firewall itself (input chain).' },
        src: 'fac-wan', proto: 'tcp', dst: '203.0.113.1', port: 8080,
        verify: (p) => !p.ok && has(p.hits, 'fac:sys:in-default') ? ok({ ko: 'input 체인의 기본 차단(fac:sys:in-default)에 걸렸습니다.', en: 'Dropped by the input chain default (fac:sys:in-default).' }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }),
      }),
    ],
  },

  {
    id: 'zone-isolation', difficulty: 1, minutes: 6, tone: 'deny',
    title: { ko: '존 격리: DMZ는 LAN에 못 들어온다', en: 'Zone isolation: the DMZ cannot reach the LAN' },
    skills: { ko: ['존', '방향성', '최소 권한'], en: ['zones', 'direction', 'least privilege'] },
    story: { ko: '공개 웹서버는 해킹당할 수 있다는 가정으로 설계합니다. 웹서버가 침해되어도 직원 PC(LAN)에는 접속할 수 없어야 합니다. 방향마다 다른 규칙을 확인합니다.', en: 'Design as if the public web server will be hacked. Even then, staff PCs on the LAN must stay out of reach. Check each direction separately.' },
    goal: { ko: 'DMZ→LAN 차단(정책 90), LAN→DMZ 허용(정책 20), DMZ→인터넷 차단 확인', en: 'DMZ→LAN blocked (90), LAN→DMZ allowed (20), DMZ→Internet blocked' },
    lessons: ['policy'],
    steps: [
      prepStep,
      probeStep({ title: { ko: 'DMZ → LAN SSH', en: 'DMZ → LAN SSH' }, body: { ko: '해킹당한 웹서버가 LAN PC로 SSH를 시도합니다.', en: 'A compromised web server tries SSH into a LAN PC.' }, src: 'fac-dmz', proto: 'tcp', dst: '192.168.10.10', port: 22,
        verify: (p) => !p.ok && has(p.hits, 'fac:pol:90') ? ok({ ko: '정책 90(DMZ-to-LAN-Deny)이 막았습니다. 로그도 남습니다.', en: 'Policy 90 (DMZ-to-LAN-Deny) blocked it, and logged it.' }) : no({ ko: '정책 90이 막지 않았습니다.', en: 'Policy 90 did not block it.' }) }),
      probeStep({ title: { ko: 'LAN → DMZ SSH', en: 'LAN → DMZ SSH' }, body: { ko: '반대로 관리자가 LAN에서 DMZ 서버로 SSH 합니다.', en: 'The other way: an admin on the LAN SSHes into the DMZ server.' }, src: 'fac-lan', proto: 'tcp', dst: '172.16.10.10', port: 22,
        verify: (p) => p.ok && has(p.hits, 'fac:pol:20') ? ok({ ko: '정책 20이 허용. 같은 두 존이라도 방향이 다르면 다른 정책입니다.', en: 'Policy 20 allowed it. Same two zones, different direction, different policy.' }) : no({ ko: '정책 20으로 통과하지 않았습니다.', en: 'Did not pass via policy 20.' }) }),
      probeStep({ title: { ko: 'DMZ → 인터넷', en: 'DMZ → Internet' }, body: { ko: '웹서버가 외부로 접속(예: 악성코드 다운로드)을 시도합니다. 허용 정책이 없습니다.', en: 'The web server tries to reach out (say, to fetch malware). No policy allows it.' }, src: 'fac-dmz', proto: 'tcp', dst: '203.0.113.50', port: 80,
        verify: (p) => !p.ok && has(p.hits, 'fac:sys:fwd-default') ? ok({ ko: '기본 차단. DMZ에서 인터넷으로 나가는 연결도 막혔습니다.', en: 'Default drop: DMZ to Internet is blocked too.' }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }) }),
    ],
  },

  {
    id: 'stateful', difficulty: 2, minutes: 8, tone: 'info',
    title: { ko: '상태 기반 방화벽: 응답은 왜 들어올까', en: 'Stateful firewall: why replies get back in' },
    skills: { ko: ['established', 'ct state', '카운터 읽기'], en: ['established', 'ct state', 'reading counters'] },
    story: { ko: 'WAN → LAN을 허용하는 정책은 하나도 없어요. 그런데 웹 응답은 잘 들어옵니다. 정책보다 앞에 있는 `ct state established,related accept` 규칙이 응답을 허용하기 때문입니다.', en: 'Not a single policy allows WAN → LAN, yet web replies come in fine. The rule `ct state established,related accept`, placed before the policies, accepts the replies.' },
    goal: { ko: '정책은 새 연결의 패킷만 보고, 응답이 온 뒤의 패킷은 fac:sys:est가 처리함을 카운터로 확인', en: 'Show with counters that policies see only packets of new connections and fac:sys:est handles them after the first reply' },
    lessons: ['conntrack', 'tcp'],
    steps: [
      prepStep,
      probeStep({
        title: { ko: 'HTTPS 한 번 접속하고 카운터 비교', en: 'One HTTPS connection, compare counters' },
        body: { ko: '접속 한 번에 패킷이 여러 개 오갑니다(SYN, SYN-ACK, ACK, 데이터, FIN...). 정책 10과 fac:sys:est의 증가량을 비교하세요.', en: 'One connection exchanges many packets (SYN, SYN-ACK, ACK, data, FIN...). Compare how much policy 10 and fac:sys:est went up.' },
        guess: { q: { ko: '정책 10 카운터는 몇 증가할까요?', en: 'How much will policy 10 go up?' }, options: [{ ko: '1 (새 연결의 패킷만)', en: '1 (only the packet of the new connection)' }, { ko: '모든 패킷 수만큼', en: 'Every packet' }], answer: 0 },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 443,
        verify: (p) => p.ok && (p.hits['fac:pol:10'] || 0) >= 1 && (p.hits['fac:sys:est'] || 0) > (p.hits['fac:pol:10'] || 0) ? ok({ ko: `정책 10: +1, established: +${p.hits['fac:sys:est']}. 정책은 새 연결의 패킷만 봅니다. 응답이 온 뒤의 패킷은 fac:sys:est가 처리합니다.`, en: `policy 10: +1, established: +${p.hits['fac:sys:est']}. Policies see only packets of new connections. After the first reply, fac:sys:est handles them.` })
          : no({ ko: `정책 10 +${p.hits['fac:pol:10'] || 0}, est +${p.hits['fac:sys:est'] || 0}`, en: `policy 10 +${p.hits['fac:pol:10'] || 0}, est +${p.hits['fac:sys:est'] || 0}` }, { ko: '다른 트래픽이 섞였을 수 있습니다. 다시 보내 보세요.', en: 'Other traffic may have interfered. Try again.' }),
        explain: { ko: '카운터는 시험하는 동안의 증가량이라 다른 트래픽이 섞이면 조금 더 클 수 있습니다. (input 체인의 established 규칙은 fac:sys:in-est로 따로 집계됩니다.) 그래도 핵심은 같습니다: 대부분의 패킷은 정책 평가 없이 상태표로 빠르게 통과합니다.', en: 'Counters are deltas over the probe window, so unrelated traffic can inflate them slightly. (The input-chain established rule is counted separately as fac:sys:in-est.) The point stands: most packets skip policy evaluation via the state table.' },
      }),
      probeStep({
        title: { ko: '역방향 "새" 연결은?', en: 'A NEW connection the other way?' },
        body: { ko: '인터넷→DMZ 웹은 DNAT로 허용됩니다. 그럼 DMZ 서버가 먼저 인터넷에 새 연결을 열 수 있을까요? 상태는 연결마다, 방향마다 따로입니다.', en: 'Internet → DMZ web is allowed via DNAT. Can the DMZ server open a NEW connection to the Internet? State is per connection and per direction.' },
        src: 'fac-dmz', proto: 'tcp', dst: '203.0.113.50', port: 443,
        verify: (p) => blocked(p) ? ok({ ko: '차단. 응답은 허용돼도, 반대 방향의 새 연결은 별개입니다.', en: 'Blocked. Replies are allowed, but a new connection in the reverse direction is a different story.' }) : no({ ko: '통과했습니다.', en: 'It passed.' }),
      }),
      {
        title: { ko: '상태표 들여다보기', en: 'Peek into the state table' },
        body: { ko: '`conntrack -L` 결과를 봅니다. ASSURED 플래그, 남은 시간(초), orig/reply 튜플을 확인하세요.', en: 'Look at `conntrack -L`: ASSURED flags, seconds left, and the orig/reply tuples.' },
        admin: { href: '#/sessions', label: { ko: '세션 화면에서 보기', en: 'Open Sessions' } },
        action: { label: { ko: '세션 목록', en: 'List sessions' }, async run(k) { const ss = await k.sessions(); const { h } = await import('../dom.js'); return { view: h('div.edu-ev', ss.slice(0, 6).map((c) => k.view.tuple(c))), data: ss }; } },
        async verify(k, ev) { const ss = ev?.data || []; return ss.some((c) => c.assured || (c.flags || []).includes('ASSURED')) ? ok({ ko: `세션 ${ss.length}개, ASSURED 연결 확인`, en: `${ss.length} sessions, ASSURED found` }) : no({ ko: 'ASSURED 세션이 없습니다.', en: 'No ASSURED session.' }, { ko: '2단계를 다시 실행한 뒤 바로 확인하세요.', en: 'Re-run step 2 and check right away.' }); },
      },
    ],
  },

  {
    id: 'sim-vs-real', difficulty: 2, minutes: 8, tone: 'info',
    title: { ko: '시뮬레이터 vs 현실', en: 'Simulator vs reality' },
    skills: { ko: ['예측', '검증', '패킷 경로'], en: ['prediction', 'verification', 'packet path'] },
    story: { ko: '좋은 엔지니어는 바꾸기 전에 예측하고, 바꾼 뒤에 측정합니다. 시뮬레이터의 예측과 커널의 실제 판정이 일치하는지 직접 맞춰 봐요. 시뮬레이터는 새 연결 하나를 정책, NAT, 격리 목록으로만 계산합니다. 앱 제어, DNS 필터, 인라인 IPS는 계산하지 않습니다.', en: 'Good engineers predict before they change and measure after. Check whether the simulator’s prediction matches the kernel’s real verdict. The simulator evaluates one new connection against policies, NAT and the block list. It does not evaluate app control, the DNS filter or inline IPS.' },
    goal: { ko: '두 가지 패킷에 대해 예측 = 실제 확인', en: 'Prediction = reality for two packets' },
    lessons: ['netfilter', 'routing'],
    steps: [
      prepStep,
      {
        title: { ko: '예측: LAN → 인터넷 SSH', en: 'Predict: LAN → Internet SSH' },
        body: { ko: 'ens34로 들어온 192.168.10.10 → 203.0.113.50:22. 시뮬레이터는 정책을 하나씩 평가한 이유까지 보여 줍니다.', en: '192.168.10.10 → 203.0.113.50:22 arriving on ens34. The simulator explains why each policy did or did not match.' },
        guess: { q: { ko: '당신의 예측은?', en: 'Your prediction?' }, options: [{ ko: 'ACCEPT', en: 'ACCEPT' }, { ko: 'DROP', en: 'DROP' }], answer: 1 },
        action: { label: { ko: '시뮬레이션', en: 'Simulate' }, async run(k) { const r = await k.simulate({ src: '192.168.10.10', dst: '203.0.113.50', proto: 'tcp', dport: 22, in_if: 'ens34' }); k.vars.sim1 = r; return { view: k.view.sim(r), data: r }; } },
        async verify(k, ev) { return ev?.data?.verdict === 'drop' ? ok({ ko: '시뮬레이터 예측: DROP (기본 차단)', en: 'Simulator says DROP (default)' }) : no({ ko: `예측: ${ev?.data?.verdict}`, en: `Predicted: ${ev?.data?.verdict}` }); },
      },
      probeStep({
        title: { ko: '현실: 같은 패킷 보내기', en: 'Reality: send the same packet' },
        body: { ko: '이제 실제 패킷을 보내 확인합니다.', en: 'Now send a real packet.' },
        src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 22,
        verify: (p, k) => { const pred = k.vars.sim1?.verdict; const real = p.ok ? 'accept' : 'drop'; return pred && pred === real ? ok({ ko: `일치! 예측 ${pred.toUpperCase()} = 실제 ${real.toUpperCase()}`, en: `Match! predicted ${pred.toUpperCase()} = real ${real.toUpperCase()}` }) : no({ ko: `불일치: 예측 ${pred || '?'} / 실제 ${real}`, en: `Mismatch: predicted ${pred || '?'} / real ${real}` }, { ko: '먼저 이전 단계 시뮬레이션을 실행하세요.', en: 'Run the simulation step first.' }); },
      }),
      {
        title: { ko: '예측 + 현실: 포트포워딩', en: 'Predict + real: port forward' },
        body: { ko: '인터넷 → 203.0.113.1:80을 예측하고 바로 실제로 보냅니다. 예측한 최종 목적지와 실제 응답 서버가 같아야 합니다.', en: 'Predict Internet → 203.0.113.1:80 and fire it for real. The predicted final destination must match the server that answers.' },
        action: {
          label: { ko: '예측 후 전송', en: 'Predict, then send' },
          async run(k) {
            const r = await k.simulate({ src: '203.0.113.50', dst: '203.0.113.1', proto: 'tcp', dport: 80, in_if: 'ens33' });
            const p = await k.probe('fac-wan', 'tcp', '203.0.113.1', 80);
            const { h } = await import('../dom.js');
            return { view: h('div.edu-split', k.view.sim(r), k.view.probe(p)), data: { r, p } };
          },
        },
        async verify(k, ev) { const d = ev?.data; if (!d) return no({ ko: '먼저 실행하세요.', en: 'Run it first.' }); const same = d.r.verdict === 'accept' && d.p.ok && d.p.reply?.server === 'fac-dmz' && d.r.final.dport === d.p.reply?.port; return same ? ok({ ko: `일치: 예측 ${d.r.final.dst}:${d.r.final.dport} = 실제 응답 ${d.p.reply.server}:${d.p.reply.port}`, en: `Match: predicted ${d.r.final.dst}:${d.r.final.dport} = real ${d.p.reply.server}:${d.p.reply.port}` }) : no({ ko: '예측과 실제가 다릅니다. 무엇이 다른지 단계별로 비교해 보세요.', en: 'Prediction and reality differ. Compare stage by stage.' }); },
      },
    ],
  },

  {
    id: 'drop-vs-reject', difficulty: 3, minutes: 8, tone: 'deny',
    title: { ko: 'drop vs reject: 응답 없이 버리기와 거절하기', en: 'drop vs reject: discard without an answer vs refusal' },
    skills: { ko: ['reject', 'ICMP 오류', '트러블슈팅'], en: ['reject', 'ICMP errors', 'troubleshooting'] },
    story: { ko: '같은 차단이라도 사용자 경험은 다릅니다. drop은 상대를 기다리게 하고, reject는 바로 오류를 보냅니다. 응답 시간으로 차이를 재 봅시다.', en: 'Both block, but they feel different. drop keeps the client waiting; reject returns an error at once. Measure the difference in response time.' },
    goal: { ko: 'drop(타임아웃)과 reject(즉시 오류)의 시간 차이 측정', en: 'Measure drop (timeout) vs reject (instant error)' },
    lessons: ['policy', 'capture'],
    steps: [
      prepStep,
      probeStep({ title: { ko: 'drop: 기다림', en: 'drop: the wait' }, body: { ko: 'SSH는 기본 차단(drop)됩니다. 걸린 시간(ms)을 보세요.', en: 'SSH hits the default drop. Note the time (ms).' }, src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 22,
        verify: (p, k) => { k.vars.dropMs = p.ms; return blocked(p) && /timeout/.test(p.error || '') ? ok({ ko: `타임아웃까지 ${p.ms} ms`, en: `Timed out after ${p.ms} ms` }) : no({ ko: '기본 차단 규칙에 의한 타임아웃이 아닙니다.', en: 'Not a timeout caused by the default drop.' }); } }),
      {
        title: { ko: 'reject 정책 16 추가', en: 'Add reject policy 16' },
        body: { ko: 'LAN → WAN SSH를 reject하는 정책을 맨 위에 넣고 적용합니다. nft에서는 `reject with icmpx admin-prohibited`로 컴파일됩니다.', en: 'Insert a policy at the top that rejects LAN → WAN SSH, and apply. It compiles to `reject with icmpx admin-prohibited`.' },
        action: {
          label: { ko: '정책 16 추가 + 적용', en: 'Add policy 16 + apply' },
          async run(k) { await addPolicy(k, { id: 16, name: 'Edu-Reject-SSH', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['any'], service: ['SSH'], action: 'reject', comment: 'edu lab' }, 0); await k.apply(); const c = await k.compile(); return { view: k.view.rules(c.script.split('\n').filter((l) => l.includes('fac:pol:16')).join('\n'), () => true), data: c }; },
        },
        async verify(k) { const c = await k.counters(); return c['fac:pol:16'] ? ok({ ko: '정책 16이 적용되었습니다.', en: 'Policy 16 is live.' }) : no({ ko: '정책 16이 없습니다.', en: 'Policy 16 not live.' }); },
      },
      probeStep({ title: { ko: 'reject: 즉답', en: 'reject: instant answer' }, body: { ko: '같은 SSH를 다시 보냅니다. 오류 메시지와 시간을 비교하세요.', en: 'Send the same SSH again. Compare the error and the time.' }, src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 22,
        verify: (p, k) => !p.ok && has(p.hits, 'fac:pol:16') && p.ms < 1000 ? ok({ ko: `즉시 거절: ${p.error} (${p.ms} ms vs drop ${k.vars.dropMs ?? '?'} ms)`, en: `Refused instantly: ${p.error} (${p.ms} ms vs drop ${k.vars.dropMs ?? '?'} ms)` }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }),
        explain: { ko: 'ICMP admin-prohibited를 받은 리눅스 TCP 스택은 "No route to host"(EHOSTUNREACH)를 돌려줍니다. 내부망에서는 reject가 장애 분석을 빠르게 하고, 외부에는 drop이 정보를 덜 노출합니다.', en: 'On ICMP admin-prohibited, the Linux TCP stack returns "No route to host" (EHOSTUNREACH). Inside, reject speeds up troubleshooting; facing the Internet, drop reveals less.' } }),
      cleanupStep,
    ],
  },
];

/* ------------------------------------------------------------ v0.2: tracks + metadata */
export const LAB_TRACKS = [
  { id: 'basics', title: { ko: '방화벽 기초', en: 'Firewall basics' }, lead: { ko: '기본 차단, 정책, 순서, 최소 권한', en: 'Default deny, policies, order, least privilege' } },
  { id: 'nat', title: { ko: 'NAT', en: 'NAT' }, lead: { ko: '주소를 바꾸는 두 방향: SNAT과 DNAT', en: 'Rewriting addresses both ways: SNAT and DNAT' } },
  { id: 'state', title: { ko: '상태와 세션', en: 'Stateful & sessions' }, lead: { ko: 'conntrack이 연결을 기록하는 방법', en: 'How conntrack records connections' } },
  { id: 'app', title: { ko: '응용 계층', en: 'Application layer' }, lead: { ko: 'DNS, HTTP Host, TLS SNI, 이그레스', en: 'DNS, HTTP Host, TLS SNI, egress' } },
  { id: 'trouble', title: { ko: '트러블슈팅', en: 'Troubleshooting' }, lead: { ko: '예측, 증거, 로그, 고장 수리', en: 'Predict, gather evidence, read logs, fix' } },
  { id: 'secsvc', title: { ko: '보안 서비스', en: 'Security services' }, lead: { ko: 'IDS·능동 대응, DNS 필터, 앱 제어, VPN, QoS를 실제 엔진으로', en: 'IDS and active response, DNS filter, app control, VPN, QoS on the real engines' } },
  { id: 'opsafe', title: { ko: '운영과 안전', en: 'Ops & safety' }, lead: { ko: '자동 롤백으로 안전하게 바꾸고, 보고서로 설명하기', en: 'Change safely with auto-rollback, explain with reports' } },
];

const META = {
  'first-ping': { track: 'basics', path: { nodes: ['fac-lan', 'fac-wan'] } },
  'default-deny': { track: 'basics', path: { nodes: ['fac-lan', 'fac-wan'] } },
  'first-policy': { track: 'basics', path: { nodes: ['fac-lan', 'fac-wan'] } },
  'policy-order': { track: 'basics', path: { nodes: ['fac-lan', 'fac-wan'] } },
  'zone-isolation': { track: 'basics', path: { nodes: ['fac-lan', 'fac-dmz', 'fac-wan'] } },
  'drop-vs-reject': { track: 'basics', path: { nodes: ['fac-lan', 'fac-wan'] } },
  masquerade: { track: 'nat', path: { nodes: ['fac-lan', 'fac-wan'] } },
  'port-forward': { track: 'nat', path: { nodes: ['fac-wan', 'fac-dmz'] } },
  stateful: { track: 'state', path: { nodes: ['fac-lan', 'fac-wan', 'fac-dmz'] } },
  'sim-vs-real': { track: 'trouble', path: { nodes: ['fac-lan', 'fac-wan', 'fac-dmz'] } },
};
const OBJECTIVES = {
  'first-ping': { ko: ['실습망을 만들고 기본 설정 적용', 'LAN → 인터넷 핑 보내기', 'conntrack에서 세션 확인'], en: ['Build the lab and apply the baseline', 'Ping from LAN to the Internet', 'Find the session in conntrack'] },
  'default-deny': { ko: ['허용 정책이 없는 SSH 보내기', 'fac:sys:fwd-default 카운터 증가 확인', '"명시적 허용 외 차단" 원칙 설명하기'], en: ['Send SSH that no policy allows', 'See the fac:sys:fwd-default counter rise', 'Explain "deny unless explicitly allowed"'] },
  'first-policy': { ko: ['SSH가 막혀 있는지 먼저 확인', '서비스 객체 EDU_SSH와 정책 15 만들기', '적용 후 SSH 통과와 규칙 적중 확인'], en: ['Confirm SSH is blocked first', 'Create service EDU_SSH and policy 15', 'Apply and see SSH pass and the rule hit'] },
  'policy-order': { ko: ['차단 정책을 맨 위에 넣고 막히는지 확인', '차단 정책을 허용 정책 아래로 옮기고 통과하는지 확인', '첫 일치 원칙으로 결과 변화 설명'], en: ['Put the deny at the top and see it block', 'Move it below the allow and see traffic pass', 'Explain the flip with first-match'] },
  'masquerade': { ko: ['NAT 켠 상태에서 서버가 본 출발지 확인', '마스커레이드를 끄고 다시 시도', '두 결과를 나란히 비교'], en: ['See the source the server saw with NAT on', 'Turn masquerade off and retry', 'Compare both runs side by side'] },
  'port-forward': { ko: ['WAN에서 공인 IP:80으로 접속', 'DMZ :8080 도달 확인', 'conntrack orig/reply 튜플 읽기'], en: ['Connect from WAN to the public IP:80', 'Confirm it reaches DMZ :8080', 'Read the conntrack orig/reply tuples'] },
  'zone-isolation': { ko: ['DMZ → LAN 차단(정책 90) 확인', 'LAN → DMZ 허용(정책 20) 확인', 'DMZ → 인터넷 차단 확인'], en: ['DMZ → LAN blocked (policy 90)', 'LAN → DMZ allowed (policy 20)', 'DMZ → Internet blocked'] },
  'stateful': { ko: ['연결 하나 만들고 카운터 읽기', '정책 카운터는 새 연결의 패킷만 세는 것 확인', '응답이 온 뒤는 fac:sys:est가 처리함을 증명'], en: ['Make one connection and read counters', 'See the policy counter count only packets of new connections', 'Prove fac:sys:est handles them after the first reply'] },
  'sim-vs-real': { ko: ['시뮬레이터로 판정 예측', '같은 패킷을 실제로 보내기', '예측과 실제 비교'], en: ['Predict with the simulator', 'Send the same packet for real', 'Compare prediction and reality'] },
  'drop-vs-reject': { ko: ['기본 차단(drop)에서 시간 재기', 'reject 정책으로 시간 재기', '두 방식의 차이와 쓰임 설명'], en: ['Time a connection against the default drop', 'Time it against reject', 'Explain the difference and when to use each'] },
};
for (const lab of CORE_LABS) Object.assign(lab, META[lab.id] || {}, OBJECTIVES[lab.id] ? { objectives: OBJECTIVES[lab.id] } : {});

const ORDER = ['first-ping', 'default-deny', 'first-policy', 'policy-order', 'shadow-hunt', 'zone-isolation', 'dmz-least-priv', 'drop-vs-reject',
  'masquerade', 'port-forward',
  'stateful', 'udp-state', 'bulk-baseline',
  'dns-policy', 'http-vhost', 'ip-vs-name', 'tls-sni', 'egress-c2',
  'sim-vs-real', 'two-tables', 'find-the-rule', 'broken-office',
  'ids-detect', 'active-response', 'c2-callback', 'dns-filter', 'app-control', 'vpn-road', 'qos-shaping',
  'safe-rollback', 'threat-report'];
const ALL = [...CORE_LABS, ...APP_LABS, ...OPS_LABS, ...SEC_LABS, ...ACADEMY_LABS];
export const LABS = ORDER.map((id) => ALL.find((l) => l.id === id)).concat(ALL.filter((l) => !ORDER.includes(l.id)));

export const TONES = { ok: '--ok', deny: '--deny', nat: '--nat', info: '--info', warn: '--warn' };
