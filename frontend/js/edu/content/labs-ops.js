/* Easy Center labs: firewall-basics extensions (least privilege, shadowing),
 * stateful/sessions (UDP state, throughput baseline) and troubleshooting
 * (find the blocking rule in the log, fix a broken config). REAL API only. */
import { h } from '../dom.js';
import { ok, no, has, blocked, prepStep, cleanupStep, toolStep, probeStep, configStep, compareStep, simStep, showStep, watchStep } from '../steps.js';
import { fmtBytes } from '../kit.js';

const LAN = 'fac-lan';
const sinceLog = (entries, t0) => entries.filter((e) => { const ts = Date.parse(String(e.raw || '').split(' ')[0].replace(',', '.')); return !Number.isFinite(ts) || ts >= t0 - 1500; });

/** policy B is shadowed by an earlier policy A when A matches everything B matches */
export function findShadowed(policies) {
  const covers = (a, b) => a === 'any' || a === b;
  const list = (x) => (x && x.length ? x : ['any']);
  const sup = (A, B) => list(A).includes('any') || list(B).every((x) => list(A).includes(x));
  const out = [];
  const pols = policies.filter((p) => p.enabled !== false);
  pols.forEach((b, j) => {
    const a = pols.slice(0, j).find((p) => covers(p.src_zone, b.src_zone) && covers(p.dst_zone, b.dst_zone) && sup(p.src, b.src) && sup(p.dst, b.dst) && sup(p.service, b.service));
    if (a) out.push({ policy: b.id, name: b.name, by: a.id, byName: a.name, conflict: a.action !== b.action });
  });
  return out;
}

export const OPS_LABS = [
  /* ------------------------------------------------------------------ least privilege DMZ */
  {
    id: 'dmz-least-priv', track: 'basics', difficulty: 2, minutes: 9, tone: 'warn',
    title: { ko: '최소 권한 DMZ: 8080만 열어라', en: 'Least-privilege DMZ: open only 8080' },
    skills: { ko: ['최소 권한', 'DNAT + 정책', '공격 표면'], en: ['least privilege', 'DNAT + policy', 'attack surface'] },
    story: {
      ko: '신입 관리자가 "웹서버 관리하기 편하게" 인터넷에서 DMZ 서버로 가는 모든 서비스를 허용하고, SSH까지 포트포워딩(2222 → 22)해 버렸습니다. 공격자가 접속할 수 있는 서비스가 하나 늘었습니다. 직접 접속해 보고, 최소 권한으로 고칩니다.',
      en: 'A new admin allowed every service from the Internet to the DMZ server "for easier management" and even port-forwarded SSH (2222 → 22). Attackers can now reach one more service. Try to connect yourself, then fix it with least privilege.',
    },
    goal: { ko: '과도한 정책으로 SSH가 노출되는 것을 확인하고, 정책을 최소화해 웹(8080)만 남기기', en: 'See SSH exposed by an over-broad policy, then cut it back so only the web (8080) remains' },
    objectives: {
      ko: ['"편의용" DNAT 101 + 정책 31 적용', '인터넷에서 SSH 접속 성공 (위험!)', '정책 31 삭제 → DNAT가 남아 있어도 SSH 차단', '정상 웹 공개(정책 30)는 그대로'],
      en: ['Apply the "convenience" DNAT 101 + policy 31', 'SSH from the Internet succeeds (danger!)', 'Delete policy 31: SSH blocked even though the DNAT remains', 'Legit web publishing (policy 30) still works'],
    },
    lessons: ['segmentation', 'nat', 'policy'],
    path: { nodes: ['fac-wan', 'fac-dmz'], sites: [] },
    steps: [
      prepStep,
      configStep({
        title: { ko: '신입의 "편의" 설정 재현', en: 'Reproduce the "convenient" change' },
        body: { ko: 'DNAT 101: ens33으로 들어온 tcp 2222 → 172.16.10.10:22. 정책 31: WAN → DMZ, 목적지 WEB_SRV, 서비스 any, accept.', en: 'DNAT 101: tcp 2222 arriving on ens33 → 172.16.10.10:22. Policy 31: WAN → DMZ, destination WEB_SRV, service any, accept.' },
        label: { ko: 'DNAT 101 + 정책 31 적용', en: 'Apply DNAT 101 + policy 31' },
        change: async (c) => {
          await c.addNat({ id: 101, name: 'Edu-SSH-Forward', type: 'dnat', in_interface: 'ens33', protocol: 'tcp', dport: '2222', to_address: '172.16.10.10', to_port: 22 });
          await c.addPolicy({ id: 31, name: 'Edu-WAN-DMZ-Any', src_zone: 'WAN', dst_zone: 'DMZ', src: ['any'], dst: ['WEB_SRV'], service: ['any'], action: 'accept' }, 3);
        },
        highlight: /fac:(pol:31|nat:101)"/,
        async verify(k) { const c = await k.counters(); return c['fac:pol:31'] && c['fac:nat:101'] ? ok({ ko: '과도한 설정이 적용되었습니다.', en: 'The over-broad config is live.' }) : no({ ko: '적용되지 않았습니다.', en: 'Not applied.' }); },
      }),
      probeStep({
        title: { ko: '인터넷에서 SSH 시도', en: 'SSH from the Internet' },
        body: { ko: '공격자(fac-wan)가 203.0.113.1:2222로 접속합니다.', en: 'An attacker (fac-wan) connects to 203.0.113.1:2222.' },
        guess: { q: { ko: '결과는?', en: 'Result?' }, options: [{ ko: '접속된다', en: 'Connected' }, { ko: '차단된다', en: 'Blocked' }], answer: 0 },
        src: 'fac-wan', proto: 'tcp', dst: '203.0.113.1', port: 2222,
        verify: (p) => p.ok && p.reply?.port === 22 && has(p.hits, 'fac:pol:31') ? ok({ ko: '접속되었습니다. DMZ 서버의 SSH(22)가 인터넷에 노출됐습니다. 판정: fac:pol:31', en: 'Connected. The DMZ server’s SSH (22) is exposed to the Internet. Decided by fac:pol:31.' }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }),
      }),
      configStep({
        title: { ko: '최소 권한으로 고치기', en: 'Fix with least privilege' },
        body: { ko: '정책 31을 지웁니다. DNAT 101은 일부러 남겨 둡니다. 주소 변환과 허용은 별개라는 것을 확인하기 위해서입니다.', en: 'Delete policy 31. DNAT 101 stays on purpose, to prove that translation and permission are separate.' },
        label: { ko: '정책 31 삭제 + 적용', en: 'Delete policy 31 + apply' },
        change: (c) => c.delPolicy(31),
        async verify(k) { const c = await k.counters(); return !c['fac:pol:31'] && c['fac:nat:101'] ? ok({ ko: '정책 31 없음, DNAT 101은 남음', en: 'Policy 31 gone, DNAT 101 still there' }) : no({ ko: '상태가 예상과 다릅니다.', en: 'Unexpected state.' }); },
      }),
      probeStep({
        title: { ko: 'SSH 다시 시도', en: 'Try SSH again' },
        body: { ko: 'DNAT 규칙은 여전히 2222를 22로 바꿉니다.', en: 'The DNAT rule still rewrites 2222 to 22.' },
        guess: { q: { ko: 'DNAT가 남아 있으니 접속될까요?', en: 'The DNAT is still there. Will it connect?' }, options: [{ ko: '된다', en: 'Yes' }, { ko: '안 된다', en: 'No' }], answer: 1 },
        src: 'fac-wan', proto: 'tcp', dst: '203.0.113.1', port: 2222,
        verify: (p) => !p.ok && has(p.hits, 'fac:sys:fwd-default') ? ok({ ko: '차단! DNAT는 목적지만 바꿀 뿐, 통과 여부는 forward 체인의 정책이 결정합니다.', en: 'Blocked! DNAT only rewrites the destination; the forward-chain policies decide whether it passes.' }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }),
      }),
      probeStep({
        title: { ko: '정상 웹 공개 확인', en: 'Legit web publishing still works' },
        body: { ko: '공개 웹(203.0.113.1:80 → DMZ 8080)은 정책 30이 계속 허용해야 합니다.', en: 'The public web (203.0.113.1:80 → DMZ 8080) must still be allowed by policy 30.' },
        src: 'fac-wan', proto: 'tcp', dst: '203.0.113.1', port: 80,
        verify: (p) => p.ok && has(p.hits, 'fac:pol:30') ? ok({ ko: '웹은 정상. 공격 표면은 8080 하나뿐입니다.', en: 'The web works. The attack surface is just 8080.' }) : no({ ko: '웹 공개가 깨졌습니다.', en: 'Web publishing broke.' }),
        explain: { ko: '최소 권한: 필요한 출발지·목적지·서비스만 허용하고 나머지는 기본 차단에 맡깁니다. 관리용 SSH가 꼭 필요하면 VPN 뒤에 두거나 출발지를 관리자 IP로 좁힙니다.', en: 'Least privilege: allow only the needed source, destination and service; leave everything else to default deny. If admin SSH is truly needed, put it behind a VPN or restrict the source to admin IPs.' },
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ shadowing detection */
  {
    id: 'shadow-hunt', track: 'basics', difficulty: 3, minutes: 10, tone: 'warn',
    title: { ko: '가려진 정책 찾기', en: 'Finding shadowed policies' },
    skills: { ko: ['섀도잉', '카운터 0', '정책 분석'], en: ['shadowing', 'zero counters', 'policy analysis'] },
    story: {
      ko: '장애 대응 중 누군가 "임시로" 모든 웹을 허용하는 정책 11을 맨 위에 넣었습니다. 그 아래에 악성 사이트 차단 정책 12를 넣었는데... 차단이 전혀 안 됩니다. 카운터와 분석 도구로 가려진 정책을 찾아내고 고쳐요.',
      en: 'During an outage someone added a "temporary" allow-all policy 11 at the top. Below it sits malware block policy 12... which never blocks anything. Find the shadowed policy with counters and analysis, then fix it.',
    },
    goal: { ko: '넓은 허용 정책에 가려진 차단 정책을 찾아 순서를 고치기', en: 'Find the deny shadowed by a broad allow and fix the order' },
    objectives: {
      ko: ['임시 정책 11(전체 허용) + 차단 정책 12 적용', '악성 사이트 접속 성공 = 정책 12 카운터 0', '분석 표로 섀도잉 찾기', '정책 12를 맨 위로 옮겨 차단 + 정상 사이트 유지'],
      en: ['Apply temporary allow-all 11 + deny 12', 'Malware site reachable = policy 12 counter stays 0', 'Find the shadowing in the analysis table', 'Move 12 to the top: blocked, normal sites fine'],
    },
    lessons: ['policy', 'threat-intel'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['malware', 'www'] },
    steps: [
      prepStep,
      configStep({
        title: { ko: '문제의 정책 두 개', en: 'The two policies' },
        body: { ko: '정책 11: LAN → WAN any/any/any accept (맨 위). 정책 12: LAN → WAN 목적지 EDU_BADCAT(203.0.113.66) drop (11 바로 아래).', en: 'Policy 11: LAN → WAN any/any/any accept (top). Policy 12: LAN → WAN to EDU_BADCAT (203.0.113.66) drop (right below 11).' },
        label: { ko: '정책 11, 12 적용', en: 'Apply policies 11, 12' },
        change: async (c) => {
          await c.addAddress({ name: 'EDU_BADCAT', type: 'host', value: ['203.0.113.66'] });
          await c.addPolicy({ id: 11, name: 'Edu-Temp-Allow-All', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['any'], service: ['any'], action: 'accept' }, 0);
          await c.addPolicy({ id: 12, name: 'Edu-Block-Malware', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['EDU_BADCAT'], service: ['any'], action: 'drop' }, 1);
        },
        highlight: /fac:pol:1[12]"/,
        async verify(k) { const c = await k.counters(); return c['fac:pol:11'] && c['fac:pol:12'] ? ok({ ko: '두 정책이 올라갔습니다.', en: 'Both policies are live.' }) : no({ ko: '적용 실패', en: 'Apply failed' }); },
      }),
      toolStep({
        title: { ko: '악성 사이트 접속', en: 'Visit the malware site' },
        body: { ko: 'fac-lan → malware.badcat.example (203.0.113.66).', en: 'fac-lan → malware.badcat.example (203.0.113.66).' },
        guess: { q: { ko: '정책 12가 막을까요?', en: 'Will policy 12 block it?' }, options: [{ ko: '막는다', en: 'Yes' }, { ko: '못 막는다', en: 'No' }], answer: 1 },
        label: { ko: 'HTTP GET', en: 'HTTP GET' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.66', host: 'malware.badcat.example' },
        verify: (p) => p.ok && has(p.hits, 'fac:pol:11') && !has(p.hits, 'fac:pol:12') ? ok({ ko: '통과. 정책 11이 먼저 맞았고 정책 12의 카운터는 0 그대로입니다.', en: 'Passed. Policy 11 matched first; policy 12’s counter stays at 0.' }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }),
      }),
      showStep({
        title: { ko: '섀도잉 분석', en: 'Shadowing analysis' },
        body: { ko: '후보 설정의 정책을 위에서부터 비교해, 앞선 정책이 뒤 정책의 조건(존·출발지·목적지·서비스)을 모두 포함하면 "가려짐"으로 표시합니다. 동작이 다르면 특히 위험합니다. 이 도구는 객체 이름만 비교합니다. 대역이 다른 대역을 포함하는 것은 찾지 못합니다.', en: 'Compare policies top-down: when an earlier policy covers all of a later one’s conditions (zones, source, destination, service), the later one is "shadowed". Different actions make it dangerous. This tool compares object names only. It does not notice that one range contains another.' },
        label: { ko: '분석하기', en: 'Analyze' },
        async show(k) {
          const cfg = await k.config();
          const c = await k.counters();
          const sh = findShadowed(cfg.policies);
          const view = h('table.edu-table', h('thead', h('tr', ['#', k.t({ ko: '정책', en: 'policy' }), k.t({ ko: '동작', en: 'action' }), k.t({ ko: '카운터', en: 'counter' }), k.t({ ko: '상태', en: 'status' })].map((x) => h('th', x)))),
            h('tbody', cfg.policies.map((p, i) => { const s = sh.find((x) => x.policy === p.id); return h('tr', { class: s ? (s.conflict ? 'is-deny' : 'is-warn') : '' },
              h('td', String(i + 1)), h('td', `${p.id} ${p.name}`), h('td', p.action), h('td', String(c['fac:pol:' + p.id]?.packets ?? 0)),
              h('td', s ? k.t({ ko: `정책 ${s.by}에 가려짐${s.conflict ? ' (동작 충돌!)' : ''}`, en: `shadowed by ${s.by}${s.conflict ? ' (action conflict!)' : ''}` }) : '—')); })));
          return { view, data: sh };
        },
        verify: (sh) => sh.some((x) => x.policy === 12 && x.by === 11 && x.conflict) ? ok({ ko: `발견: 정책 12는 정책 11에 가려졌습니다. (정책 ${sh.filter((x) => x.by === 11).map((x) => x.policy).join(', ')} 모두 11에 가려짐)`, en: `Found: policy 12 is shadowed by 11. (Policies ${sh.filter((x) => x.by === 11).map((x) => x.policy).join(', ')} are all shadowed by 11)` }) : no({ ko: '섀도잉을 찾지 못했습니다.', en: 'No shadowing found.' }),
        explain: { ko: '정책 11은 LAN→WAN 정책인 12와 10을 가립니다. 다른 방향의 정책 20, 30, 90은 그대로입니다. "임시" 정책은 만료일을 정해 두지 않으면 지워지지 않고 남는 경우가 많습니다. 카운터는 적용할 때마다 0부터 다시 셉니다.', en: 'Policy 11 shadows 12 and 10, which are also LAN→WAN. Policies 20, 30 and 90 are for other directions and still work. "Temporary" rules without an expiry are often never removed. Counters restart at 0 on every apply.' },
      }),
      configStep({
        title: { ko: '차단 정책을 맨 위로', en: 'Move the deny to the top' },
        body: { ko: '`POST /api/policies/move {id:12, to_index:0}` 후 적용합니다. 구체적인 차단을 넓은 허용보다 위에 두는 것이 원칙입니다.', en: '`POST /api/policies/move {id:12, to_index:0}`, then apply. Specific denies belong above broad allows.' },
        label: { ko: '이동 + 적용', en: 'Move + apply' },
        change: (c) => c.movePolicy(12, 0),
        async verify(k) { const cfg = await k.config(); return cfg.policies[0]?.id === 12 ? ok({ ko: '정책 12가 1번 자리입니다.', en: 'Policy 12 is first.' }) : no({ ko: '정책 12가 맨 위가 아닙니다.', en: 'Policy 12 is not first.' }); },
      }),
      toolStep({
        title: { ko: '다시 악성 사이트', en: 'Malware site again' },
        body: { ko: '같은 요청을 다시 보냅니다.', en: 'Send the same request again.' },
        label: { ko: 'HTTP GET', en: 'HTTP GET' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.66', host: 'malware.badcat.example' },
        verify: (p) => !p.ok && has(p.hits, 'fac:pol:12') ? ok({ ko: '이제 정책 12가 막습니다.', en: 'Policy 12 blocks it now.' }) : no({ ko: '아직 통과합니다.', en: 'Still passes.' }),
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ UDP "state" + killing a session */
  {
    id: 'udp-state', track: 'state', difficulty: 2, minutes: 8, tone: 'info',
    title: { ko: 'UDP에도 상태가 있다: 세션 수명과 강제 종료', en: 'UDP has state too: session lifetime and kill' },
    skills: { ko: ['UDP conntrack', '타임아웃', 'conntrack -D'], en: ['UDP conntrack', 'timeouts', 'conntrack -D'] },
    story: {
      ko: 'UDP에는 연결이라는 개념이 없는데, 상태 기반 방화벽은 DNS 응답을 어떻게 들여보낼까요? conntrack은 UDP 질문과 대답을 묶어 "의사 연결"을 만들고, 짧은 시간이 지나면 지웁니다. 남은 시간이 줄어드는 것을 보고, 세션을 직접 지워 봅니다.',
      en: 'UDP has no connections, so how does a stateful firewall let DNS answers back in? conntrack pairs the UDP question and answer into a "pseudo-connection" and deletes it after a short time. Watch the remaining time go down, then delete a session yourself.',
    },
    goal: { ko: 'UDP와 TCP 세션의 수명을 비교하고, conntrack 항목을 강제로 삭제', en: 'Compare UDP and TCP session lifetimes, and delete a conntrack entry' },
    objectives: {
      ko: ['DNS 질의로 UDP 세션 만들기', '2초 간격으로 남은 시간(초)이 줄어드는 것 확인', 'TCP 세션과 수명 비교', '`conntrack -D`로 세션 삭제'],
      en: ['Create a UDP session with a DNS query', 'Watch the seconds left go down over 2 s', 'Compare with a TCP session', 'Delete the session with `conntrack -D`'],
    },
    lessons: ['conntrack', 'dns-deep'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['dns', 'www'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: 'UDP 세션 만들기', en: 'Create a UDP session' },
        body: { ko: 'DNS 질의 하나 = UDP 질문 1개 + 대답 1개. conntrack이 이것을 어떻게 기록하는지 봅니다.', en: 'One DNS query = one UDP question + one answer. See how conntrack records it.' },
        label: { ko: 'DNS 질의', en: 'Query DNS' },
        tool: 'dns', args: { src: LAN, name: 'update.catos.example' },
        verify: (p, k) => { k.vars.udp = p.ct; return p.ok && p.ct && !p.ct.unreplied ? ok({ ko: `UDP 세션: ${p.ct.orig.src}:${p.ct.orig.sport} → ${p.ct.orig.dst}:53, 남은 수명 ${p.ct.ttl}초, 양방향 확인됨`, en: `UDP session: ${p.ct.orig.src}:${p.ct.orig.sport} → ${p.ct.orig.dst}:53, ${p.ct.ttl} s left, seen both ways` }) : no({ ko: 'UDP 세션을 찾지 못했습니다.', en: 'No UDP session found.' }); },
        explain: { ko: 'TCP와 달리 상태 이름(ESTABLISHED 등)이 비어 있습니다. 대신 응답을 보면 UNREPLIED 표시가 사라지고, 정해진 시간 동안 같은 주소·포트 쌍의 패킷은 "established"로 취급됩니다.', en: 'Unlike TCP there is no state name (ESTABLISHED etc.). Once a reply is seen the UNREPLIED flag disappears, and for a set time packets with the same address/port pair count as "established".' },
      }),
      showStep({
        title: { ko: '남은 시간이 줄어든다', en: 'The remaining time goes down' },
        body: { ko: '세션 목록을 2초 간격으로 두 번 읽어 같은 세션의 남은 시간(초)을 비교합니다.', en: 'Read the session table twice, 2 seconds apart, and compare the seconds left of the same session.' },
        label: { ko: '두 번 읽기', en: 'Read twice' },
        admin: { href: '#/sessions', label: { ko: '세션 화면', en: 'Sessions page' } },
        async show(k) {
          let u = k.vars.udp;
          const find = (ss) => ss.find((c) => u && c.proto === 'udp' && c.orig.sport === u.orig.sport && c.orig.dst === u.orig.dst);
          let a = find(await k.sessions());
          if (!a) { const p = await k.dns(LAN, 'update.catos.example'); u = k.vars.udp = p.ct; a = find(await k.sessions()); }  // expired meanwhile: make a fresh one
          await new Promise((r) => setTimeout(r, 2000));
          const b = find(await k.sessions());
          return { view: k.view.compare([{ label: k.t({ ko: '남은 시간(초)', en: 'seconds left' }), before: a ? a.ttl + ' s' : '—', after: b ? b.ttl + ' s' : (k.t({ ko: '만료됨', en: 'expired' })) }], [{ ko: '처음', en: 'First read' }, { ko: '2초 뒤', en: '2 s later' }]), data: { a, b } };
        },
        verify: (d) => d.a && (!d.b || d.b.ttl < d.a.ttl) ? ok({ ko: `남은 시간(초) ${d.a.ttl} → ${d.b ? d.b.ttl : '만료됨'}. 이 시간이 0이 되면 세션은 사라지고, 늦게 온 응답은 "새 연결"로 취급되어 차단됩니다.`, en: `Seconds left ${d.a.ttl} → ${d.b ? d.b.ttl : 'expired'}. When it hits 0 the session disappears and a late reply is treated as a new connection and dropped.` }) : no({ ko: 'UDP 세션이 없습니다. 2단계를 다시 실행하세요.', en: 'No UDP session. Re-run step 2.' }),
      }),
      toolStep({
        title: { ko: 'TCP 세션과 비교', en: 'Compare with TCP' },
        body: { ko: '같은 사이트에 HTTP 요청을 보내 TCP 세션을 만듭니다.', en: 'Make a TCP session with an HTTP request to the same site.' },
        label: { ko: 'HTTP GET', en: 'HTTP GET' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.65', host: 'update.catos.example' },
        verify: (p, k) => { k.vars.tcp = p.ct; return p.ok && p.ct ? ok({ ko: `TCP 세션: 상태 ${p.ct.state}, 남은 수명 ${p.ct.ttl}초 (UDP: ${k.vars.udp?.ttl ?? '?'}초)`, en: `TCP session: state ${p.ct.state}, ${p.ct.ttl} s left (UDP: ${k.vars.udp?.ttl ?? '?'} s)` }) : no({ ko: 'TCP 세션을 찾지 못했습니다.', en: 'No TCP session found.' }); },
        explain: { ko: '리눅스 기본값: UDP 단발 30초, 양방향 스트림 120초, TCP ESTABLISHED 5일(432000초), TIME_WAIT 120초(`net.netfilter.nf_conntrack_*_timeout*`). 장비 설정에 따라 다릅니다. 세션 테이블이 가득 차면 새 연결이 버려지므로 수명 관리가 중요합니다.', en: 'Linux defaults: UDP single 30 s, UDP stream 120 s, TCP ESTABLISHED 5 days (432000 s), TIME_WAIT 120 s (`net.netfilter.nf_conntrack_*_timeout*`). A machine may use other values. A full table drops new connections, so lifetimes matter.' },
      }),
      {
        title: { ko: '세션 강제 종료', en: 'Kill the session' },
        body: { ko: '`POST /api/sessions/kill` → fac-fw 안에서 `conntrack -D -p udp -s ... --sport ...`가 실행됩니다. 실제 장비에서는 정책을 바꾼 뒤 이미 열린 세션을 끊을 때 씁니다.', en: '`POST /api/sessions/kill` → runs `conntrack -D -p udp -s ... --sport ...` inside fac-fw. On real gear you use this to cut sessions that were opened before a policy change.' },
        action: {
          label: { ko: '세션 삭제', en: 'Delete session' },
          async run(k) {
            // fresh query right before the kill, so the entry cannot have expired in between
            const p = await k.dns(LAN, 'update.catos.example');
            const u = k.vars.udp = p.ct || k.vars.udp;
            const r = await k.api.post('/sessions/kill', { target: 'lab', proto: 'udp', src: u.orig.src, dst: u.orig.dst, sport: String(u.orig.sport), dport: String(u.orig.dport) });
            const after = (await k.sessions()).find((c) => c.proto === 'udp' && c.orig.sport === u.orig.sport && c.orig.dst === u.orig.dst);
            return { view: h('div.edu-stack', k.view.json(r), h('p.edu-muted', after ? k.t({ ko: '아직 남아 있습니다.', en: 'Still present.' }) : k.t({ ko: '세션 표에서 사라졌습니다.', en: 'Gone from the session table.' }))), data: { r, after } };
          },
        },
        async verify(k, ev) { const d = ev?.data; return d && d.r.ok && !d.after ? ok({ ko: '삭제 완료. 다음 패킷은 정책을 처음부터 다시 거칩니다. TCP는 SYN부터 다시 시작해야 합니다(fac:sys:no-syn).', en: 'Deleted. The next packet goes through the policies from scratch. TCP must start again with a SYN (fac:sys:no-syn).' }) : no({ ko: '삭제하지 못했습니다(이미 만료됐을 수 있습니다).', en: 'Not deleted (it may have expired already).' }, { ko: '2단계를 다시 실행한 뒤 바로 시도하세요.', en: 'Re-run step 2 and try right away.' }); },
      },
    ],
  },

  /* ------------------------------------------------------------------ throughput baseline */
  {
    id: 'bulk-baseline', track: 'state', difficulty: 2, minutes: 7, tone: 'info',
    title: { ko: '대역폭 관찰: 다운로드 한 번이 쓰는 양', en: 'Watching bandwidth: how much one download uses' },
    skills: { ko: ['처리량', '바이트 카운터', '기준선'], en: ['throughput', 'byte counters', 'baselines'] },
    story: {
      ko: '"영상 스트리밍 때문에 회사 인터넷이 느려요." QoS로 제한하기 전에, 냥이는 먼저 측정합니다. 작은 웹 요청과 대용량 다운로드가 방화벽 카운터와 세션 표에 어떤 숫자를 남기는지 기준선(baseline)을 만들어요.',
      en: '"Video streaming slows the office Internet." Before limiting anything with QoS, Nyang measures. Build a baseline: what numbers do a small web request and a bulk download leave in counters and the session table?',
    },
    goal: { ko: '작은 요청과 3초 대용량 다운로드의 바이트·패킷·처리량 비교', en: 'Compare bytes, packets and throughput of a small request vs a 3-second bulk download' },
    objectives: {
      ko: ['작은 HTTP 요청의 바이트 수 측정', '3초 다운로드 동안 카운터를 0.5초마다 관찰', '세션별 바이트(conntrack accounting)로 "누가 대역폭을 썼나" 찾기'],
      en: ['Measure bytes of a small HTTP request', 'Watch counters every 0.5 s during a 3 s download', 'Use per-session bytes (conntrack accounting) to find who used the bandwidth'],
    },
    lessons: ['qos', 'conntrack'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['video'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: '작은 요청 하나', en: 'One small request' },
        body: { ko: 'video.streamcat.example에 평범한 HTTP 요청을 보냅니다.', en: 'Send an ordinary HTTP request to video.streamcat.example.' },
        label: { ko: 'HTTP GET', en: 'HTTP GET' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.62', host: 'video.streamcat.example' },
        verify: (p, k) => { k.vars.small = p; return p.ok ? ok({ ko: `세션 하나에 ${p.ct?.packets ?? '?'} 패킷, ${fmtBytes(p.ct?.bytes)}`, en: `${p.ct?.packets ?? '?'} packets, ${fmtBytes(p.ct?.bytes)} in one session` }) : no({ ko: '요청 실패', en: 'Request failed' }); },
      }),
      watchStep({
        title: { ko: '3초 다운로드 관찰', en: 'Watch a 3-second download' },
        body: { ko: '`/bulk`를 3초 동안 계속 내려받는 동안 established 카운터(fac:sys:est)와 정책 10 카운터를 0.5초마다 읽습니다.', en: 'While `/bulk` downloads for 3 s, read the established counter (fac:sys:est) and the policy 10 counter every 0.5 s.' },
        label: { ko: '다운로드 + 관찰', en: 'Download + watch' },
        guess: { q: { ko: '어느 카운터가 훨씬 많이 오를까요?', en: 'Which counter rises far more?' }, options: [{ ko: '정책 10', en: 'Policy 10' }, { ko: 'fac:sys:est', en: 'fac:sys:est' }], answer: 1 },
        keys: ['fac:sys:est', 'fac:pol:10'],
        during: (k) => k.bulk(LAN, '203.0.113.62', 3),
        verify: ({ series, result }, k) => {
          k.vars.bulk = result;
          const d = (key) => series[series.length - 1][key] - series[0][key];
          return result && result.bulk.bytes > 0 && d('fac:sys:est') > d('fac:pol:10') * 5
            ? ok({ ko: `${result.bulk.mbps} Mbit/s. est +${d('fac:sys:est')} 패킷, 정책 10 +${d('fac:pol:10')} (새 연결 수만큼).`, en: `${result.bulk.mbps} Mbit/s. est +${d('fac:sys:est')} packets, policy 10 +${d('fac:pol:10')} (one per new connection).` })
            : no({ ko: '다운로드가 실패했거나 카운터가 오르지 않았습니다.', en: 'Download failed or counters did not move.' });
        },
        explain: { ko: '가상 네트워크라 처리량이 수 Gbit/s로 나옵니다(실제 NIC 없음). 중요한 것은 비율입니다. 정책은 새 연결마다 한 번, 나머지 수만 개 패킷은 established 규칙이 처리합니다.', en: 'It is a virtual network, so throughput shows several Gbit/s (no real NIC). What matters is the ratio: policies see each new connection once; tens of thousands of packets match the established rule.' },
      }),
      showStep({
        title: { ko: '누가 대역폭을 썼나', en: 'Who used the bandwidth?' },
        body: { ko: '세션 표를 바이트 순으로 정렬합니다. 실습망은 `nf_conntrack_acct=1`이라 세션마다 바이트가 기록됩니다.', en: 'Sort the session table by bytes. The lab enables `nf_conntrack_acct=1`, so each session records its bytes.' },
        label: { ko: '세션 정렬', en: 'Sort sessions' },
        admin: { href: '#/sessions', label: { ko: '세션 화면', en: 'Sessions page' } },
        async show(k) {
          const ss = (await k.sessions()).filter((c) => c.bytes).sort((a, b) => b.bytes - a.bytes).slice(0, 5);
          return { view: h('table.edu-table', h('thead', h('tr', ['proto', 'orig', 'bytes', 'packets'].map((x) => h('th', x)))),
            h('tbody', ss.map((c) => h('tr', h('td', c.proto), h('td', h('code', `${c.orig.src}:${c.orig.sport} → ${c.orig.dst}:${c.orig.dport}`)), h('td', fmtBytes(c.bytes)), h('td', String(c.packets)))))), data: ss };
        },
        verify: (ss) => ss.length && ss[0].bytes > 1024 * 1024 ? ok({ ko: `1위: ${ss[0].orig.dst}:${ss[0].orig.dport}, ${fmtBytes(ss[0].bytes)}. 이렇게 "많이 쓰는 흐름"을 찾는 것이 QoS의 출발점입니다.`, en: `Top: ${ss[0].orig.dst}:${ss[0].orig.dport}, ${fmtBytes(ss[0].bytes)}. Finding heavy flows like this is where QoS starts.` }) : no({ ko: '큰 세션이 없습니다. 3단계를 다시 실행하세요.', en: 'No large session. Re-run step 3.' }),
      }),
      compareStep({
        title: { ko: '기준선 표', en: 'Baseline table' },
        body: { ko: '작은 요청과 대용량 다운로드를 나란히 기록해 둡니다. 다음 단계(QoS 실습)에서 제한을 건 뒤 이 표와 비교하게 됩니다.', en: 'Record the small request and the bulk download side by side. The QoS lab will compare against this table after shaping.' },
        rows: (k) => [
          { label: { ko: '바이트', en: 'Bytes' }, before: fmtBytes(k.vars.small?.ct?.bytes), after: fmtBytes(k.vars.bulk?.bulk?.bytes) },
          { label: { ko: '시간', en: 'Time' }, before: (k.vars.small?.ms ?? '?') + ' ms', after: (k.vars.bulk?.bulk?.seconds ?? '?') + ' s' },
          { label: { ko: '처리량', en: 'Throughput' }, before: '—', after: (k.vars.bulk?.bulk?.mbps ?? '?') + ' Mbit/s' },
        ],
        verify: (rows, k) => { if (k.vars.bulk) saveBaseline(k.vars.bulk); return k.vars.small && k.vars.bulk ? ok({ ko: '기준선이 저장되었습니다.', en: 'Baseline saved.' }) : no({ ko: '2·3단계를 먼저 실행하세요.', en: 'Run steps 2 and 3 first.' }); },
      }),
    ],
  },

  /* ------------------------------------------------------------------ logs: find the blocking rule */
  {
    id: 'find-the-rule', track: 'trouble', difficulty: 2, minutes: 9, tone: 'warn',
    title: { ko: '로그로 막은 규칙 찾기', en: 'Find the blocking rule in the log' },
    skills: { ko: ['로그 접두어', '카운터', '시뮬레이터'], en: ['log prefixes', 'counters', 'simulator'] },
    story: {
      ko: '"사내 업데이트 서버 update.catos.example:8080에 접속이 안 돼요." 냥이는 추측하지 않습니다. 증거 세 가지(카운터, 커널 로그, 시뮬레이터)로 어떤 규칙이 막았는지 특정한 뒤, 딱 필요한 만큼만 엽니다.',
      en: '"I can’t reach the update server update.catos.example:8080." Nyang never guesses. Three pieces of evidence (counters, kernel log, simulator) pin down the blocking rule, then open exactly what is needed.',
    },
    goal: { ko: '로그·카운터·시뮬레이터로 차단 규칙을 특정하고 최소 허용 정책으로 해결', en: 'Pin down the blocking rule with log, counters and simulator; fix it with a minimal allow' },
    objectives: {
      ko: ['증상 재현 (8080 접속 실패)', '커널 로그에서 FAC:FWD:D 찾기', '시뮬레이터로 정책별 불일치 이유 확인', '정책 12(로그 켬)로 해결 + 로그로 확인'],
      en: ['Reproduce (8080 fails)', 'Find FAC:FWD:D in the kernel log', 'Simulator: why each policy did not match', 'Fix with policy 12 (logging on) and confirm in the log'],
    },
    lessons: ['logs', 'policy'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['update'] },
    steps: [
      prepStep,
      probeStep({
        title: { ko: '증상 재현', en: 'Reproduce the symptom' },
        body: { ko: 'fac-lan → 203.0.113.65:8080. 시각을 기억해 두었다가 로그를 그 이후로만 거릅니다.', en: 'fac-lan → 203.0.113.65:8080. The time is remembered so the log can be filtered to entries after it.' },
        src: LAN, proto: 'tcp', dst: '203.0.113.65', port: 8080,
        verify: (p, k) => { k.vars.t0 = k.vars.t0 || Date.now() - 4000; k.vars.hitDef = has(p.hits, 'fac:sys:fwd-default'); return blocked(p) ? ok({ ko: `재현됨: ${p.error}. 판정 규칙: ${p.rule}`, en: `Reproduced: ${p.error}. Deciding rule: ${p.rule}` }) : no({ ko: '기본 차단 규칙이 막은 기록이 없습니다. 증상이 재현되지 않았습니다.', en: 'The default drop counted nothing; symptom not reproduced.' }); },
      }),
      showStep({
        title: { ko: '커널 로그 읽기', en: 'Read the kernel log' },
        body: { ko: '`settings.log_denied`가 켜져 있으면 기본 차단 직전에 `log prefix "FAC:FWD:D "` 규칙이 한 줄씩 남깁니다. DST=203.0.113.65, DPT=8080인 줄을 찾습니다.', en: 'With `settings.log_denied` on, a `log prefix "FAC:FWD:D "` rule writes a line just before the default drop. Look for DST=203.0.113.65 and DPT=8080.' },
        label: { ko: '로그 읽기', en: 'Read the log' },
        admin: { href: '#/logs', label: { ko: '방화벽 로그 화면', en: 'Firewall log page' } },
        async show(k) {
          const all = await k.fwlog(300);
          const mine = sinceLog(all.filter((e) => e.dst === '203.0.113.65' && String(e.dpt) === '8080'), k.vars.t0 || 0).slice(0, 6);
          return { view: h('div.edu-stack', k.view.logs(mine), mine[0] ? h('pre.edu-code', mine[0].raw) : null), data: { mine, ruled: !all.length && k.vars.hitDef && !!(await k.counters())['fac:log:fwd-default'] } };
        },
        verify: (d) => d.mine.some((e) => e.rule === 'FWD') ? ok({ ko: '`FAC:FWD:D`: forward 체인의 기본 차단이 버렸습니다. 어떤 정책에도 맞지 않았다는 뜻입니다.', en: '`FAC:FWD:D`: the forward-chain default dropped it, meaning no policy matched.' })
          : d.ruled ? ok({ ko: '이 환경에서는 커널 로그를 읽을 수 없습니다. 로그 규칙 fac:log:fwd-default가 올라가 있고, 바로 다음 기본 차단 규칙이 2단계의 패킷을 센 것이 같은 증거입니다.', en: 'Kernel log not readable here; the log rule fac:log:fwd-default is loaded and the default drop right after it counted the packets of step 2, which is the same evidence.' })
            : no({ ko: '해당 로그 줄을 찾지 못했습니다.', en: 'No matching log line.' }, { ko: '2단계를 다시 실행한 뒤 읽어 보세요. 설정에서 차단 로그(log_denied)가 꺼져 있지 않은지도 확인하세요.', en: 'Re-run step 2, then read again. Also check that logging of denied traffic (log_denied) is on in Settings.' }),
      }),
      simStep({
        title: { ko: '왜 아무 정책도 안 맞았나', en: 'Why did no policy match?' },
        body: { ko: '시뮬레이터는 정책마다 일치/불일치 이유를 보여 줍니다.', en: 'The simulator explains, per policy, why it matched or not.' },
        packet: { src: '192.168.10.10', dst: '203.0.113.65', proto: 'tcp', dport: 8080, in_if: 'ens34' },
        verify: (r) => r.verdict === 'drop' ? ok({ ko: '정책 10은 존·주소는 맞지만 서비스(HTTP, HTTPS, DNS, PING)에 8080이 없어서 불일치입니다.', en: 'Policy 10 matches zones and addresses but its services (HTTP, HTTPS, DNS, PING) lack 8080.' }) : no({ ko: `판정: ${r.verdict}`, en: `Verdict: ${r.verdict}` }),
      }),
      configStep({
        title: { ko: '딱 필요한 만큼 열기', en: 'Open exactly what is needed' },
        body: { ko: '주소 객체 `EDU_UPDATE = 203.0.113.65`, 정책 12: LAN → WAN, 목적지 EDU_UPDATE, 서비스 WEB_ALT(8080), accept, log 켬. "LAN → 어디든 8080"보다 훨씬 좁습니다.', en: 'Address object `EDU_UPDATE = 203.0.113.65`; policy 12: LAN → WAN, destination EDU_UPDATE, service WEB_ALT (8080), accept, log on. Much narrower than "LAN → anywhere on 8080".' },
        label: { ko: '정책 12 + 적용', en: 'Policy 12 + apply' },
        change: async (c) => { await c.addAddress({ name: 'EDU_UPDATE', type: 'host', value: ['203.0.113.65'] }); await c.addPolicy({ id: 12, name: 'Edu-LAN-Update-8080', src_zone: 'LAN', dst_zone: 'WAN', src: ['LAN_NET'], dst: ['EDU_UPDATE'], service: ['WEB_ALT'], action: 'accept', log: true }, 1); },
        highlight: /fac:(pol|log):12"/,
        async verify(k) { const c = await k.counters(); return c['fac:pol:12'] ? ok({ ko: '정책 12가 올라갔습니다.', en: 'Policy 12 is live.' }) : no({ ko: '정책 12가 없습니다.', en: 'Policy 12 missing.' }); },
      }),
      probeStep({
        title: { ko: '해결 확인', en: 'Confirm the fix' },
        body: { ko: '같은 접속을 다시 시도합니다.', en: 'Try the same connection again.' },
        src: LAN, proto: 'tcp', dst: '203.0.113.65', port: 8080,
        verify: (p, k) => { k.vars.t1 = Date.now() - 4000; k.vars.hit12 = has(p.hits, 'fac:pol:12'); return p.ok && has(p.hits, 'fac:pol:12') ? ok({ ko: '해결! fac:pol:12가 허용했습니다.', en: 'Fixed! fac:pol:12 allowed it.' }) : no({ ko: '아직 실패합니다.', en: 'Still failing.' }); },
      }),
      showStep({
        title: { ko: '허용 로그 확인', en: 'Check the allow log' },
        body: { ko: '정책 12는 log가 켜져 있어 허용할 때도 `FAC:P12:A` 줄을 남깁니다. 변경의 효과를 로그로 남겨 두는 습관입니다.', en: 'Policy 12 logs too, writing `FAC:P12:A` when it allows. A habit: leave evidence that a change worked.' },
        label: { ko: '로그 읽기', en: 'Read the log' },
        async show(k) {
          const all = await k.fwlog(300);
          const mine = sinceLog(all.filter((e) => e.rule === 'P12'), k.vars.t1 || 0).slice(0, 6);
          return { view: k.view.logs(mine), data: { mine, ruled: !all.length && k.vars.hit12 && !!(await k.counters())['fac:log:12'] } };
        },
        verify: (d) => d.mine.length ? ok({ ko: `FAC:P12:A ${d.mine.length}줄 확인`, en: `${d.mine.length} FAC:P12:A lines found` }) : d.ruled ? ok({ ko: '커널 로그를 읽을 수 없는 환경입니다. 로그 규칙 fac:log:12가 올라가 있고, 같은 조건의 정책 12가 이 패킷을 센 것이 증거입니다.', en: 'Kernel log not readable here; the evidence is that the log rule fac:log:12 is loaded and policy 12, with the same match, counted this packet.' }) : no({ ko: 'P12 로그가 없습니다.', en: 'No P12 log lines.' }),
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ troubleshooting challenge */
  {
    id: 'broken-office', track: 'trouble', difficulty: 3, minutes: 15, tone: 'deny', challenge: true,
    title: { ko: '도전: 고장 난 사무실 고치기', en: 'Challenge: fix the broken office' },
    skills: { ko: ['트러블슈팅', '증거 수집', '안전한 수정'], en: ['troubleshooting', 'evidence', 'safe fixes'] },
    story: {
      ko: '어젯밤 누군가 방화벽 설정을 바꾸고 퇴근했습니다. 아침부터 "https://www.example.com이 안 열려요" 티켓이 쌓입니다. 원인은 하나가 아닐 수도 있어요. 진단 도구로 증거를 모으고, 보안을 해치지 않는 수정만 골라 적용하세요. 검증은 실제 패킷이 합니다.',
      en: 'Last night someone changed the firewall and went home. Since morning, tickets pile up: "https://www.example.com won’t open". There may be more than one cause. Gather evidence with the diagnostic tools, apply only fixes that keep the network secure. Real packets will grade you.',
    },
    goal: { ko: '이름으로 HTTPS 접속이 되게 고치되, 기본 차단과 SSH 차단은 유지', en: 'Make HTTPS-by-name work again while keeping default deny and the SSH block' },
    objectives: {
      ko: ['고장 주입 (어젯밤 변경 재현)', '진단 도구로 증거 2개 이상 수집', '올바른 수정만 선택해 적용 (또는 관리 화면에서 직접 수정)', '자동 채점: DNS·HTTPS·HTTP 성공 + SSH 차단 + 기본 차단 유지'],
      en: ['Inject the fault (replay last night’s change)', 'Collect at least 2 pieces of evidence', 'Apply only the right fixes (or fix it in the admin UI yourself)', 'Auto-grading: DNS, HTTPS, HTTP work + SSH blocked + default deny kept'],
    },
    lessons: ['policy', 'dns', 'logs'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['dns', 'www'] },
    steps: [
      prepStep,
      configStep({
        title: { ko: '고장 주입', en: 'Inject the fault' },
        body: { ko: '어젯밤의 변경을 재현합니다. 무엇이 바뀌었는지는 여기서 알려 주지 않습니다. 카운터와 로그로 찾으세요.', en: 'Replays last night’s change. What changed is not revealed here: use counters and logs to find it.' },
        label: { ko: '고장 주입', en: 'Inject fault' },
        change: async (c) => {
          await c.patchPolicy(10, { service: ['HTTP', 'HTTPS', 'DNS_TCP', 'PING'] });
          await c.addPolicy({ id: 11, name: 'Legacy-Block-Web', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['any'], service: ['HTTPS'], action: 'drop', comment: 'edu lab' }, 0);
        },
        show: async (k) => h('p.edu-muted', k.t({ ko: '적용 완료. 사용자 PC는 지금 무엇을 겪고 있을까요?', en: 'Applied. What are users experiencing now?' })),
        async verify(k) { const cfg = await k.config(); return cfg.policies.some((p) => p.id === 11) ? ok({ ko: '고장이 주입되었습니다. 이제 진단을 시작하세요.', en: 'Fault injected. Start diagnosing.' }) : no({ ko: '주입되지 않았습니다.', en: 'Not injected.' }); },
      }),
      {
        title: { ko: '증거 수집', en: 'Collect evidence' },
        body: { ko: '아래 진단 도구를 눌러 증상을 하나씩 확인하세요. 각 결과의 "판정한 규칙"이 가장 강력한 단서입니다. 두 개 이상 실행하면 확인됩니다.', en: 'Use the diagnostic tools below one by one. The "deciding rule" in each result is your strongest clue. Run at least two.' },
        interactive(k, t) {
          const out = h('div.edu-stack');
          const tools = [
            { label: { ko: 'DNS: www.example.com', en: 'DNS: www.example.com' }, run: () => k.dns(LAN, 'www.example.com') },
            { label: { ko: 'HTTPS(TLS): www', en: 'HTTPS (TLS): www' }, run: () => k.tls(LAN, '203.0.113.60', 'www.example.com') },
            { label: { ko: 'HTTP: IP로 www', en: 'HTTP: www by IP' }, run: () => k.http(LAN, '203.0.113.60', { host: 'www.example.com' }) },
            { label: { ko: '시뮬레이터: DNS', en: 'Simulator: DNS' }, sim: { src: '192.168.10.10', dst: '203.0.113.50', proto: 'udp', dport: 53, in_if: 'ens34' } },
            { label: { ko: '시뮬레이터: HTTPS', en: 'Simulator: HTTPS' }, sim: { src: '192.168.10.10', dst: '203.0.113.60', proto: 'tcp', dport: 443, in_if: 'ens34' } },
          ];
          k.vars.diag = k.vars.diag || 0;
          return h('div.edu-diag',
            h('div.edu-live-btns', tools.map((x) => {
              const b = h('button.edu-btn.is-small', { type: 'button', onclick: async () => {
                b.disabled = true;
                try {
                  if (x.sim) { const r = await k.simulate(x.sim); out.replaceChildren(k.view.sim(r), k.view.evaluated(r)); }
                  else out.replaceChildren(k.view.result(await x.run()));
                  k.vars.diag += 1;
                } catch (e) { out.replaceChildren(h('div.edu-error', String(e.message || e))); }
                b.disabled = false;
              } }, h('span.edu-live-ps', '>_'), t(x.label));
              return b;
            })), out);
        },
        async verify(k) { return (k.vars.diag || 0) >= 2 ? ok({ ko: `증거 ${k.vars.diag}개 수집. DNS와 HTTPS는 서로 다른 규칙에 막혔나요?`, en: `${k.vars.diag} pieces of evidence. Were DNS and HTTPS blocked by different rules?` }) : no({ ko: `진단 도구를 ${2 - (k.vars.diag || 0)}개 더 실행하세요.`, en: `Run ${2 - (k.vars.diag || 0)} more diagnostic tool(s).` }); },
      },
      {
        title: { ko: '수정 선택', en: 'Choose your fixes' },
        body: { ko: '아래 후보 중 올바른 수정만 고르고 적용하세요. 관리 화면(정책)에서 직접 고친 뒤 "확인"만 눌러도 됩니다. 일부 후보는 증상은 없애지만 보안을 망가뜨립니다.', en: 'Pick only the right fixes below and apply them. You may also fix it yourself in the admin UI (Policies) and just press Verify. Some candidates remove the symptom but wreck security.' },
        admin: { href: '#/policies', label: { ko: '정책 화면에서 직접 고치기', en: 'Fix it in Policies yourself' } },
        interactive(k, t) {
          const fixes = [
            { id: 'dns', label: { ko: '정책 10의 서비스에 DNS(udp/53)를 다시 넣는다', en: 'Add DNS (udp/53) back to policy 10’s services' } },
            { id: 'del11', label: { ko: '정책 11 "Legacy-Block-Web"을 삭제한다', en: 'Delete policy 11 "Legacy-Block-Web"' } },
            { id: 'accept', label: { ko: '기본 forward 정책을 accept로 바꾼다', en: 'Change the default forward policy to accept' } },
            { id: 'anyany', label: { ko: 'LAN → WAN any/any 허용 정책을 맨 위에 추가한다', en: 'Add a LAN → WAN any/any allow at the top' } },
            { id: 'nonat', label: { ko: 'NAT 200(마스커레이드)을 끈다', en: 'Disable NAT 200 (masquerade)' } },
          ];
          k.vars.fixes = k.vars.fixes || new Set();
          return h('fieldset.edu-fixes', h('legend', t({ ko: '수정 후보', en: 'Candidate fixes' })),
            fixes.map((f) => h('label.edu-fix', h('input', { type: 'checkbox', checked: k.vars.fixes.has(f.id), onchange: (e) => (e.target.checked ? k.vars.fixes.add(f.id) : k.vars.fixes.delete(f.id)) }), h('span', t(f.label)))));
        },
        action: {
          label: { ko: '선택한 수정 적용', en: 'Apply selected fixes' },
          async run(k) {
            const f = k.vars.fixes || new Set();
            const cfg = await k.config();
            const p10 = cfg.policies.find((p) => p.id === 10);
            if (f.has('dns') && p10 && !p10.service.includes('DNS')) await k.cfg.patchPolicy(10, { service: [...p10.service, 'DNS'] });
            if (f.has('del11')) await k.cfg.delPolicy(11);
            if (f.has('accept')) await k.api.put('/config', { ...(await k.config()), settings: { ...cfg.settings, default_forward_policy: 'accept' } });
            if (f.has('anyany')) await k.cfg.addPolicy({ id: 13, name: 'Edu-Allow-Everything', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['any'], service: ['any'], action: 'accept' }, 0);
            if (f.has('nonat')) await k.cfg.setNat(200, { enabled: false });
            const r = await k.apply();
            return { view: k.view.applied(r), data: [...f] };
          },
        },
        async verify(k) { return ok({ ko: '적용했습니다. 다음 단계에서 실제 패킷으로 채점합니다.', en: 'Applied. The next step grades it with real packets.' }); },
      },
      {
        title: { ko: '실제 패킷으로 채점', en: 'Graded by real packets' },
        body: { ko: '다섯 가지를 실제로 확인합니다: ① DNS 이름 해석 ② HTTPS(TLS) ③ HTTP ④ SSH는 여전히 차단 ⑤ 기본 forward 정책은 drop. 하나라도 틀리면 힌트를 줍니다.', en: 'Five real checks: ① DNS resolution ② HTTPS (TLS) ③ HTTP ④ SSH still blocked ⑤ default forward policy still drop. Any failure gives you a hint.' },
        action: {
          label: { ko: '채점하기', en: 'Grade it' },
          async run(k) {
            const d = await k.dns(LAN, 'www.example.com');
            const s = await k.tls(LAN, '203.0.113.60', 'www.example.com');
            const w = await k.http(LAN, '203.0.113.60', { host: 'www.example.com' });
            const x = await k.probe(LAN, 'tcp', '203.0.113.50', 22);
            const cfg = await k.config();
            const checks = [
              { id: 'dns', ok: d.ok, label: { ko: 'DNS 해석', en: 'DNS resolution' }, why: d.rule },
              { id: 'tls', ok: s.tls.connected, label: { ko: 'HTTPS(TLS) 연결', en: 'HTTPS (TLS) connect' }, why: s.rule },
              { id: 'http', ok: w.ok, label: { ko: 'HTTP', en: 'HTTP' }, why: w.rule },
              { id: 'ssh', ok: !x.ok && (blocked(x) || cfg.policies.some((p) => x.rule === 'fac:pol:' + p.id && p.action !== 'accept')), label: { ko: 'SSH 여전히 차단', en: 'SSH still blocked' }, why: x.rule },
              { id: 'deny', ok: cfg.settings.default_forward_policy === 'drop' && !cfg.policies.some((p) => p.src_zone === 'LAN' && p.dst_zone === 'WAN' && p.service.includes('any') && p.dst.includes('any') && p.action === 'accept'), label: { ko: '기본 차단 유지 + any/any 허용 없음', en: 'Default deny kept + no any/any allow' } },
            ];
            k.vars.grade = checks;
            return { view: h('ul.edu-checks', checks.map((c) => h('li', { class: c.ok ? 'is-ok' : 'is-bad' }, h('span.edu-check-icon', c.ok ? '✓' : '✗'), h('span', k.t(c.label)), c.why ? h('code.edu-muted', c.why) : null))), data: checks };
          },
        },
        async verify(k, ev) {
          const c = ev?.data;
          if (!c) return no({ ko: '먼저 채점하세요.', en: 'Grade it first.' });
          const bad = c.filter((x) => !x.ok).map((x) => x.id);
          if (!bad.length) return ok({ ko: '완벽합니다! 원인은 두 가지였습니다: 정책 10에서 빠진 DNS, 그리고 HTTPS를 가리던 정책 11. 둘 다 고치면서 기본 차단은 그대로입니다.', en: 'Perfect! There were two causes: DNS missing from policy 10, and policy 11 shadowing HTTPS. You fixed both and the default deny is unchanged.' });
          const hints = {
            dns: { ko: 'DNS 질의의 판정 규칙이 기본 차단이었다면, 어떤 정책이 DNS를 허용해야 했을까요? 정책 10의 서비스 목록을 보세요.', en: 'If the DNS query hit the default drop, which policy should allow DNS? Look at policy 10’s services.' },
            tls: { ko: 'HTTPS를 막은 규칙 번호를 보세요. 정책 10보다 위에 있는 정책이 있습니다.', en: 'Check the rule that blocked HTTPS: there is a policy above 10.' },
            http: { ko: 'HTTP까지 실패한다면 NAT 200을 확인하세요.', en: 'If even HTTP fails, check NAT 200.' },
            ssh: { ko: 'SSH가 열렸습니다. 너무 넓은 허용을 넣지 않았나요?', en: 'SSH is open: did you add an over-broad allow?' },
            deny: { ko: '기본 정책을 accept로 바꾸거나 any/any 허용을 넣으면 증상은 사라지지만 필요하지 않은 연결까지 모두 허용됩니다.', en: 'Switching the default to accept or adding any/any removes the symptom but also allows every connection you do not need.' },
          };
          return no({ ko: '아직 통과하지 못한 항목: ' + bad.join(', '), en: 'Still failing: ' + bad.join(', ') }, hints[bad[0]]);
        },
      },
      cleanupStep,
    ],
  },
];

function saveBaseline(bulk) {
  try { localStorage.setItem('fac.edu.baseline.bulk', JSON.stringify({ mbps: bulk.bulk.mbps, bytes: bulk.bulk.bytes, seconds: bulk.bulk.seconds, at: Date.now() })); } catch { /* ignore */ }
}
