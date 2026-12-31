/* Unit 15. Prediction | simulator | real packet | evidence. The eight cases are in cases.js. */
export default {
  why: {
    ko: '정책을 저장했다고 방화벽이 그대로 동작한다는 뜻은 아닙니다. 순서, NAT, 다른 표, 라우팅 때문에 결과가 달라질 수 있습니다. 그래서 먼저 예상하고, 실제 패킷을 보내고, 커널에 남은 증거로 확인합니다. 이것을 **정책 검증(policy verification)**이라고 합니다.',
    en: 'A saved policy does not prove that the firewall behaves that way. Order, NAT, other tables or routing can change the result. So you predict, send a real packet, and check the evidence in the kernel. This is **policy verification**.',
  },
  blocks: [
    { t: 'widget', name: 'compare', big: true, h: { ko: '여덟 가지 경우를 직접 견주기', en: 'Compare eight cases yourself' }, p: { ko: '왼쪽에서 예상을 고르면 나머지 세 칸이 열립니다.', en: 'Choose your prediction on the left; then the other three columns open.' } },
    {
      t: 'table', h: { ko: '증거는 무엇을 말해 주나', en: 'What each piece of evidence tells you' }, cols: [{ ko: '증거', en: 'Evidence' }, { ko: '말해 주는 것', en: 'What it tells you' }, { ko: '말해 주지 않는 것', en: 'What it does not' }],
      rows: [
        [{ ko: '규칙 카운터', en: 'Rule counter' }, { ko: '패킷이 그 규칙까지 와서 맞았다', en: 'the packet got to that rule and matched' }, { ko: '다른 표에서도 통과했는지', en: 'whether another table let it pass too' }],
        [{ ko: '세션(conntrack)', en: 'Session (conntrack)' }, { ko: '방화벽이 연결을 기록했다. NAT 앞뒤의 주소', en: 'the firewall recorded the connection; addresses before and after NAT' }, { ko: '서버의 답이 맞는 내용인지', en: 'whether the server’s answer is correct' }],
        [{ ko: '로그', en: 'Log' }, { ko: '언제, 어느 규칙이, 어떤 주소를', en: 'when, which rule, which addresses' }, { ko: '로그를 켜지 않은 규칙의 일', en: 'anything about rules without logging' }],
        [{ ko: '서버 응답', en: 'Server answer' }, { ko: '끝까지 도착했고 돌아왔다', en: 'it arrived and the answer came back' }, { ko: '어느 규칙이 허용했는지', en: 'which rule accepted it' }],
      ],
    },
    { t: 'widget', name: 'score', h: { ko: '우리가 실제로 틀렸던 것', en: 'What we really got wrong' }, p: { ko: '정책의 뜻만 보고 답을 적는 따로 만든 계산기와 FAC의 커널 결과를 견준 표입니다(2026-12-27). v0.5.1은 화면에서 멀쩡해 보였지만 틀린 것이 있었습니다.', en: 'A separate calculator wrote down the right answers from the meaning of the policies, and FAC’s kernel results were compared with them (2026-12-27). v0.5.1 looked fine on screen but was wrong in places.' },
      after: { ko: '거절된 369개는 채점하지 못했으므로 v0.5.1의 숫자는 실제보다 좋게 나왔습니다. 0은 이 700개에서 0이라는 뜻이고, 모든 환경에서 맞다는 보증은 아닙니다.', en: 'The 369 refused configurations could not be graded, so v0.5.1 looks better here than it was. 0 means 0 in these 700; it does not guarantee every environment.' } },
    { t: 'fold', h: { ko: '틀렸던 것 세 가지: 무엇이, 왜, 어떻게 고쳤나', en: 'Three mistakes: what, why and how they were fixed' }, of: [{ t: 'table', cols: [{ ko: '무엇이 틀렸나', en: 'What was wrong' }, { ko: '왜', en: 'Why' }, { ko: '어떻게 고쳤나', en: 'How it was fixed' }], rows: [
      [{ ko: '8000번만 열려던 정책이 모든 통신을 열었다', en: 'A policy for port 8000 opened all traffic' }, { ko: '서비스의 프로토콜을 any로 하고 포트를 적으면, 만들어진 규칙에서 포트가 빠졌다', en: 'With protocol any and a port, the generated rule lost the port' }, { ko: '그 포트의 TCP와 UDP 규칙으로 만든다', en: 'It becomes a TCP rule and a UDP rule for that port' }],
      [{ ko: '무작위 구성 700개 중 369개를 커널이 거절했다', en: 'The kernel refused 369 of 700 random configurations' }, { ko: '서로 겹치는 주소나 처음과 끝이 같은 범위를 nft가 받지 않았다', en: 'nft did not take overlapping addresses, or a range whose start and end are the same' }, { ko: '겹치는 것은 합치고, 같은 값은 하나로 쓴다', en: 'Overlaps are merged, and equal ends are written as one address' }],
      [{ ko: '밖에서 `accept` 한 줄을 넣어도 화면은 "적용한 구성과 같음"이라고 했다', en: 'After someone added an `accept` line from outside, the screen still said "same as applied"' }, { ko: '표가 있는지만 보고 내용은 보지 않았다', en: 'It checked only that the table exists, not what is in it' }, { ko: '확정한 규칙과 커널의 규칙을 글자로 견준다', en: 'The confirmed rules and the kernel’s rules are compared line by line' }]] }] },
  ],
  mistake: {
    h: { ko: '접속이 실패하면 방화벽이 막았다고 단정하기', en: 'Assuming the firewall blocked every failed connection' },
    p: { ko: '실패한 뒤에 **오른 카운터가 하나도 없으면** 패킷은 방화벽 규칙까지 오지 않았습니다. PC의 IP 주소, 게이트웨이, 케이블부터 봅니다. 반대로 접속이 됐다고 의도한 규칙이 허용했다는 뜻도 아닙니다. 어느 규칙의 카운터가 올랐는지 봅니다.', en: 'If **no counter moved** after the failure, the packet never got to the firewall’s rules. Check the PC’s address, gateway and cable. And a working connection does not prove that the rule you meant accepted it: look at which counter moved.' },
  },
  tryit: [
    { q: { ko: '접속은 시간 초과이고, 방화벽의 카운터는 하나도 오르지 않았습니다. 다음에 할 일은?', en: 'The connection times out and no counter on the firewall moved. What next?' }, options: [{ ko: 'PC의 게이트웨이와 경로를 확인한다', en: 'Check the gateway and route of the PC' }, { ko: '허용 정책을 맨 위에 넣는다', en: 'Put an accept policy at the top' }, { ko: '기본 정책을 허용으로 바꾼다', en: 'Change the default to accept' }], answer: 0, why: { ko: '패킷이 방화벽까지 오지 않았으므로 정책을 바꿔도 달라지지 않습니다.', en: 'The packet never reached the firewall, so changing policies changes nothing.' }, proof: '15-08' },
    { q: { ko: '시뮬레이터는 "허용", 실제는 "막힘"입니다. 시뮬레이터에 `not_evaluated: app_control`이 있습니다. 알맞은 해석은?', en: 'The simulator says accept, the real packet is blocked, and the simulator shows `not_evaluated: app_control`. What does that mean?' }, options: [{ ko: '시뮬레이터가 고장 났다', en: 'The simulator is broken' }, { ko: '시뮬레이터가 보지 않은 앱 규칙이 막았을 수 있다. 그 카운터를 본다', en: 'An app rule it did not check may have blocked it; look at that counter' }, { ko: '실제 결과가 틀렸다', en: 'The real result is wrong' }], answer: 1, why: { ko: '실제로 `fac:app:streamcat`의 카운터가 올랐습니다. 시뮬레이터는 예측이고 커널이 실제입니다.', en: 'The counter of `fac:app:streamcat` did move. The simulator predicts; the kernel is what really happens.' }, proof: '15-07' },
    { q: { ko: '9000번을 허용한 정책을 지웠는데 이미 접속한 사용자가 계속 씁니다. 왜일까요?', en: 'You deleted the policy for port 9000, but a connected user keeps using it. Why?' }, options: [{ ko: '적용이 실패했다', en: 'The apply failed' }, { ko: '열린 연결은 established 규칙이 정책보다 먼저 통과시킨다', en: 'The established rule passes open connections before the policies' }], answer: 1, why: { ko: '새 연결은 막힙니다. 열린 연결도 끊으려면 세션 화면에서 그 세션을 지웁니다.', en: 'New connections are blocked. To cut the open one, delete its session on the Sessions page.' }, proof: '15-06' },
    { q: { ko: '"정책이 제대로 적용됐다는 것을 어떻게 증명하나요?"', en: '"How do you prove that a policy was applied correctly?"' }, why: { ko: '먼저 어떤 규칙 때문에 어떤 결과가 나올지 적습니다. 허용할 것과 막을 것을 **둘 다** 실제 패킷으로 보냅니다. 그다음 의도한 규칙의 카운터가 올랐는지, NAT 앞뒤 주소와 세션이 맞는지, 서버가 답했는지 확인합니다. 화면의 "적용됨"이나 접속이 됐다는 것 하나만으로는 증명이 아니라고 덧붙이면 좋습니다.', en: 'First write down which rule should give which result. Then send real packets for **both** what should pass and what should be blocked. Check that the counter of the intended rule moved, that addresses before and after NAT and the session are right, and that the server answered. Add that "applied" on the screen, or one working connection, is no proof by itself.' } },
  ],
  screens: [{ page: 'simulator' }, { page: 'lab', what: { ko: '실제 패킷 보내기', en: 'send real packets' } }, { page: 'sessions' }, { page: 'fwlog' }],
  more: [
    { h: { ko: '실제 결과: 정상 허용과 기본 차단의 명령', en: 'Real result: the commands of cases 1 and 2' }, of: [{ t: 'pair', of: [
      { ex: '15-01', tone: 'ok', hl: 'fac:pol:10|src=', h: { ko: '1. 정상 허용', en: '1. Allowed' }, says: { ko: '서버가 본 출발지는 `203.0.113.1`입니다. 마스커레이드가 출발지를 바꿨고, conntrack 한 줄에 바뀌기 전과 후가 모두 있습니다.', en: 'The server saw the source `203.0.113.1`: masquerade changed it. One conntrack line shows both the original and the changed addresses.' } },
      { ex: '15-02', tone: 'bad', hl: 'fwd-default', h: { ko: '2. 기본 차단', en: '2. Default deny' }, says: { ko: '`curl: (28)`은 시간 초과입니다. 세션은 없고 기본 규칙의 카운터만 올랐습니다.', en: '`curl: (28)` is a timeout. There is no session, and only the default rule counted.' } }] }] },
    { h: { ko: '실제 결과: 순서, 겹치는 주소, NAT', en: 'Real result: order, overlapping addresses, NAT' }, of: [
      { t: 'cmd', ex: '15-03', only: [0, 2], when: { 0: { ko: '정책 5가 위에 있을 때', en: 'Policy 5 at the top' }, 2: { ko: '정책 5가 아래에 있을 때', en: 'Policy 5 below' } }, h: { ko: '3. 정책 5가 위에 있을 때와 아래에 있을 때', en: '3. Policy 5 at the top, then below' }, says: { ko: '같은 명령인데 위에 있을 때는 막히고, 아래로 옮기자 지나갔습니다.', en: 'The same command: blocked with policy 5 at the top, passed with it below.' } },
      { t: 'cmd', ex: '15-04', only: [0, 2, 4], hl: 'fac:pol:5', h: { ko: '4. 범위의 마지막 주소와 그다음 주소', en: '4. The last address of the range and the next one' }, says: { ko: '.63은 정책 5가 막고 .64는 정책 10이 허용했습니다.', en: 'Policy 5 blocked .63; policy 10 accepted .64.' } },
      { t: 'cmd', ex: '15-05', hl: 'fac:nat:100|fac:pol:30', h: { ko: '5. NAT와 정책', en: '5. NAT and policy' }, says: { ko: '접속은 80으로 했지만 답한 서버는 `fac-dmz`의 8080입니다.', en: 'The connection went to port 80, and `fac-dmz` answered on 8080.' } }] },
    { h: { ko: '실제 결과: 열린 연결, 앱 제어, 도착하지 않은 패킷', en: 'Real result: open connection, app control, a packet that never arrived' }, of: [
      { t: 'cmd', ex: '15-06', h: { ko: '6. 정책을 지운 뒤', en: '6. After the policy was deleted' }, says: { ko: '`ESTABLISHED`인 줄이 열려 있던 연결입니다. 정책을 지운 뒤 패킷 수가 4에서 6으로 늘었습니다. 새 접속은 시간 초과입니다.', en: 'The `ESTABLISHED` line is the open connection. After the policy was gone its packet count still went from 4 to 6. The new connection timed out.' } },
      { t: 'cmd', ex: '15-07', show: 'curl|chain|streamcat_s4', h: { ko: '7. 앱 제어가 막은 접속', en: '7. Blocked by app control' }, says: { ko: '`No route to host`는 방화벽이 reject로 알린 것입니다. 앱 체인의 카운터가 1 올랐습니다.', en: '`No route to host` is how curl shows the firewall’s reject. The counter in the app chain went up by 1.' } },
      { t: 'cmd', ex: '15-08', only: [0, 1, 3, 4, 5, 6], when: { 6: { ko: '게이트웨이를 고친 뒤', en: 'After correcting the gateway' } }, h: { ko: '8. 게이트웨이가 틀린 PC', en: '8. The PC with the wrong gateway' }, says: { ko: '`INCOMPLETE`는 그 주소의 장비를 찾지 못했다는 뜻입니다. 게이트웨이를 고치자 접속됐습니다.', en: '`INCOMPLETE` means no device with that address was found. After the gateway was corrected, the connection worked.' } }] },
  ],
  refs: [
    { title: 'NIST SP 800-41 Rev. 1: Guidelines on Firewalls and Firewall Policy', url: 'https://csrc.nist.gov/pubs/sp/800/41/r1/final', what: { ko: '방화벽 시험과 정책 관리', en: 'testing firewalls and managing policies' } },
    { title: 'Red Hat: Getting started with nftables', url: 'https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_firewalls_and_packet_filters/getting-started-with-nftables_firewall-packet-filters', what: { ko: '카운터와 추적으로 규칙 확인하기', en: 'checking rules with counters and tracing' } },
  ],
  deep: [{ title: 'conntrack(8)', url: 'https://manpages.debian.org/bookworm/conntrack/conntrack.8.en.html' }, { title: 'nft(8) manual', url: 'https://www.netfilter.org/projects/nftables/manpage.html' }],
};
