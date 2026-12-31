/* Unit 16. "It does not work" is not proof that the firewall blocked it. */
const D = (ko, en) => ({ ko, en });
const WAY = {
  title: D('접속 하나가 지나는 곳', 'What one connection passes'), w: 640, h: 170,
  boxes: [{ id: 'pc', x: 8, y: 50, w: 112, h: 56, label: 'PC', sub: D('주소, 게이트웨이', 'address, gateway') }, { id: 'dns', x: 136, y: 50, w: 96, h: 56, label: 'DNS', sub: D('이름 → 주소', 'name → address') }, { id: 'fw', x: 250, y: 50, w: 150, h: 56, label: D('방화벽', 'firewall'), sub: D('정책, NAT, 세션', 'policy, NAT, session'), kind: 'fw' },
    { id: 'net', x: 418, y: 50, w: 92, h: 56, label: D('경로', 'the way'), sub: D('가고 오고', 'there and back') }, { id: 'srv', x: 528, y: 50, w: 104, h: 56, label: D('서버', 'server'), sub: D('열린 포트', 'open port') }],
  lines: [[120, 78, 136, 78], [232, 78, 250, 78], [400, 78, 418, 78], [510, 78, 528, 78]],
  frames: [
    { hl: ['pc', 'dns', 'fw', 'net', 'srv'], cap: D('다섯 곳 가운데 **어디서 멈춰도** 사용자에게는 똑같이 "인터넷이 안 됩니다"로 보입니다.', 'Whichever of the five stops it, the user sees the same: "the Internet does not work".') },
    { hl: ['fw'], cap: D('방화벽이 막았다고 말하려면 **그 규칙의 카운터가 올랐거나 로그가 있어야** 합니다.', 'To say that the firewall blocked it you need **the counter of that rule, or a log line**.') },
    { deny: ['pc'], cap: D('카운터가 하나도 오르지 않았다면 패킷이 FAC의 규칙까지 오지 않은 것입니다. PC의 게이트웨이와 경로를 먼저 보고, 방화벽에서 캡처합니다. 패킷이 왔다면 IP 전달과 다른 표를 봅니다.', 'If no counter moved, the packet never came to FAC’s rules. Look at the PC’s gateway and route first, then capture on the firewall. If the packet did arrive, check IP forwarding and other tables.') },
    { ok: ['fw'], deny: ['srv'], cap: D('허용 카운터가 올랐는데 접속이 안 되면 그 뒤를 봅니다. 서버의 포트, 돌아오는 길입니다.', 'If the allow rule counted and it still fails, look behind it: the port on the server, the way back.') },
  ],
};
const row = (what, cmd, good, next) => ({ what, cmd, good, next });

export default {
  why: D('접속이 안 되면 모두 방화벽을 의심합니다. 하지만 **접속 실패는 방화벽이 막았다는 증거가 아닙니다.** 정책을 이것저것 열어 보기 전에, 어디까지 갔는지 확인하면 고칠 곳이 하나로 좁혀집니다.',
    'When something fails, everybody suspects the firewall. But **a failed connection does not prove that the firewall blocked it.** Before opening policies at random, find out how far the packet came; that leaves one place to fix.'),
  blocks: [
    { t: 'fig', spec: WAY, h: D('어디서 멈췄나', 'Where did it stop?') },
    { t: 'widget', name: 'triage', h: D('"선생님, 인터넷이 안 됩니다"', '"The Internet does not work"'), rows: [
      row(D('클라이언트 설정', 'Client settings'), 'ip addr', D('주소와 `/24`가 그 망의 것', 'address and `/24` belong to this network'), D('주소가 없거나 169.254로 시작하면 DHCP나 케이블, 인터페이스 상태(`UP`)를 봅니다.', 'No address, or one starting with 169.254: look at DHCP, the cable and the state of the interface (`UP`).')),
      row(D('경로와 게이트웨이', 'Route and gateway'), 'ip route; ip neigh', D('`default via`가 맞고 `REACHABLE`이나 `STALE`', '`default via` is right, neighbour `REACHABLE` or `STALE`'), D('`INCOMPLETE`나 `FAILED`면 게이트웨이 주소가 틀렸거나 꺼져 있습니다. 방화벽 정책과는 상관없습니다.', '`INCOMPLETE` or `FAILED`: the gateway address is wrong or the device is off. The policies have nothing to do with it.')),
      row(D('DNS', 'DNS'), 'dig www.example.com', D('`NOERROR`와 주소', '`NOERROR` and an address'), D('IP로는 접속되는지 시험합니다. 되면 DNS 문제입니다. DNS 서버 주소와 53번을 허용하는 정책을 봅니다.', 'Try the IP address. If that works, it is DNS: check the server address and the policy for port 53.')),
      row(D('정책', 'Policy'), 'nft list table inet fac', D('허용 정책의 카운터가 오름', 'the allow policy counts'), D('차단 규칙이나 `fac:sys:fwd-default`가 올랐다면 방화벽이 막은 것입니다. 순서와 빠진 정책을 봅니다.', 'If a block rule or `fac:sys:fwd-default` counted, the firewall blocked it. Check the order and look for a missing policy.')),
      row('NAT', 'conntrack -L -d 203.0.113.60', D('답장 쪽 주소가 방화벽의 바깥 주소', 'the reply goes to the outside address'), D('사설 주소 그대로 나가면 답이 돌아오지 못합니다. SNAT(masquerade)의 나가는 인터페이스를 봅니다.', 'If the private address leaves unchanged, no answer returns. Check the outgoing interface of SNAT (masquerade).')),
      row(D('연결 추적', 'Connection tracking'), 'conntrack -L', D('`ESTABLISHED`', '`ESTABLISHED`'), D('`SYN_SENT`와 `[UNREPLIED]`는 보냈지만 답이 없다는 뜻입니다. 서버와 돌아오는 경로를 봅니다.', '`SYN_SENT` and `[UNREPLIED]`: it was sent and nothing came back. Look at the server and the route back.')),
      row(D('서버', 'Server'), 'ss -tln', D('그 포트에서 `LISTEN`', '`LISTEN` on this port'), D('바로 `Connection refused`가 오면 대개 서버까지 갔지만 그 포트에 프로그램이 없는 것입니다. 방화벽의 reject도 같게 보일 수 있으니 허용 정책의 카운터도 봅니다.', '`Connection refused` at once usually means it reached the server and no program listens there. A firewall’s reject can look the same, so check the counter of the allow policy too.'))],
      after: D('순서는 고정이 아닙니다. 한 사람만 안 되면 PC부터, 모두 안 되면 방화벽과 회선부터, 한 사이트만 안 되면 DNS와 서버부터 봅니다.', 'The order is not fixed. One person: start at the PC. Everybody: start at the firewall and the line. One site: start at DNS and the server.') },
    { t: 'pair', h: D('똑같이 실패했지만 까닭이 다르다', 'Both fail, for different reasons'), of: [
      { ex: '16-04', tone: 'bad', only: [0, 1], h: D('방화벽이 막음: 조용하다가 시간 초과', 'Blocked by the firewall: silence, then a timeout'), says: D('기본 차단 규칙의 카운터가 올랐습니다. 이 포트를 허용하는 정책이 없습니다.', 'The default block counted. No policy allows this port.') },
      { ex: '16-03', tone: 'bad', only: [0, 1], h: D('서버가 거절: 바로 `refused`', 'Refused by the server: `refused` at once'), says: D('허용 정책 10이 올랐으니 방화벽은 통과했습니다. 81번에 프로그램이 없어 서버가 거절했습니다. 단, 방화벽의 `reject`도 이렇게 보일 수 있어 카운터를 봐야 합니다.', 'Allow policy 10 counted, so the firewall let it through. Nothing listens on port 81 and the server refused. A firewall rule with `reject` can look the same, so check the counters.') }] },
  ],
  mistake: { h: D('안 되면 일단 방화벽을 끄거나 모두 허용하기', 'Switching the firewall off "to test"'), p: D('원인을 알 수 없게 되고, 연 채로 잊기 쉽습니다. **한 번에 하나만** 바꾸고, 바꾸기 전과 뒤를 같은 명령으로 견주고, 원인이 아니면 되돌립니다. 정책을 고친 뒤에는 새로 접속해 시험합니다. 이미 열린 연결은 예전 판정으로 남아 있을 수 있습니다(7단원).', 'It hides the cause, and it is easily left open. Change **one thing at a time**, compare before and after with the same command, and undo what was not the cause. After changing a policy test with a new connection; an open one may live on under the old decision (unit 7).') },
  tryit: [
    { q: D('접속이 안 되는데 방화벽의 **어떤 카운터도** 오르지 않습니다. 가장 가능성이 큰 것은?', 'A connection fails and **no counter** of the firewall moves. Most likely:'), options: [D('정책 순서가 틀렸다', 'the policies are in the wrong order'), D('패킷이 방화벽까지 오지 않았다', 'the packet never reached the firewall'), D('로그가 꺼져 있다', 'logging is off')], answer: 1, why: D('방화벽을 지났다면 허용이든 차단이든 어느 하나는 올라야 합니다. PC의 게이트웨이, 케이블, 스위치를 봅니다. 여기서는 게이트웨이 주소가 틀렸습니다.', 'Had it arrived, some rule, allow or block, would have counted. Check gateway, cable and switch. Here the gateway address was wrong.'), proof: '16-02' },
    { q: D('IP 주소로는 사이트가 열리는데 이름으로는 안 됩니다. 정책은 웹(80, 443)만 허용합니다. 고칠 것은?', 'A site opens by IP address but not by name. The policy allows web (80, 443) only. What do you fix?'), options: [D('DNS(53)를 허용하는 정책을 넣는다', 'add a policy for DNS (53)'), D('모든 포트를 허용한다', 'allow all ports'), D('서버를 다시 켠다', 'restart the server')], answer: 0, why: D('DNS 질의가 기본 차단에 걸렸습니다. 정한 DNS 서버의 53번만 엽니다. TCP와 UDP 둘 다 필요합니다.', 'The DNS query hit the default block. Open port 53 to the chosen DNS server only, for both UDP and TCP.'), proof: '16-01' },
    { q: D('"방화벽 로그에 아무것도 없으니 방화벽이 막은 게 아니다. 맞나요?"', '"The firewall log is empty, so the firewall did not block it. Right?"'), why: D('아니요. 그 정책의 로그가 꺼져 있을 수 있고, 양이 많으면 기록을 제한하기도 합니다. 로그가 없다는 것은 증거가 없다는 뜻일 뿐입니다. 규칙의 카운터를 접속 전후로 견주고, 필요하면 방화벽의 양쪽 인터페이스에서 캡처해 들어왔는데 나가지 않았는지 봅니다. 다른 표(Docker, UFW)의 규칙이 막았을 수도 있다고 답합니다.', 'No. That policy may not log, and logs are often rate-limited. An empty log is just no evidence. Compare the counters before and after, and capture on both sides of the firewall: did it come in and not go out? Rules of another table (Docker, UFW) may have dropped it, too.'), proof: '16-05' },
  ],
  screens: [{ page: 'traffic' }, { page: 'sessions' }, { page: 'fwlog' }, { page: 'capture' }, { page: 'simulator' }],
  more: [
    { h: D('사례 10가지: 증상, 증거, 고칠 것', 'Ten cases: symptom, evidence, fix'), of: [{ t: 'table', cols: [D('사례', 'Case'), D('무엇이 증거인가', 'The evidence'), D('고칠 것', 'Fix'), D('실제 결과', 'Real result')], rows: [
      [D('IP는 되고 이름은 안 됨', 'IP works, names do not'), D('`dig` 시간 초과, 기본 차단 카운터', '`dig` times out, default block counts'), D('DNS 허용', 'allow DNS'), '16-01'],
      [D('게이트웨이가 틀림', 'Wrong gateway'), D('카운터 그대로, `INCOMPLETE`', 'counters unchanged, `INCOMPLETE`'), D('PC의 기본 경로', 'default route of the PC'), '16-02'],
      [D('포트가 열려 있지 않음', 'Port not open'), D('바로 `refused`, 허용 카운터', '`refused` at once, allow counts'), D('서버의 프로그램', 'the program on the server'), '16-03'],
      [D('정책이 없음', 'Missing policy'), D('시간 초과, 기본 차단 카운터', 'timeout, default block counts'), D('필요한 만큼만 허용', 'allow just what is needed'), '16-04'],
      [D('정책 순서가 틀림', 'Wrong order'), D('위쪽 차단의 카운터', 'the block above counts'), D('좁은 허용을 위로', 'move the narrow allow up'), D('6단원', 'unit 6')],
      [D('DNAT만 있고 정책이 없음', 'DNAT without a policy'), D('DNAT 카운터와 기본 차단이 함께 오름', 'DNAT and default block both count'), D('**바뀐 주소**로 허용', 'allow **the new address**'), D('8단원', 'unit 8')],
      [D('기존 연결만 됨', 'Only old connections work'), D('기존 세션은 `ESTABLISHED`, 새 접속은 차단', 'old session `ESTABLISHED`, new one blocked'), D('새 연결로 시험', 'test with a new connection'), D('7단원', 'unit 7')],
      [D('로그가 꺼져 있음', 'Logging is off'), D('로그는 없고 카운터는 오름', 'no log, counter moves'), D('그 정책의 로그 켜기', 'switch on logging'), '16-05'],
      [D('돌아오는 길이 다름', 'The way back differs'), D('나가는 패킷만 보이고 `[UNREPLIED]`', 'only outgoing packets, `[UNREPLIED]`'), D('서버의 경로, SNAT', 'route of the server, SNAT'), D('8단원', 'unit 8')],
      [D('다른 도구의 규칙이 막음', 'Another tool blocks it'), D('FAC는 허용, 다른 표의 drop이 오름', 'FAC allows, a drop in another table counts'), D('그 도구에서 고침', 'fix it in that tool'), D('5단원, 17단원', 'units 5, 17')]] }] },
    { h: D('실제 결과: 이름만 안 될 때', 'Real result: only names fail'), of: [{ t: 'cmd', ex: '16-01', hl: 'timed out|drop', says: D('같은 PC에서 IP로는 접속됩니다. 이름을 묻는 53번 질의만 기본 차단에 걸렸습니다.', 'From the same PC the IP address works. Only the query to port 53 hit the default block.') }] },
    { h: D('실제 결과: 방화벽까지 오지 않은 패킷', 'Real result: a packet that never arrives'), of: [{ t: 'cmd', ex: '16-02', only: [1, 2, 4, 5, 6], when: { 1: D('게이트웨이가 틀린 PC', 'The PC with the wrong gateway'), 6: D('게이트웨이를 고친 뒤', 'After correcting the gateway') }, hl: '0 packets|INCOMPLETE', says: D('PC는 시간 초과인데 방화벽의 캡처는 0개이고 카운터도 그대로였습니다. 정책은 하나도 바꾸지 않고 게이트웨이만 고치자 접속됐습니다.', 'The PC timed out while the capture on the firewall saw 0 packets and no counter moved. Correcting the gateway fixed it, without touching a policy.') }] },
    { h: D('실제 결과: 로그가 꺼진 차단 정책', 'Real result: a block policy that does not log'), of: [{ t: 'cmd', ex: '16-05', says: D('정책 5에는 로그 규칙이 없어 로그에는 아무것도 남지 않습니다. 카운터는 올라서 이 정책이 막았다는 것을 보여 줍니다.', 'Policy 5 has no log rule, so nothing appears in the log. Its counter still shows that it did the blocking.') }] },
  ],
  refs: [{ title: 'Ubuntu Server: Configuring networks', url: 'https://ubuntu.com/server/docs/explanation/networking/configuring-networks/', what: D('주소, 게이트웨이, DNS 설정', 'address, gateway, DNS') }, { title: 'tcpdump(1)', url: 'https://www.tcpdump.org/manpages/tcpdump.1.html', what: D('캡처 명령', 'the capture command') }],
  deep: [{ title: 'ip-route(8)', url: 'https://man7.org/linux/man-pages/man8/ip-route.8.html' }, { title: 'conntrack(8)', url: 'https://manpages.debian.org/bookworm/conntrack/conntrack.8.en.html' }],
};
