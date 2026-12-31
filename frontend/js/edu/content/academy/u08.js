/* Unit 08. NAT writes other addresses into a packet. Whether it may pass is another question. */
const D = (ko, en) => ({ ko, en });
const B = (id, x, ko, en, sub, kind = 'node') => ({ id, x, y: 30, w: 150, h: 50, label: { ko, en }, sub, kind });
const card = (when, src, dst) => [when, src, dst];
const PANEL = { title: D('패킷에 적힌 주소', 'Addresses in the packet'), cols: [D('언제', 'When'), D('출발지', 'Source'), D('목적지', 'Destination')] };
/** every frame adds one line to the table beside the figure */
const steps = (list) => list.map(({ a, ...f }, n) => ({ ...f, table: { rows: list.slice(0, n + 1).map((x) => x.a), hl: [n] } }));

const DNAT = {
  title: D('포트포워딩(DNAT)', 'Port forwarding (DNAT)'), w: 640, h: 150, table: PANEL,
  boxes: [B('cli', 10, '인터넷 사용자', 'Internet user', '203.0.113.50'), B('fw', 245, '방화벽', 'firewall', '203.0.113.1', 'fw'), B('srv', 480, 'DMZ 웹 서버', 'DMZ web server', '172.16.10.10')],
  lines: [[160, 55, 245, 55], [395, 55, 480, 55]],
  frames: steps([
    { pkt: { x: 200, y: 105, text: '→ 203.0.113.1:80' }, hl: ['cli'], a: card(D('들어올 때', 'Arriving'), '203.0.113.50:51500', '203.0.113.1:80'), cap: D('사용자는 방화벽의 바깥 주소 80번에 접속합니다. 안쪽 주소는 모릅니다.', 'The user connects to port 80 of the outside address. The inside address is unknown to them.') },
    { pkt: { x: 320, y: 105, text: 'DNAT', tone: 'warn' }, hl: ['fw'], a: card(D('DNAT 뒤', 'After DNAT'), '203.0.113.50:51500', '172.16.10.10:8080'), cap: D('**prerouting**에서 목적지만 바뀝니다. 출발지 `203.0.113.50:51500`은 그대로입니다.', 'At **prerouting** only the destination changes. The source `203.0.113.50:51500` stays.') },
    { pkt: { x: 320, y: 105, text: 'policy 30?' }, hl: ['fw'], a: card(D('정책이 볼 때', 'What the policy sees'), '203.0.113.50:51500', '172.16.10.10:8080'), cap: D('그다음 **forward**에서 정책을 봅니다. 정책이 보는 것은 **바뀐 주소와 포트**입니다. 맞는 정책이 없으면 여기서 막힙니다.', 'Then the policies at **forward**. They see the **changed address and port**. Without a matching policy it is blocked here.') },
    { pkt: { x: 440, y: 105, text: '→ :8080', tone: 'ok' }, ok: ['srv'], a: card(D('서버가 볼 때', 'What the server sees'), '203.0.113.50:51500', '172.16.10.10:8080'), cap: D('서버는 실제 사용자의 주소를 봅니다.', 'The server sees the real address of the user.') },
    { pkt: { x: 200, y: 105, text: '← 203.0.113.1:80', tone: 'ok' }, ok: ['cli'], a: card(D('응답이 나갈 때', 'The reply, leaving'), '203.0.113.1:80', '203.0.113.50:51500'), cap: D('응답의 출발지는 conntrack의 기록으로 **되돌려집니다**. 사용자는 자기가 접속한 주소에서 답을 받습니다.', 'conntrack’s record **turns the source of the reply back**. The user gets the answer from the address they asked.') }]),
};
const SNAT = {
  title: D('마스커레이드(SNAT)', 'Masquerade (SNAT)'), w: 640, h: 150, table: PANEL,
  boxes: [B('pc', 10, '사무실 PC', 'office PC', '192.168.10.10'), B('fw', 245, '방화벽', 'firewall', '203.0.113.1', 'fw'), B('web', 480, '인터넷 서버', 'Internet server', '203.0.113.50')],
  lines: [[160, 55, 245, 55], [395, 55, 480, 55]],
  frames: steps([
    { pkt: { x: 200, y: 105, text: '→ 203.0.113.50:80' }, hl: ['pc'], a: card(D('PC에서 나올 때', 'Leaving the PC'), '192.168.10.10:52604', '203.0.113.50:80'), cap: D('PC는 사설 주소(private address)로 보냅니다. 인터넷에는 이 주소로 돌아오는 길이 없습니다.', 'The PC sends from a private address. The Internet has no way back to it.') },
    { pkt: { x: 320, y: 105, text: 'policy 10', tone: 'ok' }, hl: ['fw'], a: card(D('정책이 볼 때', 'What the policy sees'), '192.168.10.10:52604', '203.0.113.50:80'), cap: D('정책은 주소가 바뀌기 **전에** 봅니다. 그래서 정책에는 PC의 원래 주소를 적습니다.', 'The policy looks **before** the source changes, so it is written with the PC’s own address.') },
    { pkt: { x: 440, y: 105, text: 'SNAT', tone: 'warn' }, hl: ['fw', 'web'], a: card(D('나갈 때', 'Leaving the firewall'), '203.0.113.1:52604', '203.0.113.50:80'), cap: D('마지막 **postrouting**에서 출발지가 방화벽 주소로 바뀝니다. 서버는 방화벽만 봅니다.', 'Last, at **postrouting**, the source becomes the address of the firewall. The server sees only the firewall.') },
    { pkt: { x: 200, y: 105, text: '← 192.168.10.10', tone: 'ok' }, ok: ['pc'], a: card(D('응답이 PC로 갈 때', 'The reply, to the PC'), '203.0.113.50:80', '192.168.10.10:52604'), cap: D('응답은 방화벽으로 오고, 기록을 보고 목적지를 PC로 되돌립니다. PC 여러 대가 주소 하나를 쓸 수 있는 것은 포트로 구별하기 때문입니다(PAT, NAPT).', 'The reply comes to the firewall, which turns the destination back to the PC. Many PCs can share one address because ports tell them apart (PAT, NAPT).') }]),
};

export default {
  why: D('**NAT(Network Address Translation)**는 패킷의 주소나 포트를 **다른 값으로 바꿔 적는 일**입니다. 사설 주소를 쓰는 PC가 인터넷에 나가고, 밖의 사용자가 안쪽 서버에 들어올 때 씁니다. 지나가도 되는지는 NAT가 아니라 **정책**이 정합니다.',
    '**NAT (Network Address Translation)** **writes another address or port into a packet**. It lets PCs with private addresses reach the Internet and lets outside users reach a server inside. Whether a packet may pass is decided by the **policy**, not by NAT.'),
  blocks: [
    { t: 'fig', h: D('주소가 어디에서 바뀌나', 'Where the addresses change'), tabs: [{ label: D('밖에서 안으로 (DNAT)', 'From outside in (DNAT)'), spec: DNAT }, { label: D('안에서 밖으로 (SNAT)', 'From inside out (SNAT)'), spec: SNAT }] },
    { t: 'table', h: D('DNAT 전과 후', 'Before and after DNAT'), cols: [D('항목', 'Item'), D('DNAT 전', 'Before DNAT'), D('DNAT 후', 'After DNAT')], rows: [
      [D('출발지', 'Source'), '203.0.113.50:51500', { tag: 'off', ko: '203.0.113.50:51500 (그대로)', en: '203.0.113.50:51500 (same)' }], [D('목적지', 'Destination'), '203.0.113.1:80', { tag: 'ok', ko: '172.16.10.10:8080 (바뀜)', en: '172.16.10.10:8080 (changed)' }]] },
    { t: 'pair', h: D('같은 DNAT, 정책만 다르다', 'The same DNAT, another policy'), of: [
      { ex: '08-02', tone: 'ok', only: [1, 2, 3], h: D('정책 30이 안쪽 주소를 허용: 접속됨', 'Policy 30 allows the inside address: works'), says: D('바깥(`ens33`)에서는 `203.0.113.1.80`, 안쪽(`ens35`)에서는 `172.16.10.10.8080`입니다. 출발지 51500은 같습니다. conntrack 한 줄에 접속한 주소와 실제 서버가 함께 적힙니다.', 'Outside (`ens33`) it is `203.0.113.1.80`, inside (`ens35`) `172.16.10.10.8080`; the source 51500 is the same. One conntrack line holds the address that was asked and the real server.') },
      { ex: '08-03', tone: 'bad', only: [0, 2], hl: 'nat:100|fwd-default"', show: 'curl|nat:100|counter.*fwd-default', h: D('정책이 없음: DNAT가 돼도 막힘', 'No policy: blocked although DNAT worked'), says: D('`fac:nat:100`의 카운터가 올랐으니 주소는 바뀌었습니다. 그러나 허용하는 정책이 없어 `fac:sys:fwd-default`가 막았습니다.', 'The counter of `fac:nat:100` went up, so the address was changed. But no policy allows it, and `fac:sys:fwd-default` blocked it.') }] },
    { t: 'fold', h: D('"DNAT를 설정했는데 왜 접속이 안 되나" 확인 순서', '"DNAT is set up, so why does it not work?" What to check'), of: [
      { t: 'table', cols: [D('확인할 것', 'Check'), D('방법', 'How'), D('아니면', 'If not')], rows: [
        [D('패킷이 방화벽까지 오나', 'Does the packet reach the firewall?'), 'tcpdump -n -i ens33 tcp port 80', D('바깥 경로, 공유기, 통신사 문제', 'the route outside, a router or the provider')], [D('DNAT 카운터가 오르나', 'Does the DNAT counter go up?'), '`fac:nat:100`', D('들어온 인터페이스, 포트, 프로토콜이 다름', 'other interface, port or protocol')],
        [D('바뀐 주소와 포트를 허용하는 정책이 있나', 'Does a policy allow the new address and port?'), '`fac:pol:30`', D('원래 포트(80)를 적은 것이 가장 흔한 실수', 'the old port (80) in the policy is the most common mistake')], [D('서버가 그 포트에서 기다리나', 'Is the server listening on that port?'), 'ss -tln', D('서버 프로그램 문제', 'the program on the server')],
        [D('서버의 응답이 방화벽으로 돌아오나', 'Does the reply come back through the firewall?'), 'ip route', D('서버의 게이트웨이가 다른 곳', 'the gateway of the server points elsewhere')]] },
      { t: 'cmd', ex: '08-04', only: [0, 2], hl: 'pol:30|counter.*fwd-default', h: D('실제 결과: 정책에 원래 포트 80을 적었을 때', 'Real result: the policy names the old port 80'), says: D('정책 30은 80번을 허용하지만 카운터가 0입니다. 정책 앞에 온 패킷은 이미 8080입니다.', 'Policy 30 allows port 80, but its counter is 0: the packet that reaches the policy already says 8080.') }] },
  ],
  mistake: { h: D('NAT가 있으니 방화벽은 없어도 된다고 생각하기', 'Thinking NAT makes a firewall unnecessary'), p: D('NAT는 주소를 바꾸는 기능이고 누가 무엇에 접속해도 되는지는 정하지 않습니다. 나가는 통신은 모두 내보내고, 포트포워딩을 하면 안쪽 서버가 밖에 보입니다. 허용과 차단은 정책으로 정합니다.', 'NAT changes addresses. It does not decide who may connect to what: it lets all outgoing traffic leave, and a port forward shows an inside server to the world. Allowing and blocking is the job of policies.') },
  tryit: [
    { q: D('80번을 `172.16.10.10:8080`으로 넘기는 DNAT가 있습니다. 정책에는 어떤 목적지를 적어야 할까요?', 'A DNAT rule sends port 80 to `172.16.10.10:8080`. Which destination belongs in the policy?'), options: ['203.0.113.1, tcp 80', '172.16.10.10, tcp 8080', '172.16.10.10, tcp 80'], answer: 1, why: D('DNAT는 prerouting에서 먼저 일어나고 정책은 그 뒤 forward에서 봅니다.', 'DNAT happens first, at prerouting; the policy looks later, at forward.'), proof: '08-04' },
    { q: D('접속이 열려 있는 동안 NAT 규칙을 껐습니다. 열린 연결은?', 'A NAT rule is switched off while a connection is open. The open connection:'), options: [D('바로 끊긴다', 'breaks at once'), D('앞의 변환 그대로 이어진다', 'goes on with the translation it had')], answer: 1, why: D('NAT 규칙은 연결의 첫 패킷에서만 보고, 그 뒤에는 conntrack의 기록대로 바꿉니다. 새 접속부터 새 규칙을 씁니다.', 'NAT rules are looked at only for the first packet of a connection; after that conntrack’s record is used. New connections follow the new rules.'), proof: '08-05' },
    { q: D('"NAT가 방화벽을 대신할 수 있나요?"', '"Can NAT replace a firewall?"'), why: D('아니요. NAT는 주소를 바꾸고 방화벽 정책은 허용할지를 정합니다. 마스커레이드만 있으면 밖에서 먼저 들어오기 어려운 것은 맞지만, 그것은 어느 PC로 보낼지 기록이 없어서 생기는 결과이지 검사가 아닙니다. 나가는 통신, 포트포워딩한 서버, 안쪽 망끼리의 통신은 NAT가 막지 않습니다. 그래서 기본 차단 정책을 함께 둡니다.', 'No. NAT changes addresses; the policy decides whether traffic is allowed. With masquerade alone it is hard to connect from outside, but only because there is no record of which PC is meant, not because anything was checked. NAT does not stop outgoing traffic, access to a forwarded server or traffic between inside networks. Add that you keep a default-deny policy beside it.'), proof: '08-06' },
  ],
  screens: [{ page: 'nat' }, { page: 'policies' }, { page: 'sessions', what: D('바뀐 주소가 적힌 기록', 'the record with the changed addresses') }],
  more: [
    { h: D('실제 결과: 나가는 패킷의 출발지 (마스커레이드)', 'Real result: the source of an outgoing packet (masquerade)'), of: [{ t: 'cmd', ex: '08-01', hl: '^IP', says: D('같은 SYN이 `ens34`에서는 `192.168.10.10`, `ens33`에서는 `203.0.113.1`입니다. 포트와 `seq`가 같아 같은 패킷임을 알 수 있습니다. 서버가 본 출발지(`seen_src`)도 방화벽입니다.', 'The same SYN says `192.168.10.10` on `ens34` and `203.0.113.1` on `ens33`. Port and `seq` are equal, so it is the same packet. The server too saw the firewall (`seen_src`).') }] },
    { h: D('실제 결과: 규칙을 바꿔도 열린 연결은 그대로, 마스커레이드는 허용이 아니다', 'Real result: open connections keep their translation; masquerade is not permission'), of: [
      { t: 'cmd', ex: '08-05', only: [0, 1, 2, 3], says: D('마스커레이드를 끈 뒤에도 열린 연결은 two에 답을 받았고, 기록에는 아직 `203.0.113.1`이 있습니다. 새 접속은 사설 주소 그대로 나가서 답이 돌아오지 못했습니다.', 'After masquerade was switched off, the open connection still got an answer to "two" and its record still says `203.0.113.1`. A new connection left with its private address, and no answer could come back.') },
      { t: 'cmd', ex: '08-06', only: [0, 2], show: 'curl|nat:200|counter.*fwd-default', hl: 'fwd-default"', says: D('마스커레이드 규칙이 있어도 SSH는 정책이 없어 막혔습니다. NAT까지 가지도 못해 `fac:nat:200`은 0입니다.', 'Masquerade is on, but SSH has no policy and is blocked. It never got as far as NAT: `fac:nat:200` is 0.') }] },
    { h: D('NAT의 종류와 이름', 'Kinds and names of NAT'), of: [{ t: 'table', cols: [D('이름', 'Name'), D('뜻', 'Meaning'), D('FAC에는', 'In FAC')], rows: [
      ['SNAT', D('출발지를 정해 둔 주소로 바꿈', 'source becomes a fixed address'), D('있음', 'yes')], [D('마스커레이드', 'Masquerade'), D('출발지를 나가는 인터페이스의 주소로 바꿈. 주소가 자주 바뀌는 회선에 알맞음', 'source becomes the address of the outgoing interface; good for lines whose address changes'), D('있음', 'yes')],
      [D('DNAT, 포트포워딩', 'DNAT, port forwarding'), D('목적지를 안쪽 서버로 바꿈', 'destination becomes a server inside'), D('있음', 'yes')], ['PAT, NAPT', D('포트도 함께 써서 여러 대가 주소 하나를 나눠 씀', 'uses ports too, so many share one address'), D('SNAT, 마스커레이드가 이렇게 동작', 'how SNAT and masquerade work')],
      ['Static NAT', D('안쪽 주소 하나와 바깥 주소 하나를 늘 짝지음', 'one inside address always paired with one outside address'), D('전용 기능 없음', 'no function of its own')], ['Dynamic NAT', D('바깥 주소 묶음에서 비어 있는 것을 빌려 줌', 'lends a free address from a pool'), D('없음', 'no')],
      ['Hairpin NAT', D('안쪽 PC가 바깥 주소로 안쪽 서버에 접속할 때 쓰는 변환', 'lets an inside PC reach an inside server by its outside address'), D('전용 기능 없음', 'no function of its own')]],
      after: D('FAC의 NAT는 **IPv4만** 다룹니다. IPv6는 09단원에서 봅니다.', 'NAT in FAC handles **IPv4 only**. Unit 09 is about IPv6.') }] },
  ],
  refs: [{ title: 'nft(8)', url: 'https://www.netfilter.org/projects/nftables/manpage.html', what: D('snat, dnat, masquerade', 'snat, dnat, masquerade') }, { title: 'Linux 2.4 NAT HOWTO', url: 'https://www.netfilter.org/documentation/HOWTO/NAT-HOWTO-3.html', what: D('두 가지 NAT가 일어나는 자리', 'where the two kinds of NAT happen') }],
  deep: [{ title: 'RFC 3022: Traditional NAT', url: 'https://www.rfc-editor.org/rfc/rfc3022.html' }, { title: 'RFC 1918: Private Internets', url: 'https://www.rfc-editor.org/rfc/rfc1918.html' }],
};
