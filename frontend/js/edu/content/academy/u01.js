/* Unit 01. What a firewall is, where it stands, what it cannot do. */
const N = (id, x, y, ko, en, sub, kind = 'node', w = 120, h = 46) => ({ id, x, y, w, h, label: { ko, en }, sub, kind });
const HOST = {
  title: { ko: '서버 안의 방화벽', en: 'A firewall inside the server' }, w: 640, h: 210,
  boxes: [N('pc', 20, 82, 'PC', 'PC', '192.168.10.10'), { id: 'srv', x: 300, y: 20, w: 320, h: 170, label: '', kind: 'zone' }, N('fw', 322, 82, '호스트 방화벽', 'host firewall', 'ufw, nftables', 'fw', 130), N('web', 490, 40, '웹 서버', 'web server', '80', 'node', 110), N('ssh', 490, 122, 'SSH', 'SSH', '22', 'node', 110)],
  notes: [[312, 38, { ko: '서버 한 대', en: 'one server' }]],
  lines: [[140, 105, 322, 105], [452, 96, 490, 64], [452, 112, 490, 144]],
  frames: [
    { pkt: { x: 220, y: 85, text: '→ :80' }, hl: ['fw'], cap: { ko: '**호스트 방화벽(host-based firewall)**은 컴퓨터 한 대 안에서 그 컴퓨터로 오가는 통신만 검사합니다.', en: 'A **host-based firewall** runs inside one computer and checks only that computer’s own traffic.' } },
    { pkt: { x: 470, y: 60, text: 'accept', tone: 'ok' }, ok: ['web'], cap: { ko: '웹(80)은 허용했으므로 웹 서버까지 갑니다.', en: 'Web (80) is allowed and reaches the web server.' } },
    { pkt: { x: 400, y: 150, text: ':22 drop', tone: 'deny' }, deny: ['ssh'], hl: ['fw'], cap: { ko: 'SSH(22)는 허용하지 않았으므로 막힙니다. 같은 망의 다른 컴퓨터는 이 방화벽이 지켜 주지 않습니다.', en: 'SSH (22) is not allowed and is blocked. Other computers on the network are not protected by this firewall.' } },
  ],
};
const NET = {
  title: { ko: '네트워크 사이의 방화벽', en: 'A firewall between networks' }, w: 640, h: 210,
  boxes: [N('net', 20, 82, '인터넷', 'Internet', { ko: '비신뢰 영역', en: 'untrusted' }), N('fw', 250, 82, '네트워크 방화벽', 'network firewall', 'FAC', 'fw', 140), N('lan', 490, 30, '사무실 PC들', 'office PCs', { ko: '신뢰 영역', en: 'trusted' }), N('srv', 490, 130, '사내 서버', 'internal server', { ko: '신뢰 영역', en: 'trusted' })],
  lines: [[140, 105, 250, 105], [390, 96, 490, 54], [390, 114, 490, 152]],
  frames: [
    { pkt: { x: 440, y: 58, text: 'outbound →' }, hl: ['lan', 'fw'], cap: { ko: '**네트워크 방화벽(network firewall)**은 두 네트워크의 경계(perimeter)에서 지나가는 통신을 검사합니다. 안에서 밖으로 나가는 통신을 **아웃바운드(outbound)**라고 합니다.', en: 'A **network firewall** stands at the border (perimeter) between networks and checks what passes. Traffic going out is **outbound**.' } },
    { pkt: { x: 195, y: 85, text: 'inbound →', tone: 'deny' }, deny: ['fw'], cap: { ko: '밖에서 안으로 들어오는 통신은 **인바운드(inbound)**입니다. 허용한 것이 없으면 여기서 막습니다.', en: 'Traffic coming in is **inbound**. Unless something was allowed, it stops here.' } },
    { pkt: { x: 560, y: 103, text: 'PC ↔ PC', tone: 'warn' }, hl: ['lan', 'srv'], cap: { ko: '같은 네트워크 안에서 PC끼리 하는 통신은 방화벽을 지나지 않습니다. 그래서 이 방화벽은 막을 수 없습니다.', en: 'Traffic between computers on the same network does not pass the firewall, so this firewall cannot block it.' } },
  ],
};
const SEG = {
  title: { ko: '회사 안을 나누는 방화벽', en: 'A firewall that divides the company network' }, w: 640, h: 230,
  boxes: [N('net', 260, 10, '인터넷', 'Internet', null, 'zone', 120, 34), N('fw', 260, 92, '방화벽', 'firewall', null, 'fw', 120, 44), N('lan', 20, 160, '사무실', 'office', 'LAN'), N('dmz', 260, 172, '공개 웹 서버', 'public web', 'DMZ'), N('db', 500, 160, 'DB 서버', 'database', { ko: '내부 서버망', en: 'server network' })],
  lines: [[320, 44, 320, 92], [260, 120, 140, 170], [320, 136, 320, 172], [380, 120, 500, 170]],
  frames: [
    { pkt: { x: 320, y: 68, text: 'north-south' }, hl: ['net', 'fw'], cap: { ko: '회사 안과 밖을 오가는 통신을 **North-South** 트래픽이라고 합니다.', en: 'Traffic between the company and the outside is called **north-south**.' } },
    { pkt: { x: 200, y: 140, text: 'east-west' }, hl: ['lan', 'fw', 'dmz'], cap: { ko: '회사 안의 망끼리 오가는 통신은 **East-West** 트래픽입니다. 망을 나누면 이 통신도 방화벽을 지나갑니다.', en: 'Traffic between networks inside the company is **east-west**. When the networks are separated, it passes the firewall too.' } },
    { pkt: { x: 420, y: 140, text: 'web → DB', tone: 'ok' }, hl: ['fw'], ok: ['dmz', 'db'], cap: { ko: '웹 서버에서 DB로 가는 통신은 필요한 포트 하나만 엽니다. **최소 권한(least privilege)**입니다.', en: 'From the web server to the database only the one port that is needed is open. That is **least privilege**.' } },
    { pkt: { x: 200, y: 140, text: 'web → office', tone: 'deny' }, deny: ['lan'], cap: { ko: '웹 서버가 침해당해도 사무실 PC로는 바로 갈 수 없습니다.', en: 'Even if the web server is broken into, it cannot go straight to the office PCs.' } },
  ],
};
const D = (ko, en) => ({ ko, en });

export default {
  why: D('방화벽은 **정해 둔 규칙에 따라 통신을 허용하거나 막는 장치**입니다. 이것을 접근 통제(access control)라고 합니다. 믿을 수 있는 영역과 믿을 수 없는 영역이 만나는 곳에 두고, 업무에 필요한 통신만 지나가게 합니다.',
    'A firewall **allows or blocks traffic by rules you set**. This is access control. It stands where a trusted and an untrusted area meet, and lets only the traffic that is needed pass.'),
  blocks: [
    { t: 'fig', h: D('방화벽을 두는 세 곳', 'Three places for a firewall'), tabs: [{ label: D('서버 안 (호스트)', 'In a server (host)'), spec: HOST }, { label: D('네트워크 사이', 'Between networks'), spec: NET }, { label: D('회사 안을 나눔', 'Inside the company'), spec: SEG }] },
    { t: 'pair', h: D('나머지를 허용할까, 막을까', 'Allow the rest, or block it?'), p: D('두 방화벽 모두 웹(80)이 됩니다. 아무도 생각하지 않은 22번이 다릅니다.', 'Web (80) works with both firewalls. The difference is port 22, which nobody thought of.'), of: [
      { ex: '01-02', tone: 'ok', only: [4, 5], h: D('기본 차단(default deny): 22번 막힘', 'Default deny: 22 blocked'), says: D('허용한 80번만 지나갔습니다. 나머지는 적지 않아도 막힙니다.', 'Only port 80, which was allowed, passed. The rest is blocked without being listed.') },
      { ex: '01-01', tone: 'bad', only: [3, 4], h: D('기본 허용(default allow): 22번 열림', 'Default allow: 22 open'), says: D('막는 규칙은 위험하다고 적은 23번에만 있습니다(23번은 시험하지 않았습니다). 적지 않은 22번은 그대로 열려 있습니다.', 'The only block rule is for port 23, listed as dangerous (not tried here). Port 22 was not listed and stays open.') }] },
    { t: 'table', h: D('방화벽이 막을 수 있는 것과 없는 것', 'What a firewall can and cannot stop'), cols: [D('상황', 'Situation'), D('방화벽으로', 'With a firewall'), D('까닭', 'Why')], rows: [
      [D('허용하지 않은 포트로 접속', 'A connection to a port that is not allowed'), { tag: 'ok', ko: '막을 수 있음', en: 'can be blocked' }, D('주소, 포트, 프로토콜을 봅니다', 'it sees address, port and protocol')],
      [D('허용한 웹(80)으로 보낸 로그인 공격', 'A login attack over the allowed web port'), { tag: 'off', ko: '못 막음', en: 'not blocked' }, D('주소와 포트는 정상입니다', 'address and port are normal')],
      [D('같은 네트워크의 PC끼리 하는 통신', 'Traffic between PCs on the same network'), { tag: 'off', ko: '못 막음', en: 'not blocked' }, D('네트워크 방화벽을 지나지 않습니다', 'it does not pass the network firewall')],
      [D('훔친 비밀번호로 로그인, USB로 들어온 악성 코드', 'A login with a stolen password, malware on a USB stick'), { tag: 'off', ko: '못 막음', en: 'not blocked' }, D('네트워크 규칙으로는 알 수 없습니다', 'network rules cannot tell')]],
      after: D('그래서 방화벽 하나에 맡기지 않고 계정 관리, 업데이트, 백업, 탐지를 함께 씁니다. 이것이 **심층 방어(defense in depth)**입니다.', 'So you do not rely on the firewall alone: accounts, updates, backups and detection work beside it. This is **defense in depth**.') },
    { t: 'fold', h: D('실제 결과: 허용한 포트로 온 요청의 내용은 보지 않는다', 'Real result: the content of an allowed request is not checked'), of: [{ t: 'cmd', ex: '01-04', only: [4, 5], hl: 'dport 80', says: D('로그인을 추측하는 요청이지만 80번이므로 지나갔습니다. 서버가 스스로 막아야 합니다.', 'The request guesses a login, but it goes to port 80, so it passed. The server has to protect itself.') }] },
  ],
  mistake: { h: D('"방화벽이 있으니 안전하다"고 생각하기', 'Thinking "we have a firewall, so we are safe"'), p: D('방화벽은 허용한 통신 안의 공격을 막지 못합니다. 열어 둔 서비스는 업데이트하고, 비밀번호를 지키고, 로그를 봐야 합니다. 방화벽이 할 일은 **열린 곳의 수를 줄이는 것**입니다.', 'A firewall does not stop an attack inside allowed traffic. Services that are open still need updates, good passwords and someone who reads the logs. The firewall’s job is to **reduce what is open**.') },
  tryit: [
    { q: D('같은 사무실 망의 PC 한 대가 옆 PC를 공격합니다. 인터넷과 사무실 사이의 방화벽은?', 'A PC in the office attacks the PC beside it on the same network. What does the firewall between Internet and office do?'), options: [D('막는다', 'Blocks it'), D('막지 못한다. 통신이 방화벽을 지나지 않는다', 'Nothing. The traffic does not pass it')], answer: 1, why: D('같은 망의 통신은 스위치에서 바로 갑니다. 막으려면 망을 나누거나 PC마다 호스트 방화벽을 켭니다.', 'Traffic on the same network goes directly through the switch. Separate the networks or use a host firewall on each PC.') },
    { q: D('새 서버의 22번을 서버 안의 방화벽이 막고 있습니다. 네트워크 방화벽의 규칙은 비어 있습니다. PC에서 22번에 접속하면?', 'The firewall inside a new server blocks port 22. The network firewall has no rules at all. A PC tries port 22:'), options: [D('접속된다', 'It connects'), D('막힌다', 'It is blocked')], answer: 1, why: D('지나가는 길에 있는 방화벽 가운데 하나라도 막으면 접속은 되지 않습니다. 그래서 두 곳을 모두 확인합니다.', 'If any firewall on the way blocks it, there is no connection. Check both places.'), proof: '01-03' },
    { q: D('"Default Deny는 무엇이고 왜 쓰나요?"', '"What is default deny, and why use it?"'), why: D('허용한다고 적은 것만 지나가고 나머지는 모두 막는 방식입니다. 위험한 것을 모두 적기는 어렵지만, 업무에 필요한 것은 적을 수 있습니다. 새 서비스가 생겨도 허용하기 전에는 닫혀 있습니다. 최소 권한 원칙을 지키는 바탕이라고 덧붙이면 좋습니다. 허용도 필요한 만큼만 좁게 적어야 합니다.', 'Only what is listed as allowed passes; everything else is blocked. Nobody can list all dangers, but you can list what the work needs. A new service stays closed until someone allows it. Add that it is the basis for least privilege; the allows have to be narrow too.'), proof: '01-02' },
  ],
  screens: [{ page: 'policies', what: D('허용할 통신을 적는 곳', 'where allowed traffic is written') }, { page: 'zones', what: D('네트워크를 영역으로 나누는 곳', 'where networks are divided into zones') }],
  more: [
    { h: D('실제 결과: 서버 안의 방화벽만 막을 때', 'Real result: only the firewall inside the server blocks'), of: [{ t: 'cmd', ex: '01-03', only: [2, 3, 4, 5], says: D('네트워크 방화벽의 규칙은 비어 있는데(`출력 없음`) 22번은 막혔습니다. 서버 안의 규칙이 막은 것입니다.', 'The network firewall has no rules (no output), yet port 22 is blocked: the rule inside the server did it.') }] },
    { h: D('호스트 방화벽과 네트워크 방화벽 비교', 'Host and network firewall compared'), of: [{ t: 'table', cols: [D('항목', 'Item'), D('호스트 방화벽', 'Host firewall'), D('네트워크 방화벽', 'Network firewall')], rows: [
      [D('지키는 것', 'Protects'), D('자기 컴퓨터 한 대', 'its own computer'), D('뒤에 있는 네트워크 전체', 'the networks behind it')], [D('검사하는 자리', 'Checks at'), D('INPUT, OUTPUT', 'INPUT, OUTPUT'), D('주로 FORWARD', 'mostly FORWARD')],
      [D('예', 'Example'), 'ufw, firewalld', D('FAC, 회사의 방화벽 장비', 'FAC, a company firewall')], [D('약한 점', 'Weak point'), D('컴퓨터마다 관리해야 함', 'has to be managed on every computer'), D('같은 망 안의 통신은 못 봄', 'does not see traffic inside one network')]] }] },
  ],
  refs: [{ title: 'Ubuntu Security: Firewall', url: 'https://documentation.ubuntu.com/security/security-features/network/firewall/', what: D('서버 한 대의 방화벽', 'the firewall of one server') }, { title: 'NIST SP 800-41 Rev. 1', url: 'https://csrc.nist.gov/pubs/sp/800/41/r1/final', what: D('방화벽의 종류, 배치, 기본 차단', 'types, placement, default deny') }],
  deep: [{ title: 'NIST SP 800-207: Zero Trust Architecture', url: 'https://csrc.nist.gov/pubs/sp/800/207/final' }],
};
