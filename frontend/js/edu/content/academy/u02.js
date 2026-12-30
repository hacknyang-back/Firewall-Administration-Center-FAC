/* Unit 02. What each kind of firewall looks at. */
const D = (ko, en) => ({ ko, en });
const B = (id, x, ko, en, sub) => ({ id, x, y: 24, w: 116, h: 46, label: { ko, en }, sub, kind: 'hook' });
const LOOK = {
  title: D('무엇까지 보고 판단하나', 'How much each one looks at'), pick: true, w: 640, h: 125,
  boxes: [B('ip', 10, 'IP 주소', 'IP address', '203.0.113.50'), B('port', 136, '포트', 'port', 'tcp 80'), B('state', 262, '연결 상태', 'connection', 'established'), B('req', 388, '요청 내용', 'request', 'GET /login'), B('user', 514, '앱, 사용자, 위협', 'app, user, threat', D('앱 이름, 공격 모양', 'name, pattern'))],
  notes: [[10, 100, D('패킷에서 바로 보이는 것', 'visible in the packet itself')], [388, 100, D('통신 내용을 풀어 봐야 아는 것', 'needs a look into the content')]], lines: [[10, 82, 252, 82], [388, 82, 630, 82]],
  frames: [
    { name: D('패킷 필터링', 'Packet filtering'), hl: ['ip', 'port'], cap: D('**패킷 필터링(packet filtering)**: 패킷 하나하나의 주소, 포트, 프로토콜만 봅니다. 앞에 온 패킷은 기억하지 않습니다.', '**Packet filtering**: only address, port and protocol of each packet. It remembers nothing about earlier packets.') },
    { name: D('상태 기반', 'Stateful'), hl: ['ip', 'port', 'state'], cap: D('**상태 기반(stateful)**: 연결을 기억합니다. 내가 시작한 연결의 답인지 알 수 있습니다. FAC의 정책이 이 방식입니다.', '**Stateful**: remembers connections and knows whether a packet answers one of yours. FAC’s policies work this way.') },
    { name: D('프록시', 'Proxy'), hl: ['ip', 'port', 'req'], cap: D('**애플리케이션 프록시(application proxy)**: 통신을 대신 받아 요청 내용을 읽고 서버에 새로 보냅니다. 클라이언트와 서버는 직접 연결되지 않습니다.', '**Application proxy**: takes the request itself, reads it and sends a new one to the server. Client and server are never connected directly.') },
    { name: 'NGFW', hl: ['ip', 'port', 'state', 'req', 'user'], cap: D('**NGFW(차세대 방화벽)**: 상태 기반에 앱 식별, 사용자, 위협 탐지(IPS)를 더해 판단합니다.', '**NGFW (next-generation firewall)**: stateful plus application, user and threat detection (IPS).') },
  ],
};

export default {
  why: D('공격과 업무 방식이 바뀌면서 방화벽이 **판단할 때 보는 정보**가 늘었습니다. 새 기술이 옛 기술을 없앤 것은 아닙니다. 지금의 방화벽도 주소와 포트부터 보고, 필요한 곳에 더 깊은 검사를 더합니다.',
    'As attacks and work changed, firewalls began to use **more information to decide**. New technology did not remove the old: today’s firewalls still start with address and port, and add deeper checks where needed.'),
  blocks: [
    { t: 'fig', spec: LOOK, h: D('방식을 누르면 보는 정보가 켜집니다', 'Press a type to see what it looks at') },
    { t: 'pair', h: D('같은 접속을 패킷 필터링과 상태 기반으로', 'The same connection with both kinds'), p: D('사무실 PC의 웹 접속은 둘 다 됩니다. 다른 것은 **밖에서 출발지 포트를 8080으로 꾸며 PC의 22번에 접속할 때**입니다.', 'Web access of the office PC works with both. The difference: someone **outside connects to port 22 of the PC and sets the source port to 8080**.'), of: [
      { ex: '02-02', tone: 'ok', only: [5, 6], hl: 'established', h: D('상태 기반: 막힘', 'Stateful: blocked'), says: D('PC가 시작한 연결의 답이 아니므로 막혔습니다. 규칙은 "답이면 허용"(`ct state established`) 하나입니다.', 'It does not answer a connection the PC started, so it is blocked. The rule says "accept if it is an answer" (`ct state established`).') },
      { ex: '02-01', tone: 'bad', only: [5, 6], hl: 'sport', h: D('패킷 필터링: 뚫림', 'Packet filtering: gets in'), says: D('웹 서버의 답을 받으려고 "출발지 포트가 80이나 8080이면 허용"이라고 적었더니, 그 포트로 꾸민 접속이 PC의 22번까지 들어왔습니다.', 'To let web answers in, the rule says "accept if the source port is 80 or 8080". A connection that uses this port got to port 22 of the PC.') }] },
    { t: 'table', h: D('방화벽 기술과 판단 기준', 'Firewall technologies and what they decide by'), cols: [D('기술', 'Technology'), D('무엇을 보고 판단하나', 'What it looks at'), D('FAC에는', 'In FAC')], rows: [
      ['Packet Filtering', D('IP, 포트, 프로토콜', 'IP, port, protocol'), D('있음', 'yes')],
      ['Stateful Firewall', D('세션과 연결 상태', 'session and connection state'), D('있음 (정책의 기본)', 'yes (the base of policies)')],
      ['Circuit-level Gateway', D('연결을 맺어도 되는지. 내용은 보지 않음', 'whether a connection may be made; not the content'), D('없음', 'no')],
      ['Application Proxy', D('애플리케이션의 요청', 'the application’s request'), D('없음', 'no')],
      ['NGFW', D('앱, 사용자, 위협', 'application, user, threat'), D('일부: 앱 목록, Suricata. 사용자 구분은 없음', 'partly: app list, Suricata; no users')],
      ['UTM', D('방화벽, IPS, 웹 필터 등 여러 기능을 한 장비에서', 'firewall, IPS, web filter and more in one device'), D('일부', 'partly')],
      ['Cloud Firewall', D('인스턴스, 네트워크, 클라우드의 정책', 'instance, network, cloud policy'), D('없음 (17단원)', 'no (unit 17)')],
      ['Zero Trust', D('위치가 아니라 매 요청의 사용자와 기기. 제품이 아니라 원칙', 'user and device on every request, not the place; a principle, not a product'), D('존을 나누는 부분만', 'only the separation into zones')]],
      after: D('"1세대, 2세대" 같은 구분은 이해를 돕는 말이고 국제 표준은 아닙니다. FAC는 교육용 제품이고 상용 NGFW의 모든 기능을 갖추지 않았습니다.', '"First generation, second generation" helps to explain but is not an international standard. FAC is made for teaching and does not have every function of a commercial NGFW.') },
  ],
  mistake: { h: D('NGFW가 있으니 정책은 넓게 열어도 된다고 생각하기', 'Opening policies wide because there is an NGFW'), p: D('앱 식별과 위협 탐지는 놓칠 수 있고, 암호화된 내용은 풀지 않으면 볼 수 없습니다. 먼저 주소와 포트로 좁게 열고 그 위에 깊은 검사를 더합니다.', 'Application and threat detection can miss things, and encrypted content cannot be read without decrypting it. First open narrowly by address and port, then add deeper checks.') },
  tryit: [
    { q: D('직원이 접속한 웹 서버의 답을 받으려고 "출발지 포트 443이면 모두 허용"을 넣었습니다. 무엇이 문제인가요?', 'To receive web answers someone added "allow everything with source port 443". What is wrong?'), options: [D('출발지 포트를 443으로 정한 외부 접속도 들어온다', 'Outside connections that choose source port 443 get in too'), D('웹 접속이 느려진다', 'Web access becomes slow'), D('문제없다. 443은 암호화된다', 'Nothing. 443 is encrypted')], answer: 0, why: D('출발지 포트는 보내는 쪽이 정합니다. 상태 기반 규칙(`established`)을 쓰면 내가 시작한 연결의 답만 들어옵니다.', 'The sender chooses the source port. With a stateful rule (`established`) only answers to your own connections come in.'), proof: '02-01' },
    { q: D('웹사이트의 로그인 창에 보낸 공격 문장을 막는 데 가장 알맞은 것은?', 'What fits best to stop attack text sent to a website’s login form?'), options: [D('패킷 필터링', 'Packet filtering'), D('라우터', 'A router'), D('WAF', 'A WAF')], answer: 2, why: D('WAF(웹 애플리케이션 방화벽)는 웹 요청의 내용을 봅니다. 주소와 포트는 정상 접속과 같습니다.', 'A WAF (web application firewall) reads web requests. Address and port look like any normal visit.') },
    { q: D('"방화벽과 IPS의 차이는 무엇인가요?"', '"What is the difference between a firewall and an IPS?"'), why: D('방화벽은 주소, 포트, 연결 상태로 통신을 허용할지 정합니다. IPS는 허용된 통신의 내용을 보고 공격 모양과 맞으면 막습니다. 그래서 함께 씁니다. IDS는 알리기만 하고, IPS는 통신이 지나는 길에서 막는다는 것을 덧붙이면 좋습니다.', 'A firewall decides by address, port and connection state whether traffic is allowed. An IPS looks into allowed traffic and blocks what matches an attack. They are used together. Add that an IDS only reports, while an IPS stands in the path and blocks.') },
  ],
  screens: [{ page: 'policies', what: D('상태 기반 정책', 'stateful policies') }, { page: 'appctrl' }, { page: 'ids' }],
  more: [
    { h: D('헷갈리기 쉬운 것과 비교', 'Often confused with a firewall'), of: [{ t: 'table', cols: [D('비교', 'Compared'), D('하는 일의 차이', 'The difference')], rows: [
      ['Router', D('라우터는 패킷을 어디로 보낼지 정하고, 방화벽은 보내도 되는지 정합니다. 한 장비가 둘 다 하기도 합니다', 'a router decides where a packet goes, a firewall whether it may go; one device can do both')],
      ['Proxy', D('프록시는 통신을 대신 맺고, 일반 방화벽은 지나가는 통신을 검사합니다', 'a proxy makes the connection itself; a firewall checks traffic that passes')],
      ['WAF', D('WAF는 웹 요청의 내용만 봅니다. 다른 통신은 방화벽이 맡습니다', 'a WAF reads web requests only; the firewall handles everything else')],
      ['IDS', D('IDS는 공격으로 보이는 통신을 알립니다. 그 패킷을 막지는 않습니다', 'an IDS reports what looks like an attack; it does not stop that packet')],
      ['IPS', D('IPS는 통신이 지나는 길에서 내용을 보고 막습니다', 'an IPS stands in the path, reads the content and blocks')],
      ['VPN', D('VPN은 통신을 암호화해 이어 줍니다. 어디까지 들어올지는 방화벽이 정합니다', 'a VPN encrypts and connects; the firewall decides how far it may go')],
      ['NGFW ↔ UTM', D('겹치는 말입니다. NGFW는 앱과 위협까지 보는 방화벽, UTM은 여러 보안 기능을 묶은 장비를 가리킬 때 씁니다', 'they overlap: NGFW means a firewall that sees apps and threats, UTM a device that bundles many functions')]] }] },
    { h: D('실제 결과: 두 방식의 규칙과 웹 접속', 'Real result: the rules of both, and web access'), of: [{ t: 'cmd', ex: '02-02', only: [2, 3, 4], says: D('마지막 규칙만 다릅니다. 여기서는 포트가 아니라 연결 상태를 봅니다.', 'Only the last rule differs: it looks at the connection, not at a port.') }] },
  ],
  refs: [{ title: 'NIST SP 800-41 Rev. 1', url: 'https://csrc.nist.gov/pubs/sp/800/41/r1/final', what: D('패킷 필터링, 상태 기반, 프록시의 설명', 'packet filtering, stateful inspection, proxies') }, { title: 'NIST SP 800-215', url: 'https://csrc.nist.gov/pubs/sp/800/215/final', what: D('NGFW를 포함한 요즘의 기업 네트워크', 'today’s company networks, with NGFW') }],
  deep: [{ title: 'NIST SP 800-207: Zero Trust Architecture', url: 'https://csrc.nist.gov/pubs/sp/800/207/final' }],
};
