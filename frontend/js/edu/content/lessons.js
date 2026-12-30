/* Learning Center curriculum (ko/en). Each lesson:
 *   id, track, title, summary, sections[{h, p}], diagram (see ../diagram.js),
 *   widget ('subnet' | 'tcpdump' | 'logline'), live[{label, kind, ...}],
 *   quiz[{q, options[], answer, why}], refs[{title, url}], labs[], terms[]
 * Reference URLs are mirrored in references.json (checked by tests/test_content.py). */

import { NEW_LESSONS, TRACKS_V2, upgrade } from './lessons-v2.js';
import { NEW_LESSONS_V3, upgradeV3 } from './lessons-v3.js';

export const TRACKS = [
  { id: 'basics', title: { ko: '네트워크 기초', en: 'Network basics' }, lead: { ko: '패킷이 무엇이고 어떤 경로로 가는지', en: 'What a packet is and which route it takes' } },
  { id: 'firewall', title: { ko: '방화벽의 핵심', en: 'Firewall core' }, lead: { ko: '리눅스 커널이 패킷을 판정하는 방법', en: 'How the Linux kernel decides on packets' } },
  { id: 'services', title: { ko: '보안 서비스', en: 'Security services' }, lead: { ko: 'IPS, DNS 필터, VPN, QoS', en: 'IPS, DNS filtering, VPN, QoS' } },
  { id: 'ops', title: { ko: '운영과 분석', en: 'Operations' }, lead: { ko: '패킷을 잡고 로그를 읽는 법', en: 'Capturing packets and reading logs' } },
];

// shared coordinates for 3-node diagrams
const C = { lx: 20, fx: 245, rx: 470, y: 90, w: 150, hh: 54 };
const tri = (left, mid, right, extra = []) => [
  { id: 'L', x: C.lx, y: C.y, w: C.w, h: C.hh, ...left },
  { id: 'F', x: C.fx, y: C.y, w: C.w, h: C.hh, kind: 'fw', ...mid },
  { id: 'R', x: C.rx, y: C.y, w: C.w, h: C.hh, ...right },
  ...extra,
];
const triLines = [[170, 117, 245, 117], [395, 117, 470, 117]];

/* The order of FAC’s forward chain (compiler/nft.py). The conntrack lesson prints it; tests/test_content.py compares it with
 * the compiled chain. rules = pattern of the rule comments of that step; optional = the rules exist only when it is switched on. */
export const FORWARD_ORDER = [
  { id: 'app', rules: '^fac:app:', optional: true, label: { ko: '앱 제어(켰을 때)', en: 'app control (when on)' } },
  { id: 'dns', rules: '^fac:dns:', optional: true, label: { ko: 'DNS 규칙(켰을 때)', en: 'DNS rules (when on)' } },
  { id: 'block', rules: '^fac:ips:', label: { ko: '격리 목록', en: 'block list' } },
  { id: 'established', rules: '^fac:sys:est$', label: { ko: 'established·related 허용', en: 'established/related accepted' } },
  { id: 'odd', rules: '^fac:sys:(invalid|no-syn)$', label: { ko: '이상한 패킷 버림(invalid, SYN으로 시작하지 않은 TCP)', en: 'odd packets dropped (invalid, TCP that starts without SYN)' } },
  { id: 'policies', rules: '^fac:(log|pol):[0-9]+$', label: { ko: '정책', en: 'policies' } },
  { id: 'default', rules: '^fac:(log|sys):fwd-default$', label: { ko: '기본 동작', en: 'default action' } },
];
const forwardOrder = (lang) => FORWARD_ORDER.map((x) => x.label[lang]).join(' → ');

export const LESSONS = [
  /* ================================================================ basics */
  {
    id: 'osi', track: 'basics', minutes: 8,
    title: { ko: 'OSI/TCP-IP 계층과 패킷 구조', en: 'OSI / TCP-IP layers and packet structure' },
    summary: { ko: '보낼 때 계층마다 헤더를 하나씩 붙이고, 받는 쪽에서 하나씩 뗍니다.', en: 'Each layer adds a header when sending. The receiver removes them one by one.' },
    sections: [
      { h: { ko: '왜 계층인가', en: 'Why layers' }, p: { ko: '각 계층은 바로 아래 계층의 서비스만 이용합니다. 웹 브라우저는 케이블 종류를 몰라도 되고, 이더넷 카드는 HTTP를 몰라도 됩니다. 인터넷이 실제로 쓰는 모델은 4계층 TCP/IP(링크·인터넷·전송·응용)이고, 7계층 OSI는 함께 쓰는 용어입니다. 그래서 "L3 방화벽", "L7 필터" 같은 말이 나옵니다.', en: 'Each layer only uses the service of the one below. A browser does not care about the cable; an Ethernet card does not care about HTTP. The Internet actually runs on the 4-layer TCP/IP model (link, internet, transport, application); the 7-layer OSI model gives the common terms — hence "L3 firewall" or "L7 filter".' } },
      { h: { ko: '방화벽이 보는 것', en: 'What a firewall reads' }, p: { ko: 'FAC 같은 상태 기반 방화벽은 주로 **L3(IP 주소)**와 **L4(프로토콜, 포트)**를 봅니다. 이 다섯 값(출발지 IP, 목적지 IP, 프로토콜, 출발지 포트, 목적지 포트)을 **5-튜플**이라 부릅니다. 이 값으로 연결 하나를 구별합니다.', en: 'A stateful firewall like FAC mostly reads **L3 (IP addresses)** and **L4 (protocol, ports)**. Those five values — source IP, destination IP, protocol, source port, destination port — are the **5-tuple** that identifies a connection.' } },
      { h: { ko: '헤더 크기 감각', en: 'Header sizes' }, p: { ko: 'IPv4 헤더는 옵션 없이 20바이트, TCP 헤더도 옵션 없이 20바이트, UDP 헤더는 8바이트입니다. IP 헤더의 TTL은 라우터를 지날 때마다 1씩 줄어 루프를 막고, Protocol 필드(6=TCP, 17=UDP, 1=ICMP)는 다음 헤더가 무엇인지 알려 줍니다.', en: 'An IPv4 header is 20 bytes without options, TCP is also 20 bytes without options, UDP is 8 bytes. The IP TTL drops by one per router to kill loops, and the Protocol field (6=TCP, 17=UDP, 1=ICMP) says what comes next.' } },
    ],
    diagram: {
      w: 640, h: 276,
      boxes: [
        ...[['L7', { ko: '응용 (HTTP)', en: 'Application (HTTP)' }], ['L4', { ko: '전송 (TCP)', en: 'Transport (TCP)' }], ['L3', { ko: '인터넷 (IP)', en: 'Internet (IP)' }], ['L2', { ko: '링크 (Ethernet)', en: 'Link (Ethernet)' }]]
          .flatMap(([id, label], k) => [
            { id: 's' + id, x: 10, y: 20 + k * 52, w: 150, h: 40, label },
            { id: 'r' + id, x: 480, y: 20 + k * 52, w: 150, h: 40, label },
          ]),
        { id: 'wire', x: 10, y: 238, w: 620, h: 28, label: { ko: '물리 계층: 전기/빛 신호', en: 'Physical: electrical / optical signal' }, kind: 'zone' },
      ],
      lines: [[85, 60, 85, 72], [85, 112, 85, 124], [85, 164, 85, 176], [555, 60, 555, 72], [555, 112, 555, 124], [555, 164, 555, 176], [85, 216, 85, 238], [555, 216, 555, 238]],
      frames: [
        { pkt: { x: 320, y: 40, text: 'GET /' }, hl: ['sL7'], cap: { ko: '브라우저가 `GET /` 요청을 만듭니다. 아직 주소도 포트도 없습니다.', en: 'The browser builds `GET /`. No addresses or ports yet.' } },
        { pkt: { x: 320, y: 92, text: 'TCP 43248→80 | GET /' }, hl: ['sL4'], cap: { ko: 'TCP가 출발지/목적지 **포트**를 붙입니다. 80은 웹 서버, 43248은 운영체제가 고른 임시 포트입니다.', en: 'TCP adds source/destination **ports**: 80 is the web server, 43248 an ephemeral port picked by the OS.' } },
        { pkt: { x: 320, y: 144, text: 'IP 192.168.10.10→203.0.113.50 | TCP | …' }, hl: ['sL3'], cap: { ko: 'IP가 출발지/목적지 **주소**와 TTL을 붙입니다. 이제 5-튜플이 완성됐습니다.', en: 'IP adds source/destination **addresses** and a TTL. The 5-tuple is complete.' } },
        { pkt: { x: 320, y: 196, text: 'ETH | IP | TCP | GET / | FCS' }, hl: ['sL2'], cap: { ko: '이더넷이 MAC 주소와 오류검사(FCS)를 붙여 **프레임**을 만듭니다. MAC은 다음 홉까지만 유효합니다.', en: 'Ethernet adds MAC addresses and a checksum (FCS), making a **frame**. MACs only matter to the next hop.' } },
        { pkt: { x: 320, y: 224, text: '0110 1001 0011 …' }, hl: ['wire'], cap: { ko: '비트가 케이블로 전송됩니다. 방화벽은 이 지점에서 프레임을 받아 IP와 TCP 헤더를 읽고 판정합니다.', en: 'Bits on the wire. A firewall receives the frame here, reads the IP and TCP headers and decides.' } },
        { pkt: { x: 320, y: 144, text: 'IP | TCP | GET /' }, hl: ['rL2', 'rL3'], cap: { ko: '받는 쪽은 반대 순서로 헤더를 뗍니다. 목적지 IP가 자기 것인지 확인하고...', en: 'The receiver removes the headers in reverse order, checking the destination IP is its own...' } },
        { pkt: { x: 320, y: 40, text: 'GET /' }, hl: ['rL4', 'rL7'], ok: ['rL7'], cap: { ko: '목적지 포트 80을 듣는 프로그램(웹서버)에게 `GET /`이 전달됩니다.', en: 'and hands `GET /` to the program listening on port 80.' } },
      ],
    },
    live: [{ kind: 'probe', label: { ko: '진짜 TCP 연결의 5-튜플 보기', en: 'See the 5-tuple of a real TCP connection' }, src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 80 }],
    quiz: [
      { q: { ko: '방화벽 정책이 주로 검사하는 계층 조합은?', en: 'Which layers do firewall policies mostly inspect?' }, options: [{ ko: 'L1과 L2', en: 'L1 and L2' }, { ko: 'L3와 L4', en: 'L3 and L4' }, { ko: 'L7만', en: 'L7 only' }], answer: 1, why: { ko: 'IP 주소(L3)와 프로토콜·포트(L4)로 5-튜플을 만듭니다.', en: 'IP addresses (L3) and protocol/ports (L4) form the 5-tuple.' } },
      { q: { ko: 'UDP 헤더 길이는?', en: 'How long is a UDP header?' }, options: [{ ko: '8바이트', en: '8 bytes' }, { ko: '20바이트', en: '20 bytes' }, { ko: '40바이트', en: '40 bytes' }], answer: 0, why: { ko: 'RFC 768: 포트 2개, 길이, 체크섬 = 16비트 × 4.', en: 'RFC 768: two ports, length, checksum = 4 × 16 bits.' } },
      { q: { ko: 'IP 헤더의 TTL이 하는 일은?', en: 'What does the IP TTL do?' }, options: [{ ko: '암호화', en: 'Encryption' }, { ko: '라우팅 루프에서 패킷이 영원히 돌지 않게 함', en: 'Stops packets circling forever in routing loops' }, { ko: '포트 번호 지정', en: 'Sets the port' }], answer: 1, why: { ko: '라우터마다 1씩 줄고 0이 되면 버려집니다.', en: 'Each router decrements it; at 0 the packet is discarded.' } },
    ],
    refs: [
      { title: 'RFC 1122 — Requirements for Internet Hosts: Communication Layers', url: 'https://www.rfc-editor.org/rfc/rfc1122' },
      { title: 'RFC 791 — Internet Protocol', url: 'https://www.rfc-editor.org/rfc/rfc791' },
      { title: 'RFC 768 — User Datagram Protocol', url: 'https://www.rfc-editor.org/rfc/rfc768' },
      { title: 'RFC 9293 — Transmission Control Protocol', url: 'https://www.rfc-editor.org/rfc/rfc9293' },
    ],
    labs: ['first-ping'], terms: ['packet', 'five-tuple', 'ttl', 'port'],
  },

  {
    id: 'subnet', track: 'basics', minutes: 10, widget: 'subnet',
    title: { ko: 'IP 주소와 서브넷', en: 'IP addressing and subnetting' },
    summary: { ko: '/24 같은 프리픽스 길이는 "앞에서 몇 비트가 네트워크 번호인가"입니다. 나머지 비트가 호스트 자리입니다.', en: 'A prefix length like /24 says how many leading bits are the network number; the rest identify hosts.' },
    sections: [
      { h: { ko: '32비트를 둘로 자르기', en: 'Cutting 32 bits in two' }, p: { ko: 'IPv4 주소는 32비트입니다. `192.168.10.10/24`는 앞 24비트(192.168.10)가 네트워크, 뒤 8비트(.10)가 호스트입니다. 호스트 비트가 모두 0이면 네트워크 주소, 모두 1이면 브로드캐스트 주소라서 /24에서 실제 쓸 수 있는 호스트는 2⁸−2 = 254개입니다.', en: 'IPv4 addresses are 32 bits. In `192.168.10.10/24` the first 24 bits (192.168.10) are the network, the last 8 (.10) the host. All-zero host bits is the network address, all-ones the broadcast, so a /24 has 2⁸−2 = 254 usable hosts.' } },
      { h: { ko: '사설 주소와 문서용 주소', en: 'Private and documentation ranges' }, p: { ko: '`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`은 RFC 1918 사설 주소라 인터넷에서 라우팅되지 않습니다. 그래서 NAT가 필요합니다. 실습망의 "인터넷" 203.0.113.0/24는 RFC 5737의 문서·예제 전용 대역이라 실제 누구의 주소와도 겹치지 않습니다.', en: '`10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16` are RFC 1918 private ranges, not routed on the Internet — which is why NAT exists. The lab "Internet" 203.0.113.0/24 is an RFC 5737 documentation range that never clashes with real hosts.' } },
      { h: { ko: 'FAC에서 쓰는 곳', en: 'Where FAC uses it' }, p: { ko: '주소 객체 `LAN_NET = 192.168.10.0/24`는 nft 규칙 `ip saddr 192.168.10.0/24`가 되고, 커널은 출발지 주소와 마스크를 AND 해서 일치 여부를 봅니다.', en: 'The address object `LAN_NET = 192.168.10.0/24` becomes `ip saddr 192.168.10.0/24`; the kernel ANDs the source with the mask to test membership.' } },
    ],
    diagram: {
      w: 640, h: 250,
      boxes: [
        { id: 'ip', x: 20, y: 16, w: 600, h: 40, label: { ko: '주소', en: 'Address' }, sub: '192.168.10.10' },
        { id: 'mask', x: 20, y: 66, w: 600, h: 40, label: { ko: '마스크 /24', en: 'Mask /24' }, sub: '255.255.255.0' },
        { id: 'net', x: 20, y: 116, w: 290, h: 40, label: { ko: '네트워크', en: 'Network' }, sub: '?' },
        { id: 'bc', x: 330, y: 116, w: 290, h: 40, label: { ko: '브로드캐스트', en: 'Broadcast' }, sub: '?' },
        { id: 'hosts', x: 20, y: 166, w: 600, h: 40, label: { ko: '쓸 수 있는 호스트', en: 'Usable hosts' }, sub: '?' },
      ],
      frames: [
        { hl: ['ip'], cap: { ko: 'LAN 클라이언트의 주소 192.168.10.10/24에서 시작합니다.', en: 'Start with the LAN client: 192.168.10.10/24.' } },
        { hl: ['ip'], subs: { ip: '11000000.10101000.00001010.00001010' }, cap: { ko: '2진수로 보면 32비트입니다.', en: 'In binary it is 32 bits.' } },
        { hl: ['mask'], subs: { ip: '11000000.10101000.00001010.00001010', mask: '11111111.11111111.11111111.00000000' }, cap: { ko: '/24 마스크는 앞 24비트가 1입니다.', en: 'The /24 mask has 24 leading ones.' } },
        { hl: ['net'], subs: { ip: '11000000.10101000.00001010.00001010', mask: '11111111.11111111.11111111.00000000', net: '192.168.10.0' }, cap: { ko: '주소 AND 마스크 = 네트워크 주소 192.168.10.0', en: 'address AND mask = network 192.168.10.0' } },
        { hl: ['bc'], subs: { net: '192.168.10.0', bc: '192.168.10.255' }, cap: { ko: '호스트 비트를 모두 1로 = 브로드캐스트 192.168.10.255', en: 'host bits all ones = broadcast 192.168.10.255' } },
        { hl: ['hosts'], ok: ['hosts'], subs: { net: '192.168.10.0', bc: '192.168.10.255', hosts: '192.168.10.1 – 192.168.10.254 (254)' }, cap: { ko: '그 사이 254개가 호스트 자리. 방화벽 LAN 인터페이스가 .1, 클라이언트가 .10을 씁니다.', en: '254 addresses in between; the firewall LAN interface is .1, the client .10.' } },
      ],
    },
    live: [{ kind: 'routes', label: { ko: 'fac-fw의 연결된 네트워크(/24) 보기', en: 'Show fac-fw connected networks (/24)' } }],
    quiz: [
      { q: { ko: '/26 서브넷의 사용 가능한 호스트 수는?', en: 'Usable hosts in a /26?' }, options: [{ ko: '62', en: '62' }, { ko: '64', en: '64' }, { ko: '126', en: '126' }], answer: 0, why: { ko: '호스트 비트 6개 → 2⁶−2 = 62', en: '6 host bits → 2⁶−2 = 62' } },
      { q: { ko: '다음 중 RFC 1918 사설 주소는?', en: 'Which is RFC 1918 private?' }, options: [{ ko: '172.32.0.1', en: '172.32.0.1' }, { ko: '172.20.5.5', en: '172.20.5.5' }, { ko: '203.0.113.1', en: '203.0.113.1' }], answer: 1, why: { ko: '172.16.0.0/12는 172.16.0.0 ~ 172.31.255.255입니다.', en: '172.16.0.0/12 spans 172.16.0.0 – 172.31.255.255.' } },
      { q: { ko: '192.168.10.77/25의 네트워크 주소는?', en: 'Network address of 192.168.10.77/25?' }, options: [{ ko: '192.168.10.0', en: '192.168.10.0' }, { ko: '192.168.10.64', en: '192.168.10.64' }, { ko: '192.168.10.128', en: '192.168.10.128' }], answer: 0, why: { ko: '/25는 .0–.127과 .128–.255로 나뉩니다. 77은 앞쪽.', en: '/25 splits into .0–.127 and .128–.255; 77 is in the first.' } },
    ],
    refs: [
      { title: 'RFC 4632 — Classless Inter-domain Routing (CIDR)', url: 'https://www.rfc-editor.org/rfc/rfc4632' },
      { title: 'RFC 1918 — Address Allocation for Private Internets', url: 'https://www.rfc-editor.org/rfc/rfc1918' },
      { title: 'RFC 5737 — IPv4 Address Blocks Reserved for Documentation', url: 'https://www.rfc-editor.org/rfc/rfc5737' },
    ],
    labs: ['masquerade'], terms: ['cidr', 'subnet-mask', 'rfc1918'],
  },

  {
    id: 'tcp', track: 'basics', minutes: 9,
    title: { ko: 'TCP 3-way 핸드셰이크와 상태', en: 'TCP handshake and states' },
    summary: { ko: 'TCP는 SYN, SYN-ACK, ACK 패킷 세 개로 연결을 열고, FIN으로 닫으며, 각 단계마다 상태 이름이 있습니다.', en: 'TCP opens with SYN, SYN-ACK, ACK, closes with FINs, and names every stage with a state.' },
    sections: [
      { h: { ko: '연결 열기', en: 'Opening' }, p: { ko: '클라이언트가 SYN을 보내면 SYN-SENT, 서버는 LISTEN에서 SYN을 받아 SYN-ACK를 보내고 SYN-RECEIVED가 됩니다. 클라이언트는 SYN-ACK를 받으면, 서버는 ACK를 받으면 ESTABLISHED가 됩니다. 각자 시작 순서번호(ISN)를 정하고 상대 번호를 확인하는 과정입니다.', en: 'The client sends SYN (SYN-SENT); the listening server answers SYN-ACK (SYN-RECEIVED). The client is ESTABLISHED when it gets the SYN-ACK, the server when it gets the ACK. Each side picks an initial sequence number and acknowledges the other’s.' } },
      { h: { ko: '연결 닫기와 TIME-WAIT', en: 'Closing and TIME-WAIT' }, p: { ko: '먼저 닫는 쪽이 FIN을 보내고, 마지막 ACK를 보낸 뒤 **TIME-WAIT**에서 2×MSL 동안 기다립니다. 늦게 도착한 옛 패킷이 새 연결에 섞이지 않게 하려는 것입니다. conntrack의 TIME_WAIT는 방화벽이 따로 적어 두는 기록입니다. 기본 120초 뒤에 지워집니다.', en: 'The side that closes first sends FIN and, after the last ACK, waits in **TIME-WAIT** for 2×MSL so stray old segments cannot pollute a new connection. TIME_WAIT in conntrack is the firewall’s own record. By default it is deleted after 120 s.' } },
      { h: { ko: '방화벽 관점', en: 'Firewall view' }, p: { ko: 'drop된 SYN에는 아무 응답이 없어 클라이언트가 재전송하다 타임아웃됩니다. 포트가 닫힌 서버는 RST로 즉시 거절합니다. 이 차이로 "막혔는지, 서버가 없는지"를 구별합니다.', en: 'A dropped SYN gets no answer, so the client retransmits and times out. A closed port answers RST immediately. That difference tells "blocked" from "nobody listening".' } },
    ],
    diagram: {
      w: 640, h: 300,
      boxes: [
        { id: 'c', x: 30, y: 10, w: 160, h: 46, label: { ko: '클라이언트', en: 'Client' }, sub: 'CLOSED' },
        { id: 's', x: 450, y: 10, w: 160, h: 46, label: { ko: '서버 :80', en: 'Server :80' }, sub: 'LISTEN' },
      ],
      lines: [[110, 56, 110, 290, 'dash'], [530, 56, 530, 290, 'dash']],
      frames: [
        { hl: ['s'], cap: { ko: '서버는 80번 포트에서 LISTEN 중입니다.', en: 'The server is LISTENing on port 80.' } },
        { pkt: { x: 320, y: 85, text: 'SYN seq=100' }, hl: ['c'], subs: { c: 'SYN-SENT' }, cap: { ko: '클라이언트가 SYN(시작 번호 100)을 보냅니다 → SYN-SENT', en: 'Client sends SYN (seq 100) → SYN-SENT' } },
        { pkt: { x: 320, y: 135, text: 'SYN-ACK seq=300 ack=101', tone: 'info' }, hl: ['s'], subs: { c: 'SYN-SENT', s: 'SYN-RECEIVED' }, cap: { ko: '서버가 SYN-ACK(자기 번호 300, 101을 기다림) → SYN-RECEIVED', en: 'Server answers SYN-ACK (its seq 300, expects 101) → SYN-RECEIVED' } },
        { pkt: { x: 320, y: 185, text: 'ACK ack=301' }, ok: ['c', 's'], subs: { c: 'ESTABLISHED', s: 'ESTABLISHED' }, cap: { ko: 'ACK로 확인 → 양쪽 ESTABLISHED. conntrack은 SYN-ACK를 본 때부터 established로 분류하고, 이 ACK에서 TCP 상태를 ESTABLISHED로 바꾸고 ASSURED를 붙입니다.', en: 'ACK → both ESTABLISHED. conntrack calls it established from the SYN-ACK on. This ACK sets the TCP state ESTABLISHED and the ASSURED flag.' } },
        { pkt: { x: 320, y: 225, text: 'FIN' }, subs: { c: 'FIN-WAIT-1', s: 'ESTABLISHED' }, cap: { ko: '데이터를 주고받은 뒤 클라이언트가 FIN으로 닫기 시작합니다.', en: 'After the data, the client starts closing with FIN.' } },
        { pkt: { x: 320, y: 262, text: 'FIN / ACK', tone: 'info' }, hl: ['c'], subs: { c: 'TIME-WAIT', s: 'CLOSED' }, cap: { ko: '서로 FIN/ACK를 교환하고, 먼저 닫은 클라이언트는 TIME-WAIT에서 2×MSL 동안 기다립니다.', en: 'FIN/ACKs are exchanged; the client that closed first waits 2×MSL in TIME-WAIT.' } },
      ],
    },
    live: [
      { kind: 'probe', label: { ko: '연결 하나 만들기 (TCP 80)', en: 'Open one connection (TCP 80)' }, src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 80 },
      { kind: 'sessions', label: { ko: '상태표에서 TIME_WAIT 찾기', en: 'Find TIME_WAIT in the state table' } },
    ],
    quiz: [
      { q: { ko: '3-way 핸드셰이크의 두 번째 세그먼트는?', en: 'Second segment of the handshake?' }, options: [{ ko: 'ACK', en: 'ACK' }, { ko: 'SYN-ACK', en: 'SYN-ACK' }, { ko: 'FIN', en: 'FIN' }], answer: 1, why: { ko: '서버가 SYN에 대한 ACK와 자기 SYN을 함께 보냅니다.', en: 'The server ACKs the SYN and sends its own SYN together.' } },
      { q: { ko: 'TIME-WAIT 상태에 머무는 쪽은?', en: 'Who sits in TIME-WAIT?' }, options: [{ ko: '먼저 닫은 쪽', en: 'The side that closed first' }, { ko: '항상 서버', en: 'Always the server' }, { ko: '방화벽', en: 'The firewall' }], answer: 0, why: { ko: '능동적으로 닫은(active close) 쪽이 2×MSL 동안 기다립니다.', en: 'The active closer waits 2×MSL.' } },
      { q: { ko: 'SYN에 아무 응답이 없고 타임아웃이 났다. 가장 가능성 높은 원인은?', en: 'A SYN times out with no answer. Most likely?' }, options: [{ ko: '포트가 닫힘(RST)', en: 'Closed port (RST)' }, { ko: '중간에서 drop', en: 'Dropped on the way' }, { ko: '서버 과부하로 FIN', en: 'Server sent FIN' }], answer: 1, why: { ko: '닫힌 포트는 RST로 즉시 거절합니다. 무응답은 drop의 전형입니다.', en: 'A closed port RSTs at once; silence is typical of a drop.' } },
    ],
    refs: [
      { title: 'RFC 9293 — Transmission Control Protocol (TCP)', url: 'https://www.rfc-editor.org/rfc/rfc9293' },
      { title: 'tcp(7) — Linux manual page', url: 'https://man7.org/linux/man-pages/man7/tcp.7.html' },
      { title: 'ss(8) — Linux manual page', url: 'https://man7.org/linux/man-pages/man8/ss.8.html' },
    ],
    labs: ['stateful', 'drop-vs-reject'], terms: ['handshake', 'time-wait', 'rst'],
  },

  {
    id: 'routing', track: 'basics', minutes: 8,
    title: { ko: '라우팅과 경로 조회', en: 'Routing and route lookup' },
    summary: { ko: '라우터는 목적지 주소와 가장 길게 일치하는(가장 구체적인) 경로를 골라 다음 출구를 정합니다.', en: 'A router picks the longest (most specific) matching route for the destination and sends the packet out that way.' },
    sections: [
      { h: { ko: '가장 긴 프리픽스 일치', en: 'Longest prefix match' }, p: { ko: '목적지 203.0.113.50에 대해 `0.0.0.0/0`(기본 경로)과 `203.0.113.0/24`가 둘 다 맞으면 더 구체적인 /24가 선택됩니다. 기본 경로는 다른 경로가 맞지 않을 때 씁니다.', en: 'If both `0.0.0.0/0` (default) and `203.0.113.0/24` match 203.0.113.50, the more specific /24 is chosen. The default route is used when nothing else matches.' } },
      { h: { ko: '방화벽에서 라우팅의 위치', en: 'Where routing sits in a firewall' }, p: { ko: '리눅스에서 경로 조회는 prerouting(DNAT) **다음**에 일어납니다. 그래서 DNAT로 바꾼 목적지를 기준으로 출구 인터페이스가 정해지고, 그 결과(oifname)가 forward 정책의 목적지 존이 됩니다. 확인 명령은 `ip route get <주소>`입니다.', en: 'On Linux the route lookup happens **after** prerouting (DNAT). The egress interface is chosen for the translated destination, and that oifname becomes the destination zone for forward policies. Check it with `ip route get <addr>`.' } },
      { h: { ko: '포워딩 스위치', en: 'The forwarding switch' }, p: { ko: '리눅스는 기본적으로 남의 패킷을 중계하지 않습니다. `net.ipv4.ip_forward=1`이어야 라우터가 됩니다. FAC는 적용 시 이 값을 켭니다.', en: 'Linux does not forward others’ packets by default; `net.ipv4.ip_forward=1` turns it into a router. FAC sets it on apply.' } },
    ],
    diagram: {
      w: 640, h: 250,
      boxes: [
        { id: 'pkt', x: 20, y: 20, w: 190, h: 50, label: { ko: '들어온 패킷', en: 'Incoming packet' }, sub: 'dst 203.0.113.50' },
        { id: 'r1', x: 260, y: 14, w: 360, h: 38, label: '192.168.10.0/24 dev ens34', kind: 'row' },
        { id: 'r2', x: 260, y: 58, w: 360, h: 38, label: '172.16.10.0/24 dev ens35', kind: 'row' },
        { id: 'r3', x: 260, y: 102, w: 360, h: 38, label: '203.0.113.0/24 dev ens33', kind: 'row' },
        { id: 'r4', x: 260, y: 146, w: 360, h: 38, label: 'default via 203.0.113.254 (/0)', kind: 'row' },
        { id: 'out', x: 20, y: 190, w: 190, h: 50, label: { ko: '출구', en: 'Egress' }, sub: '?' },
      ],
      frames: [
        { pkt: { x: 115, y: 92, text: '→ 203.0.113.50' }, hl: ['pkt'], cap: { ko: '목적지 203.0.113.50인 패킷이 도착했습니다. 라우팅 표에서 맞는 경로를 모두 찾고, 그중 프리픽스가 가장 긴 것을 고릅니다.', en: 'A packet for 203.0.113.50 arrives. Find all matching routes in the routing table and pick the longest prefix.' } },
        { pkt: { x: 580, y: 33, text: '✗' }, deny: ['r1'], cap: { ko: 'LAN 대역이 아님', en: 'Not in the LAN range' } },
        { pkt: { x: 580, y: 77, text: '✗' }, deny: ['r1', 'r2'], cap: { ko: 'DMZ 대역도 아님', en: 'Not the DMZ either' } },
        { pkt: { x: 570, y: 121, text: '✓ /24', tone: 'ok' }, deny: ['r1', 'r2'], ok: ['r3'], cap: { ko: '/24로 일치!', en: 'Matches with /24!' } },
        { pkt: { x: 570, y: 165, text: '✓ /0', tone: 'warn' }, deny: ['r1', 'r2'], ok: ['r3'], hl: ['r4'], cap: { ko: '기본 경로(/0)도 일치하지만 더 짧으므로 쓰지 않습니다. **가장 긴 프리픽스**가 선택됩니다. 기본 경로는 예시입니다. 실습 방화벽에는 기본 경로가 없습니다.', en: 'The default (/0) also matches but is shorter, so it is not used. The **longest prefix** is chosen. The default route is an example only: the lab firewall has none.' } },
        { pkt: { x: 115, y: 172, text: 'ens33 (WAN)', tone: 'ok' }, ok: ['r3', 'out'], subs: { out: 'ens33 → zone WAN' }, cap: { ko: '출구는 ens33, 즉 WAN 존. 이제 forward 정책은 "→ WAN" 정책들만 의미가 있습니다.', en: 'Egress ens33, zone WAN. Now only "→ WAN" policies are relevant in forward.' } },
      ],
    },
    live: [
      { kind: 'routes', label: { ko: 'fac-fw 라우팅 표 보기', en: 'Show the fac-fw routing table' } },
      { kind: 'simulate', label: { ko: '시뮬레이터의 routing 단계 보기', en: 'See the simulator routing stage' }, body: { src: '192.168.10.10', dst: '203.0.113.50', proto: 'tcp', dport: 443, in_if: 'ens34' } },
    ],
    quiz: [
      { q: { ko: '10.1.2.3에 대해 10.0.0.0/8과 10.1.0.0/16이 있다. 선택은?', en: '10.1.2.3 with routes 10.0.0.0/8 and 10.1.0.0/16 — which is chosen?' }, options: [{ ko: '10.0.0.0/8', en: '10.0.0.0/8' }, { ko: '10.1.0.0/16', en: '10.1.0.0/16' }, { ko: '둘 다 사용', en: 'Both' }], answer: 1, why: { ko: '더 긴 프리픽스(/16)가 더 구체적입니다.', en: 'The longer prefix (/16) is more specific.' } },
      { q: { ko: '리눅스에서 DNAT와 경로 조회의 순서는?', en: 'On Linux, DNAT vs route lookup order?' }, options: [{ ko: 'DNAT 후 경로 조회', en: 'DNAT, then route lookup' }, { ko: '경로 조회 후 DNAT', en: 'Route lookup, then DNAT' }], answer: 0, why: { ko: 'prerouting 훅(DNAT)이 라우팅 결정보다 먼저입니다.', en: 'The prerouting hook (DNAT) comes before the routing decision.' } },
      { q: { ko: '리눅스가 패킷을 중계하려면 켜야 하는 sysctl은?', en: 'Which sysctl makes Linux forward packets?' }, options: [{ ko: 'net.ipv4.ip_forward', en: 'net.ipv4.ip_forward' }, { ko: 'net.ipv4.tcp_syncookies', en: 'net.ipv4.tcp_syncookies' }, { ko: 'net.core.somaxconn', en: 'net.core.somaxconn' }], answer: 0, why: { ko: 'ip_forward=1일 때만 인터페이스 사이에서 포워딩합니다.', en: 'Only with ip_forward=1 does it forward between interfaces.' } },
    ],
    refs: [
      { title: 'ip-route(8) — Linux manual page', url: 'https://man7.org/linux/man-pages/man8/ip-route.8.html' },
      { title: 'Linux kernel docs — IP sysctl (ip_forward)', url: 'https://docs.kernel.org/networking/ip-sysctl.html' },
      { title: 'Linux Advanced Routing & Traffic Control HOWTO', url: 'https://lartc.org/howto/' },
    ],
    labs: ['sim-vs-real'], terms: ['route', 'default-route', 'lpm'],
  },

  {
    id: 'dns', track: 'services', minutes: 8,
    title: { ko: 'DNS와 DNS 필터링', en: 'DNS and DNS filtering' },
    summary: { ko: 'DNS는 이름을 주소로 바꾸는 시스템입니다. 여러 서버가 나누어 맡습니다. 방화벽은 위험한 이름에 "없음"이라고 답할 수 있습니다.', en: 'DNS is a system that turns names into addresses, run by many servers. A firewall can answer "no such name" for dangerous ones.' },
    sections: [
      { h: { ko: '질의와 응답', en: 'Query and answer' }, p: { ko: '클라이언트는 보통 UDP 53으로 "example.com의 A 레코드?"를 묻고, 리졸버는 캐시에 없으면 루트 → TLD → 권한 서버 순으로 물어 답을 받아 옵니다(RFC 1034/1035). 응답이 크면 TCP 53을 씁니다. 그래서 FAC 기본 정책 10은 DNS(udp)와 DNS_TCP를 둘 다 허용합니다.', en: 'A client asks "A record for example.com?" usually over UDP 53; the resolver asks root, then TLD, then authoritative servers if not cached (RFC 1034/1035). Large answers use TCP 53, which is why default policy 10 allows both DNS (udp) and DNS_TCP.' } },
      { h: { ko: 'DNS 필터링', en: 'DNS filtering' }, p: { ko: 'FAC는 dnsmasq 설정을 생성합니다. 차단 도메인은 `address=/도메인/` 줄이 되어 그 도메인과 모든 하위 도메인에 NXDOMAIN을 돌려줍니다. 접속 자체를 막는 것이 아니라 "주소를 모르게" 하는 방식입니다. FAC의 DNS 필터를 켜면 LAN에서 외부로 가는 53번은 방화벽 리졸버로 돌리고 853번은 거부합니다. DoH(443)는 관리자가 적은 서버 주소만 막습니다. 기본 목록은 비어 있습니다.', en: 'FAC generates a dnsmasq config. Each blocked domain becomes `address=/domain/`, answering NXDOMAIN for it and all subdomains. It hides the address rather than blocking the connection. With FAC’s DNS filter on, port 53 from the LAN to outside goes to the firewall’s resolver and port 853 is rejected. DoH (443) is blocked only for server addresses the administrator lists; the list is empty by default.' } },
    ],
    diagram: {
      w: 640, h: 230,
      boxes: tri({ label: { ko: 'LAN PC', en: 'LAN PC' }, sub: '192.168.10.10' }, { label: { ko: 'FAC + dnsmasq', en: 'FAC + dnsmasq' }, sub: 'udp/53' }, { label: { ko: '상위 리졸버', en: 'Upstream resolver' }, sub: '1.1.1.1' },
        [{ id: 'list', x: 245, y: 170, w: 150, h: 46, label: { ko: '차단 목록', en: 'Block list' }, sub: 'bad.example', kind: 'zone' }]),
      lines: [...triLines, [320, 144, 320, 170, 'dash']],
      frames: [
        { pkt: { x: 95, y: 70, text: 'A? shop.example' }, hl: ['L'], cap: { ko: 'PC가 "shop.example의 주소?"를 묻습니다.', en: 'The PC asks for shop.example.' } },
        { pkt: { x: 320, y: 70, text: 'A? shop.example' }, hl: ['F', 'list'], cap: { ko: 'dnsmasq가 차단 목록을 확인합니다. 해당 없음.', en: 'dnsmasq checks the block list: not listed.' } },
        { pkt: { x: 545, y: 70, text: 'A? shop.example' }, hl: ['R'], cap: { ko: '캐시에 없으니 상위 리졸버에게 묻습니다.', en: 'Not cached, so it asks upstream.' } },
        { pkt: { x: 95, y: 70, text: 'shop.example = 198.51.100.7', tone: 'ok' }, ok: ['L'], cap: { ko: '답을 받아 PC에 전달하고 캐시에 저장합니다.', en: 'The answer goes back to the PC and into the cache.' } },
        { pkt: { x: 320, y: 70, text: 'A? x.bad.example', tone: 'deny' }, deny: ['F'], hl: ['list'], cap: { ko: '이번엔 x.bad.example. 상위 도메인 bad.example이 목록에 있습니다.', en: 'Now x.bad.example; its parent bad.example is listed.' } },
        { pkt: { x: 95, y: 70, text: 'NXDOMAIN', tone: 'deny' }, deny: ['L'], cap: { ko: '"그런 이름 없음" 응답. PC는 접속할 주소를 얻지 못합니다.', en: '"No such name." The PC never learns an address to connect to.' } },
      ],
    },
    live: [
      { kind: 'probe', label: { ko: 'LAN → 인터넷 UDP 53 보내기', en: 'Send UDP 53 from LAN to the Internet' }, src: 'fac-lan', proto: 'udp', dst: '203.0.113.50', port: 53 },
      { kind: 'services', key: 'dnsmasq', label: { ko: '생성된 dnsmasq 설정 보기', en: 'Show the generated dnsmasq config' } },
    ],
    quiz: [
      { q: { ko: 'DNS가 기본으로 쓰는 전송 프로토콜/포트는?', en: 'DNS default transport/port?' }, options: [{ ko: 'UDP 53 (큰 응답은 TCP 53)', en: 'UDP 53 (TCP 53 for large answers)' }, { ko: 'TCP 80', en: 'TCP 80' }, { ko: 'UDP 123', en: 'UDP 123' }], answer: 0, why: { ko: 'RFC 1035: UDP 53, TCP 53 모두 정의.', en: 'RFC 1035 defines both UDP and TCP on 53.' } },
      { q: { ko: 'dnsmasq `address=/bad.example/`의 효과는?', en: 'Effect of dnsmasq `address=/bad.example/`?' }, options: [{ ko: 'bad.example과 하위 도메인에 NXDOMAIN', en: 'NXDOMAIN for bad.example and subdomains' }, { ko: 'TCP 연결 차단', en: 'Blocks TCP connections' }, { ko: '응답을 암호화', en: 'Encrypts answers' }], answer: 0, why: { ko: '도메인 이하 전체에 적용되고 주소를 비워 두면 NXDOMAIN입니다.', en: 'It covers the whole subtree; with no address it answers NXDOMAIN.' } },
      { q: { ko: 'DNS 필터를 우회하기 쉬운 경우는?', en: 'When is DNS filtering easy to bypass?' }, options: [{ ko: '클라이언트가 목록에 없는 DoH 서버를 쓸 때', en: 'When the client uses a DoH server that is not on the list' }, { ko: 'TTL이 짧을 때', en: 'When TTLs are short' }], answer: 0, why: { ko: '53번은 FAC가 자기 리졸버로 돌리지만, DoH는 443 안에 암호화되어 있습니다.', en: 'FAC redirects port 53 to its own resolver, but DoH is encrypted inside 443.' } },
    ],
    refs: [
      { title: 'RFC 1034 — Domain Names: Concepts and Facilities', url: 'https://www.rfc-editor.org/rfc/rfc1034' },
      { title: 'RFC 1035 — Domain Names: Implementation and Specification', url: 'https://www.rfc-editor.org/rfc/rfc1035' },
      { title: 'dnsmasq man page', url: 'https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html' },
    ],
    labs: ['first-ping'], terms: ['dns', 'nxdomain', 'resolver'],
  },

  /* ================================================================ firewall */
  {
    id: 'netfilter', track: 'firewall', minutes: 10,
    title: { ko: 'Netfilter 훅과 패킷 경로', en: 'Netfilter hooks and the packet path' },
    summary: { ko: '리눅스 커널은 패킷 경로 곳곳에 "훅"을 두고, nftables 체인이 그 훅에 걸려 패킷을 검사합니다.', en: 'The Linux kernel places hooks along the packet path; nftables chains attach to those hooks to inspect packets.' },
    sections: [
      { h: { ko: '다섯 개의 IP 훅', en: 'Five IP hooks' }, p: { ko: '**prerouting**(들어오자마자), **input**(방화벽 자신에게 오는 패킷), **forward**(통과하는 패킷), **output**(방화벽이 만든 패킷), **postrouting**(나가기 직전). 이 밖에 인터페이스 단위의 ingress/egress 훅도 있습니다.', en: '**prerouting** (just arrived), **input** (for the firewall itself), **forward** (passing through), **output** (generated locally), **postrouting** (about to leave). There are also per-interface ingress/egress hooks.' } },
      { h: { ko: 'FAC가 쓰는 체인', en: 'Chains FAC uses' }, p: { ko: 'FAC는 `table inet fac` 하나를 만듭니다. 기본 체인은 다섯 개입니다: `prerouting`(type nat, priority dstnat = DNAT), `forward`(type filter = 정책), `input`(관리 접속 보호), `output`, `postrouting`(type nat, priority srcnat = SNAT/마스커레이드). 앱 제어를 켜면 `app_control`, 인라인 IPS를 켜면 `ips`(forward, filter+10), QoS를 켜면 `qos`(postrouting, mangle)가 더 생깁니다. forward에는 정책 말고 격리 목록과 연결 상태 규칙도 있습니다. 통과 트래픽 순서는 prerouting → 라우팅 → forward → postrouting입니다.', en: 'FAC creates one `table inet fac` with five basic chains: `prerouting` (type nat, priority dstnat = DNAT), `forward` (type filter = policies), `input` (protects management), `output`, and `postrouting` (type nat, priority srcnat = SNAT/masquerade). App control adds `app_control`, inline IPS adds `ips` (forward, filter+10), QoS adds `qos` (postrouting, mangle). forward also holds the block list and connection-state rules, not only policies. Transit order: prerouting → routing → forward → postrouting.' } },
      { h: { ko: '원자적 교체', en: 'Atomic replace' }, p: { ko: 'FAC 스크립트는 `table inet fac` / `delete table inet fac` / 새 테이블 정의를 한 파일로 `nft -f`에 넘깁니다. 커널은 한 파일 안의 명령을 하나의 트랜잭션으로 처리하므로 규칙이 반쯤 적용된 순간이 없습니다(nftables 위키는 같은 원리를 `flush table` 예로 설명합니다).', en: 'FAC’s script declares `table inet fac`, deletes it, and redefines it in one file passed to `nft -f`. The kernel handles all commands in one file as a single transaction, so there is never a half-loaded ruleset (the nftables wiki shows the same idea with `flush table`).' } },
    ],
    diagram: {
      w: 640, h: 260,
      boxes: [
        { id: 'in', x: 10, y: 40, w: 80, h: 36, label: { ko: '수신', en: 'in' }, kind: 'zone' },
        { id: 'pre', x: 105, y: 40, w: 110, h: 36, label: 'prerouting', sub: 'DNAT', kind: 'hook' },
        { id: 'rt', x: 230, y: 40, w: 100, h: 36, label: { ko: '라우팅', en: 'routing' }, kind: 'zone' },
        { id: 'fwd', x: 345, y: 40, w: 100, h: 36, label: 'forward', sub: { ko: '정책', en: 'policies' }, kind: 'hook' },
        { id: 'post', x: 460, y: 40, w: 110, h: 36, label: 'postrouting', sub: 'SNAT', kind: 'hook' },
        { id: 'out', x: 585, y: 40, w: 50, h: 36, label: { ko: '송신', en: 'out' }, kind: 'zone' },
        { id: 'inp', x: 230, y: 130, w: 100, h: 36, label: 'input', kind: 'hook' },
        { id: 'proc', x: 230, y: 205, w: 100, h: 40, label: { ko: '로컬 프로세스', en: 'local process' }, kind: 'zone' },
        { id: 'outp', x: 400, y: 205, w: 100, h: 40, label: 'output', kind: 'hook' },
      ],
      lines: [[90, 58, 105, 58], [215, 58, 230, 58], [330, 58, 345, 58], [445, 58, 460, 58], [570, 58, 585, 58], [280, 76, 280, 130], [280, 166, 280, 205], [330, 225, 400, 225], [450, 205, 515, 76]],
      frames: [
        { pkt: { x: 50, y: 20, text: '203.0.113.50 → 203.0.113.1:80' }, hl: ['in'], cap: { ko: '인터넷에서 방화벽 공인 IP 80번으로 패킷이 들어옵니다.', en: 'A packet from the Internet arrives for the firewall’s public IP, port 80.' } },
        { pkt: { x: 160, y: 20, text: '→ 172.16.10.10:8080', tone: 'nat' }, hl: ['pre'], cap: { ko: '**prerouting** 훅: FAC의 DNAT 규칙이 목적지를 172.16.10.10:8080으로 바꿉니다.', en: '**prerouting**: FAC’s DNAT rule rewrites the destination to 172.16.10.10:8080.' } },
        { pkt: { x: 280, y: 20, text: 'dst 172.16.10.10 → ens35' }, hl: ['rt'], cap: { ko: '**라우팅 결정**: 바뀐 목적지를 보고 ens35(DMZ)로 내보내기로 합니다. 자기 주소였다면 input으로 갑니다.', en: '**Routing decision**: the new destination goes out ens35 (DMZ). Had it been a local address, it would go to input.' } },
        { pkt: { x: 395, y: 20, text: 'policy 30 → accept', tone: 'ok' }, hl: ['fwd'], ok: ['fwd'], cap: { ko: '**forward** 훅: 정책을 위에서부터 평가. 정책 30(WAN→DMZ WEB_ALT)이 허용합니다.', en: '**forward**: policies evaluated top-down; policy 30 (WAN→DMZ WEB_ALT) accepts.' } },
        { pkt: { x: 515, y: 20, text: 'no SNAT for DMZ' }, hl: ['post'], cap: { ko: '**postrouting** 훅: 출구가 ens33이 아니므로 마스커레이드는 해당 없음.', en: '**postrouting**: egress is not ens33, so masquerade does not apply.' } },
        { pkt: { x: 280, y: 112, text: 'ssh → 203.0.113.1:22' }, hl: ['rt', 'inp'], cap: { ko: '다른 경우: 방화벽 자신의 SSH(22)로 오는 패킷은 라우팅 후 **input** 체인으로 갑니다.', en: 'Another case: SSH to the firewall itself goes to the **input** chain after routing.' } },
        { pkt: { x: 450, y: 190, text: 'reply from sshd' }, hl: ['proc', 'outp'], cap: { ko: '방화벽 프로세스가 만든 응답은 **output** → postrouting으로 나갑니다.', en: 'Replies generated locally leave via **output** → postrouting.' } },
      ],
    },
    live: [{ kind: 'compile', label: { ko: 'FAC가 만든 체인과 훅 보기', en: 'See FAC chains and hooks' }, match: 'type .* hook' }],
    quiz: [
      { q: { ko: '방화벽을 통과(transit)하는 패킷이 거치는 필터 훅은?', en: 'Which filter hook sees transit packets?' }, options: [{ ko: 'input', en: 'input' }, { ko: 'forward', en: 'forward' }, { ko: 'output', en: 'output' }], answer: 1, why: { ko: '통과 트래픽은 forward, 방화벽 자신 대상은 input.', en: 'Transit goes through forward; traffic for the box itself hits input.' } },
      { q: { ko: 'DNAT는 어느 훅에서?', en: 'Where does DNAT happen?' }, options: [{ ko: 'prerouting', en: 'prerouting' }, { ko: 'postrouting', en: 'postrouting' }, { ko: 'forward', en: 'forward' }], answer: 0, why: { ko: '라우팅 결정 전에 목적지를 바꿔야 올바른 출구가 선택됩니다.', en: 'The destination must change before routing to pick the right egress.' } },
      { q: { ko: 'nft -f로 테이블을 지우고 다시 만드는 스크립트의 장점은?', en: 'Why delete-and-recreate the table in one nft -f file?' }, options: [{ ko: '한 트랜잭션으로 원자적으로 교체', en: 'Atomic replacement in one transaction' }, { ko: '규칙이 더 빨라짐', en: 'Faster rules' }], answer: 0, why: { ko: '중간 상태가 없습니다. 적용하는 동안 규칙이 없는 순간이 없습니다.', en: 'No intermediate state: there is no moment without rules.' } },
    ],
    refs: [
      { title: 'nftables wiki — Netfilter hooks', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks' },
      { title: 'nftables wiki — Configuring chains', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains' },
      { title: 'nft(8) manual', url: 'https://www.netfilter.org/projects/nftables/manpage.html' },
      { title: 'nftables wiki — Atomic rule replacement', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement' },
      { title: 'netfilter.org project', url: 'https://www.netfilter.org/' },
    ],
    labs: ['port-forward', 'sim-vs-real'], terms: ['hook', 'chain', 'nftables'],
  },

  {
    id: 'conntrack', track: 'firewall', minutes: 9,
    title: { ko: '상태 기반 검사와 conntrack', en: 'Stateful inspection and conntrack' },
    summary: { ko: '방화벽은 어떤 주소와 포트가 연결 중인지 기록합니다. 이미 허용된 연결의 패킷은 정책을 다시 보지 않고 통과합니다. 격리 목록과 앱 규칙은 그 전에 검사합니다.', en: 'The firewall records which addresses and ports are connected. Packets of an allowed connection pass without checking the policies again. The block list and app rules are checked first.' },
    sections: [
      { h: { ko: '연결 상태', en: 'Connection states' }, p: { ko: 'conntrack은 패킷을 **new**(아직 응답을 보지 못한 연결. FAC는 SYN으로 시작하지 않은 TCP를 버립니다), **established**(양방향을 본 연결), **related**(관련된 연결, 예: ICMP 오류), **invalid**(어디에도 속하지 않는 이상한 패킷)로 분류합니다. nftables에서는 `ct state`로 매치합니다.', en: 'conntrack classifies packets as **new** (no reply seen yet; FAC drops TCP that does not start with a SYN), **established** (seen both ways), **related** (e.g. ICMP errors about a connection) or **invalid** (fits nothing). nftables matches them with `ct state`.' } },
      { h: { ko: 'established 규칙', en: 'The established rule' }, p: { ko: 'forward 체인에서 `ct state established,related accept`(fac:sys:est)는 정책보다 앞에 있습니다. 그래서 "LAN→WAN 허용" 정책 하나로 응답(WAN→LAN)도 들어옵니다. 정책은 새 연결만 판정합니다. 정책을 바꿔도 이미 열린 연결은 그대로 통과합니다.', en: 'In forward, `ct state established,related accept` (fac:sys:est) comes before the policies. That is why one "LAN→WAN allow" policy also lets replies (WAN→LAN) in. Policies judge only new connections. After a policy change, open connections still pass.' } },
      { h: { ko: 'forward 체인의 순서', en: 'The order of the forward chain' }, p: { ko: `FAC는 forward 체인에서 이 순서로 검사합니다: ${forwardOrder('ko')}. 격리 목록은 established 규칙보다 앞에 있습니다. 그래서 격리 목록에 들어간 주소는 이미 열린 연결도 끊깁니다.`, en: `FAC checks a packet in forward in this order: ${forwardOrder('en')}. The block list comes before the established rule, so an address on the block list also loses connections that are already open.` } },
      { h: { ko: '튜플 두 개', en: 'Two tuples' }, p: { ko: '각 항목은 원래 방향(orig)과 응답 방향(reply) 튜플을 가집니다. NAT가 있으면 두 튜플이 대칭이 아니게 되고, 그 차이가 곧 NAT 변환 내용입니다. 남은 시간이 0이 되면 항목은 지워집니다. 리눅스 커널 기본값은 TCP ESTABLISHED 432000초(5일), TIME_WAIT 120초이고, 장비 설정에 따라 다릅니다(`nf_conntrack_tcp_timeout_established`). 우리 시험 환경(Ubuntu 22.04, 커널 6.8)에서는 새로 열린 TCP 연결이 `conntrack -L`에 431999로 보였습니다.', en: 'Each entry holds an original and a reply tuple. With NAT they stop being mirror images — the difference is the translation. Entries are deleted when their time reaches 0. Linux kernel defaults are 432000 s (5 days) for TCP ESTABLISHED and 120 s for TIME_WAIT. A machine may use other values (`nf_conntrack_tcp_timeout_established`). In our test environment (Ubuntu 22.04, kernel 6.8) a new established TCP connection showed 431999 in `conntrack -L`.' } },
    ],
    diagram: {
      w: 640, h: 240,
      boxes: tri({ label: 'LAN', sub: '192.168.10.10' }, { label: 'FAC', sub: { ko: '상태표: 비어 있음', en: 'state table: empty' } }, { label: { ko: '인터넷', en: 'Internet' }, sub: '203.0.113.50' },
        [{ id: 'pol', x: 245, y: 176, w: 150, h: 44, label: { ko: '정책 평가', en: 'policy check' }, kind: 'zone' }]),
      lines: [...triLines, [320, 144, 320, 176, 'dash']],
      frames: [
        { pkt: { x: 95, y: 70, text: 'SYN :43248→:443' }, hl: ['L'], cap: { ko: 'LAN에서 첫 SYN이 나갑니다. 상태표에 없으니 state **new**.', en: 'The first SYN leaves the LAN. Not in the table, so state **new**.' } },
        { pkt: { x: 320, y: 160, text: 'new → policy 10 ✓', tone: 'ok' }, hl: ['F', 'pol'], cap: { ko: 'new 패킷만 정책 평가로 갑니다. 정책 10이 허용.', en: 'Only new packets go through policies. Policy 10 accepts.' } },
        { pkt: { x: 545, y: 70, text: 'SYN' }, subs: { F: '1 entry (SYN_SENT)' }, cap: { ko: '상태표에 항목이 생깁니다.', en: 'An entry is created.' } },
        { pkt: { x: 320, y: 70, text: 'SYN-ACK (reply)', tone: 'info' }, hl: ['F'], subs: { F: 'established ✓' }, cap: { ko: '응답이 돌아옵니다. WAN→LAN 정책은 없지만 상태표와 일치 → **established** → 통과.', en: 'The reply arrives. No WAN→LAN policy, but it matches the table → **established** → accepted.' } },
        { pkt: { x: 95, y: 70, text: 'SYN-ACK', tone: 'ok' }, ok: ['L'], subs: { F: '1 entry (SYN_RECV)' }, cap: { ko: 'SYN-ACK가 LAN PC에 도착합니다. `ct state`는 established이지만 TCP 상태는 아직 SYN_RECV입니다.', en: 'The SYN-ACK reaches the LAN PC. `ct state` is established, but the TCP state is still SYN_RECV.' } },
        { pkt: { x: 320, y: 70, text: 'ACK', tone: 'ok' }, ok: ['F'], subs: { F: '1 entry (ESTABLISHED)' }, cap: { ko: 'PC의 ACK가 지나가면 TCP 상태가 ESTABLISHED가 되고 ASSURED가 붙습니다. 허용된 연결의 패킷은 정책을 다시 보지 않고 통과합니다. 격리 목록과 앱 규칙은 그 전에 검사합니다.', en: 'After the PC’s ACK the TCP state is ESTABLISHED and the ASSURED flag is set. Packets of an allowed connection pass without checking the policies again. The block list and app rules are checked first.' } },
        { pkt: { x: 320, y: 70, text: 'SYN 203.0.113.50→LAN', tone: 'deny' }, deny: ['F'], subs: { F: 'no entry → new' }, cap: { ko: '인터넷이 먼저 LAN에 새 연결을 시도하면? 상태표에 없음 → new → 허용 정책 없음 → **차단**.', en: 'If the Internet starts a new connection to the LAN: not in the table → new → no policy → **dropped**.' } },
      ],
    },
    live: [
      { kind: 'probe', label: { ko: '연결 만들기', en: 'Make a connection' }, src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 443 },
      { kind: 'sessions', label: { ko: 'conntrack 상태표 보기', en: 'Show the conntrack table' } },
      { kind: 'counters', label: { ko: 'fac:sys:est 카운터 보기', en: 'Show fac:sys:est counter' }, match: 'fac:sys:est|fac:pol:10' },
    ],
    quiz: [
      { q: { ko: '정책 평가를 거치는 패킷은?', en: 'Which packets go through policy evaluation?' }, options: [{ ko: '모든 패킷', en: 'Every packet' }, { ko: '새 연결의 패킷(new)', en: 'Packets of a new connection (new)' }, { ko: '응답 패킷만', en: 'Replies only' }], answer: 1, why: { ko: 'established/related는 정책보다 앞에 있는 fac:sys:est 규칙이 허용합니다.', en: 'established/related are accepted by fac:sys:est, which comes before the policies.' } },
      { q: { ko: 'ICMP "목적지 도달 불가" 오류가 기존 연결에 대한 것이라면 state는?', en: 'An ICMP unreachable about an existing connection is…' }, options: [{ ko: 'new', en: 'new' }, { ko: 'related', en: 'related' }, { ko: 'invalid', en: 'invalid' }], answer: 1, why: { ko: '기존 연결과 관련된 패킷은 related입니다.', en: 'Packets tied to an existing connection are related.' } },
      { q: { ko: 'conntrack에서 orig와 reply 튜플이 대칭이 아니라면?', en: 'If orig and reply tuples are not mirror images…' }, options: [{ ko: 'NAT가 적용됐다', en: 'NAT was applied' }, { ko: '연결이 깨졌다', en: 'The connection is broken' }], answer: 0, why: { ko: '그 차이가 SNAT/DNAT 변환 내용입니다.', en: 'The difference is the SNAT/DNAT translation.' } },
    ],
    refs: [
      { title: 'nftables wiki — Matching connection tracking stateful metainformation', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation' },
      { title: 'conntrack-tools user manual', url: 'https://conntrack-tools.netfilter.org/manual.html' },
      { title: 'Linux kernel docs — Netfilter conntrack sysctl', url: 'https://docs.kernel.org/networking/nf_conntrack-sysctl.html' },
    ],
    labs: ['stateful', 'first-ping'], terms: ['conntrack', 'established', 'stateful'],
  },

  {
    id: 'policy', track: 'firewall', minutes: 10,
    title: { ko: '방화벽 정책, 존, 첫 일치', en: 'Firewall policies, zones and first match' },
    summary: { ko: '정책은 "어느 존에서 어느 존으로, 누가 누구에게, 어떤 서비스를"을 묻고 위에서부터 처음 맞는 하나가 결정합니다.', en: 'A policy asks "from which zone to which, who to whom, which service", and the first match from the top decides.' },
    sections: [
      { h: { ko: '존', en: 'Zones' }, p: { ko: '존은 인터페이스 묶음에 이름을 붙인 것입니다(WAN=ens33, LAN=ens34, DMZ=ens35). 정책의 존 조건은 nft에서 `iifname`/`oifname`이 됩니다. 신뢰 수준이 다른 영역을 나누고, 방향마다 따로 허용하는 것이 **최소 권한** 설계입니다.', en: 'A zone names a group of interfaces (WAN=ens33, LAN=ens34, DMZ=ens35). Zone conditions compile to `iifname`/`oifname`. Separating trust levels and allowing each direction explicitly is **least privilege**.' } },
      { h: { ko: '첫 일치와 기본 차단', en: 'First match and default deny' }, p: { ko: '정책은 위에서 아래로 평가되고, 정책 중에서는 처음 맞는 것이 결정합니다. 앱 규칙, DNS 차단, 격리 목록은 정책보다 먼저, 인라인 IPS는 허용된 뒤에 검사합니다. 맞는 정책이 없으면 기본 동작(`fac:sys:fwd-default`, 기본값 drop)을 합니다. 그래서 넓은 허용 아래에 둔 좁은 차단은 실행되지 않는 **섀도잉** 규칙이 됩니다.', en: 'Policies are evaluated top-down. Among policies, the first match decides. App rules, DNS blocking and the block list are checked before them; inline IPS after an accept. If no policy matches, the default action applies (`fac:sys:fwd-default`, drop by default). A narrow deny placed below a broad allow is **shadowed** and never fires.' } },
      { h: { ko: 'drop vs reject', en: 'drop vs reject' }, p: { ko: 'drop은 응답 없이 버리고, reject는 ICMP 오류(FAC: `reject with icmpx admin-prohibited`)로 즉시 알려 줍니다. 외부에는 정보를 덜 주는 drop, 내부에는 장애 분석이 쉬운 reject가 흔한 선택입니다.', en: 'drop discards without an answer; reject answers immediately with an ICMP error (FAC: `reject with icmpx admin-prohibited`). drop toward the outside reveals less; reject inside makes troubleshooting faster.' } },
    ],
    diagram: {
      w: 640, h: 314,
      boxes: [
        { id: 'p', x: 20, y: 250, w: 210, h: 54, label: { ko: '새 연결', en: 'New connection' }, sub: 'LAN→WAN tcp/22' },
        { id: 'r10', x: 260, y: 12, w: 360, h: 40, label: '10  LAN→WAN  HTTP,HTTPS,DNS,DNS_TCP,PING accept', kind: 'row' },
        { id: 'r20', x: 260, y: 58, w: 360, h: 40, label: '20  LAN→DMZ  SSH,HTTP,WEB_ALT,PING  accept', kind: 'row' },
        { id: 'r30', x: 260, y: 104, w: 360, h: 40, label: '30  WAN→DMZ  WEB_ALT  accept', kind: 'row' },
        { id: 'r90', x: 260, y: 150, w: 360, h: 40, label: '90  DMZ→LAN  any  drop', kind: 'row' },
        { id: 'def', x: 260, y: 200, w: 360, h: 40, label: 'fac:sys:fwd-default  drop', kind: 'row', tone: 'deny' },
      ],
      frames: [
        { pkt: { x: 125, y: 236, text: 'tcp/22 LAN→WAN' }, hl: ['p'], cap: { ko: 'LAN에서 인터넷으로 SSH(22) 새 연결.', en: 'A new SSH (22) connection from LAN to the Internet.' } },
        { pkt: { x: 125, y: 32, text: { ko: '존 OK, 서비스 ✗', en: 'zones OK, service ✗' } }, deny: ['r10'], cap: { ko: '정책 10: 존은 맞지만 22는 서비스 목록에 없음 → 다음.', en: 'Policy 10: zones match but 22 is not in its services → next.' } },
        { pkt: { x: 125, y: 78, text: { ko: '목적지 존 ✗', en: 'dst zone ✗' } }, deny: ['r10', 'r20'], cap: { ko: '정책 20: 목적지 존이 DMZ가 아님 → 다음.', en: 'Policy 20: destination zone is not DMZ → next.' } },
        { pkt: { x: 125, y: 124, text: { ko: '출발 존 ✗', en: 'src zone ✗' } }, deny: ['r10', 'r20', 'r30'], cap: { ko: '정책 30: 출발 존이 WAN이 아님 → 다음.', en: 'Policy 30: source zone is not WAN → next.' } },
        { pkt: { x: 125, y: 170, text: { ko: '출발 존 ✗', en: 'src zone ✗' } }, deny: ['r10', 'r20', 'r30', 'r90'], cap: { ko: '정책 90: DMZ→LAN 아님 → 다음.', en: 'Policy 90: not DMZ→LAN → next.' } },
        { pkt: { x: 125, y: 220, text: 'DROP', tone: 'deny' }, deny: ['r10', 'r20', 'r30', 'r90', 'def'], cap: { ko: '아무것도 안 맞음 → **기본 차단**.', en: 'Nothing matched → **default drop**.' } },
        { pkt: { x: 125, y: 32, text: 'tcp/80 → ACCEPT', tone: 'ok' }, ok: ['r10'], subs: { p: 'LAN→WAN tcp/80' }, cap: { ko: '같은 출발지라도 tcp/80이면 정책 10에서 곧바로 허용, 아래 정책은 보지도 않습니다.', en: 'The same host on tcp/80 is accepted by policy 10 at once; later policies are never consulted.' } },
      ],
    },
    live: [
      { kind: 'simulate', label: { ko: '시뮬레이터: 정책별 불일치 이유 보기', en: 'Simulator: why each policy did not match' }, body: { src: '192.168.10.10', dst: '203.0.113.50', proto: 'tcp', dport: 22, in_if: 'ens34' }, showEval: true },
      { kind: 'probe', label: { ko: '실제로 보내 보기 (tcp/22)', en: 'Send it for real (tcp/22)' }, src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 22 },
    ],
    quiz: [
      { q: { ko: '정책 10(any 허용) 아래의 정책 11(특정 차단)은?', en: 'Policy 11 (specific deny) below policy 10 (allow any)…' }, options: [{ ko: '항상 먼저 실행', en: 'Always runs first' }, { ko: '섀도잉되어 실행되지 않음', en: 'Is shadowed and never fires' }, { ko: '둘이 합쳐짐', en: 'Merges with 10' }], answer: 1, why: { ko: '처음 맞는 정책이 결정하므로 10에서 끝납니다.', en: 'The first match decides, so evaluation stops at 10.' } },
      { q: { ko: '정책이 하나도 맞지 않으면 FAC는?', en: 'If no policy matches, FAC…' }, options: [{ ko: '허용', en: 'accepts' }, { ko: '기본 정책(drop)', en: 'applies the default (drop)' }], answer: 1, why: { ko: 'default_forward_policy가 drop이면 fac:sys:fwd-default가 버립니다.', en: 'With default_forward_policy=drop, fac:sys:fwd-default discards it.' } },
      { q: { ko: '존 조건은 nft에서 무엇으로 컴파일될까?', en: 'Zone conditions compile to…' }, options: [{ ko: 'iifname / oifname', en: 'iifname / oifname' }, { ko: 'ip saddr', en: 'ip saddr' }, { ko: 'ct state', en: 'ct state' }], answer: 0, why: { ko: '존 = 인터페이스 묶음.', en: 'A zone is a set of interfaces.' } },
    ],
    refs: [
      { title: 'NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy', url: 'https://csrc.nist.gov/pubs/sp/800/41/r1/final' },
      { title: 'nftables wiki — Simple rule management', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Simple_rule_management' },
      { title: 'nftables wiki — Quick reference: nftables in 10 minutes', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes' },
    ],
    labs: ['default-deny', 'policy-order', 'zone-isolation', 'drop-vs-reject'], terms: ['zone', 'first-match', 'default-deny', 'shadowing'],
  },

  {
    id: 'objects', track: 'firewall', minutes: 7,
    title: { ko: '주소 객체와 서비스 객체', en: 'Address and service objects' },
    summary: { ko: '숫자 대신 이름을 쓰면 정책이 읽히고, 한 곳만 고쳐도 모든 정책에 반영됩니다. FAC는 이름을 nft 집합으로 펼칩니다.', en: 'Names instead of numbers make policies readable and changeable in one place. FAC expands names into nft sets.' },
    sections: [
      { h: { ko: '주소 객체', en: 'Address objects' }, p: { ko: '종류는 host(한 주소), network(CIDR), range(시작-끝), group(다른 객체 묶음)입니다. 예: 네트워크 객체 `RFC1918`에는 사설 대역 세 개가 들어 있습니다. 컴파일하면 `ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }` 같은 익명 집합이 됩니다.', en: 'Types are host, network (CIDR), range (start-end) and group (other objects). `RFC1918` holds the three private ranges and compiles to an anonymous set: `ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }`.' } },
      { h: { ko: '서비스 객체', en: 'Service objects' }, p: { ko: '서비스는 프로토콜과 포트입니다(HTTP = tcp/80). 여러 서비스를 쓰면 FAC가 프로토콜별로 묶어 `tcp dport { 80, 443, 53 }` 한 줄과 `udp dport 53` 한 줄로 만듭니다. PING은 icmp 규칙 한 줄이 더 생깁니다. 프로토콜이 any이고 포트가 있으면 TCP와 UDP의 그 포트를 뜻합니다. IPv4 주소만 있는 객체는 IPv6에 맞지 않습니다. 포트 번호의 공식 이름은 IANA 레지스트리가 관리합니다.', en: 'A service is a protocol plus ports (HTTP = tcp/80). Several services are grouped per protocol into one `tcp dport { 80, 443, 53 }` line and one `udp dport 53` line. PING adds one icmp line. Protocol any with ports means TCP and UDP on those ports. An object with only IPv4 addresses does not match IPv6. Official port names live in the IANA registry.' } },
    ],
    diagram: {
      w: 640, h: 230,
      boxes: [
        { id: 'a', x: 20, y: 20, w: 210, h: 50, label: 'RFC1918 (network)', sub: '3 networks' },
        { id: 's', x: 20, y: 90, w: 210, h: 50, label: 'HTTP, HTTPS, DNS, DNS_TCP', sub: 'services' },
        { id: 'p', x: 20, y: 160, w: 210, h: 50, label: { ko: '정책 10', en: 'Policy 10' }, sub: 'LAN_NET → any' },
        { id: 'n', x: 280, y: 20, w: 340, h: 50, label: 'ip saddr { … }', sub: '' , kind: 'row' },
        { id: 't', x: 280, y: 90, w: 340, h: 50, label: 'tcp dport { … }', sub: '', kind: 'row' },
        { id: 'r', x: 280, y: 160, w: 340, h: 50, label: 'nft rule', sub: '', kind: 'row' },
      ],
      lines: [[230, 45, 280, 45], [230, 115, 280, 115], [230, 185, 280, 185]],
      frames: [
        { hl: ['a'], cap: { ko: '네트워크 객체 RFC1918에는 대역 세 개가 들어 있습니다.', en: 'The network object RFC1918 holds three ranges.' } },
        { hl: ['a', 'n'], subs: { n: '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }' }, cap: { ko: '컴파일러가 세 값을 nft 익명 집합 하나로 만듭니다. 집합 조회는 규칙 여러 개보다 빠릅니다.', en: 'The compiler turns the three values into one nft anonymous set — one lookup instead of many rules.' } },
        { hl: ['s', 't'], subs: { n: '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }', t: 'tcp dport { 80, 443, 53 } | udp dport 53' }, cap: { ko: '서비스는 프로토콜별로 묶입니다. DNS(udp)는 별도 줄.', en: 'Services are grouped per protocol; DNS (udp) gets its own line.' } },
        { hl: ['p', 'r'], ok: ['r'], subs: { n: '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }', t: 'tcp dport { 80, 443, 53 } | udp dport 53', r: 'iifname "ens34" oifname "ens33" ip saddr 192.168.10.0/24 tcp dport {…} accept' }, cap: { ko: '정책 10 = 존 + 주소 + 서비스. 각 줄에 `comment "fac:pol:10"`이 붙어 카운터를 정책으로 되돌려 연결합니다.', en: 'Policy 10 = zones + addresses + services. Each line carries `comment "fac:pol:10"` so counters map back to the policy.' } },
      ],
    },
    live: [{ kind: 'compile', label: { ko: '정책 10과 NAT 200의 컴파일 결과', en: 'Compiled policy 10 and NAT 200' }, match: 'fac:pol:10|fac:nat:200' }],
    quiz: [
      { q: { ko: '여러 대역을 한 이름으로 묶는 객체 종류는?', en: 'Which object type bundles several ranges under one name?' }, options: [{ ko: 'host', en: 'host' }, { ko: 'group', en: 'group' }, { ko: 'range', en: 'range' }], answer: 1, why: { ko: 'group은 다른 객체들의 묶음입니다.', en: 'A group bundles other objects.' } },
      { q: { ko: 'HTTP, HTTPS, DNS(udp)를 한 정책에 넣으면 nft 규칙은 최소 몇 줄?', en: 'HTTP, HTTPS and DNS(udp) in one policy → at least how many nft lines?' }, options: [{ ko: '1', en: '1' }, { ko: '2', en: '2' }, { ko: '3', en: '3' }], answer: 1, why: { ko: 'tcp 한 줄 {80,443} + udp 한 줄 53.', en: 'One tcp line {80,443} + one udp line 53.' } },
      { q: { ko: '객체를 쓰는 가장 큰 운영상 이점은?', en: 'Biggest operational win of objects?' }, options: [{ ko: '한 곳 수정으로 모든 정책 반영', en: 'Change once, every policy follows' }, { ko: '패킷이 암호화됨', en: 'Packets get encrypted' }], answer: 0, why: { ko: '중복과 오타가 줄어듭니다.', en: 'Less duplication, fewer typos.' } },
    ],
    refs: [
      { title: 'nftables wiki — Sets', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Sets' },
      { title: 'IANA Service Name and Transport Protocol Port Number Registry', url: 'https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml' },
    ],
    labs: ['first-policy'], terms: ['address-object', 'service-object', 'nft-set'],
  },

  {
    id: 'nat', track: 'firewall', minutes: 10,
    title: { ko: 'NAT: SNAT, 마스커레이드, DNAT', en: 'NAT: SNAT, masquerade, DNAT' },
    summary: { ko: 'SNAT는 나가는 패킷의 출발지를, DNAT는 들어오는 패킷의 목적지를 바꿉니다. 응답은 conntrack이 자동으로 되돌립니다.', en: 'SNAT rewrites the source of outgoing packets, DNAT the destination of incoming ones. conntrack reverses it for replies automatically.' },
    sections: [
      { h: { ko: 'SNAT와 마스커레이드', en: 'SNAT and masquerade' }, p: { ko: 'postrouting에서 출발지를 바꿉니다. SNAT는 고정 주소로, **마스커레이드**는 나가는 인터페이스의 현재 주소로 바꿔 DHCP로 주소가 바뀌는 회선에 맞습니다. 많은 내부 호스트가 주소 하나를 공유하므로 포트로 구분하는 NAPT(RFC 3022)입니다. FAC의 NAT 규칙은 IPv4만 다룹니다.', en: 'Rewrites the source in postrouting. SNAT uses a fixed address; **masquerade** uses the egress interface’s current address, ideal for DHCP uplinks. Many hosts share one address and are told apart by port: NAPT (RFC 3022). FAC NAT rules handle IPv4 only.' } },
      { h: { ko: 'DNAT (포트포워딩)', en: 'DNAT (port forwarding)' }, p: { ko: 'prerouting에서 목적지를 바꿉니다. FAC 기본 규칙 100은 ens33의 tcp/80을 172.16.10.10:8080으로 보냅니다. 주의: 변환 **후** 주소로 forward 정책이 평가되므로 "WAN→DMZ, WEB_SRV, WEB_ALT(8080)" 정책 30이 함께 있어야 합니다.', en: 'Rewrites the destination in prerouting. Default rule 100 sends ens33 tcp/80 to 172.16.10.10:8080. Forward policies see the **translated** address, so policy 30 (WAN→DMZ, WEB_SRV, WEB_ALT 8080) must exist too.' } },
      { h: { ko: '응답은 자동', en: 'Replies are automatic' }, p: { ko: '연결의 첫 패킷만 NAT 규칙을 거치고, 이후 패킷과 응답은 conntrack 항목에 기록된 변환을 그대로(또는 거꾸로) 적용합니다. 그래서 "역방향 NAT 규칙"을 따로 쓸 필요가 없습니다.', en: 'Only the first packet traverses NAT rules; later packets and replies reuse (or reverse) the translation stored in the conntrack entry. No "reverse NAT rule" is needed.' } },
    ],
    diagram: {
      w: 640, h: 240,
      boxes: tri({ label: 'LAN PC', sub: '192.168.10.10' }, { label: 'FAC', sub: 'ens33 203.0.113.1' }, { label: { ko: '인터넷 서버', en: 'Internet server' }, sub: '203.0.113.50' },
        [{ id: 'ct', x: 110, y: 170, w: 420, h: 50, label: 'conntrack', sub: '—', kind: 'zone' }]),
      lines: [...triLines, [320, 144, 320, 170, 'dash']],
      frames: [
        { pkt: { x: 95, y: 70, text: '192.168.10.10:43248 → 203.0.113.50:80' }, hl: ['L'], cap: { ko: 'LAN PC가 사설 주소로 보냅니다.', en: 'The LAN PC sends from its private address.' } },
        { pkt: { x: 320, y: 70, text: '203.0.113.1:43248 → 203.0.113.50:80', tone: 'nat' }, hl: ['F'], subs: { ct: 'orig 192.168.10.10:43248 | reply → 203.0.113.1:43248' }, cap: { ko: 'postrouting의 **마스커레이드**: 출발지를 ens33 주소 203.0.113.1로. 변환이 conntrack에 기록됩니다.', en: '**Masquerade** in postrouting: source becomes ens33’s 203.0.113.1, and conntrack records it.' } },
        { pkt: { x: 545, y: 70, text: 'seen_src = 203.0.113.1', tone: 'nat' }, hl: ['R'], subs: { ct: 'orig 192.168.10.10:43248 | reply → 203.0.113.1:43248' }, cap: { ko: '서버는 방화벽만 봅니다(실습의 seen_src).', en: 'The server only ever sees the firewall (the lab’s seen_src).' } },
        { pkt: { x: 320, y: 70, text: '203.0.113.50:80 → 192.168.10.10:43248', tone: 'info' }, hl: ['F', 'ct'], subs: { ct: 'reply matched → de-NAT' }, cap: { ko: '응답이 203.0.113.1:43248로 오면 conntrack이 원래 주소로 되돌립니다.', en: 'The reply to 203.0.113.1:43248 is mapped back via conntrack.' } },
        { pkt: { x: 545, y: 70, text: '203.0.113.50 → 203.0.113.1:80' }, hl: ['R'], subs: { L: '172.16.10.10:8080 (DMZ)', ct: '—' }, cap: { ko: '이번엔 반대: 인터넷이 방화벽 공인 IP의 80번으로 접속합니다. (왼쪽은 이제 DMZ 웹서버)', en: 'Now inbound: the Internet connects to the firewall’s public IP on 80. (Left is now the DMZ web server.)' } },
        { pkt: { x: 320, y: 70, text: '→ 172.16.10.10:8080', tone: 'nat' }, hl: ['F'], subs: { L: '172.16.10.10:8080 (DMZ)', ct: 'orig dst 203.0.113.1:80 | reply src 172.16.10.10:8080' }, cap: { ko: 'prerouting의 **DNAT**: 목적지가 172.16.10.10:8080으로. 그다음 라우팅과 정책 30.', en: '**DNAT** in prerouting: destination becomes 172.16.10.10:8080, then routing and policy 30.' } },
        { pkt: { x: 95, y: 70, text: '203.0.113.50 → 172.16.10.10:8080', tone: 'ok' }, ok: ['L'], subs: { L: '172.16.10.10:8080 (DMZ)', ct: 'orig dst 203.0.113.1:80 | reply src 172.16.10.10:8080' }, cap: { ko: '웹서버는 실제 클라이언트 주소(203.0.113.50)를 봅니다. DNAT는 출발지를 건드리지 않습니다.', en: 'The web server sees the real client address (203.0.113.50); DNAT leaves the source alone.' } },
      ],
    },
    live: [
      { kind: 'probe', label: { ko: 'SNAT 확인: 서버가 본 출발지', en: 'SNAT: what source the server saw' }, src: 'fac-lan', proto: 'tcp', dst: '203.0.113.50', port: 80 },
      { kind: 'probe', label: { ko: 'DNAT 확인: 203.0.113.1:80 접속', en: 'DNAT: connect to 203.0.113.1:80' }, src: 'fac-wan', proto: 'tcp', dst: '203.0.113.1', port: 80 },
      { kind: 'simulate', label: { ko: 'DNAT 경로 시뮬레이션', en: 'Simulate the DNAT path' }, body: { src: '203.0.113.50', dst: '203.0.113.1', proto: 'tcp', dport: 80, in_if: 'ens33' } },
    ],
    quiz: [
      { q: { ko: '마스커레이드가 SNAT와 다른 점은?', en: 'How does masquerade differ from SNAT?' }, options: [{ ko: '출구 인터페이스의 현재 주소를 자동 사용', en: 'Uses the egress interface’s current address automatically' }, { ko: '목적지를 바꿈', en: 'Changes the destination' }], answer: 0, why: { ko: '동적 주소 회선에 적합합니다.', en: 'Good for dynamic uplinks.' } },
      { q: { ko: 'DNAT 후 forward 정책은 어느 주소를 볼까?', en: 'After DNAT, which address do forward policies see?' }, options: [{ ko: '원래 공인 주소', en: 'The original public address' }, { ko: '변환된 내부 주소', en: 'The translated internal address' }], answer: 1, why: { ko: 'prerouting이 forward보다 먼저입니다.', en: 'prerouting runs before forward.' } },
      { q: { ko: 'NAT 200을 끄면 LAN→인터넷 접속이 실패하는 이유는?', en: 'Why does LAN→Internet fail with NAT 200 off?' }, options: [{ ko: '정책이 막아서', en: 'A policy blocks it' }, { ko: '서버가 사설 주소로 응답할 경로가 없어서', en: 'The server has no route back to the private address' }], answer: 1, why: { ko: '마스커레이드 실습에서 정책 10은 허용했지만 응답이 오지 않았습니다.', en: 'In the masquerade lab, policy 10 allowed it but no reply came back.' } },
    ],
    refs: [
      { title: 'nftables wiki — Performing Network Address Translation (NAT)', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT)' },
      { title: 'RFC 3022 — Traditional IP Network Address Translator', url: 'https://www.rfc-editor.org/rfc/rfc3022' },
      { title: 'RFC 4787 — NAT Behavioral Requirements for Unicast UDP', url: 'https://www.rfc-editor.org/rfc/rfc4787' },
    ],
    labs: ['masquerade', 'port-forward'], terms: ['snat', 'dnat', 'masquerade', 'napt'],
  },

  /* ================================================================ services */
  {
    id: 'ids-ips', track: 'services', minutes: 10,
    title: { ko: 'IDS vs IPS, Suricata NFQUEUE 인라인', en: 'IDS vs IPS and Suricata NFQUEUE inline' },
    summary: { ko: 'IDS는 복사본을 보고 경고하고, IPS는 패킷을 큐에 넣고 검사한 뒤 통과/차단을 결정합니다. 리눅스에서는 NFQUEUE로 사용자 공간의 Suricata에게 패킷을 넘깁니다.', en: 'An IDS watches a copy and alerts; an IPS puts the packet in a queue, inspects it and decides. On Linux, NFQUEUE hands packets to Suricata in user space.' },
    sections: [
      { h: { ko: '수동 vs 인라인', en: 'Passive vs inline' }, p: { ko: 'IDS(탐지)는 미러 포트나 캡처로 복사본을 분석하므로 네트워크를 느리게 하지 않지만, 그 패킷을 막지 못합니다. FAC는 경보를 읽고 그다음 패킷부터 막을 수 있습니다(능동 대응). IPS(방지)는 경로 한가운데서 판정을 내리므로 막을 수 있지만, 멈추면 트래픽도 멈출 수 있습니다.', en: 'An IDS analyses a copy (mirror port, capture): no latency, but it cannot stop that packet. FAC can read the alert and block from the next packet on (active response). An IPS sits in the path and rules on each packet: it can block, but if it stalls, traffic may stall too.' } },
      { h: { ko: 'NFQUEUE', en: 'NFQUEUE' }, p: { ko: '정책의 IPS 표시(`ips: true`)는 그 정책의 연결에 conntrack 표시(`ct mark 0x1`)를 붙입니다. **IPS 모드이고 커널이 nft `queue`를 지원할 때만** forward 우선순위 filter+10의 `ips` 체인이 표시된 연결의 패킷을 `queue num 0 bypass`로 Suricata(`-q 0`)에 넘기고 판정(accept/drop)을 기다립니다. 지원하지 않으면 FAC는 적용을 실패시키지 않고 IDS + 능동 대응으로 동작합니다. IPS 모드에서도 `alert` 규칙은 알리기만 합니다. 첫 패킷부터 버리려면 그 SID를 `drop_sids`에 넣어야 합니다.', en: 'A policy’s IPS flag (`ips: true`) marks its connections (`ct mark 0x1`). **Only in IPS mode and when the kernel supports nft `queue`**, the `ips` chain (forward, priority filter+10) hands packets of marked connections to Suricata (`-q 0`) with `queue num 0 bypass` and waits for accept or drop. Otherwise FAC does not fail the apply: it runs IDS + active response instead. Even in IPS mode an `alert` rule only alerts. To drop from the first packet, add its SID to `drop_sids`.' } },
      { h: { ko: 'fail-open: bypass', en: 'Fail-open: bypass' }, p: { ko: '`bypass` 플래그가 있으면 큐를 듣는 프로그램이 없을 때 커널이 패킷을 그냥 통과시킵니다(fail-open). 가용성이 중요하면 fail-open, 보안이 더 중요하면 bypass 없이 fail-closed를 고릅니다. FAC 설정 `ips_fail_open`이 이를 결정합니다.', en: 'With `bypass`, the kernel lets packets through when no program listens on the queue (fail-open). Choose fail-open for availability, fail-closed (no bypass) for strictness. FAC’s `ips_fail_open` setting decides.' } },
    ],
    diagram: {
      w: 640, h: 300,
      boxes: [
        { id: 'in', x: 20, y: 30, w: 120, h: 46, label: { ko: '패킷 도착', en: 'Packet in' }, sub: 'WAN→DMZ :8080' },
        { id: 'fwd', x: 180, y: 30, w: 170, h: 46, label: 'forward: policy 30', sub: 'ct mark 0x1, accept', kind: 'hook' },
        { id: 'ips', x: 180, y: 104, w: 170, h: 46, label: { ko: 'ips 체인 (filter+10)', en: 'ips chain (filter+10)' }, sub: 'queue num 0 bypass', kind: 'hook' },
        { id: 'q', x: 180, y: 178, w: 170, h: 46, label: 'NFQUEUE 0', sub: { ko: '대기', en: 'waiting' }, kind: 'zone' },
        { id: 'sur', x: 400, y: 178, w: 220, h: 46, label: 'Suricata -q 0', sub: { ko: '시그니처 검사', en: 'signature check' } },
        { id: 'out', x: 400, y: 30, w: 220, h: 46, label: { ko: '판정', en: 'Verdict' }, sub: '?' },
        { id: 'eve', x: 400, y: 250, w: 220, h: 40, label: 'eve.json alert', kind: 'zone' },
      ],
      lines: [[140, 53, 180, 53], [265, 76, 265, 104], [265, 150, 265, 178], [350, 201, 400, 201], [510, 178, 510, 76], [510, 224, 510, 250, 'dash']],
      frames: [
        { pkt: { x: 80, y: 18, text: 'GET /index.html' }, hl: ['in'], cap: { ko: 'IPS가 켜진 정책 30에 맞는 패킷이 도착합니다.', en: 'A packet matching IPS-enabled policy 30 arrives.' } },
        { pkt: { x: 90, y: 201, text: 'waiting in queue' }, hl: ['fwd', 'ips', 'q'], subs: { q: { ko: '판정 대기 중', en: 'waiting for verdict' } }, cap: { ko: '정책 30은 연결에 표시를 하고 허용합니다. 다음 체인 ips가 표시된 패킷을 NFQUEUE 0에 넣고 판정을 기다립니다.', en: 'Policy 30 marks the connection and accepts. The next chain, ips, puts marked packets in NFQUEUE 0 and waits for the verdict.' } },
        { pkt: { x: 510, y: 127, text: 'inspect…', tone: 'info' }, hl: ['sur'], cap: { ko: 'Suricata가 패킷을 받아 규칙과 대조합니다.', en: 'Suricata reads it and matches its rules.' } },
        { pkt: { x: 510, y: 16, text: 'ACCEPT', tone: 'ok' }, ok: ['out'], subs: { out: 'NF_ACCEPT' }, cap: { ko: '깨끗하면 accept 판정을 돌려주고 패킷이 계속 진행합니다.', en: 'Clean: Suricata returns accept and the packet moves on.' } },
        { pkt: { x: 510, y: 127, text: "GET /?q=' OR 1=1--", tone: 'deny' }, hl: ['sur', 'eve'], deny: ['sur'], cap: { ko: '공격 시그니처에 걸리는 요청이라면...', en: 'If a request hits an attack signature…' } },
        { pkt: { x: 510, y: 16, text: 'DROP + alert', tone: 'deny' }, deny: ['out'], hl: ['eve'], subs: { out: 'NF_DROP' }, cap: { ko: '`drop` 규칙이면 drop 판정을 돌려주고 eve.json에 경고를 남깁니다. 이것이 IDS와 다른 점입니다. IPS 모드에서도 `alert` 규칙은 알리기만 합니다. 첫 패킷부터 버리려면 그 SID를 `drop_sids`에 넣어야 합니다.', en: 'With a `drop` rule it returns drop and writes an alert to eve.json — the difference from an IDS. Even in IPS mode an `alert` rule only alerts. To drop from the first packet, add its SID to `drop_sids`.' } },
        { pkt: { x: 510, y: 16, text: 'bypass → ACCEPT', tone: 'warn' }, hl: ['ips'], deny: ['sur'], subs: { sur: { ko: '중지됨', en: 'stopped' }, out: 'fail-open' }, cap: { ko: 'Suricata가 꺼져 있다면? `bypass` 덕분에 커널이 그냥 통과시킵니다(fail-open). bypass가 없으면 모두 막힙니다(fail-closed).', en: 'Suricata down? With `bypass` the kernel passes packets (fail-open). Without it, everything is blocked (fail-closed).' } },
      ],
    },
    live: [
      { kind: 'services', key: 'suricata', label: { ko: 'FAC가 만든 Suricata NFQ 설정', en: 'FAC’s generated Suricata NFQ snippet' } },
      { kind: 'ids', label: { ko: 'IDS 엔진 상태 확인', en: 'Check IDS engine status' } },
    ],
    quiz: [
      { q: { ko: 'IPS가 IDS와 다른 결정적 차이는?', en: 'The decisive IPS vs IDS difference?' }, options: [{ ko: '트래픽 경로 안에서 차단할 수 있음', en: 'It sits inline and can block' }, { ko: '로그를 남김', en: 'It logs' }], answer: 0, why: { ko: '둘 다 로그를 남깁니다. IDS는 사본을 보므로 그 패킷을 막지 못합니다.', en: 'Both log. An IDS sees a copy, so it cannot stop that packet.' } },
      { q: { ko: '`queue num 0 bypass`에서 bypass의 의미는?', en: 'What does bypass mean in `queue num 0 bypass`?' }, options: [{ ko: '검사 생략', en: 'Skip inspection always' }, { ko: '큐를 듣는 프로그램이 없으면 통과(fail-open)', en: 'Pass if nobody listens on the queue (fail-open)' }], answer: 1, why: { ko: 'Suricata가 실행 중이면 정상 검사합니다.', en: 'With Suricata running, inspection proceeds normally.' } },
      { q: { ko: 'Suricata의 JSON 이벤트 로그 이름은?', en: 'Suricata’s JSON event log?' }, options: [{ ko: 'eve.json', en: 'eve.json' }, { ko: 'alerts.pcap', en: 'alerts.pcap' }], answer: 0, why: { ko: 'EVE JSON 출력이 표준 이벤트 형식입니다.', en: 'EVE JSON is the standard event output.' } },
    ],
    refs: [
      { title: 'Suricata docs — Setting up IPS/inline for Linux', url: 'https://docs.suricata.io/en/latest/setting-up-ipsinline-for-linux.html' },
      { title: 'nftables wiki — Queueing to userspace', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace' },
      { title: 'Suricata docs — EVE JSON output', url: 'https://docs.suricata.io/en/latest/output/eve/eve-json-output.html' },
      { title: 'Suricata docs — Rules introduction', url: 'https://docs.suricata.io/en/latest/rules/intro.html' },
    ],
    labs: [], terms: ['ids', 'ips', 'nfqueue', 'fail-open'],
  },

  {
    id: 'vpn', track: 'services', minutes: 9,
    title: { ko: 'VPN과 WireGuard', en: 'VPN and WireGuard' },
    summary: { ko: 'WireGuard는 "공개키 = 신원, AllowedIPs = 라우팅 표"인 단순한 VPN입니다. 이를 암호키 라우팅이라 부릅니다.', en: 'WireGuard is a simple VPN where public key = identity and AllowedIPs = routing table — cryptokey routing.' },
    sections: [
      { h: { ko: '암호키 라우팅', en: 'Cryptokey routing' }, p: { ko: '각 피어는 공개키와 AllowedIPs를 가집니다. 보낼 때는 목적지 IP가 어느 피어의 AllowedIPs에 속하는지 보고 그 피어의 키로 암호화합니다. 받을 때는 복호화한 내부 패킷의 출발지가 그 피어의 AllowedIPs에 있어야만 받아들입니다. 라우팅과 접근제어가 한 표에 있습니다.', en: 'Each peer has a public key and AllowedIPs. Sending: find the peer whose AllowedIPs contains the destination and encrypt to its key. Receiving: after decrypting, accept only if the inner source is in that peer’s AllowedIPs. Routing and access control in one table.' } },
      { h: { ko: '방화벽 쪽 할 일', en: 'Firewall side' }, p: { ko: 'WireGuard는 UDP 포트 하나만 씁니다(공식 예제와 FAC 기본값은 51820). FAC는 WireGuard를 켜면 input 체인에 `udp dport 51820 accept`를 넣습니다. 터널 안쪽 트래픽(wg0)은 별도 존(vpn)으로 두고 정책으로 다루는 것이 좋습니다.', en: 'WireGuard uses a single UDP port (51820 in the official examples and FAC’s default). When enabled, FAC adds `udp dport 51820 accept` to input. Put the tunnel interface (wg0) in its own zone (vpn) and govern it with policies.' } },
    ],
    diagram: {
      w: 640, h: 240,
      boxes: tri({ label: { ko: '재택 노트북', en: 'Home laptop' }, sub: 'wg 10.99.0.2' }, { label: 'FAC wg0', sub: '10.99.0.1 :51820' }, { label: { ko: '사내 서버', en: 'Office server' }, sub: '192.168.10.10' },
        [{ id: 'tbl', x: 175, y: 170, w: 290, h: 50, label: 'AllowedIPs', sub: 'peer laptop = 10.99.0.2/32', kind: 'zone' }]),
      lines: [...triLines, [320, 144, 320, 170, 'dash']],
      frames: [
        { pkt: { x: 95, y: 70, text: '10.99.0.2 → 192.168.10.10' }, hl: ['L'], cap: { ko: '노트북이 사내 서버로 보낼 패킷을 만듭니다.', en: 'The laptop builds a packet for the office server.' } },
        { pkt: { x: 95, y: 70, text: 'UDP → fac:51820 [encrypted]', tone: 'nat' }, hl: ['L'], cap: { ko: '노트북의 wg 설정에서 192.168.10.0/24는 FAC 피어의 AllowedIPs → FAC 공개키로 암호화하고 UDP로 감쌉니다.', en: 'On the laptop, 192.168.10.0/24 is in the FAC peer’s AllowedIPs → encrypt to FAC’s key and wrap in UDP.' } },
        { pkt: { x: 320, y: 70, text: 'decrypt ✓ key=laptop', tone: 'info' }, hl: ['F', 'tbl'], cap: { ko: 'FAC가 복호화합니다. 어느 키로 풀렸는지를 보고 보낸 피어를 압니다.', en: 'FAC decrypts it; the key that worked tells who sent it.' } },
        { pkt: { x: 320, y: 70, text: 'src 10.99.0.2 ∈ AllowedIPs ✓', tone: 'ok' }, ok: ['tbl'], cap: { ko: '내부 출발지 10.99.0.2가 그 피어의 AllowedIPs 안에 있으므로 받아들입니다.', en: 'The inner source 10.99.0.2 is inside that peer’s AllowedIPs, so it is accepted.' } },
        { pkt: { x: 545, y: 70, text: '10.99.0.2 → 192.168.10.10', tone: 'ok' }, ok: ['R'], cap: { ko: 'wg0에서 나온 평문 패킷은 정책(vpn→LAN)을 거쳐 서버에 도착합니다.', en: 'The plain packet leaves wg0 and passes policies (vpn→LAN) to the server.' } },
        { pkt: { x: 320, y: 70, text: 'src 10.99.0.77 ✗', tone: 'deny' }, deny: ['F', 'tbl'], cap: { ko: '같은 키로 왔더라도 내부 출발지가 AllowedIPs 밖이면 버립니다. 스푸핑 방지.', en: 'Same key but an inner source outside AllowedIPs? Dropped — built-in anti-spoofing.' } },
      ],
    },
    live: [{ kind: 'services', key: 'wireguard', label: { ko: 'FAC가 만든 wg 설정 보기', en: 'Show FAC’s WireGuard config' } }],
    quiz: [
      { q: { ko: 'WireGuard에서 AllowedIPs의 두 역할은?', en: 'The two roles of AllowedIPs?' }, options: [{ ko: '송신 라우팅 + 수신 출발지 검증', en: 'Outbound routing + inbound source check' }, { ko: '암호 알고리즘 선택', en: 'Cipher selection' }], answer: 0, why: { ko: '암호키 라우팅의 핵심입니다.', en: 'That is cryptokey routing.' } },
      { q: { ko: 'FAC와 공식 예제가 쓰는 WireGuard 포트/프로토콜은?', en: 'Port/protocol used by FAC and the official WireGuard examples?' }, options: [{ ko: 'UDP 51820', en: 'UDP 51820' }, { ko: 'TCP 443', en: 'TCP 443' }, { ko: 'ESP', en: 'ESP' }], answer: 0, why: { ko: 'WireGuard는 UDP만 사용하고, 51820은 관례적인 포트입니다.', en: 'WireGuard only uses UDP; 51820 is the conventional port.' } },
      { q: { ko: 'WireGuard 피어의 신원은 무엇으로 정해지나?', en: 'What identifies a WireGuard peer?' }, options: [{ ko: '사용자 이름/비밀번호', en: 'Username/password' }, { ko: '공개키', en: 'Its public key' }], answer: 1, why: { ko: '키로 상대를 확인합니다.', en: 'The key identifies the peer.' } },
    ],
    refs: [
      { title: 'WireGuard — official site (cryptokey routing)', url: 'https://www.wireguard.com/' },
      { title: 'WireGuard whitepaper', url: 'https://www.wireguard.com/papers/wireguard.pdf' },
      { title: 'WireGuard quick start', url: 'https://www.wireguard.com/quickstart/' },
    ],
    labs: [], terms: ['vpn', 'wireguard', 'allowedips'],
  },

  {
    id: 'qos', track: 'services', minutes: 8,
    title: { ko: 'QoS: tc HTB와 fq_codel', en: 'QoS: tc HTB and fq_codel' },
    summary: { ko: 'HTB는 대역폭을 클래스마다 보장하고 남는 것을 빌려 주며, fq_codel은 각 클래스 안의 대기열이 길어지지 않게 지연을 관리합니다.', en: 'HTB guarantees bandwidth per class and lends the spare; fq_codel keeps each class’s queue short to control latency.' },
    sections: [
      { h: { ko: 'HTB: 보장과 빌리기', en: 'HTB: guarantee and borrow' }, p: { ko: '각 클래스는 `rate`(보장)와 `ceil`(최대)을 가집니다. 다른 클래스가 안 쓰면 ceil까지 빌려 쓰고, 혼잡하면 rate는 지켜집니다. `prio`가 낮을수록 남는 대역을 먼저 받습니다. FAC는 분류되지 않은 트래픽을 기본 클래스 1:99에 넣습니다.', en: 'Each class has a `rate` (guaranteed) and `ceil` (maximum). Idle bandwidth can be borrowed up to ceil; under congestion each keeps its rate. Lower `prio` gets spare bandwidth first. FAC sends unclassified traffic to default class 1:99.' } },
      { h: { ko: 'fq_codel: 버퍼블로트 해결', en: 'fq_codel against bufferbloat' }, p: { ko: 'fq_codel은 흐름별로 대기열을 나누고(fair queuing), 패킷이 대기열에 머문 시간이 목표(기본 5ms)를 일정 시간(100ms) 넘게 초과하면 일부를 버려 송신자가 속도를 줄이게 합니다. 큰 다운로드 중에도 게임·통화가 덜 끊깁니다(RFC 8290).', en: 'fq_codel splits traffic into per-flow queues and, when queueing delay stays above a target (5 ms) for an interval (100 ms), drops packets so senders slow down. Calls and games stay smooth during big downloads (RFC 8290).' } },
    ],
    diagram: {
      w: 640, h: 250,
      boxes: [
        { id: 'root', x: 220, y: 12, w: 200, h: 44, label: '1:1 root', sub: '100 mbit' },
        { id: 'voice', x: 20, y: 110, w: 180, h: 50, label: '1:a voice', sub: 'rate 10 ceil 100' },
        { id: 'web', x: 230, y: 110, w: 180, h: 50, label: '1:b web', sub: 'rate 50 ceil 100' },
        { id: 'bulk', x: 440, y: 110, w: 180, h: 50, label: '1:99 default', sub: 'rate 1 ceil 100' },
        { id: 'fq', x: 20, y: 195, w: 600, h: 40, label: { ko: '각 클래스 아래 fq_codel (흐름별 큐 + 지연 관리)', en: 'fq_codel under each class (per-flow queues + delay control)' }, kind: 'zone' },
      ],
      lines: [[320, 56, 110, 110], [320, 56, 320, 110], [320, 56, 530, 110], [110, 160, 110, 195, 'dash'], [320, 160, 320, 195, 'dash'], [530, 160, 530, 195, 'dash']],
      frames: [
        { hl: ['root'], cap: { ko: '회선 100Mbit을 HTB 트리로 나눕니다.', en: 'Split a 100 Mbit link with an HTB tree.' } },
        { pkt: { x: 530, y: 95, text: 'backup 100 mbit', tone: 'warn' }, hl: ['bulk'], subs: { bulk: 'using 100 (borrowed)' }, cap: { ko: '한밤중 백업만 돌 때는 기본 클래스가 ceil 100까지 빌려 씁니다.', en: 'At night only the backup runs: the default class borrows up to its ceil of 100.' } },
        { pkt: { x: 320, y: 95, text: 'web burst' }, hl: ['web', 'bulk'], subs: { web: 'using 50+ (rate kept)', bulk: 'reduced toward rate 1' }, cap: { ko: '업무 시간 웹 트래픽이 몰리면 web은 보장된 50을 먼저 받고, 백업은 rate 쪽으로 줄어듭니다.', en: 'When web traffic surges, web gets its guaranteed 50 first and backup shrinks toward its rate.' } },
        { pkt: { x: 110, y: 95, text: 'VoIP prio 0', tone: 'ok' }, ok: ['voice'], subs: { voice: 'rate 10 guaranteed' }, cap: { ko: '통화는 양은 적지만 prio가 높아(숫자 낮음) 남는 대역을 먼저 받고, 보장 10Mbit도 있습니다.', en: 'Voice is small but high priority (low number): it gets spare bandwidth first, plus 10 Mbit guaranteed.' } },
        { hl: ['fq'], ok: ['fq'], cap: { ko: '각 클래스 안에서는 fq_codel이 흐름마다 큐를 나누고 지연이 5ms 목표를 넘으면 버려서 대기열을 짧게 유지합니다.', en: 'Inside each class fq_codel keeps per-flow queues short, dropping when delay stays above its 5 ms target.' } },
      ],
    },
    live: [{ kind: 'services', key: 'tc', label: { ko: 'FAC가 만들 tc 명령 보기', en: 'Show the tc commands FAC would run' } }],
    quiz: [
      { q: { ko: 'HTB의 ceil은?', en: 'HTB ceil is…' }, options: [{ ko: '보장 대역', en: 'guaranteed rate' }, { ko: '빌려 쓸 수 있는 최대 대역', en: 'the maximum it may borrow up to' }], answer: 1, why: { ko: 'rate가 보장, ceil이 상한입니다.', en: 'rate is guaranteed, ceil the cap.' } },
      { q: { ko: 'fq_codel의 기본 target 지연은?', en: 'fq_codel default target delay?' }, options: [{ ko: '5 ms', en: '5 ms' }, { ko: '100 ms', en: '100 ms' }, { ko: '1 s', en: '1 s' }], answer: 0, why: { ko: 'target 5ms, interval 100ms가 기본값입니다.', en: 'Defaults: target 5 ms, interval 100 ms.' } },
      { q: { ko: 'tc는 어느 방향 트래픽을 직접 셰이핑하기 쉬운가?', en: 'Which direction does tc shape most directly?' }, options: [{ ko: '나가는(egress)', en: 'Egress' }, { ko: '들어오는(ingress)', en: 'Ingress' }], answer: 0, why: { ko: '큐는 내보내는 쪽에 있습니다. 수신은 추가 장치(ifb)가 필요합니다.', en: 'Queues live on the sending side; ingress needs an extra device (ifb).' } },
    ],
    refs: [
      { title: 'tc-htb(8) — Linux manual page', url: 'https://man7.org/linux/man-pages/man8/tc-htb.8.html' },
      { title: 'tc-fq_codel(8) — Linux manual page', url: 'https://man7.org/linux/man-pages/man8/tc-fq_codel.8.html' },
      { title: 'RFC 8290 — The Flow Queue CoDel Packet Scheduler', url: 'https://www.rfc-editor.org/rfc/rfc8290' },
      { title: 'LARTC — Queueing disciplines for bandwidth management', url: 'https://lartc.org/howto/lartc.qdisc.html' },
    ],
    labs: [], terms: ['qos', 'htb', 'fq-codel'],
  },

  /* ================================================================ ops */
  {
    id: 'capture', track: 'ops', minutes: 10, widget: 'tcpdump',
    title: { ko: '패킷 캡처와 tcpdump 읽기', en: 'Packet capture and reading tcpdump' },
    summary: { ko: 'tcpdump 한 줄에는 시간, 방향, 출발지.포트 > 목적지.포트, TCP 플래그, 순서번호, 길이가 들어 있습니다. 읽을 줄 알면 장애의 원인을 찾기 쉽습니다.', en: 'One tcpdump line holds time, direction, src.port > dst.port, TCP flags, sequence numbers and length. It helps you find the cause of a fault.' },
    sections: [
      { h: { ko: '어디서 잡을까', en: 'Where to capture' }, p: { ko: '방화벽 양쪽 인터페이스에서 동시에 잡으면 "들어왔는데 안 나갔다(방화벽이 버렸거나, 방화벽이 직접 받았거나, 경로가 없음)"와 "나갔는데 답이 없다(=저쪽 문제)"를 구별할 수 있습니다. FAC는 `-i any`로 잡아 인터페이스와 In/Out 방향을 함께 보여 줍니다.', en: 'Capture on both sides of the firewall to tell "came in but never left (dropped, meant for the firewall itself, or no route)" from "left but no answer (the far side)". FAC captures with `-i any` so each line shows interface and In/Out.' } },
      { h: { ko: '필터 문법', en: 'Filter syntax' }, p: { ko: 'BPF 필터로 필요한 것만 잡습니다: `host 203.0.113.50`, `tcp port 22`, `net 192.168.10.0/24 and not port 53`. 많이 잡으면 놓치는 것도 늘어나므로 `-c`(개수)와 시간 제한을 둡니다.', en: 'Use BPF filters to grab only what matters: `host 203.0.113.50`, `tcp port 22`, `net 192.168.10.0/24 and not port 53`. Bound captures with `-c` and a time limit.' } },
      { h: { ko: 'TCP 플래그 읽기', en: 'Reading TCP flags' }, p: { ko: '`[S]`=SYN, `[S.]`=SYN-ACK(점은 ACK), `[.]`=ACK, `[P.]`=데이터 push, `[F.]`=FIN, `[R]`=RST. 같은 `[S]`만 반복되면 응답이 없는 것이고, `[R.]`이 바로 오면 포트가 닫혔거나 거절된 것입니다.', en: '`[S]`=SYN, `[S.]`=SYN-ACK (dot = ACK), `[.]`=ACK, `[P.]`=data push, `[F.]`=FIN, `[R]`=RST. Repeated `[S]` means no answer; an immediate `[R.]` means closed or rejected.' } },
    ],
    diagram: {
      w: 640, h: 220,
      boxes: [
        { id: 'lan', x: 20, y: 80, w: 150, h: 54, label: 'fac-lan', sub: '192.168.10.10' },
        { id: 'i34', x: 200, y: 80, w: 100, h: 54, label: 'ens34', sub: 'In', kind: 'hook' },
        { id: 'fw', x: 320, y: 80, w: 0.1, h: 54, label: '' },
        { id: 'i33', x: 340, y: 80, w: 100, h: 54, label: 'ens33', sub: 'Out', kind: 'hook' },
        { id: 'wan', x: 470, y: 80, w: 150, h: 54, label: 'fac-wan', sub: '203.0.113.50' },
      ],
      lines: [[170, 107, 200, 107], [300, 107, 340, 107], [440, 107, 470, 107]],
      frames: [
        { pkt: { x: 250, y: 50, text: 'ens34 In  192.168.10.10.43248 > 203.0.113.50.80: [S]' }, hl: ['i34'], cap: { ko: 'LAN 쪽에서 SYN이 **들어옴(In)**.', en: 'The SYN comes **In** on the LAN side.' } },
        { pkt: { x: 390, y: 165, text: 'ens33 Out 203.0.113.1.43248 > 203.0.113.50.80: [S]', tone: 'nat' }, hl: ['i33'], cap: { ko: 'WAN 쪽에서 **나감(Out)**. 출발지가 203.0.113.1로 바뀐 것이 보입니다(마스커레이드).', en: 'It goes **Out** on the WAN side — note the source is now 203.0.113.1 (masquerade).' } },
        { pkt: { x: 390, y: 50, text: 'ens33 In  203.0.113.50.80 > 203.0.113.1.43248: [S.]', tone: 'info' }, hl: ['i33'], cap: { ko: '`[S.]` SYN-ACK가 돌아옵니다.', en: '`[S.]` SYN-ACK comes back.' } },
        { pkt: { x: 250, y: 165, text: 'ens34 Out 203.0.113.50.80 > 192.168.10.10.43248: [S.]', tone: 'ok' }, hl: ['i34'], ok: ['lan'], cap: { ko: 'LAN 쪽으로 나갈 때는 다시 원래 주소로. 두 곳을 비교하면 NAT와 정책 동작을 알 수 있습니다.', en: 'On the LAN side it is back to the original address. Comparing two places shows NAT and policy behaviour.' } },
        { pkt: { x: 250, y: 50, text: 'ens34 In  192.168.10.10.51000 > 203.0.113.50.22: [S]', tone: 'deny' }, hl: ['i34'], deny: ['i33'], cap: { ko: '반면 SSH는 ens34 In에만 보이고 ens33 Out에는 없습니다 → 방화벽이 버렸다는 증거.', en: 'SSH, however, shows only on ens34 In, never on ens33 Out → proof the firewall dropped it.' } },
      ],
    },
    live: [{ kind: 'capture', label: { ko: '3초 캡처 + 웹 접속 1회', en: '3 s capture + one web connection' }, filter: 'tcp port 80' }],
    quiz: [
      { q: { ko: '`Flags [S.]`는?', en: '`Flags [S.]` means…' }, options: [{ ko: 'SYN', en: 'SYN' }, { ko: 'SYN-ACK', en: 'SYN-ACK' }, { ko: 'RST', en: 'RST' }], answer: 1, why: { ko: '점(.)은 ACK 플래그입니다.', en: 'The dot is the ACK flag.' } },
      { q: { ko: '같은 [S]가 몇 초 사이에 여러 번 반복된다면?', en: 'The same [S] repeats several times within a few seconds?' }, options: [{ ko: 'SYN 재전송, 응답 없음', en: 'SYN retransmissions, no answer' }, { ko: '정상 데이터 전송', en: 'Normal data transfer' }], answer: 0, why: { ko: 'drop이나 경로 문제의 전형입니다.', en: 'Typical of a drop or routing issue.' } },
      { q: { ko: '포트 22 트래픽만 잡는 BPF 필터는?', en: 'BPF filter for port 22 only?' }, options: [{ ko: 'tcp port 22', en: 'tcp port 22' }, { ko: 'dport=22', en: 'dport=22' }, { ko: 'ssh only', en: 'ssh only' }], answer: 0, why: { ko: 'pcap-filter(7) 문법입니다.', en: 'pcap-filter(7) syntax.' } },
    ],
    refs: [
      { title: 'tcpdump(1) manual', url: 'https://www.tcpdump.org/manpages/tcpdump.1.html' },
      { title: 'pcap-filter(7) manual', url: 'https://www.tcpdump.org/manpages/pcap-filter.7.html' },
      { title: 'ntop — ntopng traffic analysis', url: 'https://www.ntop.org/products/traffic-analysis/ntop/' },
    ],
    labs: ['drop-vs-reject', 'masquerade'], terms: ['pcap', 'bpf', 'tcp-flags'],
  },

  {
    id: 'logs', track: 'ops', minutes: 9, widget: 'logline',
    title: { ko: '로그와 사고 분류(트리아지)', en: 'Logs and incident triage' },
    summary: { ko: '로그 한 줄에서 "어떤 규칙이, 누구의, 무엇을, 왜" 막았는지 읽고, 영향 범위와 다음 조치를 빠르게 정하는 것이 트리아지입니다.', en: 'Triage means reading from one log line which rule stopped whom, doing what, and why — then quickly deciding scope and next action.' },
    sections: [
      { h: { ko: 'FAC 로그 형식', en: 'FAC log format' }, p: { ko: '로그가 켜진 정책은 `log prefix "FAC:P90:D "`를 붙입니다. P90=정책 90, D=drop(A=accept, R=reject). 기본 차단은 `FAC:FWD:D`, 방화벽 자신으로 가다 막힌 것은 `FAC:IN:D`. 실습 랩의 줄은 `FAC:P90:D LAB `처럼 `LAB`이 붙어 실제 방화벽의 기록과 섞이지 않습니다. 커널 로그 줄에는 `IN= OUT= SRC= DST= PROTO= SPT= DPT=`가 들어 있습니다.', en: 'Policies with logging add `log prefix "FAC:P90:D "`: P90 = policy 90, D = drop (A = accept, R = reject). Default drops log `FAC:FWD:D`, drops to the firewall itself `FAC:IN:D`. Lines of the Practice Lab carry `LAB` (`FAC:P90:D LAB `), so they never mix with those of the real firewall. Each kernel log line carries `IN= OUT= SRC= DST= PROTO= SPT= DPT=`.' } },
      { h: { ko: '트리아지 4단계', en: 'Four triage steps' }, p: { ko: '① **무엇**: 어떤 규칙, 어떤 방향(존)인가. ② **누구**: 출발지가 내부인가 외부인가, 한 호스트인가 여럿인가. ③ **얼마나**: 같은 패턴의 반복 횟수와 시간대. 횟수는 카운터로 봅니다. 로그는 규칙마다 초당 10줄로 제한됩니다. ④ **조치**: 정상 차단이면 기록, 의심이면 세션과 캡처로 확인 후 격리·차단 규칙 추가. NIST SP 800-61 Rev. 3은 사고 대응을 CSF 2.0의 여섯 기능 전체에 맞춰 설명합니다.', en: '① **What**: which rule, which direction (zones). ② **Who**: inside or outside, one host or many. ③ **How much**: repetitions and timing. Use counters for the number: logs are limited to 10 lines per second per rule. ④ **Act**: routine block → note it; suspicious → confirm with sessions and captures, then isolate or add a block. NIST SP 800-61 Rev. 3 describes incident response across all six CSF 2.0 functions.' } },
    ],
    diagram: {
      w: 640, h: 230,
      boxes: [
        { id: 'log', x: 20, y: 14, w: 600, h: 44, label: 'FAC:P90:D IN=ens35 OUT=ens34 SRC=172.16.10.10 DST=192.168.10.10 PROTO=TCP DPT=22', kind: 'row' },
        { id: 'what', x: 20, y: 90, w: 140, h: 54, label: { ko: '① 무엇', en: '① What' }, sub: '?' },
        { id: 'who', x: 175, y: 90, w: 140, h: 54, label: { ko: '② 누구', en: '② Who' }, sub: '?' },
        { id: 'many', x: 330, y: 90, w: 140, h: 54, label: { ko: '③ 얼마나', en: '③ How much' }, sub: '?' },
        { id: 'act', x: 485, y: 90, w: 135, h: 54, label: { ko: '④ 조치', en: '④ Act' }, sub: '?' },
      ],
      lines: [[160, 117, 175, 117], [315, 117, 330, 117], [470, 117, 485, 117]],
      frames: [
        { hl: ['log'], cap: { ko: '경보: DMZ에서 LAN으로 가는 SSH가 막혔습니다.', en: 'Alert: SSH from the DMZ to the LAN was blocked.' } },
        { hl: ['what'], subs: { what: 'policy 90 DROP' }, cap: { ko: '① FAC:P90:D → 정책 90(DMZ-to-LAN-Deny)이 drop. IN=ens35(DMZ) OUT=ens34(LAN).', en: '① FAC:P90:D → policy 90 (DMZ-to-LAN-Deny) dropped it; IN=ens35 (DMZ), OUT=ens34 (LAN).' } },
        { hl: ['who'], subs: { what: 'policy 90 DROP', who: 'web server!' }, cap: { ko: '② SRC=172.16.10.10은 우리 웹서버입니다. 웹서버가 왜 직원 PC에 SSH를?', en: '② SRC=172.16.10.10 is our own web server. Why would it SSH into a staff PC?' } },
        { hl: ['many'], subs: { what: 'policy 90 DROP', who: 'web server!', many: '40×/min, many DST' }, cap: { ko: '③ 여러 LAN 주소로 분당 수십 번 → 내부 스캔(횡적 이동 시도) 패턴입니다.', en: '③ Dozens per minute to many LAN addresses → an internal scan (lateral movement attempt).' } },
        { deny: ['act'], subs: { what: 'policy 90 DROP', who: 'web server!', many: '40×/min, many DST', act: 'isolate + capture' }, cap: { ko: '④ 정책 90 덕분에 피해는 없지만 웹서버 침해가 의심됩니다. 세션·캡처로 증거를 남기고 서버를 격리합니다.', en: '④ Policy 90 held, but the web server is likely compromised: preserve sessions and captures, then isolate it.' } },
      ],
    },
    live: [
      { kind: 'probe', label: { ko: '로그를 만드는 차단 일으키기 (DMZ→LAN)', en: 'Trigger a logged drop (DMZ→LAN)' }, src: 'fac-dmz', proto: 'tcp', dst: '192.168.10.10', port: 22 },
      { kind: 'fwlog', label: { ko: '방화벽 로그 읽기', en: 'Read the firewall log' } },
    ],
    quiz: [
      { q: { ko: '`FAC:FWD:D`는?', en: '`FAC:FWD:D` is…' }, options: [{ ko: '정책 FWD가 허용', en: 'Policy FWD accepted' }, { ko: 'forward 기본 차단', en: 'The forward default drop' }], answer: 1, why: { ko: '어떤 정책에도 맞지 않아 기본 규칙이 버린 것입니다.', en: 'Nothing matched; the default rule dropped it.' } },
      { q: { ko: 'DMZ 서버가 LAN 여러 곳에 반복 접속을 시도한다. 가장 먼저 의심할 것은?', en: 'A DMZ server repeatedly tries many LAN hosts. First suspicion?' }, options: [{ ko: '정상 백업', en: 'Normal backup' }, { ko: '서버 침해 후 내부 확산 시도', en: 'Compromise and lateral movement' }], answer: 1, why: { ko: 'DMZ→LAN은 원래 없어야 하는 방향입니다.', en: 'DMZ→LAN should not exist at all.' } },
      { q: { ko: '로그 줄의 `DPT=`는?', en: '`DPT=` in a log line?' }, options: [{ ko: '목적지 포트', en: 'Destination port' }, { ko: '드롭 횟수', en: 'Drop count' }], answer: 0, why: { ko: 'SPT=출발지 포트, DPT=목적지 포트.', en: 'SPT = source port, DPT = destination port.' } },
    ],
    refs: [
      { title: 'nftables wiki — Logging traffic', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Logging_traffic' },
      { title: 'journalctl(1) — Linux manual page', url: 'https://man7.org/linux/man-pages/man1/journalctl.1.html' },
      { title: 'NIST SP 800-61 Rev. 3 — Incident Response Recommendations and Considerations (CSF 2.0 profile)', url: 'https://csrc.nist.gov/pubs/sp/800/61/r3/final' },
      { title: 'NIST SP 800-92 — Guide to Computer Security Log Management', url: 'https://csrc.nist.gov/pubs/sp/800/92/final' },
    ],
    labs: ['zone-isolation'], terms: ['log', 'triage', 'lateral-movement'],
  },
];

// v0.2: new tracks/lessons and upgrades (state tables, widgets, extra live buttons)
TRACKS.push(...TRACKS_V2);
LESSONS.push(...NEW_LESSONS);
upgrade(LESSONS);
// v0.2 phase 2: engine lessons (EVE, change management) + "try it live" on the real engines
LESSONS.push(...NEW_LESSONS_V3);
upgradeV3(LESSONS);

// re-order: track order basics → firewall → services → ops → app → defense, keep file order inside tracks
LESSONS.sort((a, b) => TRACKS.findIndex((t) => t.id === a.track) - TRACKS.findIndex((t) => t.id === b.track));
