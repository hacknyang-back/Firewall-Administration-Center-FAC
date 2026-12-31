/* Learning Center v0.2: new lessons (application layer, threat defence) and
 * upgrades for existing lessons (state tables, header-rewrite tables, extra
 * widgets, "try it live" with the lab HTTP/DNS/TLS tools). Same schema as
 * lessons.js; facts are listed with sources in docs/CONTENT_VERIFICATION.md. */

export const TRACKS_V2 = [
  { id: 'app', title: { ko: '응용 계층과 가시성', en: 'Application layer & visibility' }, lead: { ko: 'HTTP, DNS, TLS에서 방화벽이 보는 것', en: 'What a firewall sees in HTTP, DNS and TLS' } },
  { id: 'defense', title: { ko: '위협 대응과 설계', en: 'Threat defence & design' }, lead: { ko: '위협 인텔리전스, 분리, 제로 트러스트', en: 'Threat intel, segmentation, zero trust' } },
];

const row3 = (y, a, b, c) => [
  { id: 'L', x: 20, y, w: 150, h: 54, ...a },
  { id: 'F', x: 245, y, w: 150, h: 54, kind: 'fw', ...b },
  { id: 'R', x: 470, y, w: 150, h: 54, ...c },
];

export const NEW_LESSONS = [
  /* ================================================================ HTTP & virtual hosts */
  {
    id: 'http-vhost', track: 'app', minutes: 8,
    title: { ko: 'HTTP와 가상 호스트', en: 'HTTP and virtual hosts' },
    summary: { ko: '서버 하나가 여러 사이트를 서비스할 수 있는 건 HTTP 요청 안의 Host 헤더 덕분입니다. 방화벽은 IP와 포트만 봅니다. 목적지 IP와 포트가 같아서 같은 정책에 맞습니다. 두 사이트를 구별하지 못합니다.', en: 'One server can host many sites thanks to the Host header inside each HTTP request. The firewall sees only IPs and ports. Destination IP and port are the same, so the same policy matches. It cannot tell the sites apart.' },
    sections: [
      { h: { ko: '요청 한 줄과 헤더', en: 'The request line and headers' }, p: { ko: 'HTTP/1.1 요청은 `GET /path HTTP/1.1` 한 줄과 `이름: 값` 형태의 헤더들로 시작합니다. RFC 9112는 HTTP/1.1 요청에 **Host 헤더를 반드시** 넣도록 요구합니다. 서버는 이 값으로 어느 사이트(가상 호스트)의 내용을 돌려줄지 고릅니다.', en: 'An HTTP/1.1 request starts with a line like `GET /path HTTP/1.1` followed by `Name: value` headers. RFC 9112 **requires a Host header** in every HTTP/1.1 request; the server uses it to pick which site (virtual host) to serve.' } },
      { h: { ko: '방화벽이 보는 것', en: 'What the firewall sees' }, p: { ko: 'nftables 정책은 IP·프로토콜·포트(L3/L4)로 판정합니다. `Host: www.example.com`과 `Host: video.streamcat.example`이 같은 203.0.113.50:80으로 가면 정책 입장에서는 구별되지 않습니다. 사이트 단위 제어는 HTTP를 해석하는 프록시, IDS/IPS의 `http.host` 키워드, 애플리케이션 제어가 맡습니다.', en: 'nftables policies decide on IP, protocol and port (L3/L4). Requests for `Host: www.example.com` and `Host: video.streamcat.example` to the same 203.0.113.50:80 look identical to a policy. Per-site control belongs to HTTP-aware proxies, the IDS/IPS `http.host` keyword, or application control.' } },
      { h: { ko: 'HTTPS에서는?', en: 'And with HTTPS?' }, p: { ko: 'HTTPS에서는 Host 헤더가 암호화된 안쪽에 있어 보이지 않습니다. 대신 TLS ClientHello의 **SNI**가 같은 역할을 하며 평문으로 지나갑니다(TLS 핸드셰이크와 SNI 수업). HTTP/2와 HTTP/3에서는 Host 대신 `:authority` 의사 헤더를 씁니다.', en: 'In HTTPS the Host header is inside the encryption. Instead the TLS ClientHello **SNI** plays the same role and travels in cleartext (lesson: The TLS handshake and SNI). HTTP/2 and HTTP/3 use the `:authority` pseudo-header instead of Host.' } },
    ],
    diagram: {
      w: 640, h: 290,
      boxes: [
        ...row3(20, { label: 'LAN PC', sub: '192.168.10.10' }, { label: 'FAC', sub: 'L3/L4' }, { label: { ko: '웹서버', en: 'Web server' }, sub: '203.0.113.50:80' }),
        { id: 'v1', x: 470, y: 120, w: 150, h: 36, label: 'www.example.com', kind: 'row' },
        { id: 'v2', x: 470, y: 164, w: 150, h: 36, label: 'video.streamcat…', kind: 'row' },
        { id: 'v3', x: 470, y: 208, w: 150, h: 36, label: 'example.com', kind: 'row' },
      ],
      lines: [[170, 47, 245, 47], [395, 47, 470, 47], [545, 74, 545, 120, 'dash']],
      table: { title: { ko: '누가 무엇을 읽나', en: 'Who reads what' }, cols: [{ ko: '요청', en: 'request' }, { ko: '방화벽이 본 것', en: 'firewall sees' }, { ko: '서버가 본 Host', en: 'server sees Host' }] },
      frames: [
        { pkt: { x: 95, y: 100, text: 'GET / · Host: www.example.com' }, hl: ['L'], cap: { ko: '브라우저가 `Host: www.example.com`을 넣어 요청합니다.', en: 'The browser sends a request with `Host: www.example.com`.' }, table: { rows: [['A', '…', '…']] } },
        { pkt: { x: 320, y: 100, text: 'tcp → 203.0.113.50:80' }, hl: ['F'], cap: { ko: '방화벽은 헤더 안쪽을 보지 않습니다. 목적지 IP:포트와 정책 10만 확인합니다.', en: 'The firewall does not look inside. It checks destination IP:port against policy 10.' }, table: { rows: [['A', 'tcp 203.0.113.50:80 → pol 10', '…']], changed: [[0, 1]] } },
        { pkt: { x: 545, y: 138, text: 'Host → www', tone: 'ok' }, hl: ['R'], ok: ['v1'], cap: { ko: '서버는 Host 값을 보고 www.example.com 사이트를 고릅니다.', en: 'The server reads Host and picks the www.example.com site.' }, table: { rows: [['A', 'tcp 203.0.113.50:80 → pol 10', 'www.example.com']], changed: [[0, 2]] } },
        { pkt: { x: 95, y: 100, text: 'GET /watch · Host: video.streamcat…' }, hl: ['L'], cap: { ko: '두 번째 요청: 같은 서버, 다른 Host.', en: 'Second request: same server, different Host.' }, table: { rows: [['A', 'tcp 203.0.113.50:80 → pol 10', 'www.example.com'], ['B', '…', '…']] } },
        { pkt: { x: 320, y: 100, text: 'tcp → 203.0.113.50:80' }, hl: ['F'], cap: { ko: '목적지 IP와 포트가 같아서 같은 정책에 맞습니다. 방화벽은 두 사이트를 구별하지 못합니다.', en: 'Destination IP and port are the same, so the same policy matches. The firewall cannot tell the two sites apart.' }, table: { rows: [['A', 'tcp 203.0.113.50:80 → pol 10', 'www.example.com'], ['B', 'tcp 203.0.113.50:80 → pol 10', '…']], hl: [0, 1], changed: [[1, 1]] } },
        { pkt: { x: 545, y: 182, text: 'Host → video', tone: 'ok' }, ok: ['v2'], cap: { ko: '서버만 둘을 구별합니다. IP를 막으면 세 사이트가 한꺼번에 막힙니다.', en: 'Only the server tells them apart. Blocking the IP blocks all three sites at once.' }, table: { rows: [['A', 'tcp 203.0.113.50:80 → pol 10', 'www.example.com'], ['B', 'tcp 203.0.113.50:80 → pol 10', 'video.streamcat.example']], changed: [[1, 2]], note: { ko: '방화벽 열은 같고 Host 열만 다릅니다.', en: 'Firewall column identical; only the Host column differs.' } } },
      ],
    },
    live: [
      { kind: 'http', label: { ko: 'Host: www.example.com 요청', en: 'Request Host: www.example.com' }, src: 'fac-lan', ip: '203.0.113.50', host: 'www.example.com' },
      { kind: 'http', label: { ko: '같은 IP, Host: video.streamcat.example', en: 'Same IP, Host: video.streamcat.example' }, src: 'fac-lan', ip: '203.0.113.50', host: 'video.streamcat.example', path: '/watch' },
    ],
    quiz: [
      { q: { ko: 'HTTP/1.1 요청에서 서버가 사이트를 고를 때 쓰는 헤더는?', en: 'Which HTTP/1.1 header lets the server pick the site?' }, options: [{ ko: 'User-Agent', en: 'User-Agent' }, { ko: 'Host', en: 'Host' }, { ko: 'Accept', en: 'Accept' }], answer: 1, why: { ko: 'RFC 9112: HTTP/1.1 요청에는 Host 헤더가 반드시 있어야 합니다.', en: 'RFC 9112: every HTTP/1.1 request must carry a Host header.' } },
      { q: { ko: '같은 IP:80의 두 사이트 중 하나만 nftables 정책으로 막을 수 있을까?', en: 'Can an nftables policy block only one of two sites on the same IP:80?' }, options: [{ ko: '목적지 IP로 가능', en: 'Yes, by destination IP' }, { ko: 'L3/L4 정책만으로는 불가능', en: 'Not with L3/L4 policies alone' }], answer: 1, why: { ko: 'IP·포트가 같으므로 둘 다 막히거나 둘 다 열립니다. L7 해석이 필요합니다.', en: 'Same IP and port, so both are blocked or both open. It takes L7 parsing.' } },
      { q: { ko: 'HTTPS에서 Host 대신 평문으로 사이트 이름이 보이는 곳은?', en: 'In HTTPS, where is the site name visible in cleartext instead of Host?' }, options: [{ ko: 'TLS ClientHello의 SNI', en: 'The TLS ClientHello SNI' }, { ko: 'TCP 헤더', en: 'The TCP header' }, { ko: '어디에도 없음', en: 'Nowhere' }], answer: 0, why: { ko: 'SNI 확장(RFC 6066)은 ECH를 쓰지 않는 한 평문입니다.', en: 'The SNI extension (RFC 6066) is cleartext unless ECH is used.' } },
    ],
    refs: [
      { title: 'RFC 9110 — HTTP Semantics', url: 'https://www.rfc-editor.org/rfc/rfc9110' },
      { title: 'RFC 9112 — HTTP/1.1', url: 'https://www.rfc-editor.org/rfc/rfc9112' },
      { title: 'Suricata — HTTP keywords', url: 'https://docs.suricata.io/en/latest/rules/http-keywords.html' },
    ],
    labs: ['http-vhost', 'ip-vs-name'], terms: ['host-header', 'vhost'],
  },

  /* ================================================================ DNS deep dive */
  {
    id: 'dns-deep', track: 'app', minutes: 11,
    title: { ko: 'DNS 깊이 보기: 재귀, 캐시, NXDOMAIN, 필터링', en: 'DNS deep dive: recursion, caching, NXDOMAIN, filtering' },
    summary: { ko: '재귀 리졸버는 루트부터 차례로 물어 답을 찾고, TTL 동안 캐시합니다. "없다"는 답(NXDOMAIN)도 캐시되며, DNS 필터는 바로 이 리졸버 단계에서 답을 바꿉니다.', en: 'A recursive resolver asks servers starting at the root to find the answer and caches it for its TTL. "No such name" (NXDOMAIN) is cached too, and DNS filtering works by changing answers right at the resolver.' },
    sections: [
      { h: { ko: '스텁, 재귀, 권한', en: 'Stub, recursive, authoritative' }, p: { ko: 'PC의 **스텁 리졸버**는 한 번만 묻습니다. **재귀 리졸버**는 루트 → TLD → 해당 도메인의 **권한 서버** 순으로 위임(referral)을 따라가 최종 답을 찾아 줍니다(RFC 1034 §4.3). 실습망의 203.0.113.50은 정해 둔 이름에만 맞는 주소를 답하는 연습용 DNS 서버입니다. 재귀 조회는 하지 않습니다.', en: 'The PC’s **stub resolver** asks once. A **recursive resolver** follows referrals root → TLD → the domain’s **authoritative server** to find the final answer (RFC 1034 §4.3). In the lab, 203.0.113.50 is a practice DNS server with a fixed list of names. It does no recursion.' } },
      { h: { ko: '캐시와 TTL, 부정 캐시', en: 'Caching, TTL and negative caching' }, p: { ko: '모든 답에는 TTL(초)이 있고 리졸버는 그동안 다시 묻지 않습니다. 실습 서버는 TTL 60을 줍니다. "그런 이름 없음"(NXDOMAIN, rcode 3)도 SOA 레코드의 값에 따라 일정 시간 캐시됩니다(RFC 2308). 그래서 차단 목록을 바꿔도 클라이언트에 반영되기까지 시간이 걸릴 수 있습니다.', en: 'Every answer has a TTL (seconds) during which the resolver will not ask again; the lab server answers with TTL 60. "No such name" (NXDOMAIN, rcode 3) is cached as well, for a time derived from the SOA record (RFC 2308). That is why a blocklist change can take a while to reach clients.' } },
      { h: { ko: 'DNS 필터링과 우회', en: 'DNS filtering and its bypasses' }, p: { ko: 'DNS 필터는 차단 목록에 있는 이름에 NXDOMAIN이나 `0.0.0.0`을 답합니다. FAC의 DNS 필터를 켜면 LAN에서 외부로 가는 53번은 방화벽 리졸버로 돌리고 853번(DoT, RFC 7858)은 거부합니다. DoH(443, RFC 8484)는 관리자가 적은 서버 주소만 막습니다. 기본 목록은 비어 있습니다.', en: 'A DNS filter answers NXDOMAIN or `0.0.0.0` for blocklisted names. With FAC’s DNS filter on, port 53 from the LAN to outside goes to the firewall’s resolver and port 853 (DoT, RFC 7858) is rejected. DoH (443, RFC 8484) is blocked only for server addresses the administrator lists; the list is empty by default.' } },
    ],
    diagram: {
      w: 640, h: 300,
      boxes: [
        { id: 'pc', x: 14, y: 120, w: 120, h: 50, label: 'PC', sub: { ko: '스텁', en: 'stub' } },
        { id: 'res', x: 190, y: 120, w: 150, h: 50, label: { ko: '재귀 리졸버', en: 'Recursive resolver' }, sub: { ko: '캐시', en: 'cache' }, kind: 'fw' },
        { id: 'root', x: 440, y: 14, w: 186, h: 44, label: { ko: '루트 (.)', en: 'Root (.)' } },
        { id: 'tld', x: 440, y: 76, w: 186, h: 44, label: { ko: 'TLD (com.)', en: 'TLD (com.)' } },
        { id: 'auth', x: 440, y: 138, w: 186, h: 44, label: { ko: '권한 서버', en: 'Authoritative' }, sub: '203.0.113.50' },
        { id: 'filter', x: 190, y: 220, w: 150, h: 46, label: { ko: '차단 목록', en: 'Blocklist' }, sub: 'ads.tracker.example', kind: 'zone' },
      ],
      lines: [[134, 145, 190, 145], [340, 140, 440, 36, 'dash'], [340, 145, 440, 98, 'dash'], [340, 150, 440, 160, 'dash'], [265, 170, 265, 220, 'dash']],
      table: { title: { ko: '리졸버 캐시', en: 'Resolver cache' }, cols: [{ ko: '이름', en: 'name' }, { ko: '답', en: 'answer' }, 'TTL'] },
      frames: [
        { pkt: { x: 160, y: 108, text: 'www.example.com A?' }, hl: ['pc'], cap: { ko: 'PC가 리졸버에게 묻습니다: `www.example.com`의 A 레코드는?', en: 'The PC asks its resolver: A record for `www.example.com`?' }, table: { rows: [] } },
        { pkt: { x: 390, y: 40, text: '→ root?' }, hl: ['res', 'root'], cap: { ko: '캐시에 없으니 루트 서버에 묻습니다. com. 을 맡은 TLD 서버 주소를 알려 줍니다(위임).', en: 'Not cached, so it asks a root server. It gives the address of the com. TLD servers (a referral).' }, table: { rows: [] } },
        { pkt: { x: 390, y: 98, text: '→ TLD?' }, hl: ['res', 'tld'], cap: { ko: 'TLD 서버는 example.com의 권한 서버 주소를 알려 줍니다(위임).', en: 'The TLD server gives the address of example.com’s authoritative server (a referral).' }, table: { rows: [] } },
        { pkt: { x: 390, y: 160, text: 'A 203.0.113.60 TTL 60', tone: 'ok' }, hl: ['res'], ok: ['auth'], cap: { ko: '권한 서버의 최종 답: 203.0.113.60, TTL 60초.', en: 'Authoritative answer: 203.0.113.60, TTL 60 s.' }, table: { rows: [['www.example.com', 'A 203.0.113.60', '60']], changed: [[0, 1]] } },
        { pkt: { x: 160, y: 108, text: 'A 203.0.113.60', tone: 'ok' }, ok: ['pc'], cap: { ko: '리졸버가 캐시에 저장하고 PC에 답합니다.', en: 'The resolver caches it and answers the PC.' }, table: { rows: [['www.example.com', 'A 203.0.113.60', '60']] } },
        { pkt: { x: 160, y: 108, text: 'www.example.com A? (again)' }, hl: ['res'], cap: { ko: '20초 뒤 같은 질문: **캐시 적중**. 루트에 다시 묻지 않습니다.', en: '20 s later, same question: **cache hit**. It does not ask the root again.' }, table: { rows: [['www.example.com', 'A 203.0.113.60', '40']], hl: [0], changed: [[0, 2]] } },
        { pkt: { x: 390, y: 160, text: 'nope.example → NXDOMAIN', tone: 'deny' }, hl: ['res', 'auth'], cap: { ko: '없는 이름은 NXDOMAIN(rcode 3). 이 "없음"도 캐시됩니다(부정 캐시).', en: 'A nonexistent name gets NXDOMAIN (rcode 3). That "no" is cached too (negative caching).' }, table: { rows: [['www.example.com', 'A 203.0.113.60', '38'], ['nope.example', 'NXDOMAIN', 'SOA']], changed: [[1, 1]] } },
        { pkt: { x: 265, y: 205, text: 'ads.tracker.example?', tone: 'warn' }, hl: ['filter', 'res'], cap: { ko: 'DNS 필터: 차단 목록의 이름이면 위로 묻지도 않고 NXDOMAIN(또는 0.0.0.0)을 답합니다.', en: 'DNS filter: a blocklisted name gets NXDOMAIN (or 0.0.0.0) without asking upstream.' }, table: { rows: [['www.example.com', 'A 203.0.113.60', '37'], ['nope.example', 'NXDOMAIN', 'SOA'], ['ads.tracker.example', 'NXDOMAIN (policy)', '—']], deny: [2], changed: [[2, 1]] } },
      ],
    },
    live: [
      { kind: 'dns', label: { ko: 'www.example.com 질의', en: 'Query www.example.com' }, src: 'fac-lan', name: 'www.example.com' },
      { kind: 'dns', label: { ko: 'nope.example 질의 (NXDOMAIN)', en: 'Query nope.example (NXDOMAIN)' }, src: 'fac-lan', name: 'nope.example' },
      { kind: 'dns', label: { ko: 'c2.badcat.example 질의', en: 'Query c2.badcat.example' }, src: 'fac-lan', name: 'c2.badcat.example' },
      { kind: 'temp-dns-block', label: { ko: 'DNS를 잠깐 막고 질의 (자동 복구)', en: 'Block DNS briefly and query (auto-restore)' } },
    ],
    quiz: [
      { q: { ko: '루트부터 위임을 따라가 최종 답을 찾아 주는 것은?', en: 'What follows referrals from the root to find the final answer?' }, options: [{ ko: '스텁 리졸버', en: 'The stub resolver' }, { ko: '재귀 리졸버', en: 'A recursive resolver' }, { ko: '권한 서버', en: 'The authoritative server' }], answer: 1, why: { ko: 'RFC 1034 §4.3.1: 재귀 서비스를 제공하는 리졸버가 위임을 따라갑니다.', en: 'RFC 1034 §4.3.1: the resolver offering recursive service follows the referrals.' } },
      { q: { ko: 'NXDOMAIN 답도 캐시될까?', en: 'Is an NXDOMAIN answer cached?' }, options: [{ ko: '예, 부정 캐시', en: 'Yes, negative caching' }, { ko: '아니오, 매번 다시 묻는다', en: 'No, it always asks again' }], answer: 0, why: { ko: 'RFC 2308이 부정 응답 캐시를 정의합니다(SOA 기반 TTL).', en: 'RFC 2308 defines negative caching (TTL from the SOA).' } },
      { q: { ko: 'FAC의 DNS 필터를 켰을 때 우회할 수 있는 방법은?', en: 'With FAC’s DNS filter on, what gets around it?' }, options: [{ ko: '외부 53번에 직접 질의', en: 'Asking an outside server on port 53' }, { ko: '캐시 TTL 기다리기', en: 'Waiting for the cache TTL' }, { ko: '목록에 없는 DoH 서버 사용', en: 'A DoH server not on the list' }], answer: 2, why: { ko: '53번은 FAC가 자기 리졸버로 돌리고, TTL이 지나도 같은 필터를 거칩니다.', en: 'FAC redirects port 53 to its own resolver, and after the TTL the same filter applies.' } },
    ],
    refs: [
      { title: 'RFC 1034 — Domain Names: Concepts and Facilities', url: 'https://www.rfc-editor.org/rfc/rfc1034' },
      { title: 'RFC 1035 — Domain Names: Implementation and Specification', url: 'https://www.rfc-editor.org/rfc/rfc1035' },
      { title: 'RFC 2308 — Negative Caching of DNS Queries', url: 'https://www.rfc-editor.org/rfc/rfc2308' },
      { title: 'RFC 9499 — DNS Terminology', url: 'https://www.rfc-editor.org/rfc/rfc9499' },
      { title: 'RFC 8484 — DNS Queries over HTTPS (DoH)', url: 'https://www.rfc-editor.org/rfc/rfc8484' },
    ],
    labs: ['dns-policy', 'udp-state', 'ip-vs-name'], terms: ['recursion', 'dns-cache', 'nxdomain', 'resolver'],
  },

  /* ================================================================ TLS & SNI */
  {
    id: 'tls-sni', track: 'app', minutes: 10, widget: 'hello',
    title: { ko: 'TLS 핸드셰이크와 SNI', en: 'The TLS handshake and SNI' },
    summary: { ko: 'TLS 1.3도 첫 메시지 ClientHello는 평문입니다. 그 안의 SNI가 "어느 사이트로 가는지"를 알려 주고, ECH가 이것을 암호화합니다.', en: 'Even in TLS 1.3 the first message, ClientHello, is cleartext. Its SNI says which site you want; ECH encrypts it.' },
    sections: [
      { h: { ko: '1-RTT 핸드셰이크', en: 'The 1-RTT handshake' }, p: { ko: 'TLS 1.3(RFC 8446)에서 클라이언트는 ClientHello(지원 암호, key_share, 확장들)를 보내고, 서버는 ServerHello로 답한 직후부터 EncryptedExtensions, Certificate, CertificateVerify, Finished를 **암호화해서** 보냅니다. 즉 평문으로 보이는 것은 ClientHello와 ServerHello뿐입니다. TLS 1.2에서는 서버 인증서도 평문이었습니다.', en: 'In TLS 1.3 (RFC 8446) the client sends ClientHello (ciphers, key_share, extensions); the server answers with ServerHello and from then on sends EncryptedExtensions, Certificate, CertificateVerify and Finished **encrypted**. Only ClientHello and ServerHello are cleartext. In TLS 1.2 the server certificate was cleartext too.' } },
      { h: { ko: 'SNI: 접속할 이름', en: 'SNI: the name to connect to' }, p: { ko: '한 IP에 여러 HTTPS 사이트가 있으면 서버는 어떤 인증서를 내밀지 알아야 합니다. 그래서 클라이언트가 ClientHello의 `server_name` 확장(RFC 6066 §3, 확장 번호 0)에 호스트 이름을 적습니다. 방화벽·IDS·애플리케이션 제어가 복호화 없이 사이트를 알아내는 대표적인 단서입니다.', en: 'With many HTTPS sites on one IP the server must know which certificate to present, so the client writes the host name into the ClientHello `server_name` extension (RFC 6066 §3, extension 0). It is the classic clue firewalls, IDS and application control use to identify the site without decryption.' } },
      { h: { ko: 'ECH와 한계', en: 'ECH and the limits' }, p: { ko: 'ECH(Encrypted Client Hello, RFC 9849, 2026년 3월)는 진짜 ClientHello를 암호화해 바깥 ClientHello 안에 넣고, 바깥 SNI에는 공용 이름만 남깁니다. ECH가 쓰이면 SNI 기반 차단은 동작하지 않고 DNS 정책·IP 평판·엔드포인트 통제가 더 중요해집니다. 또 SNI는 클라이언트가 스스로 적는 값이라 실제와 다를 수 있습니다.', en: 'ECH (Encrypted Client Hello, RFC 9849, March 2026) encrypts the real ClientHello inside an outer one whose SNI carries only a public name. With ECH, SNI-based blocking stops working and DNS policy, IP reputation and endpoint controls matter more. And SNI is written by the client, so it can be wrong.' } },
    ],
    diagram: {
      w: 640, h: 300,
      boxes: [
        { id: 'c', x: 30, y: 10, w: 160, h: 46, label: { ko: '클라이언트', en: 'Client' }, sub: '192.168.10.10' },
        { id: 'fw', x: 255, y: 10, w: 130, h: 46, label: 'FAC', sub: { ko: '관찰', en: 'observes' }, kind: 'fw' },
        { id: 's', x: 450, y: 10, w: 160, h: 46, label: { ko: '서버 :443', en: 'Server :443' }, sub: '203.0.113.63' },
      ],
      lines: [[110, 56, 110, 292, 'dash'], [530, 56, 530, 292, 'dash'], [320, 56, 320, 292, 'dash']],
      table: { title: { ko: '방화벽이 읽을 수 있는 것', en: 'What the firewall can read' }, cols: [{ ko: '메시지', en: 'message' }, { ko: '평문?', en: 'cleartext?' }, { ko: '보이는 정보', en: 'visible info' }] },
      frames: [
        { pkt: { x: 320, y: 80, text: 'TCP SYN → :443' }, hl: ['c'], cap: { ko: '먼저 TCP 연결. 방화벽은 정책 10(HTTPS)으로 허용합니다.', en: 'First the TCP connection; the firewall allows it via policy 10 (HTTPS).' }, table: { rows: [['TCP SYN', '✓', '203.0.113.63:443']] } },
        { pkt: { x: 320, y: 125, text: 'ClientHello SNI=chat.meowtalk.example', tone: 'warn' }, hl: ['c', 'fw'], cap: { ko: '**ClientHello**: 지원 암호, key_share, 그리고 SNI. 전부 평문입니다.', en: '**ClientHello**: ciphers, key_share and the SNI, all in cleartext.' }, table: { rows: [['TCP SYN', '✓', '203.0.113.63:443'], ['ClientHello', '✓', 'SNI chat.meowtalk.example']], changed: [[1, 2]] } },
        { pkt: { x: 320, y: 170, text: 'ServerHello', tone: 'info' }, hl: ['s'], cap: { ko: '**ServerHello**: 선택한 암호와 key_share. 여기까지 평문.', en: '**ServerHello**: chosen cipher and key_share. Still cleartext.' }, table: { rows: [['TCP SYN', '✓', '203.0.113.63:443'], ['ClientHello', '✓', 'SNI chat.meowtalk.example'], ['ServerHello', '✓', 'TLS 1.3, cipher']] } },
        { pkt: { x: 320, y: 215, text: '{Certificate, Finished} 🔒', tone: 'nat' }, hl: ['s'], cap: { ko: '그다음부터 암호화: 인증서도 보이지 않습니다(TLS 1.3).', en: 'From here on encrypted: even the certificate is hidden (TLS 1.3).' }, table: { rows: [['TCP SYN', '✓', '203.0.113.63:443'], ['ClientHello', '✓', 'SNI chat.meowtalk.example'], ['ServerHello', '✓', 'TLS 1.3, cipher'], ['Certificate…', '✗', '—']], deny: [3] } },
        { pkt: { x: 320, y: 260, text: 'GET /inbox 🔒', tone: 'nat' }, ok: ['c', 's'], cap: { ko: 'HTTP 요청(경로·Host 헤더)도 암호화되어 지나갑니다. 방화벽이 아는 것은 IP, 포트, SNI, 양.', en: 'The HTTP request (path, Host header) is encrypted. The firewall knows IP, port, SNI and volume.' }, table: { rows: [['TCP SYN', '✓', '203.0.113.63:443'], ['ClientHello', '✓', 'SNI chat.meowtalk.example'], ['ServerHello', '✓', 'TLS 1.3, cipher'], ['Certificate…', '✗', '—'], ['HTTP', '✗', { ko: '크기·시간만', en: 'size/timing only' }]], deny: [3, 4] } },
        { pkt: { x: 320, y: 125, text: 'ClientHello SNI=public.example + ECH 🔒', tone: 'nat' }, hl: ['fw'], cap: { ko: 'ECH를 쓰면 바깥 SNI는 공용 이름뿐. 진짜 사이트 이름은 암호문 안에 있습니다.', en: 'With ECH the outer SNI is only a public name; the real site name is inside the ciphertext.' }, table: { rows: [['ClientHello (ECH)', '½', 'SNI public.example']], changed: [[0, 2]], note: { ko: 'RFC 9849', en: 'RFC 9849' } } },
      ],
    },
    live: [
      { kind: 'tls', label: { ko: 'TLS ClientHello 보내기 (SNI=chat.meowtalk.example)', en: 'Send a TLS ClientHello (SNI=chat.meowtalk.example)' }, src: 'fac-lan', ip: '203.0.113.63', sni: 'chat.meowtalk.example' },
      { kind: 'sni-capture', label: { ko: '방화벽에서 캡처해 SNI 꺼내기', en: 'Capture at the firewall and extract the SNI' } },
    ],
    quiz: [
      { q: { ko: 'TLS 1.3에서 방화벽이 평문으로 볼 수 있는 것은?', en: 'In TLS 1.3, what can a firewall read in cleartext?' }, options: [{ ko: '서버 인증서', en: 'The server certificate' }, { ko: 'ClientHello의 SNI', en: 'The ClientHello SNI' }, { ko: 'HTTP 경로', en: 'The HTTP path' }], answer: 1, why: { ko: 'TLS 1.3은 ServerHello 이후를 암호화합니다. ClientHello와 SNI는 평문(ECH 제외).', en: 'TLS 1.3 encrypts everything after ServerHello; ClientHello and its SNI are cleartext (unless ECH).' } },
      { q: { ko: 'SNI가 들어 있는 TLS 확장 번호는?', en: 'Which TLS extension number carries the SNI?' }, options: [{ ko: '0 (server_name)', en: '0 (server_name)' }, { ko: '43 (supported_versions)', en: '43 (supported_versions)' }, { ko: '0xfe0d', en: '0xfe0d' }], answer: 0, why: { ko: 'RFC 6066 §3의 server_name은 확장 0입니다. 0xfe0d는 ECH입니다.', en: 'server_name (RFC 6066 §3) is extension 0; 0xfe0d is ECH.' } },
      { q: { ko: 'ECH가 널리 쓰이면 가장 약해지는 통제는?', en: 'Which control weakens most once ECH is widespread?' }, options: [{ ko: '포트 기반 정책', en: 'Port-based policies' }, { ko: 'SNI 기반 사이트 차단', en: 'SNI-based site blocking' }, { ko: '기본 차단', en: 'Default deny' }], answer: 1, why: { ko: '바깥 SNI에는 공용 이름만 남으므로 사이트 식별이 어려워집니다.', en: 'The outer SNI carries only a public name, so site identification gets hard.' } },
    ],
    refs: [
      { title: 'RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3', url: 'https://www.rfc-editor.org/rfc/rfc8446' },
      { title: 'RFC 6066 — TLS Extensions: Extension Definitions (server_name)', url: 'https://www.rfc-editor.org/rfc/rfc6066' },
      { title: 'RFC 9849 — TLS Encrypted Client Hello', url: 'https://www.rfc-editor.org/rfc/rfc9849' },
      { title: 'Suricata — TLS keywords (tls.sni)', url: 'https://docs.suricata.io/en/latest/rules/tls-keywords.html' },
    ],
    labs: ['tls-sni'], terms: ['sni', 'ech'],
  },

  /* ================================================================ app identification */
  {
    id: 'app-id', track: 'app', minutes: 9, widget: 'appid',
    title: { ko: '애플리케이션 식별: 포트, DNS, SNI, DPI', en: 'Application identification: ports, DNS, SNI, DPI' },
    summary: { ko: '"이 트래픽은 어떤 앱인가"는 한 가지 단서로 알 수 없습니다. 포트, DNS 이름, TLS SNI, 페이로드 패턴(DPI)을 함께 봅니다.', en: '"Which app is this?" cannot be answered from one clue. Use port, DNS name, TLS SNI and payload patterns (DPI) together.' },
    sections: [
      { h: { ko: '포트는 약속일 뿐', en: 'Ports are only a convention' }, p: { ko: 'IANA는 서비스 이름과 포트 번호를 등록하지만(예: 443=https), 프로그램은 아무 포트나 쓸 수 있습니다. 오늘날 대부분의 앱이 443을 쓰기 때문에 "443 = 웹"이라는 판단은 거의 의미가 없습니다.', en: 'IANA registers service names and port numbers (e.g. 443 = https), but programs may use any port. Today most apps use 443, so "443 = web" says almost nothing.' } },
      { h: { ko: 'DNS와 SNI: 이름 단서', en: 'DNS and SNI: name clues' }, p: { ko: '앱은 접속 전에 이름을 조회하고(DNS), HTTPS라면 ClientHello에 SNI를 적습니다. 이름 목록(카테고리)과 맞춰 보면 많은 앱을 가볍게 식별할 수 있습니다. 단, DoH·ECH·IP 직접 접속에는 약합니다.', en: 'Apps resolve a name before connecting (DNS) and, over HTTPS, write the SNI. Matching names against category lists identifies many apps cheaply, but it is weak against DoH, ECH and direct-IP connections.' } },
      { h: { ko: 'DPI: 내용과 행동', en: 'DPI: content and behaviour' }, p: { ko: 'DPI 엔진(예: nDPI, Suricata의 app-layer 프로토콜 감지)은 첫 몇 패킷의 바이트 패턴과 프로토콜 구조로 앱을 판별합니다. 예를 들어 BitTorrent 핸드셰이크는 `\\x13BitTorrent protocol`로 시작합니다. 더 정확하지만 비용이 크고, 암호화된 흐름에서는 통계적 추정에 의존합니다.', en: 'DPI engines (e.g. nDPI, Suricata app-layer protocol detection) identify apps from byte patterns and protocol structure in the first packets; a BitTorrent handshake starts with `\\x13BitTorrent protocol`. More accurate but costlier, and for encrypted flows it falls back to statistical guesses.' } },
    ],
    diagram: {
      w: 640, h: 250,
      boxes: [
        { id: 'flow', x: 14, y: 100, w: 150, h: 54, label: { ko: '흐름 1개', en: 'One flow' }, sub: 'tcp/443' },
        { id: 'p', x: 230, y: 14, w: 180, h: 42, label: { ko: '포트 표', en: 'Port table' }, sub: '443 → https?' },
        { id: 'd', x: 230, y: 70, w: 180, h: 42, label: { ko: 'DNS 로그', en: 'DNS log' }, sub: 'chat.meowtalk.example' },
        { id: 's', x: 230, y: 126, w: 180, h: 42, label: 'TLS SNI', sub: 'chat.meowtalk.example' },
        { id: 'x', x: 230, y: 182, w: 180, h: 42, label: 'DPI', sub: { ko: '핸드셰이크 패턴', en: 'handshake pattern' } },
        { id: 'v', x: 476, y: 100, w: 150, h: 54, label: { ko: '판정', en: 'Verdict' }, sub: '?', kind: 'fw' },
      ],
      lines: [[164, 127, 230, 35], [164, 127, 230, 91], [164, 127, 230, 147], [164, 127, 230, 203], [410, 35, 476, 127], [410, 91, 476, 127], [410, 147, 476, 127], [410, 203, 476, 127]],
      table: { title: { ko: '단서 모으기', en: 'Collecting clues' }, cols: [{ ko: '단서', en: 'clue' }, { ko: '값', en: 'value' }, { ko: '신뢰도', en: 'confidence' }] },
      frames: [
        { pkt: { x: 89, y: 90, text: 'tcp 192.168.10.10 → 203.0.113.63:443' }, hl: ['flow'], cap: { ko: '새 흐름 하나가 지나갑니다. 무슨 앱일까요?', en: 'A new flow passes by. Which app is it?' }, table: { rows: [] } },
        { pkt: { x: 320, y: 6, text: '443 → https?', tone: 'warn' }, hl: ['p'], subs: { v: 'https?' }, cap: { ko: '포트만 보면 "아마 HTTPS"가 전부입니다.', en: 'By port alone: "probably HTTPS", that is all.' }, table: { rows: [[{ ko: '포트', en: 'port' }, '443', { ko: '낮음', en: 'low' }]] } },
        { pkt: { x: 320, y: 62, text: 'DNS: chat.meowtalk.example', tone: 'info' }, hl: ['d'], subs: { v: 'messenger?' }, cap: { ko: '직전에 조회한 이름이 메신저 도메인입니다.', en: 'The name looked up just before is a messenger domain.' }, table: { rows: [[{ ko: '포트', en: 'port' }, '443', { ko: '낮음', en: 'low' }], ['DNS', 'chat.meowtalk.example', { ko: '중간', en: 'medium' }]], changed: [[1, 1]] } },
        { pkt: { x: 320, y: 118, text: 'SNI: chat.meowtalk.example', tone: 'info' }, hl: ['s'], subs: { v: 'messenger' }, cap: { ko: 'SNI도 같은 이름: 두 단서가 일치합니다.', en: 'The SNI says the same name: two clues agree.' }, table: { rows: [[{ ko: '포트', en: 'port' }, '443', { ko: '낮음', en: 'low' }], ['DNS', 'chat.meowtalk.example', { ko: '중간', en: 'medium' }], ['SNI', 'chat.meowtalk.example', { ko: '중간', en: 'medium' }]], changed: [[2, 1]] } },
        { pkt: { x: 320, y: 174, text: 'DPI: MeowTalk pattern', tone: 'ok' }, hl: ['x'], ok: ['v'], subs: { v: 'MeowTalk ✓' }, cap: { ko: 'DPI는 내용의 형식까지 봅니다. FAC의 앱 규칙은 DPI 없이 IP, 포트, DNS 이름, SNI와 Host로 판단합니다. nDPI는 보고서에만 씁니다.', en: 'DPI also looks at the content format. FAC app rules do not use DPI: they use IP, port, DNS name, SNI and Host. nDPI is used only for a report.' }, table: { rows: [[{ ko: '포트', en: 'port' }, '443', { ko: '낮음', en: 'low' }], ['DNS', 'chat.meowtalk.example', { ko: '중간', en: 'medium' }], ['SNI', 'chat.meowtalk.example', { ko: '중간', en: 'medium' }], ['DPI', 'MeowTalk', { ko: '높음', en: 'high' }]], ok: [3] } },
      ],
    },
    live: [
      { kind: 'dns', label: { ko: '메신저 이름 조회', en: 'Resolve the messenger name' }, src: 'fac-lan', name: 'chat.meowtalk.example' },
      { kind: 'tls', label: { ko: '메신저로 TLS 연결 (SNI)', en: 'TLS to the messenger (SNI)' }, src: 'fac-lan', ip: '203.0.113.63', sni: 'chat.meowtalk.example' },
      { kind: 'probe', label: { ko: 'P2P처럼 임의 포트(UDP 51413) 시도', en: 'Try a random port like P2P (UDP 51413)' }, src: 'fac-lan', proto: 'udp', dst: '203.0.113.64', port: 51413 },
    ],
    quiz: [
      { q: { ko: '"tcp/443이니까 웹"이라는 판단이 약한 이유는?', en: 'Why is "tcp/443 means web" weak?' }, options: [{ ko: '대부분의 앱이 443을 쓰기 때문', en: 'Most apps use 443' }, { ko: '443은 UDP 전용이라서', en: '443 is UDP-only' }], answer: 0, why: { ko: '포트 등록은 관례일 뿐이고 메신저·영상·악성코드도 443을 씁니다.', en: 'Port registration is convention; messengers, video and malware all use 443.' } },
      { q: { ko: 'DoH와 ECH를 함께 쓰는 앱에 대해 여전히 쓸 수 있는 단서는?', en: 'Against an app using both DoH and ECH, which clue still works?' }, options: [{ ko: 'DNS 로그', en: 'DNS logs' }, { ko: '평문 SNI', en: 'Cleartext SNI' }, { ko: '목적지 IP 평판과 트래픽 통계', en: 'Destination IP reputation and traffic statistics' }], answer: 2, why: { ko: '이름 단서가 모두 숨겨지므로 IP와 흐름 통계가 남습니다.', en: 'Both name clues are hidden; IPs and flow statistics remain.' } },
      { q: { ko: 'DPI의 주된 단점은?', en: 'The main downside of DPI?' }, options: [{ ko: '처리 비용이 크고 암호화에 약함', en: 'Costly and weak on encrypted traffic' }, { ko: '포트만 본다', en: 'Looks only at ports' }], answer: 0, why: { ko: '페이로드를 해석하므로 CPU를 많이 쓰고, 암호화된 내용은 볼 수 없습니다.', en: 'It parses payloads (CPU-heavy) and cannot see encrypted content.' } },
    ],
    refs: [
      { title: 'IANA — Service Name and Transport Protocol Port Number Registry', url: 'https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml' },
      { title: 'Suricata — Application layer protocol keywords', url: 'https://docs.suricata.io/en/latest/rules/app-layer.html' },
      { title: 'nDPI — What is nDPI (ntop)', url: 'https://www.ntop.org/guides/nDPI/what_is_ndpi.html' },
      { title: 'RFC 6066 — TLS Extensions (server_name)', url: 'https://www.rfc-editor.org/rfc/rfc6066' },
    ],
    labs: ['http-vhost', 'tls-sni'], terms: ['dpi', 'app-id', 'sni'],
  },

  /* ================================================================ threat intel */
  {
    id: 'threat-intel', track: 'defense', minutes: 9,
    title: { ko: '위협 인텔리전스와 차단 목록', en: 'Threat intelligence and blocklists' },
    summary: { ko: '침해 지표(IoC: 악성 IP, 도메인, 해시)를 공유받아 방화벽 집합·DNS 필터·IDS에 넣으면 이미 알려진 공격을 자동으로 막을 수 있습니다. 핵심은 출처, 신선도, 만료입니다.', en: 'Feeding shared indicators of compromise (bad IPs, domains, hashes) into firewall sets, DNS filters and IDS blocks known attacks automatically. Source, freshness and expiry are what matter.' },
    sections: [
      { h: { ko: 'IoC와 공유', en: 'IoCs and sharing' }, p: { ko: 'NIST SP 800-150은 위협 정보를 공유하는 목적과 방법을 설명합니다. 방화벽이 바로 쓸 수 있는 것은 **원자적 지표**(IP, 도메인, URL)입니다. 지표마다 출처·신뢰도·유효 기간을 함께 관리하지 않으면 오래된 목록이 정상 서비스를 막는 사고가 납니다.', en: 'NIST SP 800-150 describes why and how to share threat information. What a firewall can use directly are **atomic indicators** (IPs, domains, URLs). Track source, confidence and lifetime with each one, or stale lists end up blocking legitimate services.' } },
      { h: { ko: '어디에 넣나', en: 'Where they go' }, p: { ko: 'IP 지표는 nftables **집합(set)**에 넣으면 규칙 하나로 수만 개를 해시 조회로 검사하고, `timeout`으로 자동 만료시킬 수 있습니다. 도메인 지표는 DNS 필터로, 패턴과 URL은 IDS/IPS(Suricata의 IP 평판, 데이터셋)로 보냅니다. 이것은 nftables의 일반 예시입니다. FAC에는 IP 목록을 자동으로 받아 오는 기능이 없습니다.', en: 'IP indicators go into an nftables **set**: one rule checks tens of thousands with a hash lookup, and `timeout` expires entries automatically. Domain indicators go to the DNS filter; patterns and URLs to IDS/IPS (Suricata IP reputation, datasets). This is a general nftables example. FAC does not import IP feeds.' } },
      { h: { ko: '나가는 방향이 핵심', en: 'Egress is the key' }, p: { ko: '감염된 PC는 결국 밖으로 연결합니다(C2 비콘, 유출). 들어오는 공격만 막지 말고 **나가는 연결**을 위협 목록과 대조하고 기록하면 침해를 빨리 발견할 수 있습니다. 차단과 함께 로그를 남겨 "언제, 어느 내부 호스트가" 시도했는지를 증거로 확보합니다.', en: 'An infected PC eventually connects to the outside (C2 beacons, exfiltration). Check and log **outbound** connections against threat lists, not just inbound attacks, to spot compromises early. Log alongside the block to keep evidence of when and which internal host tried.' } },
    ],
    diagram: {
      w: 640, h: 270,
      boxes: [
        { id: 'feed', x: 14, y: 14, w: 170, h: 54, label: { ko: '위협 피드', en: 'Threat feed' }, sub: { ko: 'IoC 목록', en: 'IoC list' }, kind: 'zone' },
        { id: 'set', x: 245, y: 14, w: 160, h: 54, label: 'nft set', sub: 'badcat_ips', kind: 'fw' },
        { id: 'pc', x: 14, y: 160, w: 170, h: 54, label: { ko: '감염 PC', en: 'Infected PC' }, sub: '192.168.10.10' },
        { id: 'fw', x: 245, y: 160, w: 160, h: 54, label: 'FAC', sub: 'forward', kind: 'fw' },
        { id: 'c2', x: 466, y: 160, w: 160, h: 54, label: 'C2', sub: '203.0.113.66' },
        { id: 'soc', x: 466, y: 14, w: 160, h: 54, label: { ko: '로그 / 관제', en: 'Log / SOC' }, kind: 'zone' },
      ],
      lines: [[184, 41, 245, 41], [325, 68, 325, 160, 'dash'], [184, 187, 245, 187], [405, 187, 466, 187], [405, 160, 466, 68, 'dash']],
      table: { title: { ko: '집합 내용 (예시)', en: 'Set contents (example)' }, cols: [{ ko: '지표', en: 'indicator' }, { ko: '출처', en: 'source' }, { ko: '만료', en: 'expires' }] },
      frames: [
        { hl: ['feed'], cap: { ko: 'nftables의 일반 예시입니다. 피드가 새 지표를 받습니다: C2 서버 203.0.113.66.', en: 'A general nftables example. The feed receives a new indicator: C2 server 203.0.113.66.' }, table: { rows: [] } },
        { pkt: { x: 215, y: 30, text: '+ 203.0.113.66', tone: 'warn' }, hl: ['set'], cap: { ko: '규칙은 그대로 두고 **집합에 원소만 추가**합니다. `timeout 24h`로 자동 만료.', en: 'The rule stays; only an **element is added to the set**, with `timeout 24h`.' }, table: { rows: [['203.0.113.66', 'feed A (high)', '24h']], changed: [[0, 0]] } },
        { pkt: { x: 215, y: 176, text: 'GET /beacon → 203.0.113.66' }, hl: ['pc'], cap: { ko: '감염 PC가 C2로 비콘을 보냅니다.', en: 'The infected PC beacons to the C2.' }, table: { rows: [['203.0.113.66', 'feed A (high)', '23h59m']] } },
        { pkt: { x: 325, y: 145, text: 'ip daddr @badcat_ips ?', tone: 'warn' }, hl: ['fw', 'set'], cap: { ko: '규칙 하나가 해시 조회로 집합을 확인합니다. 원소가 10만 개여도 빠릅니다.', en: 'One rule checks the set with a hash lookup; fast even with 100k elements.' }, table: { rows: [['203.0.113.66', 'feed A (high)', '23h59m']], hl: [0] } },
        { pkt: { x: 435, y: 176, text: 'drop + log', tone: 'deny' }, deny: ['c2'], hl: ['soc'], cap: { ko: '일치 → 차단하고 로그를 남겨 관제팀에 알립니다. "어느 PC가 감염됐는가"가 바로 보입니다.', en: 'Match → drop and log for the SOC. "Which PC is infected" is now obvious.' }, table: { rows: [['203.0.113.66', 'feed A (high)', '23h59m']], deny: [0] } },
        { hl: ['set'], cap: { ko: '24시간 뒤 지표가 갱신되지 않으면 자동으로 빠집니다. 오래된 지표가 정상 서비스를 막지 않도록.', en: 'If not refreshed within 24 h the entry expires, so stale indicators do not block legitimate services.' }, table: { rows: [], note: { ko: '(만료됨)', en: '(expired)' } } },
      ],
    },
    live: [
      { kind: 'http', label: { ko: '비콘 보내기 (현재 정책)', en: 'Send a beacon (current policy)' }, src: 'fac-lan', ip: '203.0.113.66', host: 'c2.badcat.example', path: '/beacon?id=cat42', ua: 'BadCat/0.1' },
      { kind: 'temp-c2-block', label: { ko: '지표 차단 정책을 잠깐 넣고 비콘 (자동 복구)', en: 'Add an indicator block briefly and beacon (auto-restore)' } },
    ],
    quiz: [
      { q: { ko: '수만 개의 악성 IP를 nftables에서 효율적으로 막는 방법은?', en: 'Efficient way to block tens of thousands of bad IPs in nftables?' }, options: [{ ko: 'IP마다 규칙 하나', en: 'One rule per IP' }, { ko: '집합(set) + 규칙 하나', en: 'A set + one rule' }], answer: 1, why: { ko: '집합은 해시/구간 트리 조회라 규칙 수만큼 순차 비교하지 않습니다.', en: 'Sets use hash/interval lookups instead of walking a rule per IP.' } },
      { q: { ko: '위협 지표에 만료 시간을 두는 이유는?', en: 'Why give indicators an expiry?' }, options: [{ ko: '오래된 지표가 정상 서비스를 막는 것을 방지', en: 'So stale indicators do not block legitimate services' }, { ko: '메모리를 아끼려고만', en: 'Only to save memory' }], answer: 0, why: { ko: '공격자 IP는 자주 바뀌고 재할당됩니다.', en: 'Attacker IPs change and get reassigned often.' } },
      { q: { ko: '감염 PC를 빨리 찾는 데 가장 도움이 되는 것은?', en: 'What helps most to find an infected PC quickly?' }, options: [{ ko: '들어오는 트래픽만 차단', en: 'Blocking only inbound' }, { ko: '나가는 연결을 위협 목록과 대조하고 로그', en: 'Checking and logging outbound connections against threat lists' }], answer: 1, why: { ko: 'C2 비콘은 안에서 밖으로 나갑니다.', en: 'C2 beacons go from inside to outside.' } },
    ],
    refs: [
      { title: 'NIST SP 800-150 — Guide to Cyber Threat Information Sharing', url: 'https://csrc.nist.gov/pubs/sp/800/150/final' },
      { title: 'nftables wiki — Sets', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Sets' },
      { title: 'Suricata — IP Reputation', url: 'https://docs.suricata.io/en/latest/reputation/ipreputation/ip-reputation.html' },
    ],
    labs: ['egress-c2', 'shadow-hunt', 'ip-vs-name'], terms: ['ioc', 'threat-feed', 'egress'],
  },

  /* ================================================================ segmentation & zero trust */
  {
    id: 'segmentation', track: 'defense', minutes: 10,
    title: { ko: '네트워크 분리와 제로 트러스트 기초', en: 'Network segmentation and zero-trust basics' },
    summary: { ko: '네트워크를 존으로 나누고 존 사이에 필요한 흐름만 허용하면, 한 곳이 침해되어도 허용하지 않은 존으로는 갈 수 없습니다. 같은 존 안과 허용한 흐름은 그대로 열려 있습니다. 제로 트러스트는 여기서 더 나아가 "위치"가 아니라 매 접근의 신원과 상태를 확인합니다.', en: 'Split the network into zones and allow only the needed flows between them, and a compromised host cannot reach zones you did not allow. The same zone and allowed flows stay open. Zero trust goes further: every access is checked on identity and posture, not location.' },
    sections: [
      { h: { ko: '존 매트릭스', en: 'The zone matrix' }, p: { ko: 'FAC 기본 설정은 WAN/LAN/DMZ 세 존이고, 방향마다 정책이 따로 있습니다: LAN→WAN 웹(10), LAN→DMZ 관리(20), WAN→DMZ 8080(30), DMZ→LAN 차단(90). 표에 빈칸(허용 없음)이 많을수록 공격자가 다른 장비로 옮겨 갈 수 있는(lateral movement) 연결이 줄어듭니다.', en: 'FAC’s default config has three zones, WAN/LAN/DMZ, with a policy per direction: LAN→WAN web (10), LAN→DMZ admin (20), WAN→DMZ 8080 (30), DMZ→LAN deny (90). The more empty cells (no allow) in the matrix, the fewer connections an attacker can use to reach other hosts (lateral movement).' } },
      { h: { ko: '최소 권한', en: 'Least privilege' }, p: { ko: 'NIST SP 800-41r1은 방화벽 정책을 "명시적으로 허용한 것만 통과, 나머지는 거부"로 만들라고 권고합니다. 필요한 출발지·목적지·서비스만 열고, 관리 접근(SSH 등)은 관리자 존이나 VPN 뒤로 제한합니다.', en: 'NIST SP 800-41r1 recommends firewall policies that permit only what is explicitly allowed and deny the rest. Open only the needed source, destination and service; restrict admin access (SSH…) to an admin zone or behind a VPN.' } },
      { h: { ko: '제로 트러스트', en: 'Zero trust' }, p: { ko: 'NIST SP 800-207의 제로 트러스트는 "내부망이니까 믿는다"를 버립니다. 정책 결정 지점(PDP)이 사용자·기기·요청을 평가하고, 정책 집행 지점(PEP)이 세션 단위로 허용합니다. 방화벽의 존 분리는 그 출발점이고, 존을 더 잘게 나눈 **마이크로세그멘테이션**과 신원 기반 접근으로 발전합니다.', en: 'Zero trust in NIST SP 800-207 drops "trusted because it is internal". A policy decision point (PDP) evaluates user, device and request; a policy enforcement point (PEP) grants access per session. Zone segmentation in a firewall is the starting point, evolving into **microsegmentation** and identity-based access.' } },
    ],
    diagram: {
      w: 640, h: 270,
      boxes: [
        { id: 'wan', x: 245, y: 10, w: 150, h: 50, label: 'WAN', sub: { ko: '공격자', en: 'attacker' } },
        { id: 'fw', x: 245, y: 110, w: 150, h: 50, label: 'FAC', sub: { ko: '존 사이 정책', en: 'inter-zone policy' }, kind: 'fw' },
        { id: 'dmz', x: 470, y: 200, w: 150, h: 54, label: 'DMZ', sub: 'web :8080' },
        { id: 'lan', x: 20, y: 200, w: 150, h: 54, label: 'LAN', sub: { ko: '직원 PC', en: 'staff PCs' } },
      ],
      lines: [[320, 60, 320, 110], [395, 150, 470, 210], [245, 150, 170, 210]],
      table: { title: { ko: '존 매트릭스 (출발 → 도착)', en: 'Zone matrix (from → to)' }, cols: [{ ko: '출발', en: 'from' }, '→ WAN', '→ LAN', '→ DMZ'] },
      frames: [
        { hl: ['fw'], cap: { ko: '세 존과 방향별 정책. 빈칸은 기본 차단입니다.', en: 'Three zones, a policy per direction. Empty cells are default deny.' }, table: { rows: [['LAN', 'web (10)', '—', 'admin (20)'], ['DMZ', '✗', '✗ (90)', '—'], ['WAN', '—', '✗', '8080 (30)']] } },
        { pkt: { x: 470, y: 150, text: 'exploit → :8080', tone: 'warn' }, hl: ['wan', 'dmz'], cap: { ko: '공격자가 공개 웹서버의 취약점을 이용해 DMZ 서버를 장악했다고 가정합니다.', en: 'Assume the attacker exploits the public web server and takes over the DMZ host.' }, table: { rows: [['LAN', 'web (10)', '—', 'admin (20)'], ['DMZ', '✗', '✗ (90)', '—'], ['WAN', '—', '✗', '8080 (30)']], hl: [2], changed: [[2, 3]] } },
        { pkt: { x: 320, y: 230, text: 'DMZ → LAN ssh', tone: 'deny' }, deny: ['lan'], hl: ['dmz'], cap: { ko: '다음 단계로 LAN 직원 PC에 접속하려 하지만 정책 90이 막습니다. LAN으로는 가지 못합니다.', en: 'Next it tries the staff PCs on the LAN, but policy 90 blocks it. It cannot reach the LAN.' }, table: { rows: [['LAN', 'web (10)', '—', 'admin (20)'], ['DMZ', '✗', '✗ (90)', '—'], ['WAN', '—', '✗', '8080 (30)']], deny: [1], changed: [[1, 2]] } },
        { pkt: { x: 395, y: 90, text: 'DMZ → WAN (C2)', tone: 'deny' }, deny: ['wan'], hl: ['dmz'], cap: { ko: 'DMZ에서 밖으로 나가는 연결(악성코드 다운로드, C2)도 허용 정책이 없어 막힙니다.', en: 'A connection out of the DMZ (malware download, C2) has no allow either, so it is blocked.' }, table: { rows: [['LAN', 'web (10)', '—', 'admin (20)'], ['DMZ', '✗', '✗ (90)', '—'], ['WAN', '—', '✗', '8080 (30)']], deny: [1], changed: [[1, 1]] } },
        { pkt: { x: 200, y: 180, text: 'LAN → DMZ ssh: who? device?', tone: 'info' }, hl: ['lan', 'fw'], cap: { ko: '제로 트러스트라면 LAN→DMZ 관리 접근도 "LAN이니까"가 아니라 사용자·기기 확인 후 세션 단위로만 허용합니다.', en: 'Under zero trust even LAN→DMZ admin access is granted per session after checking user and device, not because "it is the LAN".' }, table: { rows: [['LAN', 'web (10)', '—', { ko: '관리: 신원 확인 후', en: 'admin: after identity check' }], ['DMZ', '✗', '✗ (90)', '—'], ['WAN', '—', '✗', '8080 (30)']], changed: [[0, 3]], note: { ko: 'NIST SP 800-207: PDP가 결정, PEP가 집행', en: 'NIST SP 800-207: the PDP decides, the PEP enforces' } } },
      ],
    },
    live: [
      { kind: 'probe', label: { ko: '침해된 DMZ → LAN SSH 시도', en: 'Compromised DMZ → LAN SSH' }, src: 'fac-dmz', proto: 'tcp', dst: '192.168.10.10', port: 22 },
      { kind: 'probe', label: { ko: 'DMZ → 인터넷 C2 시도', en: 'DMZ → Internet C2 attempt' }, src: 'fac-dmz', proto: 'tcp', dst: '203.0.113.66', port: 443 },
      { kind: 'probe', label: { ko: '인터넷 → 공개 웹 (허용)', en: 'Internet → public web (allowed)' }, src: 'fac-wan', proto: 'tcp', dst: '203.0.113.1', port: 80 },
    ],
    quiz: [
      { q: { ko: '존 분리의 가장 큰 효과는?', en: 'The biggest benefit of zone segmentation?' }, options: [{ ko: '침해된 장비가 갈 수 있는 존을 줄임', en: 'It reduces the zones a compromised host can reach' }, { ko: '인터넷 속도 향상', en: 'Faster Internet' }], answer: 0, why: { ko: '침해된 장비도 허용하지 않은 존으로는 갈 수 없습니다.', en: 'A compromised host cannot reach zones you did not allow.' } },
      { q: { ko: 'NIST SP 800-207에서 접근 허용 여부를 "결정"하는 구성요소는?', en: 'In NIST SP 800-207, which component decides on access?' }, options: [{ ko: 'PEP', en: 'PEP' }, { ko: 'PDP', en: 'PDP' }, { ko: 'NAT', en: 'NAT' }], answer: 1, why: { ko: 'PDP(정책 엔진+관리자)가 결정하고 PEP가 집행합니다.', en: 'The PDP (policy engine + administrator) decides; the PEP enforces.' } },
      { q: { ko: 'DMZ에서 LAN으로 가는 정책으로 가장 적절한 것은?', en: 'Best policy for DMZ → LAN?' }, options: [{ ko: '전부 허용', en: 'Allow all' }, { ko: '기본 차단(필요하면 특정 서비스만)', en: 'Deny by default (specific services only if needed)' }], answer: 1, why: { ko: 'DMZ는 침해를 가정하는 구역입니다.', en: 'The DMZ is the zone you assume will be breached.' } },
    ],
    refs: [
      { title: 'NIST SP 800-207 — Zero Trust Architecture', url: 'https://csrc.nist.gov/pubs/sp/800/207/final' },
      { title: 'NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy', url: 'https://csrc.nist.gov/pubs/sp/800/41/r1/final' },
      { title: 'nftables wiki — Quick reference: nftables in 10 minutes', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes' },
    ],
    labs: ['zone-isolation', 'dmz-least-priv', 'egress-c2'], terms: ['zero-trust', 'microsegmentation', 'least-privilege', 'lateral-movement'],
  },
];

/* ------------------------------------------------------------------ upgrades for existing lessons */
export const UPGRADES = {
  tcp: {
    table: { title: { ko: '상태 기록', en: 'State log' }, cols: [{ ko: '세그먼트', en: 'segment' }, { ko: '클라이언트', en: 'client' }, { ko: '서버', en: 'server' }, 'conntrack'] },
    tables: [
      { rows: [['—', 'CLOSED', 'LISTEN', '—']] },
      { rows: [['SYN', 'SYN-SENT', 'LISTEN', 'SYN_SENT']], changed: [[0, 1], [0, 3]] },
      { rows: [['SYN', 'SYN-SENT', 'LISTEN', 'SYN_SENT'], ['SYN-ACK', 'SYN-SENT', 'SYN-RECEIVED', 'SYN_RECV']], changed: [[1, 2], [1, 3]] },
      { rows: [['SYN', 'SYN-SENT', 'LISTEN', 'SYN_SENT'], ['SYN-ACK', 'SYN-SENT', 'SYN-RECEIVED', 'SYN_RECV'], ['ACK', 'ESTABLISHED', 'ESTABLISHED', 'ESTABLISHED [ASSURED]']], ok: [2], changed: [[2, 1], [2, 2], [2, 3]] },
      { rows: [['…', '', '', ''], ['ACK', 'ESTABLISHED', 'ESTABLISHED', 'ESTABLISHED'], ['FIN', 'FIN-WAIT-1', 'ESTABLISHED', 'FIN_WAIT']], changed: [[2, 1], [2, 3]] },
      { rows: [['…', '', '', ''], ['FIN', 'FIN-WAIT-1', 'ESTABLISHED', 'FIN_WAIT'], ['FIN/ACK', 'TIME-WAIT', 'CLOSED', 'TIME_WAIT (120 s)']], changed: [[2, 1], [2, 2], [2, 3]], note: { ko: 'conntrack 목록에 보이는 TIME_WAIT가 이 줄의 conntrack 칸입니다.', en: 'The TIME_WAIT you see in a conntrack list is the conntrack column of this row.' } },
    ],
  },
  conntrack: {
    table: { title: { ko: 'conntrack 표 (fac-fw)', en: 'conntrack table (fac-fw)' }, cols: ['proto', 'orig', 'reply', { ko: '상태', en: 'state' }] },
    tables: [
      { rows: [] },
      { rows: [], note: { ko: '정책 평가 중: 아직 항목 확정 전', en: 'policy check: entry not confirmed yet' } },
      { rows: [['tcp', '192.168.10.10:43248 → 203.0.113.50:443', '203.0.113.50:443 → 203.0.113.1:43248', 'SYN_SENT [UNREPLIED]']], changed: [[0, 3]] },
      { rows: [['tcp', '192.168.10.10:43248 → 203.0.113.50:443', '203.0.113.50:443 → 203.0.113.1:43248', 'SYN_RECV']], hl: [0], changed: [[0, 3]] },
      { rows: [['tcp', '192.168.10.10:43248 → 203.0.113.50:443', '203.0.113.50:443 → 203.0.113.1:43248', 'SYN_RECV']], ok: [0] },
      { rows: [['tcp', '192.168.10.10:43248 → 203.0.113.50:443', '203.0.113.50:443 → 203.0.113.1:43248', 'ESTABLISHED [ASSURED]']], ok: [0], changed: [[0, 3]] },
      { rows: [['tcp', '192.168.10.10:43248 → 203.0.113.50:443', '203.0.113.50:443 → 203.0.113.1:43248', 'ESTABLISHED [ASSURED]']], note: { ko: '203.0.113.50 → 192.168.10.10 새 SYN: 어떤 항목과도 맞지 않음 → new → 차단', en: 'New SYN 203.0.113.50 → 192.168.10.10 matches no entry → new → dropped' } },
    ],
  },
  nat: {
    table: { title: { ko: 'IP/TCP 헤더 필드', en: 'IP/TCP header fields' }, cols: [{ ko: '필드', en: 'field' }, { ko: '변환 전', en: 'before' }, { ko: '변환 후', en: 'after' }] },
    tables: [
      { rows: [['src', '192.168.10.10:43248', '…'], ['dst', '203.0.113.50:80', '…']] },
      { rows: [['src', '192.168.10.10:43248', '203.0.113.1:43248'], ['dst', '203.0.113.50:80', '203.0.113.50:80']], changed: [[0, 2]], note: { ko: 'postrouting 마스커레이드: 출발지만 바뀜 (체크섬도 다시 계산)', en: 'postrouting masquerade: only the source changes (checksums are recomputed)' } },
      { rows: [['src', '192.168.10.10:43248', '203.0.113.1:43248'], ['dst', '203.0.113.50:80', '203.0.113.50:80']], changed: [[0, 2]] },
      { rows: [['src', '203.0.113.50:80', '203.0.113.50:80'], ['dst', '203.0.113.1:43248', '192.168.10.10:43248']], changed: [[1, 2]], note: { ko: '응답: conntrack이 목적지를 되돌림 (규칙 없이)', en: 'reply: conntrack restores the destination (no rule needed)' } },
      { rows: [['src', '203.0.113.50:51000', '…'], ['dst', '203.0.113.1:80', '…']] },
      { rows: [['src', '203.0.113.50:51000', '203.0.113.50:51000'], ['dst', '203.0.113.1:80', '172.16.10.10:8080']], changed: [[1, 2]], note: { ko: 'prerouting DNAT: 목적지 IP와 포트가 바뀜', en: 'prerouting DNAT: destination IP and port change' } },
      { rows: [['src', '203.0.113.50:51000', '203.0.113.50:51000'], ['dst', '203.0.113.1:80', '172.16.10.10:8080']], changed: [[1, 2]], note: { ko: '출발지는 그대로 → 웹서버 로그에 실제 클라이언트 주소가 남음', en: 'source unchanged → the web server logs the real client address' } },
    ],
  },
  routing: { widgets: ['lpm'] },
  'ids-ips': { widgets: ['sig'] },
  vpn: { widgets: ['cryptokey'] },
  qos: { widgets: ['bucket'], live: [{ kind: 'bulk', label: { ko: '3초 다운로드로 기준 처리량 재기', en: 'Measure baseline throughput with a 3 s download' }, src: 'fac-lan', ip: '203.0.113.62', seconds: 3 }] },
  dns: { live: [{ kind: 'dns', label: { ko: '실습 DNS에 진짜 질의', en: 'Real query to the lab DNS' }, src: 'fac-lan', name: 'www.example.com' }, { kind: 'dns', label: { ko: '없는 이름 (NXDOMAIN)', en: 'A name that does not exist (NXDOMAIN)' }, src: 'fac-lan', name: 'nope.example' }] },
};

/** apply UPGRADES to the core lesson objects (idempotent) */
export function upgrade(lessons) {
  for (const ls of lessons) {
    const u = UPGRADES[ls.id];
    if (!u || ls._v2) continue;
    ls._v2 = true;
    if (u.table && ls.diagram) {
      ls.diagram.table = u.table;
      ls.diagram.frames.forEach((f, i) => { if (u.tables[i]) f.table = u.tables[i]; });
    }
    if (u.widgets) ls.widgets = [...(ls.widgets || []), ...u.widgets];
    if (u.live) ls.live = [...(ls.live || []), ...u.live];
  }
  return lessons;
}
