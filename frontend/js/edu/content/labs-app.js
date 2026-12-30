/* Easy Center labs, track "Application layer": DNS, HTTP Host, TLS SNI, egress
 * filtering. They use the lab "Internet" on fac-wan: an authoritative DNS server
 * on 203.0.113.50 and the sites 203.0.113.60-66 (backend lab_agent.ZONE).
 * Every action is a REAL API call; every verify checks real results. */
import { h } from '../dom.js';
import { ok, no, has, blocked, prepStep, cleanupStep, toolStep, configStep, compareStep, simStep, showStep } from '../steps.js';
import { tlsSni, dnsQuestion } from '../pcap.js';

const LAN = 'fac-lan';
const sinceLog = (entries, t0) => entries.filter((e) => { const ts = Date.parse(String(e.raw || '').split(' ')[0].replace(',', '.')); return !Number.isFinite(ts) || ts >= t0 - 1500; });

export const APP_LABS = [
  /* ------------------------------------------------------------------ DNS needs a policy */
  {
    id: 'dns-policy', track: 'app', difficulty: 1, minutes: 7, tone: 'info',
    title: { ko: 'DNS도 정책이 필요하다', en: 'DNS needs a policy too' },
    skills: { ko: ['DNS', 'UDP 53', '이름 vs 주소'], en: ['DNS', 'UDP 53', 'names vs addresses'] },
    story: {
      ko: '월요일 아침, "인터넷이 안 돼요!" 문의가 많이 왔습니다. 그런데 냥이가 IP 주소로 접속해 보니 웹은 멀쩡해요. 원인은 웹이 아니라 이름을 주소로 바꿔 주는 DNS일지도 모릅니다. 직접 DNS만 막아 보고 무슨 일이 일어나는지 확인해요.',
      en: 'Monday morning: many people report "The Internet is down!". Yet when Nyang browses by IP address, the web works fine. The cause may not be the web at all, but DNS, which turns names into addresses. Block only DNS and see what happens.',
    },
    goal: { ko: 'DNS(UDP 53)를 막으면 이름 접속은 실패하고 IP 접속은 되는 것을 확인', en: 'Block DNS (UDP 53): names fail, IP addresses still work' },
    objectives: {
      ko: ['실습 DNS 서버(203.0.113.50)에 실제 질의 보내기', 'DNS만 막는 정책 6을 맨 위에 넣고 적용', '이름 해석 실패와 IP 접속 성공을 둘 다 증명'],
      en: ['Send a real query to the lab DNS server (203.0.113.50)', 'Insert policy 6 that blocks only DNS, at the top, and apply', 'Prove both: name lookup fails, IP access still works'],
    },
    lessons: ['dns', 'dns-deep'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['dns', 'www'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: '이름을 주소로: DNS 질의', en: 'Name to address: a DNS query' },
        body: { ko: 'fac-lan이 실습 DNS 서버 203.0.113.50에게 `www.example.com`의 A 레코드를 묻습니다. 정책 10의 서비스 목록에 DNS(udp/53)가 들어 있어서 통과합니다.', en: 'fac-lan asks the lab DNS server 203.0.113.50 for the A record of `www.example.com`. Policy 10 lists DNS (udp/53), so it passes.' },
        label: { ko: 'DNS 질의', en: 'Query DNS' },
        tool: 'dns', args: { src: LAN, name: 'www.example.com' },
        verify: (p) => p.ok && p.dns.answers.includes('203.0.113.60') && has(p.hits, 'fac:pol:10')
          ? ok({ ko: '`www.example.com` → `203.0.113.60` (정책 10 통과, UDP라서 conntrack 상태 이름은 비어 있습니다)', en: '`www.example.com` → `203.0.113.60` (passed policy 10; UDP has no state name in conntrack)' })
          : no({ ko: `DNS 응답: ${p.dns.rcode || p.error}`, en: `DNS answer: ${p.dns.rcode || p.error}` }, { ko: '"준비하기"를 다시 실행하세요.', en: 'Run "Prepare" again.' }),
      }),
      configStep({
        title: { ko: 'DNS만 막는 정책 6', en: 'Policy 6: block DNS only' },
        body: { ko: 'LAN → WAN, 서비스 DNS + DNS_TCP, 동작 drop. 정책 10보다 위(0번 자리)에 넣고 적용합니다. HTTP/HTTPS는 그대로 허용됩니다.', en: 'LAN → WAN, services DNS + DNS_TCP, action drop, inserted above policy 10 (position 0), then applied. HTTP/HTTPS stay allowed.' },
        label: { ko: '정책 6 추가 + 적용', en: 'Add policy 6 + apply' },
        admin: { href: '#/policies', label: { ko: '정책 화면에서 보기', en: 'View in Policies' } },
        change: (c) => c.addPolicy({ id: 6, name: 'Edu-Block-DNS', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['any'], service: ['DNS', 'DNS_TCP'], action: 'drop' }, 0),
        highlight: /fac:pol:6"/,
        async verify(k) { const c = await k.counters(); return c['fac:pol:6'] ? ok({ ko: 'fac:pol:6이 실습 방화벽에 올라갔습니다.', en: 'fac:pol:6 is live in the lab firewall.' }) : no({ ko: '정책 6이 아직 없습니다.', en: 'Policy 6 is not live.' }); },
      }),
      toolStep({
        title: { ko: '다시 이름 묻기', en: 'Ask for the name again' },
        body: { ko: '똑같은 DNS 질의를 보냅니다.', en: 'Send the very same DNS query.' },
        guess: { q: { ko: '어떻게 될까요?', en: 'What will happen?' }, options: [{ ko: '주소를 받는다', en: 'Gets the address' }, { ko: '응답이 없다 (타임아웃)', en: 'No answer (timeout)' }, { ko: 'NXDOMAIN', en: 'NXDOMAIN' }], answer: 1 },
        label: { ko: 'DNS 질의', en: 'Query DNS' },
        tool: 'dns', args: { src: LAN, name: 'www.example.com' },
        verify: (p) => !p.reached && has(p.hits, 'fac:pol:6')
          ? ok({ ko: `응답 없음: ${p.error}. 정책 6이 +${p.hits['fac:pol:6']} 패킷을 버렸습니다.`, en: `No answer: ${p.error}. Policy 6 dropped +${p.hits['fac:pol:6']} packets.` })
          : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }, { ko: '이전 단계의 적용이 성공했는지 확인하세요.', en: 'Check that the previous apply succeeded.' }),
        explain: { ko: 'NXDOMAIN은 "그런 이름은 없다"는 **DNS 서버의 대답**입니다. 지금은 대답 자체가 오지 않았습니다. 방화벽이 질문을 버렸기 때문입니다. 둘은 장애 원인이 완전히 다릅니다.', en: 'NXDOMAIN is the **DNS server answering** "no such name". Here no answer came at all, because the firewall dropped the question. Two very different root causes.' },
      }),
      toolStep({
        title: { ko: 'IP 주소로 웹 접속', en: 'Browse by IP address' },
        body: { ko: '아까 받은 주소 203.0.113.60으로 바로 HTTP 요청을 보냅니다. Host 헤더에 이름을 넣어 주면 서버는 어느 사이트를 원하는지 알 수 있습니다.', en: 'Send HTTP straight to the address we got earlier, 203.0.113.60. The Host header still tells the server which site we want.' },
        guess: { q: { ko: 'DNS가 막힌 지금, 웹은?', en: 'With DNS blocked, does the web work?' }, options: [{ ko: '된다', en: 'Yes' }, { ko: '안 된다', en: 'No' }], answer: 0 },
        label: { ko: 'HTTP GET', en: 'HTTP GET' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.60', host: 'www.example.com', path: '/' },
        verify: (p) => p.ok && has(p.hits, 'fac:pol:10')
          ? ok({ ko: 'HTTP 200. 웹은 멀쩡하고 이름 해석만 막혔습니다. "인터넷이 안 돼요"의 상당수가 사실은 DNS 문제입니다.', en: 'HTTP 200. The web is fine; only name resolution is blocked. Many "the Internet is down" tickets are really DNS.' })
          : no({ ko: `HTTP 실패: ${p.error || p.http.status}`, en: `HTTP failed: ${p.error || p.http.status}` }),
        explain: { ko: '사용자는 이름을 쓰고, 패킷은 주소를 씁니다. 그래서 모든 서비스가 DNS에 의존합니다. 내부 DNS 서버를 두는 회사는 보통 "클라이언트 → 내부 DNS만 허용, 외부 53번은 차단"으로 정책을 만듭니다. FAC의 DNS 필터를 켜면 53번을 방화벽 리졸버로 자동으로 돌립니다.', en: 'Users type names, packets carry addresses, so every service depends on DNS. Companies with an internal resolver usually allow "clients → internal DNS only" and block outbound port 53 elsewhere. With FAC’s DNS filter on, port 53 is redirected to the firewall’s resolver.' },
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ HTTP Host + virtual hosts */
  {
    id: 'http-vhost', track: 'app', difficulty: 2, minutes: 7, tone: 'info',
    title: { ko: 'HTTP Host 헤더와 가상 호스팅', en: 'HTTP Host header and virtual hosting' },
    skills: { ko: ['HTTP', 'Host 헤더', 'L4의 한계'], en: ['HTTP', 'Host header', 'limits of L4'] },
    story: {
      ko: '한 대의 웹서버(203.0.113.50)가 여러 사이트를 동시에 서비스합니다. 서버는 클라이언트가 요청한 사이트를 어떻게 알까요? 그리고 IP와 포트만 보는 방화벽은 두 사이트를 구별할 수 있을까요?',
      en: 'One web server (203.0.113.50) serves several sites at once. How does it know which site the client asked for? And can a firewall that only sees IPs and ports tell the two sites apart?',
    },
    goal: { ko: '같은 IP:포트로 Host만 다른 요청 두 개를 보내고, 서버와 방화벽이 각각 무엇을 보는지 비교', en: 'Send two requests to the same IP:port with different Host headers; compare what the server and the firewall each see' },
    objectives: {
      ko: ['Host: www.example.com 요청', 'Host: video.streamcat.example 요청', '목적지·정책은 같고 Host만 다름을 표로 확인', '시뮬레이터로 L4 판정에는 Host가 없다는 것 확인'],
      en: ['Request with Host: www.example.com', 'Request with Host: video.streamcat.example', 'Table: same destination and policy, only Host differs', 'Simulator: the L4 verdict has no notion of Host'],
    },
    lessons: ['http-vhost', 'app-id'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: [] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: '사이트 A 요청', en: 'Request site A' },
        body: { ko: '`GET / HTTP/1.1` + `Host: www.example.com`을 203.0.113.50:80으로 보냅니다. 실습 서버는 받은 Host 헤더를 그대로 돌려줍니다.', en: 'Send `GET / HTTP/1.1` + `Host: www.example.com` to 203.0.113.50:80. The lab server echoes the Host header it received.' },
        label: { ko: 'GET (Host A)', en: 'GET (Host A)' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.50', host: 'www.example.com', path: '/' },
        verify: (p, k) => { k.vars.a = p; return p.ok && p.http.host === 'www.example.com' ? ok({ ko: '서버가 받은 Host: `www.example.com`', en: 'Server got Host: `www.example.com`' }) : no({ ko: `실패: ${p.error || p.http.status}`, en: `Failed: ${p.error || p.http.status}` }); },
      }),
      toolStep({
        title: { ko: '사이트 B 요청 (같은 IP)', en: 'Request site B (same IP)' },
        body: { ko: '목적지는 그대로 203.0.113.50:80, Host만 `video.streamcat.example`로 바꿉니다.', en: 'Same destination 203.0.113.50:80; only the Host becomes `video.streamcat.example`.' },
        guess: { q: { ko: '방화벽 입장에서 두 요청은?', en: 'To the firewall, the two requests are...' }, options: [{ ko: '다른 정책에 걸린다', en: 'Matched by different policies' }, { ko: '구별할 수 없다', en: 'Indistinguishable' }], answer: 1 },
        label: { ko: 'GET (Host B)', en: 'GET (Host B)' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.50', host: 'video.streamcat.example', path: '/watch' },
        verify: (p, k) => { k.vars.b = p; return p.ok && p.http.host === 'video.streamcat.example' ? ok({ ko: '서버는 Host로 사이트를 골랐습니다: `video.streamcat.example`', en: 'The server picked the site by Host: `video.streamcat.example`' }) : no({ ko: `실패: ${p.error || p.http.status}`, en: `Failed: ${p.error || p.http.status}` }); },
      }),
      compareStep({
        title: { ko: '방화벽이 보는 값과 서버가 보는 값', en: 'What the firewall and the server each see' },
        body: { ko: '두 요청을 나란히 놓습니다. 방화벽(nftables)은 IP·포트를 보고, 서버는 HTTP 헤더를 봅니다.', en: 'Line both requests up. The firewall (nftables) sees IPs and ports; the server reads HTTP headers.' },
        rows: (k) => {
          const a = k.vars.a, b = k.vars.b;
          return [
            { label: { ko: '목적지 IP:포트', en: 'Destination IP:port' }, before: a && `${a.dst}:${a.port}`, after: b && `${b.dst}:${b.port}` },
            { label: { ko: '판정한 규칙', en: 'Deciding rule' }, before: a && a.rule, after: b && b.rule },
            { label: { ko: '서버가 받은 Host', en: 'Host received by server' }, before: a && a.http.host, after: b && b.http.host },
            { label: { ko: '요청 경로', en: 'Request path' }, before: a && a.http.path, after: b && b.http.path },
          ];
        },
        verify: (rows) => rows[0].before && rows[0].before === rows[0].after && rows[1].before === rows[1].after && rows[2].before !== rows[2].after
          ? ok({ ko: '같은 목적지·같은 정책, 다른 Host. 포트 기반 방화벽은 두 사이트를 구별하지 못합니다.', en: 'Same destination, same policy, different Host. A port-based firewall cannot tell the two sites apart.' })
          : no({ ko: '2·3단계를 먼저 실행하세요.', en: 'Run steps 2 and 3 first.' }),
        explain: { ko: 'HTTP/1.1은 Host 헤더를 필수로 요구합니다(RFC 9112). 덕분에 IP 하나로 수백 개 사이트를 운영하는 "가상 호스팅"이 가능하지만, 방화벽에게는 목적지가 똑같은 "203.0.113.50:80"입니다.', en: 'HTTP/1.1 requires the Host header (RFC 9112). That enables virtual hosting (hundreds of sites on one IP), but to the firewall the destination is the same "203.0.113.50:80".' },
      }),
      simStep({
        title: { ko: '시뮬레이터로 확인', en: 'Check with the simulator' },
        body: { ko: 'FAC 시뮬레이터가 받는 입력은 출발지·목적지·프로토콜·포트·인터페이스입니다. Host를 넣을 칸 자체가 없습니다.', en: 'The FAC simulator takes source, destination, protocol, port and interface. There is no field for Host at all.' },
        packet: { src: '192.168.10.10', dst: '203.0.113.50', proto: 'tcp', dport: 80, in_if: 'ens34' },
        verify: (r) => r.verdict === 'accept' ? ok({ ko: '판정 ACCEPT. 어느 사이트든 정책 10이 똑같이 허용합니다. 사이트 단위 제어는 L7(HTTP 프록시, DPI, 애플리케이션 제어)의 몫입니다.', en: 'Verdict ACCEPT. Policy 10 allows either site alike. Per-site control is an L7 job (HTTP proxy, DPI, application control).' }) : no({ ko: `판정: ${r.verdict}`, en: `Verdict: ${r.verdict}` }),
      }),
    ],
  },

  /* ------------------------------------------------------------------ block by IP vs by name */
  {
    id: 'ip-vs-name', track: 'app', difficulty: 2, minutes: 9, tone: 'warn',
    title: { ko: 'IP로 막기 vs 이름으로 막기', en: 'Blocking by IP vs by name' },
    skills: { ko: ['주소 객체', '공유 IP', 'CDN'], en: ['address objects', 'shared IPs', 'CDNs'] },
    story: {
      ko: '팀장님 지시: "www.example.com을 막아 주세요." 냥이는 DNS로 주소를 알아내 IP 차단 정책을 넣습니다. 그런데 사이트의 주소가 바뀌거나, 한 IP를 여러 사이트가 같이 쓰면 어떻게 될까요?',
      en: 'The boss says: "Block www.example.com." Nyang resolves the address and adds an IP block. But what if the site’s address changes, or several sites share one IP?',
    },
    goal: { ko: '사이트의 주소가 바뀌면 IP 차단이 막지 못하고, 같은 IP의 다른 사이트까지 막는 것을 확인', en: 'Show that an IP block does not work when the site’s address changes, and also blocks other sites on the same IP' },
    objectives: {
      ko: ['DNS로 www.example.com의 주소 확인', '주소 객체 EDU_WWW + 차단 정책 7 적용', '다른 IP(203.0.113.65)로 같은 사이트 접속 → 우회 확인', '같은 IP의 example.com도 막히는 부작용 확인'],
      en: ['Resolve www.example.com', 'Apply address object EDU_WWW + deny policy 7', 'Reach the same site on another IP (203.0.113.65): bypass', 'See the side effect: example.com on the same IP is blocked too'],
    },
    lessons: ['dns-deep', 'threat-intel', 'objects'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['dns', 'www', 'update'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: '주소 알아내기', en: 'Find the address' },
        body: { ko: '`www.example.com`을 실습 DNS에 묻습니다.', en: 'Ask the lab DNS for `www.example.com`.' },
        label: { ko: 'DNS 질의', en: 'Query DNS' },
        tool: 'dns', args: { src: LAN, name: 'www.example.com' },
        verify: (p, k) => { k.vars.ip = p.dns.answers[0]; return p.ok ? ok({ ko: `주소: ${p.dns.answers.join(', ')}`, en: `Address: ${p.dns.answers.join(', ')}` }) : no({ ko: 'DNS 실패', en: 'DNS failed' }); },
      }),
      configStep({
        title: { ko: 'IP 차단 정책 7', en: 'IP block, policy 7' },
        body: { ko: '주소 객체 `EDU_WWW = 203.0.113.60/32`를 만들고, LAN → WAN 목적지 EDU_WWW를 drop하는 정책 7을 맨 위에 넣어 적용합니다.', en: 'Create address object `EDU_WWW = 203.0.113.60/32` and a top policy 7 dropping LAN → WAN traffic to EDU_WWW, then apply.' },
        label: { ko: '객체 + 정책 7 + 적용', en: 'Object + policy 7 + apply' },
        admin: { href: '#/addresses', label: { ko: '주소 객체 화면', en: 'Address objects' } },
        change: async (c) => { await c.addAddress({ name: 'EDU_WWW', type: 'host', value: ['203.0.113.60'] }); await c.addPolicy({ id: 7, name: 'Edu-Block-WWW-IP', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['EDU_WWW'], service: ['any'], action: 'drop' }, 0); },
        highlight: /fac:pol:7"/,
        async verify(k) { const c = await k.counters(); return c['fac:pol:7'] ? ok({ ko: '정책 7: `ip daddr 203.0.113.60 ... drop`', en: 'Policy 7: `ip daddr 203.0.113.60 ... drop`' }) : no({ ko: '정책 7이 없습니다.', en: 'Policy 7 is missing.' }); },
      }),
      toolStep({
        title: { ko: '차단 확인', en: 'Check the block' },
        body: { ko: '203.0.113.60에 `Host: www.example.com`으로 접속합니다.', en: 'Connect to 203.0.113.60 with `Host: www.example.com`.' },
        label: { ko: 'HTTP GET', en: 'HTTP GET' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.60', host: 'www.example.com' },
        verify: (p) => !p.ok && has(p.hits, 'fac:pol:7') ? ok({ ko: '막혔습니다. 여기까지는 성공처럼 보입니다.', en: 'Blocked. So far it looks like success.' }) : no({ ko: '막히지 않았습니다.', en: 'Not blocked.' }),
      }),
      toolStep({
        title: { ko: '사이트의 주소가 바뀌면?', en: 'What if the site’s address changes?' },
        body: { ko: '많은 사이트는 CDN이나 여러 서버를 써서 IP가 자주 바뀌거나 여러 개입니다. 같은 사이트가 203.0.113.65에서도 서비스된다고 해 봅시다. 같은 Host로 그 IP에 접속합니다.', en: 'Many sites use CDNs or several servers, so their IPs change or there are many. Suppose the same site is also served from 203.0.113.65. Connect there with the same Host.' },
        guess: { q: { ko: '정책 7이 막을까요?', en: 'Will policy 7 stop it?' }, options: [{ ko: '막는다', en: 'Yes' }, { ko: '막지 못한다', en: 'No, it gets through' }], answer: 1 },
        label: { ko: 'HTTP GET (다른 IP)', en: 'HTTP GET (other IP)' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.65', host: 'www.example.com' },
        verify: (p) => p.ok && p.http.host === 'www.example.com' && !has(p.hits, 'fac:pol:7')
          ? ok({ ko: '막지 못했습니다. 서버는 `www.example.com`을 그대로 서비스했고, 정책 7은 한 패킷도 세지 않았습니다.', en: 'Not blocked. The server served `www.example.com` and policy 7 counted nothing.' })
          : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }),
      }),
      toolStep({
        title: { ko: '같은 IP를 쓰는 다른 사이트', en: 'Another site on the same IP' },
        body: { ko: '`example.com`도 DNS상 203.0.113.60입니다(가상 호스팅). 막을 생각이 없었던 사이트입니다.', en: '`example.com` also resolves to 203.0.113.60 (virtual hosting). We never meant to block it.' },
        label: { ko: 'HTTP GET example.com', en: 'HTTP GET example.com' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.60', host: 'example.com' },
        verify: (p) => !p.ok && has(p.hits, 'fac:pol:7') ? ok({ ko: '부작용: 막으려던 것이 아닌 다른 사이트도 막혔습니다. IP는 "사이트"가 아니라 "서버"를 가리킵니다.', en: 'Side effect: another site you did not mean to block is blocked too. An IP identifies a server, not a site.' }) : no({ ko: '예상과 다릅니다.', en: 'Unexpected result.' }),
        explain: { ko: '정리: IP 차단은 **너무 좁고**(사이트가 IP를 바꾸면 우회) **너무 넓습니다**(같은 IP의 다른 사이트까지 차단). 그래서 실무에서는 DNS 필터링, TLS SNI/HTTP Host 기반 애플리케이션 제어, 자주 갱신되는 위협 인텔리전스 목록을 함께 씁니다. 반대로 악성 C2 서버처럼 그 IP에 악성 서버만 있는 경우에는 IP 차단이 빠르고 확실합니다.', en: 'Summary: an IP block is **too narrow** (bypassed when the site changes IP) and **too wide** (hits every site on that IP). Real deployments combine DNS filtering, SNI/Host-based application control and frequently refreshed threat-intel lists. When only a malicious server uses that IP, like a malware C2 server, an IP block is fast and certain.' },
      }),
      cleanupStep,
    ],
  },

  /* ------------------------------------------------------------------ TLS SNI is cleartext */
  {
    id: 'tls-sni', track: 'app', difficulty: 3, minutes: 9, tone: 'nat',
    title: { ko: 'TLS SNI는 평문으로 보인다', en: 'TLS SNI travels in cleartext' },
    skills: { ko: ['TLS', 'SNI', '패킷 캡처'], en: ['TLS', 'SNI', 'packet capture'] },
    story: {
      ko: 'HTTPS는 암호화되니까 방화벽은 아무것도 못 본다고요? 냥이가 방화벽 LAN 포트(ens34)에서 직접 패킷을 캡처합니다. 브라우저의 첫 메시지 ClientHello는 암호화되지 않습니다. 여기서 chat.meowtalk.example이라는 이름을 평문으로 보냅니다.',
      en: 'HTTPS is encrypted, so the firewall sees nothing? Nyang captures packets on the firewall LAN port (ens34). The client’s first message, the ClientHello, is not encrypted. It sends the name chat.meowtalk.example in cleartext.',
    },
    goal: { ko: 'ClientHello를 실제로 캡처해 SNI 바이트를 찾아내고, SNI가 클라이언트가 적은 값일 뿐이라는 것 확인', en: 'Capture a real ClientHello, find the SNI bytes, and show SNI is only what the client wrote' },
    objectives: {
      ko: ['TLS ClientHello 전송 (SNI = chat.meowtalk.example)', 'fac-fw ens34에서 tcpdump 캡처 → pcap에서 SNI 바이트 추출', '같은 IP에 다른 SNI를 보내도 연결되는 것 확인'],
      en: ['Send a TLS ClientHello (SNI = chat.meowtalk.example)', 'tcpdump on fac-fw ens34 → extract the SNI bytes from the pcap', 'Show a different SNI to the same IP still connects'],
    },
    lessons: ['tls-sni', 'app-id'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['chat'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: 'HTTPS 연결 시작', en: 'Start an HTTPS connection' },
        body: { ko: 'fac-lan이 203.0.113.63:443에 TLS ClientHello를 보냅니다. 실습 서버에는 인증서가 없어서 핸드셰이크는 끝나지 않지만, ClientHello는 이미 전송되었습니다.', en: 'fac-lan sends a TLS ClientHello to 203.0.113.63:443. The lab server has no certificate so the handshake never completes, but the ClientHello has already been sent.' },
        label: { ko: 'TLS ClientHello', en: 'TLS ClientHello' },
        tool: 'tls', args: { src: LAN, dst: '203.0.113.63', sni: 'chat.meowtalk.example' },
        verify: (p) => p.tls.connected ? ok({ ko: 'TCP 연결 + ClientHello 전송 완료 (정책 10의 HTTPS 허용)', en: 'TCP connected + ClientHello sent (HTTPS allowed by policy 10)' }) : no({ ko: `연결 실패: ${p.error}`, en: `Connect failed: ${p.error}` }),
      }),
      {
        title: { ko: '방화벽에서 패킷 잡기', en: 'Capture at the firewall' },
        body: { ko: '`tcpdump -i ens34 tcp port 443`을 fac-fw 안에서 실행하는 동안 같은 ClientHello를 다시 보냅니다. pcap 파일을 내려받아 브라우저에서 바이트 단위로 해석합니다(TLS 레코드 → Handshake → 확장 0 server_name).', en: 'While `tcpdump -i ens34 tcp port 443` runs inside fac-fw, the same ClientHello is sent again. The pcap is downloaded and decoded byte by byte in your browser (TLS record → handshake → extension 0 server_name).' },
        guess: { q: { ko: '캡처에서 사이트 이름이 보일까요?', en: 'Will the site name be visible in the capture?' }, options: [{ ko: '보인다', en: 'Yes' }, { ko: '암호화돼서 안 보인다', en: 'No, it is encrypted' }], answer: 0 },
        action: {
          label: { ko: '캡처 + 전송', en: 'Capture + send' },
          async run(k) {
            const { cap, pcap, result } = await k.captureWhile('ens34', 'tcp port 443', () => k.tls(LAN, '203.0.113.63', 'chat.meowtalk.example'), { count: 12, seconds: 4 });
            const hello = pcap.packets.map((p) => ({ p, sni: tlsSni(p) })).find((x) => x.sni);
            k.vars.capSni = hello ? hello.sni.name : null;
            const views = [h('p.edu-muted', `${cap.command || 'tcpdump'} → ${pcap.packets.length} ${k.t({ ko: '패킷', en: 'packets' })}`)];
            if (hello) {
              const { p, sni } = hello;
              views.push(h('dl.edu-ev-kv',
                h('dt', k.t({ ko: '패킷', en: 'Packet' })), h('dd', h('code', `${p.src}:${p.sport} → ${p.dst}:${p.dport}`)),
                h('dt', 'SNI'), h('dd', h('code.is-hl', sni.name)),
                h('dt', k.t({ ko: '위치', en: 'Offset' })), h('dd', h('code', `TLS record +${sni.nameOff - sni.recordOff} bytes`))));
              views.push(k.view.hex(p.frame, [{ off: sni.recordOff, len: 5, cls: 'is-rec' }, { off: sni.extOff, len: 9, cls: 'is-ext' }, { off: sni.nameOff, len: sni.nameLen, cls: 'is-sni' }], Math.max(sni.recordOff, sni.nameOff - 64), Math.min(p.payloadEnd, sni.nameOff + sni.nameLen + 32)));
              views.push(h('p.edu-legend', h('span.is-rec', k.t({ ko: 'TLS 레코드 헤더', en: 'TLS record header' })), h('span.is-ext', k.t({ ko: 'server_name 확장 헤더', en: 'server_name extension header' })), h('span.is-sni', 'SNI')));
            } else views.push(h('p.edu-muted', k.t({ ko: 'ClientHello를 찾지 못했습니다.', en: 'No ClientHello found.' })));
            if (result && result.tool) views.push(k.view.result(result));
            return { view: h('div.edu-stack', views), data: { sni: k.vars.capSni } };
          },
        },
        async verify(k, ev) {
          return ev?.data?.sni === 'chat.meowtalk.example' ? ok({ ko: '방화벽 포트에서 잡은 바이트 안에 `chat.meowtalk.example`이 그대로 있습니다. ClientHello는 암호화되지 않습니다. TLS 1.3에서는 서버의 ServerHello 다음부터 암호화됩니다.', en: 'The bytes captured on the firewall port contain `chat.meowtalk.example` in the clear. The ClientHello is not encrypted. In TLS 1.3 encryption starts after the server’s ServerHello.' })
            : no({ ko: 'SNI를 추출하지 못했습니다.', en: 'Could not extract the SNI.' }, { ko: 'tcpdump가 설치되어 있어야 합니다. 다시 시도해 보세요.', en: 'tcpdump must be installed. Try again.' });
        },
        explain: { ko: 'TLS 1.3도 ClientHello는 암호화하지 않습니다(RFC 8446). SNI 확장(RFC 6066)에 서버 이름이 평문으로 들어가므로, 방화벽·애플리케이션 제어·IDS는 "어느 사이트로 가는지"를 복호화 없이 알 수 있습니다. 이를 막으려고 만든 것이 ECH(Encrypted Client Hello, RFC 9849)입니다.', en: 'Even TLS 1.3 sends the ClientHello unencrypted (RFC 8446). The SNI extension (RFC 6066) carries the server name in cleartext, so firewalls, application control and IDS can tell "which site" without decryption. ECH (Encrypted Client Hello, RFC 9849) was designed to close this.' },
      },
      toolStep({
        title: { ko: 'SNI는 클라이언트가 적은 값일 뿐', en: 'SNI is only what the client wrote' },
        body: { ko: '같은 203.0.113.63에 SNI를 `www.example.com`으로 다르게 적어서 보냅니다.', en: 'Send to the same 203.0.113.63 but write a different name in the SNI: `www.example.com`.' },
        guess: { q: { ko: '연결될까요?', en: 'Will it connect?' }, options: [{ ko: '된다', en: 'Yes' }, { ko: '안 된다', en: 'No' }], answer: 0 },
        label: { ko: 'TLS (다른 SNI)', en: 'TLS (other SNI)' },
        tool: 'tls', args: { src: LAN, dst: '203.0.113.63', sni: 'www.example.com' },
        verify: (p) => p.tls.connected ? ok({ ko: '연결됐습니다. 네트워크는 SNI가 진짜인지 검증하지 않습니다. 인증서 검증은 클라이언트의 몫입니다.', en: 'Connected. The network never checks whether the SNI is true; certificate validation is the client’s job.' }) : no({ ko: '연결 실패', en: 'Connect failed' }),
        explain: { ko: 'SNI 기반 차단은 일반 브라우저에는 잘 통하지만, 악성코드는 SNI를 비우거나 다른 이름을 적을 수 있습니다. 그래서 SNI는 DNS 로그, IP 평판과 함께 봅니다. TLS 1.3에서는 인증서가 보이지 않습니다.', en: 'SNI-based blocking works on normal browsers, but malware can omit the SNI or write another name. Use it together with DNS logs and IP reputation. TLS 1.3 hides the certificate.' },
      }),
    ],
  },

  /* ------------------------------------------------------------------ egress filtering for malware C2 */
  {
    id: 'egress-c2', track: 'app', difficulty: 2, minutes: 9, tone: 'deny',
    title: { ko: '악성코드가 명령 서버에 접속하는 것 막기', en: 'Stop malware from reaching its command server' },
    skills: { ko: ['이그레스 필터링', 'C2', '로그'], en: ['egress filtering', 'C2', 'logging'] },
    story: {
      ko: '보안 관제팀 경보: LAN PC 한 대가 감염되어 `c2.badcat.example`(명령 서버)에 주기적으로 신호(비콘)를 보낸다고 합니다. 들어오는 것만 막는 방화벽으로는 부족합니다. 나가는 연결(egress)을 막고, 증거를 로그로 남겨요.',
      en: 'SOC alert: an infected LAN PC beacons to `c2.badcat.example` (a command server). A firewall that only blocks inbound is not enough. Block outbound connections (egress) to it and keep evidence in the log.',
    },
    goal: { ko: 'C2 서버(203.0.113.66)로의 비콘을 차단·기록하고, 정상 사이트는 그대로 동작함을 확인', en: 'Block and log beacons to the C2 server (203.0.113.66) while normal sites keep working' },
    objectives: {
      ko: ['DNS로 C2 주소 확인 + 비콘 성공 확인 (지금은 허용됨)', '로그를 남기는 차단 정책 8 적용', '비콘 차단 + 정상 사이트 정상 + 커널 로그에서 증거 찾기'],
      en: ['Resolve the C2 address and see the beacon succeed (allowed for now)', 'Apply deny policy 8 with logging', 'Beacon blocked, normal site fine, evidence found in the kernel log'],
    },
    lessons: ['threat-intel', 'logs', 'segmentation'],
    path: { nodes: ['fac-lan', 'fac-wan'], sites: ['dns', 'malware', 'www'] },
    steps: [
      prepStep,
      toolStep({
        title: { ko: 'C2 주소 확인', en: 'Resolve the C2 name' },
        body: { ko: '악성코드가 먼저 하는 일: 명령 서버 이름을 DNS로 찾기.', en: 'First thing the malware does: look up its command server.' },
        label: { ko: 'DNS 질의', en: 'Query DNS' },
        tool: 'dns', args: { src: LAN, name: 'c2.badcat.example' },
        verify: (p) => p.ok && p.dns.answers.includes('203.0.113.66') ? ok({ ko: '`c2.badcat.example` → `203.0.113.66`. 이 DNS 질의 자체도 탐지 단서가 됩니다.', en: '`c2.badcat.example` → `203.0.113.66`. The DNS query itself is a detection clue.' }) : no({ ko: 'DNS 실패', en: 'DNS failed' }),
      }),
      toolStep({
        title: { ko: '비콘 보내기 (지금은 허용됨)', en: 'Send a beacon (allowed for now)' },
        body: { ko: '감염 PC가 `GET /beacon?id=cat42`를 User-Agent `BadCat/0.1`로 보냅니다. 정책 10이 웹(80)을 허용하므로 그대로 나갑니다.', en: 'The infected PC sends `GET /beacon?id=cat42` with User-Agent `BadCat/0.1`. Policy 10 allows web (80), so it goes out.' },
        label: { ko: '비콘 GET', en: 'Beacon GET' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.66', host: 'c2.badcat.example', path: '/beacon?id=cat42', ua: 'BadCat/0.1' },
        verify: (p) => p.ok && (p.http.path || '').startsWith('/beacon') ? ok({ ko: 'C2 서버가 비콘을 받았습니다(경로·User-Agent까지). "웹 허용" 정책은 악성 통신도 허용합니다.', en: 'The C2 server received the beacon (path and User-Agent too). A "web allowed" policy allows malicious traffic as well.' }) : no({ ko: `실패: ${p.error}`, en: `Failed: ${p.error}` }),
      }),
      configStep({
        title: { ko: '이그레스 차단 정책 8 (로그 켬)', en: 'Egress deny policy 8 (logging on)' },
        body: { ko: '주소 객체 `EDU_BADCAT = 203.0.113.66`, 정책 8: LAN → WAN, 목적지 EDU_BADCAT, 모든 서비스, drop, **log 켬**, 맨 위.', en: 'Address object `EDU_BADCAT = 203.0.113.66`; policy 8: LAN → WAN, destination EDU_BADCAT, any service, drop, **log on**, at the top.' },
        label: { ko: '정책 8 + 적용', en: 'Policy 8 + apply' },
        change: async (c) => { await c.addAddress({ name: 'EDU_BADCAT', type: 'host', value: ['203.0.113.66'] }); await c.addPolicy({ id: 8, name: 'Edu-Block-C2', src_zone: 'LAN', dst_zone: 'WAN', src: ['any'], dst: ['EDU_BADCAT'], service: ['any'], action: 'drop', log: true }, 0); },
        highlight: /fac:(pol|log):8"/,
        async verify(k) { const c = await k.counters(); return c['fac:pol:8'] && c['fac:log:8'] ? ok({ ko: '차단 규칙(fac:pol:8)과 로그 규칙(fac:log:8)이 둘 다 올라갔습니다.', en: 'Both the drop rule (fac:pol:8) and the log rule (fac:log:8) are live.' }) : no({ ko: '정책 8이 없습니다.', en: 'Policy 8 missing.' }); },
      }),
      toolStep({
        title: { ko: '비콘 다시', en: 'Beacon again' },
        body: { ko: '같은 비콘을 다시 보냅니다.', en: 'Send the same beacon again.' },
        label: { ko: '비콘 GET', en: 'Beacon GET' },
        tool: 'http', args: (k) => { k.vars.t0 = Date.now(); return { src: LAN, dst: '203.0.113.66', host: 'c2.badcat.example', path: '/beacon?id=cat42', ua: 'BadCat/0.1' }; },
        verify: (p, k) => { k.vars.hit8 = has(p.hits, 'fac:pol:8'); return blocked(p, 'fac:pol:8') ? ok({ ko: `차단. fac:pol:8 +${p.hits['fac:pol:8']}`, en: `Blocked. fac:pol:8 +${p.hits['fac:pol:8']}` }) : no({ ko: '차단되지 않았습니다.', en: 'Not blocked.' }); },
      }),
      toolStep({
        title: { ko: '정상 업무는 그대로?', en: 'Normal work unaffected?' },
        body: { ko: '좋은 차단은 좁고 정확합니다. 정상 사이트 www.example.com은 여전히 열려야 합니다.', en: 'A good block is narrow and precise. The normal site www.example.com must stay reachable.' },
        label: { ko: 'HTTP GET www', en: 'HTTP GET www' },
        tool: 'http', args: { src: LAN, dst: '203.0.113.60', host: 'www.example.com' },
        verify: (p) => p.ok && !has(p.hits, 'fac:pol:8') ? ok({ ko: '정상 사이트는 정책 10으로 통과합니다.', en: 'The normal site passes via policy 10.' }) : no({ ko: '정상 사이트가 막혔습니다.', en: 'The normal site is blocked.' }),
      }),
      showStep({
        title: { ko: '로그에서 증거 찾기', en: 'Find the evidence in the log' },
        body: { ko: '커널 로그에서 `FAC:P8:D` 접두어를 찾습니다. 침해사고 대응에서는 "언제, 어느 PC가, 어디로" 시도했는지가 핵심 증거입니다.', en: 'Search the kernel log for the `FAC:P8:D` prefix. In incident response, "when, which PC, to where" is the key evidence.' },
        label: { ko: '로그 읽기', en: 'Read the log' },
        admin: { href: '#/logs', label: { ko: '방화벽 로그 화면', en: 'Firewall log page' } },
        async show(k) {
          const all = await k.fwlog(200);
          const mine = sinceLog(all.filter((e) => e.rule === 'P8' && e.dst === '203.0.113.66'), k.vars.t0 || 0).slice(0, 8);
          return { view: k.view.logs(mine), data: { mine, ruled: !all.length && k.vars.hit8 && !!(await k.counters())['fac:log:8'] } };
        },
        verify: (d) => d.mine.length ? ok({ ko: `로그 ${d.mine.length}줄: ${d.mine[0].src} → ${d.mine[0].dst}:${d.mine[0].dpt}`, en: `${d.mine.length} log lines: ${d.mine[0].src} → ${d.mine[0].dst}:${d.mine[0].dpt}` })
          : d.ruled ? ok({ ko: '이 환경에서는 커널 로그를 읽을 수 없습니다. 대신 로그 규칙 fac:log:8이 올라가 있고, 같은 조건의 정책 8이 이 패킷을 센 것이 증거입니다.', en: 'Kernel log is not readable here; the evidence is that the log rule fac:log:8 is loaded and policy 8, with the same match, counted this packet.' })
            : no({ ko: 'P8 로그를 찾지 못했습니다.', en: 'No P8 log lines found.' }, { ko: '5단계 비콘을 다시 보낸 뒤 확인하세요.', en: 'Re-send the step 5 beacon, then check.' }),
        explain: { ko: 'FAC의 로그 규칙은 `limit rate`로 초당 개수를 제한합니다. 공격이 폭주해도 로그가 디스크를 채우지 않게 하려는 것입니다. 위협 인텔리전스 목록(악성 IP/도메인)을 자동으로 이런 정책에 넣는 것이 "위협 차단 피드"입니다.', en: 'FAC log rules use `limit rate` so a flood cannot fill the disk. Feeding threat-intel lists (bad IPs/domains) into policies like this automatically is what a "threat blocking feed" does.' },
      }),
      cleanupStep,
    ],
  },
];
