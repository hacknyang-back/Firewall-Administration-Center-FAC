/* Firewall Academy: 5 parts, 19 units. `ready: false` = shown as "in preparation", without a link.
 *
 * content/academy/uNN.js (default export) holds the page of a unit:
 *   why                      two or three sentences
 *   blocks: [ {t:'text'|'table'|'fig'|'cmd'|'pair'|'fold'|'notrun'|'widget', h, ...} ]   (academy.js block())
 *       cmd/pair name measured examples: { ex: '05-03', h, says, tone: 'ok'|'bad', show?, hl?, only? }
 *   mistake {h, p}; tryit [{q, options, answer, why, proof} | {q, why}]  (without options = interview question)
 *   more [{h, p | of}] (closed); refs / deep [{title, url, what}]
 * Here: what the index and the side list need. labs/lessons/terms are ids of the existing content. */
const U = (id, part, ko, en, minutes, can, x = {}) => ({ id, part, title: { ko, en }, minutes, can, ready: false, evidence: true, ...x });

export const PARTS = [
  { id: '01', title: { ko: '방화벽 기초와 기술 발전', en: 'Basics and how firewalls developed' } },
  { id: '02', title: { ko: 'Linux 방화벽과 패킷 처리 원리', en: 'Linux firewalls and packet processing' } },
  { id: '03', title: { ko: '차세대 방화벽과 보안 서비스', en: 'Next-generation firewalls and security services' } },
  { id: '04', title: { ko: '기업 방화벽 설계와 운영', en: 'Designing and running a company firewall' } },
  { id: '05', title: { ko: '종합 방화벽 구축 프로젝트', en: 'Final project' } },
];

export const UNITS = [
  U('01', '01', '방화벽이란 무엇인가', 'What is a firewall?', 20, { ko: '방화벽을 어디에 두고 무엇을 지키는지, 무엇은 못 지키는지 말할 수 있다.', en: 'You can say where a firewall goes, what it protects and what it cannot.' },
    { ready: true, tries: 3, lessons: ['segmentation', 'policy'], labs: ['default-deny'], terms: ['default-deny', 'zone', 'least-privilege'] }),
  U('02', '01', '방화벽 기술의 발전', 'How firewall technology developed', 20, { ko: '방화벽 종류마다 무엇을 보고 판단하는지 비교할 수 있다.', en: 'You can compare what each kind of firewall looks at.' },
    { ready: true, tries: 3, lessons: ['conntrack', 'ids-ips'], labs: ['stateful'], terms: ['stateful', 'zero-trust', 'dpi'] }),
  U('03', '01', 'Linux 방화벽의 역사와 구조', 'Linux firewalls: history and structure', 25, { ko: 'ufw, iptables, nft, FAC가 같은 커널에 어떻게 닿는지 설명하고, 규칙이 어디에 있는지 찾을 수 있다.', en: 'You can explain how ufw, iptables, nft and FAC reach the same kernel, and find where a rule is.' },
    { ready: true, tries: 4, lessons: ['netfilter'], labs: ['first-policy'], terms: ['nftables', 'hook', 'chain'] }),
  U('04', '02', '네트워크 패킷과 라우팅', 'Packets and routing', 25, { ko: '패킷의 주소와 포트를 읽고, 어느 길로 나가는지 말할 수 있다.', en: 'You can read the addresses and ports of a packet and say which way it leaves.' },
    { ready: true, tries: 3, lessons: ['osi', 'subnet', 'tcp', 'routing'], labs: ['first-ping', 'tls-sni'], terms: ['five-tuple', 'ttl', 'route', 'lpm', 'handshake'] }),
  U('05', '02', 'Netfilter와 nftables의 패킷 처리', 'How Netfilter and nftables process a packet', 30, { ko: '패킷이 커널의 어느 자리에서 어떤 규칙을 만나는지 말하고, 허용했는데도 막히는 까닭을 찾을 수 있다.', en: 'You can say where in the kernel a packet meets which rule, and find out why an accepted packet is still blocked.' },
    { ready: true, tries: 4, lessons: ['netfilter', 'conntrack'], labs: ['two-tables', 'port-forward', 'sim-vs-real'], terms: ['hook', 'chain', 'nftables', 'drop', 'dnat'] }),
  U('06', '02', '방화벽 정책과 보안 객체', 'Policies and objects', 30, { ko: '요구사항을 정책으로 쓰고, 어느 정책에 맞을지 미리 말할 수 있다.', en: 'You can turn a requirement into a policy and say in advance which policy matches.' },
    { ready: true, tries: 3, lessons: ['policy', 'objects'], labs: ['first-policy', 'policy-order', 'shadow-hunt', 'zone-isolation', 'dmz-least-priv', 'drop-vs-reject', 'default-deny'], terms: ['first-match', 'shadowing', 'default-deny', 'address-object', 'service-object', 'reject'] }),
  U('07', '02', '상태 기반 방화벽과 conntrack', 'Stateful firewall and conntrack', 25, { ko: '응답이 왜 들어오는지, 정책을 바꾸면 열린 연결이 어떻게 되는지 설명할 수 있다.', en: 'You can explain why replies come in and what happens to open connections after a policy change.' },
    { ready: true, tries: 3, lessons: ['conntrack', 'tcp'], labs: ['stateful', 'udp-state'], terms: ['conntrack', 'established', 'stateful', 'session', 'time-wait', 'handshake'] }),
  U('08', '02', 'NAT의 원리와 실무', 'NAT', 25, { ko: 'NAT 앞뒤의 주소를 적고, 포트포워딩이 안 되는 까닭을 찾을 수 있다.', en: 'You can write down the addresses before and after NAT and find out why a port forward fails.' },
    { ready: true, tries: 3, lessons: ['nat'], labs: ['masquerade', 'port-forward'], terms: ['snat', 'dnat', 'masquerade', 'napt', 'rfc1918'] }),
  U('09', '02', 'IPv6와 방화벽', 'IPv6 and the firewall', 20, { ko: 'IPv4만 막았을 때 IPv6로 무엇이 지나가는지 확인할 수 있다.', en: 'You can check what still passes over IPv6 when only IPv4 is blocked.' },
    { ready: true, tries: 3, lessons: ['netfilter', 'subnet'], labs: ['two-tables', 'default-deny'], terms: ['nftables', 'default-deny', 'hook'] }),
  U('10', '03', 'IDS, IPS와 위협 인텔리전스', 'IDS, IPS and threat intelligence', 30, { ko: '탐지, 능동 대응, 인라인 차단의 차이를 말하고, 차단 목록이 무엇을 못 막는지 안다.', en: 'You can tell detection, active response and inline blocking apart, and know what a block list misses.' },
    { ready: true, tries: 3, lessons: ['ids-ips', 'eve', 'threat-intel'], labs: ['ids-detect', 'active-response', 'egress-c2', 'c2-callback', 'threat-report'], terms: ['ids', 'ips', 'sid', 'active-response', 'quarantine', 'nfqueue', 'fail-open', 'ioc', 'threat-feed'] }),
  U('11', '03', 'DNS 필터링과 애플리케이션 제어', 'DNS filtering and application control', 25, { ko: '방화벽이 IP, DNS, Host, SNI에서 무엇을 알 수 있는지 구분할 수 있다.', en: 'You can tell what a firewall learns from IP, DNS, Host and SNI.' },
    { ready: true, tries: 3, lessons: ['dns', 'dns-deep', 'http-vhost', 'tls-sni', 'app-id'], labs: ['dns-filter', 'ip-vs-name', 'http-vhost', 'tls-sni', 'app-control', 'dns-policy'], terms: ['nxdomain', 'dns-cache', 'host-header', 'vhost', 'sni', 'ech', 'dpi', 'app-id', 'dns-redirect'] }),
  U('12', '03', 'VPN과 안전한 원격 접근', 'VPN and remote access', 25, { ko: 'VPN으로 연결된 것과 내부 접근이 허용된 것을 구분할 수 있다.', en: 'You can tell being connected by VPN from being allowed inside.' },
    { ready: true, tries: 3, lessons: ['vpn', 'routing'], labs: ['vpn-road'], terms: ['vpn', 'wireguard', 'allowedips', 'wg-handshake', 'zone', 'least-privilege'] }),
  U('13', '03', 'QoS와 트래픽 관리', 'QoS and traffic management', 20, { ko: '상한을 걸고, 잰 값이 상한과 왜 조금 다른지 설명할 수 있다.', en: 'You can set a limit and explain why the measured value differs a little.' },
    { ready: true, tries: 3, lessons: ['qos'], labs: ['qos-shaping'], terms: ['qos', 'htb', 'fq-codel', 'token-bucket'] }),
  U('14', '04', '기업 네트워크 보안 설계', 'Designing a company network', 30, { ko: '요구사항을 존과 정책 표로 바꿀 수 있다.', en: 'You can turn requirements into zones and a policy table.' },
    { ready: true, tries: 3, lessons: ['segmentation', 'policy'], labs: ['zone-isolation', 'dmz-least-priv', 'default-deny', 'bulk-baseline'], terms: ['zone', 'least-privilege', 'microsegmentation', 'zero-trust', 'lateral-movement', 'egress'] }),
  U('15', '04', '정책 검증: 예상, 시뮬레이터, 실제 커널', 'Proving a policy: prediction, simulator, real kernel', 35, { ko: '정책이 적은 그대로 동작하는지 예상하고, 실제 패킷과 커널의 증거로 보일 수 있다.', en: 'You can predict what a policy does and prove it with a real packet and evidence from the kernel.' },
    { ready: true, tries: 4, lessons: ['policy', 'netfilter'], labs: ['sim-vs-real', 'two-tables', 'policy-order', 'find-the-rule'], terms: ['conntrack', 'shadowing', 'change-verification'] }),
  U('16', '04', '방화벽 장애 분석', 'Troubleshooting', 30, { ko: '접속이 안 될 때 방화벽 탓인지 아닌지 증거로 가릴 수 있다.', en: 'When a connection fails you can show whether it is the firewall.' },
    { ready: true, tries: 3, lessons: ['routing', 'capture', 'logs'], labs: ['broken-office', 'find-the-rule', 'dns-policy', 'sim-vs-real', 'drop-vs-reject'], terms: ['triage', 'pcap', 'bpf', 'log', 'tcp-flags', 'rst'] }),
  U('17', '04', 'Docker, Kubernetes, 클라우드 방화벽', 'Docker, Kubernetes and cloud firewalls', 25, { ko: '도구마다 무엇을 통제하는지 구분하고, 겹칠 때 어디를 볼지 안다.', en: 'You can tell what each tool controls and where to look when they overlap.' },
    { ready: true, tries: 3, lessons: ['netfilter', 'segmentation'], labs: ['two-tables', 'port-forward'], terms: ['hook', 'chain', 'dnat', 'stateful', 'namespace'] }),
  U('18', '04', '변경 관리와 장애 복구', 'Change management and recovery', 25, { ko: '되돌릴 방법을 준비하고 정책을 바꿀 수 있다.', en: 'You can change a policy with a way back prepared.' },
    { ready: true, tries: 3, lessons: ['change-mgmt', 'logs'], labs: ['safe-rollback'], terms: ['commit-confirm', 'auto-rollback', 'candidate-config', 'change-verification', 'fail-open'] }),
  U('19', '05', '기업 방화벽 설계와 검증 프로젝트', 'Project: design and prove a company firewall', 90, { ko: '요구사항에서 시작해 정책을 설계하고, 증거를 붙인 보고서를 낼 수 있다.', en: 'You can go from requirements to a policy and a report with evidence.' },
    { ready: true, tries: 3, lessons: ['objects', 'policy', 'nat', 'logs'], labs: ['dmz-least-priv', 'broken-office', 'shadow-hunt', 'ids-detect', 'dns-filter', 'vpn-road', 'qos-shaping'], terms: ['least-privilege', 'default-deny', 'dnat', 'snat', 'change-verification', 'shadowing'] }),
];

export const ROLES = {
  cols: [{ ko: '어디', en: 'Where' }, { ko: '무엇을 하나', en: 'What it is for' }],
  rows: [
    [{ ko: '방화벽 교육 과정', en: 'Firewall Academy' }, { ko: '순서대로 배우는 과정', en: 'the course, in order' }],
    [{ ko: '러닝 센터', en: 'Learning Center' }, { ko: '개념 하나씩 읽기', en: 'one concept at a time' }],
    [{ ko: '이지 센터', en: 'Easy Center' }, { ko: '실제 패킷으로 단계별 실습', en: 'step-by-step labs with real packets' }],
    ['Practice Lab', { ko: '격리된 실습 네트워크. 실제 장비의 방화벽과 따로입니다', en: 'an isolated practice network, separate from the firewall of the machine' }],
    [{ ko: '정책 시뮬레이터', en: 'Policy simulator' }, { ko: 'FAC의 규칙만으로 결과를 예측', en: 'predicts the result from FAC’s rules only' }],
    [{ ko: '관리 화면', en: 'Admin screens' }, { ko: '실제 정책과 엔진 관리', en: 'real policies and engines' }],
    [{ ko: '보고서', en: 'Reports' }, { ko: '운영과 검증 결과 확인', en: 'results of operation and checks' }],
  ],
};
