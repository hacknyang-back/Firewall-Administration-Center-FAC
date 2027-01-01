/* The eight comparisons of unit 15. ex/n: which stored case (tests/academy/ex15.py). why/answer: the student's guess at the reason.
 * live: the same packet in the Practice Lab now; without it `stored` says why not. */
const DENY = { id: 5, name: 'deny-web', enabled: true, src_zone: 'LAN', dst_zone: 'WAN', src: ['LAN_NET'], dst: ['any'], service: ['HTTP'], action: 'drop', log: false };
const pc = (dst, port, change) => ({ src: 'fac-lan', ip: '192.168.10.10', in_if: 'ens34', dst, port, change });
const P = (id, ko, en) => ({ ko: `정책 ${id}${ko}`, en: `Policy ${id}${en}` });
const DEF = { ko: '맞는 정책이 없어 기본 차단', en: 'No policy matches: default drop' };

export const CASES = [
  { ex: '15-01', title: { ko: '정상 허용', en: 'Allowed' }, set: { ko: '정책 10이 LAN에서 WAN으로 가는 DNS, HTTP, HTTPS, ping을 허용합니다. LAN PC가 웹 서버(80)에 접속합니다.', en: 'Policy 10 allows DNS, HTTP, HTTPS and ping from LAN to WAN. The LAN PC opens the web server (80).' },
    why: [P(10, '이 허용', ' accepts'), DEF], answer: 0, live: pc('203.0.113.50', 80),
    learn: { ko: '정책 10의 카운터는 1만 올랐습니다. 첫 패킷만 정책에 맞고, 나머지는 established 규칙(`fac:sys:est`)이 통과시켰습니다.', en: 'Policy 10 counted only 1. Only the first packet meets the policy; the established rule (`fac:sys:est`) passed the rest.' } },
  { ex: '15-02', title: { ko: '기본 차단', en: 'Default deny' }, set: { ko: '구성은 그대로입니다. LAN PC가 같은 서버의 22번(SSH)에 접속합니다.', en: 'Same configuration. The LAN PC tries port 22 (SSH) of the same server.' },
    why: [P(10, '이 차단', ' blocks'), DEF], answer: 1, live: pc('203.0.113.50', 22),
    learn: { ko: '막은 것은 정책이 아니라 맨 끝의 기본 규칙 `fac:sys:fwd-default`입니다. 답이 없으므로 접속하는 쪽은 시간이 다 될 때까지 기다립니다.', en: 'No policy blocked it: the default rule at the end, `fac:sys:fwd-default`, did. Nothing answers, so the client waits until its time is up.' } },
  { ex: '15-03', title: { ko: '정책 순서', en: 'Policy order' }, set: { ko: 'HTTP를 막는 정책 5를 정책 10의 **아래**에 넣었습니다. LAN PC가 웹 서버(80)에 접속합니다.', en: 'Policy 5, which blocks HTTP, was put **below** policy 10. The LAN PC opens the web server (80).' }, n: 1,
    why: [P(5, '가 차단', ' blocks'), P(10, '이 먼저 허용', ' accepts first')], answer: 1, live: pc('203.0.113.50', 80, (cfg) => cfg.addPolicy(DENY, 1)),
    learn: { ko: '위에서부터 처음 맞는 정책이 정합니다. 정책 5를 맨 위로 옮기면 같은 패킷이 막힙니다(저장한 결과 15-03). 번호가 아니라 자리가 순서입니다.', en: 'The first match from the top decides. With policy 5 moved to the top the same packet is blocked (stored result 15-03). The place counts, not the number.' } },
  { ex: '15-04', title: { ko: '겹치는 주소', en: 'Overlapping addresses' }, set: { ko: '맨 위의 정책 5가 `203.0.113.60/30`으로 가는 HTTP를 막습니다. LAN PC가 `203.0.113.63`에 접속합니다.', en: 'Policy 5 at the top blocks HTTP to `203.0.113.60/30`. The LAN PC opens `203.0.113.63`.' },
    why: [{ ko: '.63은 범위 안: 정책 5가 차단', en: '.63 is inside: policy 5 blocks' }, { ko: '.63은 범위 밖: 정책 10이 허용', en: '.63 is outside: policy 10 accepts' }], answer: 0,
    live: pc('203.0.113.63', 80, async (cfg) => { await cfg.addAddress({ name: 'SITES_60_30', type: 'network', value: ['203.0.113.60/30'] }); await cfg.addPolicy({ ...DENY, dst: ['SITES_60_30'] }, 0); }),
    learn: { ko: '/30은 주소 네 개, .60부터 .63까지입니다. 바로 다음 주소 .64는 지나갔습니다(15-04). 범위를 확인할 때는 맨 앞, 맨 뒤, 그 바로 밖의 주소를 보냅니다.', en: '/30 is four addresses, .60 to .63. The next one, .64, passed (15-04). To check a range, test its first and last address and the ones just outside.' } },
  { ex: '15-05', title: { ko: 'NAT와 정책', en: 'NAT and policy' }, set: { ko: '포트포워딩이 `203.0.113.1:80`을 `172.16.10.10:8080`으로 보내고, 정책 30이 WAN에서 DMZ의 8080을 허용합니다. 인터넷 서버가 `203.0.113.1:80`에 접속합니다.', en: 'A port forward sends `203.0.113.1:80` to `172.16.10.10:8080`, and policy 30 allows WAN to port 8080 in the DMZ. The Internet server opens `203.0.113.1:80`.' },
    why: [{ ko: '정책 30이 바뀐 주소(8080)를 보고 허용', en: 'Policy 30 sees the new address (8080) and accepts' }, { ko: '80을 허용한 정책이 없어 차단', en: 'No policy allows port 80, so it is blocked' }], answer: 0,
    live: { src: 'fac-wan', ip: '203.0.113.50', in_if: 'ens33', dst: '203.0.113.1', port: 80 },
    learn: { ko: 'DNAT는 forward보다 먼저 목적지를 바꿉니다. 그래서 정책에는 **바뀐 뒤**의 주소와 포트를 씁니다.', en: 'DNAT changes the destination before forward. So the policy uses the address and port **after** the change.' } },
  { ex: '15-06', title: { ko: '열린 연결과 새 연결', en: 'Open and new connections' }, set: { ko: '9000번 연결이 열린 상태에서 그 연결을 허용한 정책을 지웠습니다. 이제 **새로** 접속합니다.', en: 'A connection to port 9000 is open, and the policy that allowed it was deleted. Now a **new** connection is tried.' },
    why: [DEF, { ko: 'established 규칙이 허용', en: 'The established rule accepts' }], answer: 0, stored: { ko: 'open → block → again → probe lan wan 9000 → reset', en: 'open → block → again → probe lan wan 9000 → reset' },
    learn: { ko: '새 연결은 막혔지만, 이미 열린 연결은 정책을 지운 뒤에도 답을 받았습니다(`fac:sys:est` +3). 시뮬레이터의 답은 새 연결에 대한 것입니다. 열린 연결까지 끊으려면 세션을 따로 지웁니다.', en: 'The new connection was blocked, but the open one still got its answer after the policy was gone (`fac:sys:est` +3). The simulator answers for a new connection. To cut open ones, delete the session as well.' } },
  { ex: '15-07', title: { ko: '시뮬레이터가 안 보는 것', en: 'Outside the simulator' }, set: { ko: '앱 제어를 켜고 앱 StreamCat을 막았습니다. 정책 10은 HTTPS를 허용합니다. LAN PC가 StreamCat 서버 `203.0.113.62:443`에 접속합니다.', en: 'App control is on and blocks the app StreamCat. Policy 10 allows HTTPS. The LAN PC opens the StreamCat server `203.0.113.62:443`.' },
    why: [P(10, '이 허용', ' accepts'), { ko: '앱 규칙이 정책보다 먼저 차단', en: 'The app rule blocks before the policies' }], answer: 1,
    live: pc('203.0.113.62', 443, async (cfg, k) => { const c = await k.config(); c.app_control = { ...c.app_control, enabled: true, rules: [{ app: 'streamcat', action: 'block', src_zone: 'any', src: ['any'], enabled: true, comment: '' }] }; await k.api.put('/config', c); }),
    learn: { ko: '시뮬레이터는 정책만 보고 앱 제어는 보지 않았다고 스스로 적었습니다(`not_evaluated`). DNS 필터와 인라인 IPS도 보지 않습니다. 이 표시가 있으면 실제 패킷으로 확인해야 합니다.', en: 'The simulator looked at the policies and said itself that it did not check app control (`not_evaluated`). It does not check the DNS filter or the inline IPS either. When you see that note, test with a real packet.' } },
  { ex: '15-08', title: { ko: '방화벽까지 오지 않음', en: 'Never reached the firewall' }, set: { ko: '구성은 처음과 같습니다. 그런데 LAN PC의 기본 게이트웨이가 `192.168.10.254`로 잘못되어 있습니다. LAN PC가 웹 서버(80)에 접속합니다.', en: 'The configuration is as in case 1, but the default gateway of the LAN PC is wrong: `192.168.10.254`. The LAN PC opens the web server (80).' },
    why: [{ ko: '방화벽이 차단', en: 'The firewall blocks it' }, { ko: '패킷이 방화벽까지 오지 않음', en: 'The packet never reaches the firewall' }], answer: 1, stored: { ko: 'bad-route → probe lan wan 80 → route → probe lan wan 80', en: 'bad-route → probe lan wan 80 → route → probe lan wan 80' },
    learn: { ko: '접속은 실패했는데 **어떤 카운터도 오르지 않았습니다.** 막았다면 카운터가 올랐을 것입니다. PC에서 `ip route get`과 `ip neigh`를 보니 게이트웨이의 MAC 주소를 찾지 못했습니다(INCOMPLETE). 게이트웨이를 고치자 정책은 그대로인데 접속됐습니다.', en: 'The connection failed and **no counter moved.** A block would have counted. On the PC, `ip route get` and `ip neigh` show that the gateway’s MAC address was not found (INCOMPLETE). With the gateway corrected it worked, and no policy was changed.' } },
];
