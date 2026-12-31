/* Unit 05. Where in the kernel a packet meets which rule. The figure uses the boxes and lines of the lesson "netfilter". */
import { LESSONS } from '../lessons.js';

const D = LESSONS.find((x) => x.id === 'netfilter').diagram;
const ROW = [{ ko: '출발지', en: 'Source' }, { ko: '목적지', en: 'Destination' }, { ko: '들어온 → 나갈 인터페이스', en: 'Interface in → out' }, { ko: '훅 / FAC의 체인', en: 'Hook / FAC’s chain' }, { ko: '판정', en: 'Verdict' }];
/** one step: where, addresses, interfaces, hook and chain, verdict */
const F = (box, x, y, text, src, dst, ifs, hook, verdict, cap, o = {}) => ({
  hl: [box], ok: o.ok ? [box] : [], pkt: { x, y, text, tone: o.tone }, cap,
  table: { rows: ROW.map((l, i) => [l, [src, dst, ifs, hook, verdict][i]]), changed: o.changed || [] },
});
const NOT = { ko: '아직 정하지 않음', en: 'not decided yet' };
const path = (title, frames) => ({ title, w: D.w, h: D.h, boxes: D.boxes, lines: D.lines, table: { title: { ko: '이 자리에서의 패킷', en: 'The packet at this point' }, cols: [{ ko: '항목', en: 'Item' }, { ko: '값', en: 'Value' }] }, frames });
const web = '203.0.113.50:51500', pub = '203.0.113.1:80', dmz = '172.16.10.10:8080';
const pc = '192.168.10.10:52480', me = '192.168.10.1:22';

const THROUGH = path({ ko: '방화벽을 통과하는 패킷', en: 'A packet through the firewall' }, [
  F('in', 60, 20, '→ 203.0.113.1:80', web, pub, 'ens33 → ?', '-', NOT, { ko: '인터넷 서버가 방화벽의 공인 주소 80번으로 접속합니다. FAC의 포트포워딩이 켜져 있습니다.', en: 'The Internet server connects to port 80 of the firewall’s public address. FAC’s port forward is on.' }),
  F('pre', 160, 20, 'DNAT', web, dmz, 'ens33 → ?', 'prerouting / prerouting (nat)', { ko: 'DNAT: 목적지를 바꿈', en: 'DNAT: destination changed' }, { ko: '**prerouting**: NAT가 목적지를 `203.0.113.1:80`에서 `172.16.10.10:8080`으로 바꿉니다. 출발지는 그대로입니다.', en: '**prerouting**: NAT changes the destination from `203.0.113.1:80` to `172.16.10.10:8080`. The source stays.' }, { tone: 'nat', changed: [[1, 1]] }),
  F('rt', 280, 20, '→ ens35', web, dmz, 'ens33 → ens35', { ko: '훅이 아님 (라우팅 결정)', en: 'not a hook (routing decision)' }, { ko: '내 주소가 아님 → 통과', en: 'not my address → forward' }, { ko: '**라우팅 결정**: 바뀐 목적지를 보고 나갈 곳을 정합니다. 내 주소면 input, 아니면 forward로 갑니다.', en: '**Routing decision**: it uses the new destination. To my own address: input. Otherwise: forward.' }, { changed: [[2, 1]] }),
  F('fwd', 395, 20, 'accept', web, dmz, 'ens33 → ens35', 'forward / forward (filter)', { ko: '정책 30: accept', en: 'policy 30: accept' }, { ko: '**forward**: FAC의 정책이 있는 곳입니다. 정책은 이미 바뀐 주소 `172.16.10.10:8080`을 봅니다.', en: '**forward**: FAC’s policies are here. They see the address that was already changed, `172.16.10.10:8080`.' }, { ok: true, tone: 'ok' }),
  F('post', 515, 20, 'SNAT ✕', web, dmz, 'ens33 → ens35', 'postrouting / postrouting (nat)', { ko: '맞는 규칙 없음 → 그대로', en: 'no match → unchanged' }, { ko: '**postrouting**: 출발지를 바꾸는(SNAT) 자리입니다. FAC의 규칙은 ens33으로 나갈 때만 바꾸므로 지금은 그대로 나갑니다.', en: '**postrouting**: the place where the source is changed (SNAT). FAC’s rule applies only when leaving through ens33, so nothing changes here.' }),
]);
const TO_ME = path({ ko: '방화벽 자신에게 오는 패킷', en: 'A packet for the firewall itself' }, [
  F('in', 60, 20, '→ 192.168.10.1:22', pc, me, 'ens34 → -', '-', NOT, { ko: 'LAN PC가 방화벽의 SSH(22)에 접속합니다.', en: 'The LAN PC connects to SSH (22) on the firewall.' }),
  F('pre', 160, 20, 'NAT ✕', pc, me, 'ens34 → -', 'prerouting / prerouting (nat)', { ko: '맞는 규칙 없음 → 그대로', en: 'no match → unchanged' }, { ko: '**prerouting**: 들어온 패킷은 모두 여기를 먼저 지납니다. 맞는 포트포워딩이 없습니다.', en: '**prerouting**: every arriving packet passes here first. No port forward matches.' }),
  F('rt', 280, 20, 'local', pc, me, 'ens34 → -', { ko: '훅이 아님 (라우팅 결정)', en: 'not a hook (routing decision)' }, { ko: '내 주소 → input', en: 'my address → input' }, { ko: '**라우팅 결정**: 목적지가 방화벽의 주소입니다. forward로 가지 않습니다.', en: '**Routing decision**: the destination is the firewall itself. It does not go to forward.' }),
  F('inp', 280, 112, 'accept', pc, me, 'ens34 → -', 'input / input (filter)', { ko: '관리 포트: accept', en: 'management port: accept' }, { ko: '**input**: 방화벽 자신을 지키는 규칙입니다. 정책 화면의 정책은 여기에 없습니다.', en: '**input**: the rules that protect the firewall itself. The policies of the Policies page are not here.' }, { ok: true, tone: 'ok' }),
  F('proc', 280, 190, 'sshd', pc, me, 'ens34 → -', '-', { ko: '프로그램이 받음', en: 'a program receives it' }, { ko: 'SSH 서버가 패킷을 받습니다. postrouting은 지나지 않습니다.', en: 'The SSH server receives the packet. It never passes postrouting.' }),
]);
const FROM_ME = path({ ko: '방화벽 자신이 만든 패킷', en: 'A packet made by the firewall itself' }, [
  F('proc', 280, 190, '→ 203.0.113.50:80', '203.0.113.1:41962', '203.0.113.50:80', '- → ens33', '-', NOT, { ko: '방화벽 안의 프로그램이 인터넷 서버에 접속합니다. 나갈 인터페이스는 먼저 정해집니다.', en: 'A program on the firewall connects to the Internet server. The outgoing interface is chosen first.' }),
  F('outp', 450, 190, 'accept', '203.0.113.1:41962', '203.0.113.50:80', '- → ens33', 'output / output (filter)', { ko: '기본값: accept', en: 'default: accept' }, { ko: '**output**: 방화벽이 만든 패킷만 지납니다. input도 forward도 지나지 않습니다.', en: '**output**: only packets made by the firewall pass here. They meet neither input nor forward.' }, { ok: true, tone: 'ok' }),
  F('post', 515, 20, 'ens33', '203.0.113.1:41962', '203.0.113.50:80', '- → ens33', 'postrouting / postrouting (nat)', { ko: '출발지가 이미 ens33의 주소', en: 'the source already is ens33’s address' }, { ko: '**postrouting**: 나가는 패킷은 모두 마지막에 여기를 지납니다.', en: '**postrouting**: every leaving packet passes here last.' }),
]);

export default {
  why: {
    ko: '리눅스 커널은 패킷이 지나는 길에 **훅(hook)**이라는 자리를 두고, 그 자리에 걸린 **체인(chain)**의 규칙을 차례로 검사합니다. 어느 자리에서 검사하는지 알아야 규칙을 맞는 곳에 넣고, 막혔을 때 어디를 볼지 압니다.',
    en: 'The Linux kernel has fixed places on a packet’s way, called **hooks**, and checks the rules of the **chains** attached there, in order. Knowing the place tells you where a rule belongs and where to look when something is blocked.',
  },
  blocks: [
    { t: 'fig', h: { ko: '패킷이 가는 세 가지 길', en: 'The three ways of a packet' }, tabs: [{ label: { ko: '통과하는 패킷', en: 'Through the firewall' }, spec: THROUGH }, { label: { ko: '방화벽에게 오는 패킷', en: 'To the firewall' }, spec: TO_ME }, { label: { ko: '방화벽이 만든 패킷', en: 'From the firewall' }, spec: FROM_ME }] },
    {
      t: 'pair', h: { ko: '한 체인이 허용해도 다른 체인이 막으면 막힌다', en: 'Accepted by one chain, blocked by another' },
      p: { ko: '**accept**는 "이 체인은 통과"입니다. 같은 훅에 다른 체인이 있으면 거기서 또 검사합니다. **drop**은 그 자리에서 끝입니다. 차례는 **priority**가 정하고, 작은 숫자가 먼저입니다.', en: '**accept** means "this chain lets it pass". If another chain sits at the same hook, it checks again. **drop** is final. **priority** sets the order: lower numbers first.' },
      of: [
        { ex: '05-02', tone: 'ok', only: [3, 4], hl: 'counter', h: { ko: '표 a만 있다: 지나감', en: 'Only table a: passes' }, says: { ko: '표 a의 accept 카운터가 올랐고 서버가 답했습니다.', en: 'Table a’s accept counted, and the server answered.' } },
        { ex: '05-03', tone: 'bad', only: [6, 7], hl: 'counter', h: { ko: '표 b(priority 10)가 막는다: 막힘', en: 'Table b (priority 10) drops: blocked' }, says: { ko: '두 카운터가 모두 올랐습니다. 표 a가 허용한 패킷을 표 b가 버렸습니다.', en: 'Both counters moved. Table b dropped the packet that table a had accepted.' } },
      ],
      after: { ko: '표 b의 priority가 -10이면 표 b가 먼저 버립니다. 그때는 표 a의 카운터가 **0**입니다. 그래서 카운터를 보면 어디까지 갔는지 압니다.', en: 'With priority -10 table b drops first, and table a’s counter stays at **0**. Counters show how far a packet got.' },
    },
    { t: 'fold', h: { ko: '실제 결과: 규칙이 없을 때, 표 b가 먼저 막을 때 (priority -10)', en: 'Real result: no rules at all, and table b first (priority -10)' }, of: [{ t: 'cmd', ex: '05-01', h: { ko: '규칙 없음: 지나감', en: 'No rules: passes' }, says: { ko: '규칙이 하나도 없으면 커널은 막지 않습니다.', en: 'Without any rule the kernel blocks nothing.' } }, { t: 'cmd', ex: '05-04', only: [6, 7], hl: 'counter', h: { ko: '표 b(-10)가 먼저: 막힘', en: 'Table b (-10) first: blocked' }, says: { ko: '표 a의 accept는 0입니다. 표 a까지 가지 않았습니다.', en: 'Table a’s accept is 0: the packet never got there.' } }] },
    { t: 'fold', h: { ko: '실제 결과: 커널이 말해 주는 세 가지 길', en: 'Real result: the kernel reports the three ways' }, p: { ko: '관찰용 표 `see`를 다섯 훅에 걸고 `nft monitor trace`로 봤습니다. 체인 이름은 pre, inp, through, out, post입니다.', en: 'A table `see` was attached to all five hooks and watched with `nft monitor trace`. Its chains are pre, inp, through, out and post.' }, of: [
      { t: 'cmd', ex: '05-05', h: { ko: '통과: pre → through → post', en: 'Through: pre → through → post' }, hl: 'packet:', says: { ko: 'through부터 나갈 인터페이스(`oif`)가 보입니다. 라우팅 결정이 그 앞에서 끝났기 때문입니다. `ttl`도 64에서 63으로 줄었습니다.', en: 'From through on, the outgoing interface (`oif`) is there: routing was decided just before. `ttl` went from 64 to 63.' } },
      { t: 'cmd', ex: '05-06', h: { ko: '방화벽에게: pre → inp', en: 'To the firewall: pre → inp' }, hl: 'packet:', says: { ko: 'through도 post도 지나지 않았습니다. 접속 자체는 22번을 듣는 프로그램이 없어 거절됐습니다.', en: 'Neither through nor post. The connection was refused because nothing listens on port 22 there.' } },
      { t: 'cmd', ex: '05-07', h: { ko: '방화벽이 만든 것: out → post', en: 'From the firewall: out → post' }, hl: 'packet:', says: { ko: '들어온 인터페이스(`iif`)가 없습니다. 방화벽이 직접 만든 패킷입니다.', en: 'There is no incoming interface (`iif`): the firewall made this packet.' } }] },
    {
      t: 'table', h: { ko: 'FAC의 규칙과 다른 프로그램의 규칙', en: 'FAC’s rules and the rules of other programs' }, cols: [{ ko: '표', en: 'Table' }, { ko: '누가 관리하나', en: 'Managed by' }, { ko: '패킷에 미치는 것', en: 'Effect on packets' }],
      rows: [
        ['`table inet fac`', { ko: 'FAC. 이 표만 만들고 지웁니다', en: 'FAC. It creates and deletes only this table' }, { ko: '정책, NAT, 보안 엔진', en: 'policies, NAT, engines' }],
        [{ ko: '그 밖의 표 (ufw, Docker, 직접 만든 표)', en: 'Other tables (ufw, Docker, your own)' }, { ko: '그 프로그램. FAC는 바꾸지 않습니다', en: 'that program. FAC does not change them' }, { ko: '같은 훅에서 또 검사합니다. FAC의 시뮬레이터는 이 표를 모릅니다', en: 'they check at the same hooks too; FAC’s simulator does not know them' }],
      ],
    },
  ],
  mistake: {
    h: { ko: 'INPUT 규칙으로 통과하는 패킷을 막으려 하기', en: 'Trying to stop forwarded traffic with an INPUT rule' },
    p: { ko: 'input은 방화벽 **자신에게** 오는 패킷만 봅니다. LAN에서 인터넷으로 가는 패킷은 forward를 지납니다. 실제로 input에 80번 drop을 넣어도 LAN PC는 인터넷 서버에 접속됐습니다(아래 보충 05-08).', en: 'input sees only packets **for the firewall**. Traffic from the LAN to the Internet passes forward. With a drop for port 80 in input, the LAN PC still reached the Internet server (05-08 under More).' },
  },
  tryit: [
    { q: { ko: '정책에서 80번을 허용했고 그 규칙의 카운터도 오릅니다. 그런데 접속이 막힙니다. 먼저 볼 것은?', en: 'You allowed port 80 and that rule’s counter goes up, but the connection is still blocked. What do you check first?' }, options: [{ ko: '같은 훅에 있는 다른 표의 drop', en: 'A drop in another table at the same hook' }, { ko: '허용 정책을 하나 더 넣는다', en: 'Add a second accept policy' }, { ko: 'accept가 있으니 서버 탓으로 본다', en: 'There is an accept, so it must be the server' }], answer: 0, why: { ko: 'accept는 그 체인만 통과시킵니다. `nft list ruleset`으로 모든 표를 봅니다. 다른 표에서도 막지 않았다면 그다음에 서버를 봅니다.', en: 'accept passes only its own chain. Look at all tables with `nft list ruleset`. If none blocks it, check the server next.' }, proof: '05-03' },
    { q: { ko: '`203.0.113.1:80`을 `172.16.10.10:8080`으로 보내는 DNAT가 있습니다. forward의 정책에는 어떤 목적지를 써야 할까요?', en: 'DNAT sends `203.0.113.1:80` to `172.16.10.10:8080`. Which destination belongs in the forward policy?' }, options: ['`203.0.113.1:80`', '`172.16.10.10:8080`'], answer: 1, why: { ko: 'prerouting이 forward보다 먼저이므로 정책은 바뀐 뒤의 주소를 봅니다.', en: 'prerouting comes before forward, so the policy sees the changed address.' } },
    { q: { ko: '표 b의 priority가 -10이고 80번을 버립니다. 표 a(priority 0)는 80번을 허용합니다. 표 a의 accept 카운터는?', en: 'Table b (priority -10) drops port 80. Table a (priority 0) accepts it. What does table a’s accept counter show?' }, options: [{ ko: '0', en: '0' }, { ko: '표 b와 같은 수', en: 'the same as table b' }], answer: 0, why: { ko: '-10이 먼저이고 drop은 끝입니다. 패킷이 표 a까지 가지 않습니다.', en: '-10 comes first and drop is final. The packet never gets to table a.' }, proof: '05-04' },
    { q: { ko: '"INPUT과 FORWARD의 차이는 무엇인가요?"', en: '"What is the difference between INPUT and FORWARD?"' }, why: { ko: 'INPUT은 방화벽 자신에게 온 패킷, FORWARD는 방화벽을 지나 다른 곳으로 가는 패킷을 검사합니다. 어느 쪽으로 갈지는 prerouting 다음의 라우팅 결정이 정합니다. 예를 들어 방화벽의 SSH는 INPUT, LAN PC의 웹 접속은 FORWARD입니다. DNAT를 쓰면 목적지가 먼저 바뀌므로 공인 주소로 온 패킷도 FORWARD로 갈 수 있다고 덧붙이면 좋습니다.', en: 'INPUT checks packets for the firewall itself; FORWARD checks packets that go through it to somewhere else. The routing decision after prerouting chooses. SSH to the firewall is INPUT; a LAN PC opening a website is FORWARD. Add that with DNAT the destination changes first, so a packet to the public address can end up in FORWARD.' }, proof: '05-08' },
  ],
  screens: [{ page: 'ruleset', what: { ko: '체인, 훅, priority, 카운터', en: 'chains, hooks, priorities, counters' } }, { page: 'simulator' }],
  more: [
    { h: { ko: '실제 결과: input의 drop은 통과하는 패킷을 막지 않는다', en: 'Real result: a drop in input does not stop forwarded packets' }, of: [{ t: 'cmd', ex: '05-08', says: { ko: '인터넷 서버로 가는 접속은 됐고, 방화벽의 주소로 가는 접속만 막혔습니다.', en: 'The connection to the Internet server worked; only the one to the firewall’s own address was blocked.' } }] },
    { h: { ko: '용어: 표, 체인, 규칙의 부품', en: 'Words: the parts of tables, chains and rules' }, of: [{ t: 'table', cols: [{ ko: '용어', en: 'Word' }, { ko: '뜻', en: 'Meaning' }], rows: [
      ['table', { ko: '체인을 담는 묶음. 표 자체는 패킷을 보지 않습니다', en: 'a group of chains; a table itself sees no packets' }],
      ['family', { ko: '표가 보는 패킷의 종류. `ip`는 IPv4, `ip6`는 IPv6, `inet`은 둘 다', en: 'which packets a table sees: `ip` IPv4, `ip6` IPv6, `inet` both' }],
      ['base chain', { ko: '훅에 걸린 체인. 패킷이 저절로 들어옵니다', en: 'a chain attached to a hook; packets enter it by themselves' }],
      ['regular chain', { ko: '훅이 없는 체인. `jump`로 불러야 쓰입니다', en: 'a chain without a hook; used only through `jump`' }],
      ['rule', { ko: '조건과 할 일. 위에서부터 차례로 봅니다', en: 'conditions and an action, checked from the top' }],
      ['policy', { ko: '맞는 규칙이 없을 때의 기본 판정. FAC의 정책(policy)과는 다른 말입니다', en: 'the default verdict of a base chain when no rule decides; not the same as a FAC policy' }],
      ['verdict', { ko: '판정. accept, drop, jump 등. 안내를 보내며 막는 reject도 판정을 끝냅니다', en: 'the decision: accept, drop, jump … reject, which blocks and tells the sender, ends the check too' }],
      ['counter', { ko: '맞은 패킷과 바이트 수', en: 'number of matching packets and bytes' }], ['handle', { ko: '규칙의 번호. 하나만 지울 때 씁니다', en: 'the number of a rule, used to delete just one' }],
      ['set', { ko: '값 여러 개의 모음. 규칙 하나로 여러 포트나 주소를 봅니다', en: 'a collection of values; one rule can match many ports or addresses' }],
      ['map', { ko: '값마다 짝이 되는 결과를 적은 모음. 예: 포트 → 보낼 주소', en: 'a collection that gives a result for each value, for example port → address' }]] }] },
    { h: { ko: '실제 결과: set, jump, handle', en: 'Real result: set, jump, handle' }, of: [{ t: 'cmd', ex: '05-09', only: [8, 9, 10, 11, 12], hl: 'jump|@closed|handle 6', says: { ko: 'set에 있는 80은 막히고 443은 지나갔습니다. `handle 6`을 지우자 그 규칙 하나만 없어졌습니다.', en: 'Port 80 is in the set and was blocked; 443 passed. Deleting `handle 6` removed just that rule.' } }] },
    { h: { ko: '실제 결과: 한 줄이 틀리면 아무것도 들어가지 않는다', en: 'Real result: one wrong line, and nothing is loaded' }, of: [{ t: 'cmd', ex: '05-10', says: { ko: '셋째 줄이 틀리자 첫째 줄의 표도 생기지 않았습니다. 파일 하나는 한 번에 모두 적용되거나 모두 안 됩니다(atomic). FAC도 이렇게 적용합니다.', en: 'The third line was wrong, and even the table of the first line was not created. One file is applied completely or not at all (atomic). FAC applies its rules this way.' } }] },
    { h: { ko: '실제 결과: FAC의 forward 체인은 이 순서로 검사한다', en: 'Real result: the order of FAC’s forward chain' }, p: { ko: '격리 목록 → 열린 연결(established) → 이상한 패킷 → 정책 → 기본값. 앱 제어와 DNS 필터를 켜면 그 규칙이 맨 앞에 옵니다. 격리 목록이 established보다 앞이라서, 목록에 오른 주소는 열린 연결도 끊깁니다.', en: 'Block list → open connections (established) → odd packets → policies → default. With app control and the DNS filter on, their rules come first. The block list is before established, so a listed address loses its open connections too.' }, of: [
      { t: 'cmd', ex: '05-11', show: 'hook|comment', hl: 'fac:sys:est|fac:pol', h: { ko: '기본 구성', en: 'Basic configuration' }, says: { ko: '첫 명령은 FAC의 체인 다섯 개가 걸린 훅과 priority입니다. 둘째는 forward 체인의 순서입니다.', en: 'The first command shows the hooks and priorities of FAC’s five chains, the second the order inside forward.' } },
      { t: 'cmd', ex: '05-12', show: 'fac:(app|dns|ips:block-src|sys:est)', hl: 'fac:(app|dns)', h: { ko: '앱 제어와 DNS 필터를 켰을 때', en: 'With app control and the DNS filter on' }, says: { ko: '`fac:app:jump`와 `fac:dns:…`가 격리 목록보다 앞에 있습니다.', en: '`fac:app:jump` and `fac:dns:…` come before the block list.' } }] },
    { h: { ko: 'ingress와 egress', en: 'ingress and egress' }, p: { ko: '다섯 훅보다 바깥에 있는 자리입니다. **ingress**는 패킷이 네트워크 카드에서 막 들어왔을 때(prerouting보다 먼저), **egress**는 나가기 바로 전(postrouting 다음)입니다. 인터페이스를 정해서 겁니다(여러 개도 됩니다). `inet` 표의 ingress는 리눅스 5.10부터, `netdev` 표의 egress는 5.16부터 있습니다. FAC는 쓰지 않습니다.', en: 'These places lie outside the five hooks. **ingress** is right after a packet leaves the network card (before prerouting); **egress** is just before it goes out (after postrouting). They are attached to named interfaces (one or several). Ingress in `inet` tables exists since Linux 5.10, egress in `netdev` tables since 5.16. FAC does not use them.' } },
  ],
  refs: [
    { title: 'Red Hat: Getting started with nftables', url: 'https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_firewalls_and_packet_filters/getting-started-with-nftables_firewall-packet-filters', what: { ko: '표, 체인, priority를 예제로 설명', en: 'tables, chains and priorities with examples' } },
    { title: 'nft(8) manual', url: 'https://www.netfilter.org/projects/nftables/manpage.html', what: { ko: '훅, priority, accept와 drop의 정확한 뜻', en: 'the exact meaning of hooks, priority, accept and drop' } },
  ],
  deep: [
    { title: 'nftables wiki: Netfilter hooks', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks' },
    { title: 'nftables wiki: Configuring chains', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains' },
  ],
};
