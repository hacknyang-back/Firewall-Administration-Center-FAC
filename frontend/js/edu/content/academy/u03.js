/* Unit 03. Linux firewalls: many commands, one kernel. */
const map = {
  title: { ko: '명령은 여럿, 커널은 하나', en: 'Many commands, one kernel' }, pick: true, w: 640, h: 300,
  boxes: [
    { id: 'ufw', x: 232, y: 12, w: 116, h: 36, label: 'ufw', kind: 'node', go: 0 },
    { id: 'fac', x: 402, y: 12, w: 116, h: 36, label: 'FAC', kind: 'node', go: 5 },
    { id: 'fwd', x: 532, y: 12, w: 100, h: 36, label: 'firewalld', kind: 'node', go: 1 },
    { id: 'leg', x: 20, y: 88, w: 160, h: 38, label: 'iptables-legacy', kind: 'node', go: 2 },
    { id: 'ipt', x: 210, y: 88, w: 160, h: 38, label: 'iptables-nft', kind: 'node', go: 3 },
    { id: 'nft', x: 402, y: 88, w: 116, h: 38, label: 'nft', kind: 'node', go: 4 },
    { id: 'xt', x: 20, y: 182, w: 160, h: 42, label: 'xtables', sub: { ko: '옛 규칙 저장소', en: 'old rule store' }, kind: 'hook' },
    { id: 'nf', x: 210, y: 182, w: 422, h: 42, label: 'nf_tables', sub: { ko: '새 규칙 저장소', en: 'new rule store' }, kind: 'hook' },
    { id: 'net', x: 20, y: 250, w: 612, h: 38, label: { ko: 'Netfilter: 패킷이 지나는 자리(훅)', en: 'Netfilter: the places (hooks) a packet passes' }, kind: 'fw' },
  ],
  notes: [[110, 147, { ko: '▲ 사용자 공간 (user space)', en: '▲ user space' }], [110, 170, { ko: '▼ 커널 공간 (kernel space)', en: '▼ kernel space' }]],
  lines: [[10, 154, 632, 154, 'dash'], [290, 48, 290, 88, '', 'ufw'], [460, 48, 460, 88, '', 'fac'], [582, 48, 582, 182, '', 'fwd'],
    [100, 126, 100, 182, '', 'leg'], [290, 126, 290, 182, '', 'ipt'], [460, 126, 460, 182, '', 'nft'], [100, 224, 100, 250, '', 'xt'], [420, 224, 420, 250, '', 'nf']],
  frames: [
    { name: 'ufw', hl: ['ufw', 'ipt', 'nf', 'net'], on: ['ufw', 'ipt', 'nf'], cap: { ko: '**ufw**는 관리 도구입니다. 직접 커널에 쓰지 않고 iptables 명령을 부릅니다. 지금의 우분투에서 그 명령은 iptables-nft이므로 규칙은 nf_tables에 들어갑니다.', en: '**ufw** is a management tool. It does not write to the kernel itself; it calls the iptables commands. On current Ubuntu those are iptables-nft, so the rules land in nf_tables.' } },
    { name: 'firewalld', hl: ['fwd', 'nf', 'net'], on: ['fwd', 'nf'], cap: { ko: '**firewalld**도 관리 도구입니다. 기본 백엔드는 nftables이고 설정으로 바꿀 수 있습니다. 그래서 쓰는 서버의 설정을 확인해야 합니다.', en: '**firewalld** is a management tool too. Its default backend is nftables, and a setting can change it, so check the server you work on.' } },
    { name: 'iptables-legacy', hl: ['leg', 'xt', 'net'], on: ['leg', 'xt'], cap: { ko: '**iptables-legacy**만 다른 길로 갑니다. 규칙이 xtables에 들어가므로 `nft list ruleset`에는 보이지 않습니다. 그래도 패킷은 막습니다.', en: '**iptables-legacy** is the only one that takes the other path. Its rules go into xtables, so `nft list ruleset` does not show them. They still block packets.' } },
    { name: 'iptables-nft', hl: ['ipt', 'nf', 'net'], on: ['ipt', 'nf'], cap: { ko: '**iptables-nft**는 옛 문법으로 쓰고 nf_tables에 넣습니다. 그래서 nft로도 보입니다.', en: '**iptables-nft** takes the old syntax and writes to nf_tables. That is why nft shows the rule too.' } },
    { name: 'nft', hl: ['nft', 'nf', 'net'], on: ['nft', 'nf'], cap: { ko: '**nft**는 nf_tables의 명령입니다. 표, 체인, 규칙을 직접 다룹니다.', en: '**nft** is the command of nf_tables. It works on tables, chains and rules directly.' } },
    { name: 'FAC', hl: ['fac', 'nft', 'nf', 'net'], on: ['fac', 'nft', 'nf'], cap: { ko: '**FAC**는 화면에서 정한 정책을 nft 규칙으로 바꿔 `table inet fac`에 넣습니다. 패킷을 검사하는 것은 화면이 아니라 커널입니다.', en: '**FAC** turns the policies on the screen into nft rules in `table inet fac`. The kernel checks the packets, not the screen.' } },
  ],
};

export default {
  why: {
    ko: '패킷을 검사하는 것은 리눅스 커널의 **Netfilter**입니다. ufw, iptables, nft, FAC는 커널에 규칙을 넣고 보는 도구입니다. 규칙이 어느 저장소에 있는지 모르면, 막는 규칙이 있는데도 "규칙이 없다"고 말하게 됩니다.',
    en: '**Netfilter** in the Linux kernel checks the packets. ufw, iptables, nft and FAC are tools that put rules into the kernel and show them. If you do not know which store a rule is in, you may say "there is no rule" while one is blocking.',
  },
  blocks: [
    { t: 'fig', spec: map, h: { ko: '도구를 누르면 커널에 닿는 길이 켜집니다', en: 'Press a tool to see how it reaches the kernel' }, after: { ko: '점선 위는 사용자 공간(user space, 명령과 프로그램), 아래는 커널 공간(kernel space)입니다.', en: 'Above the dashed line: user space (commands and programs). Below: kernel space.' } },
    {
      t: 'pair', h: { ko: '같은 규칙이 보일 때와 안 보일 때', en: 'When the rule shows up, and when it does not' },
      of: [
        { ex: '03-02', tone: 'ok', only: [0, 2], hl: 'dport 22', h: { ko: 'iptables로 넣은 규칙이 nft에도 보인다', en: 'A rule added with iptables shows up in nft' }, says: { ko: '문법은 iptables지만 규칙은 nf_tables에 있습니다. `counter`와 `drop`이 붙은 같은 규칙입니다.', en: 'Written in iptables syntax, stored in nf_tables: the same rule, with `counter` and `drop`.' } },
        { ex: '03-03', tone: 'bad', only: [2, 3, 4], hl: 'dport 80', h: { ko: '막혔는데 nft에는 아무것도 없다', en: 'Blocked, and nft shows nothing' }, says: { ko: '`nft list ruleset`은 비어 있지만 접속은 막혔습니다. 규칙이 옛 저장소(xtables)에 있기 때문입니다.', en: '`nft list ruleset` is empty, yet the connection is blocked: the rule is in the old store (xtables).' } },
      ],
    },
    { t: 'widget', name: 'readers', ex: '03-05', h: { ko: '읽는 명령마다 보이는 것이 다르다', en: 'Each reading command shows something else' }, p: { ko: '한 방화벽에 세 도구로 규칙을 하나씩 넣고, 읽는 명령 셋을 견줬습니다.', en: 'One rule was added with each of three tools. Then three reading commands were compared.' } },
    {
      t: 'table', h: { ko: '이름 정리', en: 'The names' }, cols: [{ ko: '이름', en: 'Name' }, { ko: '무엇인가', en: 'What it is' }, { ko: '언제 쓰나', en: 'When you use it' }],
      rows: [
        ['Netfilter', { ko: '커널의 패킷 처리 틀(framework)', en: 'the packet processing framework of the kernel' }, { ko: '늘 있음. 직접 쓰지 않음', en: 'always there; not used directly' }],
        ['nf_tables', { ko: '커널 안의 새 규칙 저장소와 검사기', en: 'the new rule store and checker in the kernel' }, { ko: 'nft, iptables-nft가 씀', en: 'used by nft and iptables-nft' }],
        ['nft', { ko: '명령', en: 'a command' }, { ko: '규칙 전체를 볼 때, 새로 쓸 때', en: 'to see all rules, to write new ones' }],
        ['iptables', { ko: '명령. 실제로는 -nft나 -legacy', en: 'a command; really -nft or -legacy' }, { ko: '옛 스크립트와 문서를 읽을 때', en: 'to read old scripts and guides' }],
        ['ufw, firewalld', { ko: '관리 도구', en: 'management tools' }, { ko: '서버 한 대의 포트를 쉽게 열고 닫을 때', en: 'to open and close ports of one server' }],
        ['FAC', { ko: '방화벽 관리 제품', en: 'a firewall management product' }, { ko: '존, 정책, NAT, 보안 엔진을 화면에서 관리할 때', en: 'to manage zones, policies, NAT and engines on screen' }],
      ],
    },
  ],
  mistake: {
    h: { ko: '`nft list ruleset`이 비어 있으니 방화벽이 없다고 말하기', en: 'Saying "no firewall" because `nft list ruleset` is empty' },
    p: { ko: '옛 규칙은 `iptables-legacy -S`에서만 보입니다. NAT 규칙은 `iptables-legacy -t nat -S`, IPv6 규칙은 `ip6tables-legacy -S`로 따로 봅니다. `iptables-nft -S`는 "iptables-legacy tables present"라는 경고를 보여 줍니다. 이 경고를 보면 옛 저장소도 확인합니다.', en: 'Old rules show only in `iptables-legacy -S`; NAT rules need `iptables-legacy -t nat -S`, IPv6 rules `ip6tables-legacy -S`. `iptables-nft -S` prints the warning "iptables-legacy tables present". When you see it, check the old store too.' },
  },
  tryit: [
    { q: { ko: '80번 접속이 막힙니다. 서버는 정상이고 `nft list ruleset`은 비어 있습니다. 다음에 볼 것은?', en: 'Port 80 is blocked. The server is fine and `nft list ruleset` is empty. What do you look at next?' }, options: [{ ko: '`iptables-legacy -S`', en: '`iptables-legacy -S`' }, { ko: '`nft list ruleset`을 한 번 더', en: '`nft list ruleset` again' }, { ko: '볼 것이 없다. 방화벽 탓이 아니다', en: 'Nothing. It is not the firewall' }], answer: 0, why: { ko: '옛 저장소의 규칙은 nft에 보이지 않지만 패킷은 막습니다.', en: 'nft does not show the rules of the old store, but they block packets.' }, proof: '03-03' },
    { q: { ko: '`iptables -V`가 `v1.8.7 (nf_tables)`라고 나왔습니다. iptables로 넣은 규칙은 어디에서 보일까요?', en: '`iptables -V` prints `v1.8.7 (nf_tables)`. Where will a rule added with iptables show up?' }, options: [{ ko: '`iptables -S`에서만', en: 'only in `iptables -S`' }, { ko: '`iptables -S`와 `nft list ruleset` 둘 다', en: 'in `iptables -S` and in `nft list ruleset`' }, { ko: '`iptables-legacy -S`에서만', en: 'only in `iptables-legacy -S`' }], answer: 1, why: { ko: '괄호 안이 nf_tables이면 규칙이 nf_tables에 들어갑니다. nft는 그 저장소를 읽습니다.', en: 'With nf_tables in brackets the rule goes into nf_tables, the store nft reads.' }, proof: '03-02' },
    { q: { ko: 'FAC 화면을 닫고 로그아웃했습니다. 방화벽은 어떻게 될까요?', en: 'You close FAC’s screen and log out. What about the firewall?' }, options: [{ ko: '검사를 멈춘다', en: 'It stops checking' }, { ko: '커널에 넣은 규칙이 계속 검사한다', en: 'The rules in the kernel keep checking' }], answer: 1, why: { ko: 'FAC는 규칙을 커널에 넣습니다. 검사는 커널이 합니다.', en: 'FAC puts the rules into the kernel. The kernel does the checking.' }, proof: '03-06' },
    { q: { ko: '"iptables와 nftables는 무엇이 다른가요?"', en: '"What is the difference between iptables and nftables?"' }, why: { ko: '둘 다 커널의 Netfilter 훅에서 패킷을 검사합니다. nftables는 리눅스 3.13에 들어온 후속 기술입니다. IPv4와 IPv6를 표 하나(`inet`)로 다루고, 여러 규칙을 한 번에 바꿉니다. 지금의 우분투에서 `iptables`는 대개 iptables-nft이며, 옛 문법으로 쓴 규칙을 nf_tables에 넣습니다. 그래서 먼저 `iptables -V`로 방식을 확인한다고 덧붙이면 좋습니다.', en: 'Both check packets at the Netfilter hooks of the kernel. nftables is the successor, in Linux since 3.13. One table (`inet`) covers IPv4 and IPv6, and many rules change in one step. On current Ubuntu `iptables` is usually iptables-nft, which puts rules in the old syntax into nf_tables. Add that you would check with `iptables -V` first.' }, proof: '03-01' },
  ],
  screens: [{ page: 'ruleset', what: { ko: '`nft list table inet fac`과 같은 내용', en: 'the same as `nft list table inet fac`' } }, { page: 'policies' }],
  more: [
    { h: { ko: 'Linux 방화벽의 역사', en: 'History of Linux firewalls' }, of: [{ t: 'table', cols: [{ ko: '커널', en: 'Kernel' }, { ko: '도구', en: 'Tool' }, { ko: '지금은', en: 'Today' }], rows: [
      ['Linux 2.0', 'ipfwadm', { ko: '역사로만 알아 둠', en: 'history only' }], ['Linux 2.2', 'ipchains', { ko: '역사로만 알아 둠', en: 'history only' }],
      ['Linux 2.4', { ko: 'iptables. Netfilter가 함께 들어옴', en: 'iptables, together with Netfilter' }, { ko: '문법은 지금도 많이 쓰임', en: 'its syntax is still widely used' }],
      [{ ko: 'Linux 3.13 (2014년)', en: 'Linux 3.13 (2014)' }, { ko: 'nftables', en: 'nftables' }, { ko: '우분투는 20.10부터 iptables의 기본 백엔드', en: 'default iptables backend on Ubuntu since 20.10' }]] }] },
    { h: { ko: '지금 iptables가 어느 방식인지 확인하기', en: 'Which variant is iptables here?' }, of: [{ t: 'cmd', ex: '03-01', says: { ko: '괄호 안이 방식입니다. 이 환경의 `iptables`는 nf_tables를 씁니다. `update-alternatives`는 두 방식이 모두 설치되어 있다는 것도 보여 줍니다.', en: 'The variant is in brackets. Here `iptables` uses nf_tables. `update-alternatives` also shows that both variants are installed.' } }] },
    { h: { ko: '옛 문법을 새 문법으로 (iptables-translate)', en: 'Old syntax to new syntax (iptables-translate)' }, of: [{ t: 'cmd', ex: '03-04', says: { ko: '표와 체인을 먼저 적고, 조건, 할 일의 순서로 씁니다. 번역된 줄은 그대로 넣기 전에 읽고 확인합니다.', en: 'Table and chain first, then the condition, then the action. Read the translated line before you use it.' } }] },
    { h: { ko: '읽는 명령 세 개의 실제 출력', en: 'The real output of the three reading commands' }, of: [{ t: 'cmd', ex: '03-05', only: [5, 6, 7], hl: 'dport (22|23|25)|Warning', says: { ko: '`iptables-nft -S`는 nft로 직접 만든 표(`inet mine`)를 보여 주지 않고, 옛 규칙이 있다는 경고만 합니다.', en: '`iptables-nft -S` does not show the table made with nft (`inet mine`), and only warns about the old rules.' } }] },
    { h: { ko: 'FAC의 규칙은 어디에 있나', en: 'Where are FAC’s rules?' }, of: [{ t: 'pair', of: [
      { ex: '03-06', tone: 'ok', hl: 'fac:pol:10', h: { ko: 'FAC가 적용된 방화벽', en: 'A firewall with FAC applied' }, says: { ko: '`table inet fac` 하나에 있습니다. `iptables-nft -S`에는 보이지 않습니다.', en: 'All in `table inet fac`. `iptables-nft -S` does not show them.' } },
      { ex: '03-07', tone: 'bad', h: { ko: 'FAC를 아직 적용하지 않은 곳', en: 'A place where FAC was not applied' }, says: { ko: '표가 없으면 이런 오류가 나옵니다. 고장이 아니라 아직 적용하지 않았다는 뜻입니다.', en: 'Without the table you get this error. It means "not applied yet", not "broken".' } }] }] },
    { h: { ko: 'ufw는?', en: 'And ufw?' }, of: [{ t: 'notrun', cmd: 'ufw status', does: { ko: 'ufw가 켜져 있는지와 ufw로 넣은 규칙을 봅니다.', en: 'Shows whether ufw is on, and the rules added with ufw.' }, why: { ko: '격리된 네임스페이스에서는 ufw가 설정 파일을 읽지 못해 결과를 얻지 못했습니다. 우분투 문서에 따르면 ufw는 우분투의 기본 방화벽 설정 도구이고 처음에는 꺼져 있습니다. ufw는 자기가 넣은 규칙만 보여 줍니다.', en: 'In an isolated namespace ufw cannot read its settings, so there is no result. According to the Ubuntu documentation ufw is Ubuntu’s default firewall configuration tool and is off at first. It shows only the rules it added itself.' } }] },
  ],
  refs: [
    { title: 'Ubuntu Security: Firewall', url: 'https://documentation.ubuntu.com/security/security-features/network/firewall/', what: { ko: 'ufw, iptables, nftables의 관계', en: 'how ufw, iptables and nftables relate' } },
    { title: 'Ubuntu Server: Firewalls', url: 'https://ubuntu.com/server/docs/how-to/security/firewalls/', what: { ko: 'ufw 쓰는 법', en: 'using ufw' } },
    { title: 'Red Hat: Getting started with nftables', url: 'https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_firewalls_and_packet_filters/getting-started-with-nftables_firewall-packet-filters', what: { ko: '도구를 고르는 법, 규칙 옮기기', en: 'choosing a tool, moving rules' } },
    { title: 'netfilter.org: nftables', url: 'https://www.netfilter.org/projects/nftables/index.html', what: { ko: '리눅스 3.13부터 들어 있음', en: 'in Linux since 3.13' } },
    { title: 'firewalld.conf', url: 'https://firewalld.org/documentation/man-pages/firewalld.conf.html', what: { ko: '기본 백엔드', en: 'the default backend' } },
  ],
  deep: [
    { title: 'xtables-nft(8)', url: 'https://man7.org/linux/man-pages/man8/xtables-nft.8.html' }, { title: 'xtables-legacy(8)', url: 'https://man7.org/linux/man-pages/man8/xtables-legacy.8.html' },
    { title: 'xtables-translate(8)', url: 'https://man7.org/linux/man-pages/man8/xtables-translate.8.html' }, { title: 'Packet Filtering HOWTO (Linux 2.4)', url: 'https://www.netfilter.org/documentation/HOWTO/packet-filtering-HOWTO-3.html' },
    { title: 'About netfilter/iptables', url: 'https://www.netfilter.org/about.html' },
  ],
};
