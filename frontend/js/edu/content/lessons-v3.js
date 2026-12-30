/* Learning Center v0.2 phase 2: lessons and upgrades that use the REAL engines
 * (Suricata, dnsmasq DNS filter, WireGuard, tc HTB, application control,
 * commit-confirmed applies). Same schema as lessons.js. "Try it live" kinds
 * that change the lab are wrapped in k.withTempConfig (config + engine state
 * restored afterwards). Facts and sources: docs/CONTENT_VERIFICATION.md. */

export const NEW_LESSONS_V3 = [
  /* ================================================================ Reading Suricata EVE events */
  {
    id: 'eve', track: 'services', minutes: 10,
    title: { ko: 'Suricata EVE 이벤트 읽기', en: 'Reading Suricata EVE events' },
    summary: { ko: 'Suricata는 보고 판단한 모든 것을 EVE JSON 한 줄씩으로 남깁니다. alert 한 줄에서 누가·무엇을·어떤 규칙으로·어떻게 처리했는지 읽어 내는 법을 배웁니다.', en: 'Suricata writes everything it sees and decides as one line of EVE JSON. Learn to read who, what, which rule and what action from a single alert line.' },
    sections: [
      { h: { ko: '한 줄 = 한 사건', en: 'One line = one event' }, p: { ko: 'eve.json의 각 줄은 독립된 JSON 객체이고 `event_type`이 종류를 말합니다: `alert`(규칙 일치), `http`/`dns`/`tls`(프로토콜 기록), `flow`(연결이 끝났을 때의 요약), `stats`(엔진 카운터). 같은 연결에서 나온 이벤트는 모두 같은 `flow_id`를 가집니다.', en: 'Every line of eve.json is a standalone JSON object and `event_type` names its kind: `alert` (a rule matched), `http`/`dns`/`tls` (protocol records), `flow` (a summary when the connection ends), `stats` (engine counters). Events of one connection share the same `flow_id`.' } },
      { h: { ko: 'alert 객체', en: 'The alert object' }, p: { ko: '`alert.signature_id`(SID)와 `rev`는 규칙을 가리키고, `signature`는 규칙의 msg, `category`와 `severity`는 classtype에서 옵니다(1이 가장 심각). `action`이 `allowed`면 탐지만 한 것이고, 인라인 IPS가 실제로 버렸을 때만 `blocked`입니다.', en: '`alert.signature_id` (SID) and `rev` identify the rule, `signature` is its msg, `category` and `severity` come from the classtype (1 is most severe). `action` is `allowed` when it was only detected, and `blocked` only when an inline IPS really dropped it.' } },
      { h: { ko: '누가 공격자인가: target', en: 'Who is the attacker: target' }, p: { ko: '`src_ip`는 "이 패킷을 보낸 쪽"일 뿐입니다. 응답 패킷에서 일치하면 서버가 src가 됩니다. 규칙의 `target:dest_ip`/`target:src_ip` 키워드가 있으면 EVE에 `alert.source`/`alert.target`이 생겨 공격자와 피해자를 분명히 합니다. FAC는 이 값과 conntrack의 실제 연결을 함께 봅니다. 공격자가 TCP 연결을 연 쪽이면 그 주소를 막고, 접속을 받은 서버이면 그 PC와 서버 사이만 끊습니다. 연결 기록이 없으면 막지 않습니다. 관리자가 적은 SID는 예외입니다.', en: '`src_ip` is only "who sent this packet"; if a rule matched on a reply, the server is the src. With the rule keyword `target:dest_ip`/`target:src_ip`, EVE adds `alert.source`/`alert.target` to name attacker and victim. FAC compares it with the real connection in conntrack. If the attacker opened the TCP connection, that address is blocked. If it is the server, only that PC and that server are cut. Without a connection record nothing is blocked, except for SIDs the administrator listed.' } },
      { h: { ko: 'FAC가 EVE를 쓰는 방법', en: 'How FAC uses EVE' }, p: { ko: 'FAC는 1초마다 eve.json을 이어 읽고(오프셋과 inode 저장, 로테이션 추적) alert를 SQLite 사건 표에 넣습니다. 그 행이 위협 대시보드, 보고서, 능동 대응 판단(`decide_block`)의 입력입니다. dns/http/tls/flow 이벤트는 앱 가시성용 메모리 버퍼에 들어갑니다.', en: 'FAC tails eve.json every second (offset and inode persisted, rotation followed) and stores alerts in its SQLite event table. Those rows feed the threat dashboard, reports and the active-response decision (`decide_block`). dns/http/tls/flow events go into in-memory buffers for app visibility.' } },
    ],
    diagram: {
      w: 640, h: 250,
      boxes: [
        { id: 'pkt', x: 14, y: 20, w: 150, h: 50, label: { ko: 'HTTP 요청', en: 'HTTP request' }, sub: 'UA: sqlmap/1.7' },
        { id: 'sur', x: 245, y: 20, w: 150, h: 50, label: 'Suricata', sub: 'http.user_agent', kind: 'fw' },
        { id: 'eve', x: 470, y: 20, w: 156, h: 50, label: 'eve.json', sub: { ko: '한 줄 추가', en: 'one line appended' }, kind: 'zone' },
        { id: 'fac', x: 470, y: 120, w: 156, h: 50, label: { ko: 'FAC 수집기', en: 'FAC poller' }, sub: 'SQLite events' },
        { id: 'ar', x: 245, y: 120, w: 150, h: 50, label: { ko: '능동 대응', en: 'Active response' }, sub: 'decide_block' },
        { id: 'set', x: 14, y: 120, w: 150, h: 50, label: 'fac_block4', sub: 'nft set', kind: 'fw' },
      ],
      lines: [[164, 45, 245, 45], [395, 45, 470, 45], [548, 70, 548, 120], [470, 145, 395, 145], [245, 145, 164, 145]],
      table: { title: { ko: 'EVE 필드', en: 'EVE fields' }, cols: [{ ko: '필드', en: 'field' }, { ko: '값', en: 'value' }, { ko: '의미', en: 'meaning' }] },
      frames: [
        { pkt: { x: 90, y: 8, text: 'GET /?id=1' }, hl: ['pkt'], cap: { ko: '인터넷 호스트가 DMZ 웹서버에 sqlmap 요청을 보냅니다.', en: 'An Internet host sends a sqlmap request to the DMZ web server.' }, table: { rows: [['event_type', '—', ''], ['src_ip', '203.0.113.50', { ko: '보낸 쪽', en: 'sender' }], ['dest_ip', '172.16.10.10', { ko: 'DNAT 뒤 서버', en: 'server after DNAT' }]] } },
        { pkt: { x: 320, y: 8, text: 'content:"sqlmap/" ✓', tone: 'warn' }, hl: ['sur'], cap: { ko: '규칙 9000001이 `http.user_agent` 버퍼에서 "sqlmap/"을 찾습니다.', en: 'Rule 9000001 finds "sqlmap/" in the `http.user_agent` buffer.' }, table: { rows: [['event_type', 'alert', ''], ['src_ip', '203.0.113.50', { ko: '보낸 쪽', en: 'sender' }], ['dest_ip', '172.16.10.10', { ko: 'DNAT 뒤 서버', en: 'server after DNAT' }], ['alert.signature_id', '9000001', 'SID'], ['http.http_user_agent', 'sqlmap/1.7', { ko: '일치한 값', en: 'matched value' }]], changed: [[0, 1], [3, 1], [4, 1]] } },
        { pkt: { x: 548, y: 8, text: '{"event_type":"alert",…}', tone: 'info' }, hl: ['eve'], cap: { ko: 'alert 이벤트 한 줄이 eve.json에 추가됩니다. 같은 flow_id로 http 이벤트도 따로 남습니다.', en: 'One alert line is appended to eve.json; an http event with the same flow_id is written too.' }, table: { rows: [['event_type', 'alert', ''], ['flow_id', '2127980643844169', { ko: '연결 묶음', en: 'ties events' }], ['alert.action', 'allowed', { ko: '탐지만 (IDS)', en: 'detected only (IDS)' }], ['alert.severity', '1', { ko: '가장 심각', en: 'most severe' }], ['alert.source.ip', '203.0.113.50', { ko: 'target:dest_ip → 공격자', en: 'target:dest_ip → attacker' }]], changed: [[1, 1], [2, 1], [3, 1], [4, 1]] } },
        { pkt: { x: 548, y: 100, text: 'INSERT events', tone: 'info' }, hl: ['fac'], cap: { ko: 'FAC가 1초 안에 줄을 읽어 사건 표(kind=alert)에 넣습니다.', en: 'Within a second FAC reads the line and inserts it into the event table (kind=alert).' }, table: { rows: [['id', '12', { ko: 'since_id 폴링 키', en: 'since_id polling key' }], ['kind', 'alert', ''], ['sid', '9000001', ''], ['src', '203.0.113.50', ''], ['fac_action', 'block', { ko: '규칙 metadata', en: 'rule metadata' }]], ok: [0] } },
        { pkt: { x: 320, y: 100, text: 'rule-metadata + conntrack → block', tone: 'deny' }, hl: ['ar'], cap: { ko: '능동 대응: SID 목록, metadata `fac_action block`, 심각도 임계값, 분류 가운데 하나에 맞고 conntrack에 실제 연결이 있으면 막습니다. 심각도 임계값은 기본이 0(끔)입니다.', en: 'Active response blocks if a SID list, `fac_action block`, the severity threshold or a category matches, and conntrack has the real connection. The severity threshold is 0 (off) by default.' }, table: { rows: [['trigger', 'rule-metadata', ''], ['whom', '203.0.113.50', 'alert.source'], ['never_block', { ko: '해당 없음', en: 'no match' }, ''], ['timeout', '3600 s', { ko: '기본값', en: 'default' }]], deny: [1] } },
        { pkt: { x: 90, y: 100, text: 'add element', tone: 'deny' }, deny: ['set'], cap: { ko: '주소가 nft 세트에 들어가고, established 규칙과 정책보다 앞에 있는 `fac:ips:block-src`가 다음 패킷부터 버립니다.', en: 'The address enters the nft set. `fac:ips:block-src`, placed before the established rule and the policies, drops it from the next packet on.' }, table: { rows: [['set', 'fac_block4', ''], ['element', '203.0.113.50 timeout 3600s', ''], ['rule', 'fac:ips:block-src', { ko: '다음 패킷부터', en: 'from the next packet' }]], deny: [2] } },
      ],
    },
    live: [
      { kind: 'ids-live', label: { ko: 'Suricata 켜고 공격 1번 → EVE 읽기 (임시)', en: 'Enable Suricata, one attack → read EVE (temporary)' } },
      { kind: 'eve-events', label: { ko: 'DNS·TLS·HTTP 이벤트 보기 (임시)', en: 'See DNS, TLS and HTTP events (temporary)' } },
    ],
    quiz: [
      { q: { ko: '같은 연결의 alert와 http 이벤트를 묶는 필드는?', en: 'Which field ties the alert and http events of one connection?' }, options: [{ ko: 'flow_id', en: 'flow_id' }, { ko: 'signature_id', en: 'signature_id' }, { ko: 'timestamp', en: 'timestamp' }], answer: 0, why: { ko: 'flow_id는 연결마다 하나입니다.', en: 'flow_id is unique per connection.' } },
      { q: { ko: 'IDS 모드에서 alert.action 값은?', en: 'alert.action in IDS mode?' }, options: [{ ko: 'blocked', en: 'blocked' }, { ko: 'allowed', en: 'allowed' }], answer: 1, why: { ko: 'IDS는 사본을 보므로 그 패킷을 막지 못합니다. blocked는 인라인 IPS가 버렸을 때입니다.', en: 'An IDS sees a copy, so it cannot stop that packet; blocked means an inline IPS dropped it.' } },
      { q: { ko: '응답 패킷에서 규칙이 일치했다면 src_ip는?', en: 'If a rule matched on a reply packet, src_ip is…' }, options: [{ ko: '항상 공격자', en: 'always the attacker' }, { ko: '응답을 보낸 서버일 수 있다 → target 키워드가 필요', en: 'possibly the replying server → use the target keyword' }], answer: 1, why: { ko: 'src_ip는 패킷 방향일 뿐입니다. alert.source/target이 역할을 말합니다.', en: 'src_ip is packet direction only; alert.source/target state the roles.' } },
    ],
    refs: [
      { title: 'Suricata docs — EVE JSON output', url: 'https://docs.suricata.io/en/latest/output/eve/eve-json-output.html' },
      { title: 'Suricata docs — EVE JSON format', url: 'https://docs.suricata.io/en/latest/output/eve/eve-json-format.html' },
      { title: 'Suricata docs — Rule meta keywords (msg, sid, classtype, metadata, target)', url: 'https://docs.suricata.io/en/latest/rules/meta.html' },
      { title: 'Suricata docs — HTTP keywords (http.user_agent)', url: 'https://docs.suricata.io/en/latest/rules/http-keywords.html' },
    ],
    labs: ['ids-detect', 'active-response', 'c2-callback'], terms: ['eve-json', 'sid', 'flow-id', 'active-response'],
  },

  /* ================================================================ Change management */
  {
    id: 'change-mgmt', track: 'ops', minutes: 9,
    title: { ko: '변경 관리: 적용 후 확인과 롤백', en: 'Change management: commit-confirmed and rollback' },
    summary: { ko: '원격 장비를 바꿀 때는 되돌리는 방법을 먼저 준비합니다. FAC는 이번에 바뀔 엔진의 상태를 모두 저장하고 적용한 뒤, 정해진 시간 안에 확인하지 않으면 스스로 되돌아갑니다.', en: 'Before changing a remote device, prepare a way to undo it first. FAC saves the state of every engine that will change, applies, and reverts on its own unless you confirm in time.' },
    sections: [
      { h: { ko: '후보와 실행 중', en: 'Candidate and running' }, p: { ko: '편집은 **후보 설정**에만 합니다. 적용하면 엔진들이 후보를 실제 커널에 반영하고, 확인해야 비로소 **실행 중 설정**과 리비전이 됩니다. 확인 전에 롤백되면 실행 중 설정은 그대로이고 후보에는 고치던 내용이 남습니다.', en: 'Edits go to the **candidate** only. Apply pushes the candidate into the kernel through the engines; only a confirm makes it the **running** config and a revision. If it rolls back before the confirm, running stays as it was and the candidate keeps your edits.' } },
      { h: { ko: '엔진별 스냅샷', en: 'A snapshot per engine' }, p: { ko: '먼저 이번에 바뀔 엔진의 상태를 모두 저장하고 복구 표시를 디스크에 적습니다. 그다음 네트워크(40) → nftables(50) → 포워딩(51) → 앱 제어·VPN(55) → DNS·IPS(60) → QoS(70) 순서로 적용합니다. 바뀐 것이 없는 엔진은 건너뜁니다. 하나라도 실패하면 이미 바꾼 엔진을 역순으로 되돌립니다. nftables 규칙셋은 `nft -f`로 한 번에(원자적으로) 교체됩니다.', en: 'First it saves the state of every engine that will change and writes a recovery marker to disk. Then it applies: network (40) → nftables (50) → forwarding (51) → app control and VPN (55) → DNS and IPS (60) → QoS (70). Unchanged engines are skipped. If any one fails, the engines already changed are restored in reverse. The nftables ruleset is swapped in one atomic `nft -f`.' } },
      { h: { ko: '시간 제한 확인', en: 'Confirm within the time limit' }, p: { ko: '`confirm_timeout`초 안에 `/api/confirm`이 오지 않으면 타이머가 모든 스냅샷을 되돌립니다. 점검이 길어지면 `/api/confirm/extend`로 연장합니다. 관리 접속이 끊겨도 시간이 지나면 이전 설정으로 돌아갑니다. 커널의 규칙이 적용한 것과 다르면 FAC는 확정을 거부하고 타이머는 계속 갑니다. 복구가 실패하면 FAC는 통과 트래픽을 막고 관리 접속만 남깁니다. 이미 열린 연결은 이전 판정대로 계속됩니다.', en: 'Unless `/api/confirm` arrives within `confirm_timeout` seconds, a timer restores every snapshot. If checks take longer, extend with `/api/confirm/extend`. If a change cuts your management session, the old settings return when the time is up. If the rules in the kernel differ from what was applied, FAC refuses to confirm and the timer keeps running. If the restore fails, FAC blocks forwarded traffic and keeps management access. Open connections keep their earlier decision.' } },
      { h: { ko: '무엇을 확인할까', en: 'What to verify' }, p: { ko: '`/api/net/verify`는 링크·주소·경로·게이트웨이 응답 같은 **기술 검증**을 합니다. 그러나 경로가 설치되어도 서비스가 깨질 수 있습니다. 변경마다 사용자 관점의 점검(웹 열기, 이름 해석, 관리 화면 접속)을 정해 두고 확인 전에 실행하세요.', en: '`/api/net/verify` does **technical checks**: link, addresses, routes, gateway reachability. A route can be installed and still break the service. Define user-level checks for every change (open the web, resolve a name, reach the admin UI) and run them before confirming.' } },
    ],
    diagram: {
      w: 640, h: 240,
      boxes: [
        { id: 'cand', x: 14, y: 20, w: 140, h: 50, label: { ko: '후보 설정', en: 'Candidate' }, sub: '+ route' },
        { id: 'snap', x: 180, y: 20, w: 140, h: 50, label: { ko: '스냅샷', en: 'Snapshots' }, sub: { ko: '엔진별', en: 'per engine' }, kind: 'zone' },
        { id: 'apply', x: 346, y: 20, w: 130, h: 50, label: { ko: '적용', en: 'Apply' }, sub: 'network→…→qos', kind: 'fw' },
        { id: 'pend', x: 500, y: 20, w: 126, h: 50, label: { ko: '확인 대기', en: 'Pending' }, sub: '20 s' },
        { id: 'ok', x: 500, y: 140, w: 126, h: 50, label: { ko: '확정', en: 'Confirmed' }, sub: { ko: '리비전', en: 'revision' } },
        { id: 'rb', x: 346, y: 140, w: 130, h: 50, label: { ko: '롤백', en: 'Rolled back' }, sub: { ko: '역순 복구', en: 'reverse restore' } },
      ],
      lines: [[154, 45, 180, 45], [320, 45, 346, 45], [476, 45, 500, 45], [563, 70, 563, 140], [530, 70, 430, 140, 'dash']],
      table: { title: { ko: '엔진 상태', en: 'Engine state' }, cols: [{ ko: '엔진', en: 'engine' }, { ko: '스냅샷', en: 'snapshot' }, { ko: '지금', en: 'now' }] },
      frames: [
        { hl: ['cand'], cap: { ko: '후보 설정에 경로를 하나 추가했습니다. 아직 커널은 그대로입니다.', en: 'A route was added to the candidate. The kernel is untouched so far.' }, table: { rows: [['network', '—', 'old'], ['nftables', '—', 'old'], ['ips', '—', 'old']] } },
        { hl: ['snap'], cap: { ko: '적용하기 전에 이번에 바뀔 엔진의 상태를 모두 저장합니다.', en: 'Before applying, the state of every engine that will change is saved.' }, table: { rows: [['network', 'old ✓', 'old'], ['nftables', 'old ✓', 'old'], ['ips', 'old ✓', 'old']], changed: [[0, 1], [1, 1], [2, 1]] } },
        { pkt: { x: 411, y: 8, text: 'ip route replace …', tone: 'info' }, hl: ['apply'], cap: { ko: '순서대로 적용합니다. network가 경로를 넣고 nftables가 규칙셋을 원자적으로 바꿉니다.', en: 'Applied in order: network adds the route, nftables swaps the ruleset atomically.' }, table: { rows: [['network', 'old', 'new'], ['nftables', 'old', 'new'], ['ips', 'old', 'new']], changed: [[0, 2], [1, 2], [2, 2]] } },
        { pkt: { x: 563, y: 8, text: '⏱ 20 s', tone: 'warn' }, hl: ['pend'], cap: { ko: '확인 대기. 기술 검증은 ✓인데 웹이 안 열립니다. 원격 접속도 끊겼다고 상상해 보세요.', en: 'Pending. The technical check says ✓ but the web will not open. Imagine your remote session died too.' }, table: { rows: [['network', 'old', 'new (broken)'], ['nftables', 'old', 'new'], ['ips', 'old', 'new']], deny: [0] } },
        { pkt: { x: 411, y: 128, text: 'timer → restore', tone: 'deny' }, hl: ['rb'], cap: { ko: '시간 초과. 타이머가 스냅샷을 역순(ips → nftables → network)으로 되돌립니다.', en: 'Time is up. The timer restores the snapshots in reverse (ips → nftables → network).' }, table: { rows: [['ips', 'old', 'old ✓'], ['nftables', 'old', 'old ✓'], ['network', 'old', 'old ✓']], ok: [0, 1, 2], changed: [[0, 2], [1, 2], [2, 2]] } },
        { pkt: { x: 563, y: 128, text: 'POST /api/confirm', tone: 'ok' }, ok: ['ok'], cap: { ko: '좋은 변경이라면 점검 후 확인합니다. 그때 실행 중 설정과 리비전이 됩니다.', en: 'For a good change you check, then confirm: it becomes the running config and a revision.' }, table: { rows: [['network', '—', 'new ✓'], ['nftables', '—', 'new ✓'], ['ips', '—', 'new ✓']], ok: [0, 1, 2], note: { ko: '확정되면 스냅샷은 버려집니다', en: 'snapshots are discarded once confirmed' } } },
      ],
    },
    live: [
      { kind: 'apply-status', label: { ko: '적용 엔진 순서 보기', en: 'Show the apply engine order' } },
      { kind: 'rollback-live', label: { ko: '잘못된 경로를 12초 확인 대기로 적용 → 자동 롤백 지켜보기', en: 'Apply a wrong route with a 12 s window → watch the auto-rollback' } },
    ],
    quiz: [
      { q: { ko: '확인하지 않아 롤백되면 후보 설정은?', en: 'After an unconfirmed rollback, the candidate…' }, options: [{ ko: '이전 실행 설정으로 바뀐다', en: 'becomes the previous running config' }, { ko: '고치던 내용이 그대로 남는다', en: 'still holds your edits' }], answer: 1, why: { ko: '롤백은 커널(엔진) 상태를 되돌릴 뿐 후보 편집은 지우지 않습니다.', en: 'Rollback restores the kernel/engine state; it does not erase candidate edits.' } },
      { q: { ko: '적용 중 QoS 엔진이 실패하면?', en: 'If the QoS engine fails during apply…' }, options: [{ ko: 'QoS만 이전 상태', en: 'only QoS reverts' }, { ko: '이미 바뀐 엔진 모두 역순으로 복구', en: 'every engine already changed is restored in reverse' }], answer: 1, why: { ko: '부분 적용 상태를 남기지 않기 위해서입니다.', en: 'So no half-applied state is left behind.' } },
      { q: { ko: '"경로 설치 ✓, 게이트웨이 응답 ✓"이면 변경은 안전하다?', en: '"Route installed ✓, gateway reachable ✓" means the change is safe?' }, options: [{ ko: '그렇다', en: 'Yes' }, { ko: '아니다, 서비스 점검이 따로 필요', en: 'No, a service check is still needed' }], answer: 1, why: { ko: '실습처럼 기술적으로 멀쩡한 경로가 서비스를 깰 수 있습니다.', en: 'As in the lab, a technically fine route can break the service.' } },
    ],
    refs: [
      { title: 'nftables wiki — Atomic rule replacement', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement' },
      { title: 'ip-route(8) — Linux manual page', url: 'https://man7.org/linux/man-pages/man8/ip-route.8.html' },
      { title: 'NIST SP 800-128 — Guide for Security-Focused Configuration Management of Information Systems', url: 'https://csrc.nist.gov/pubs/sp/800/128/upd1/final' },
    ],
    labs: ['safe-rollback'], terms: ['commit-confirm', 'auto-rollback', 'candidate-config', 'change-verification'],
  },
];

/* upgrades of existing lessons: live engine buttons, corrected v0.2 behaviour, lab links */
export const UPGRADES_V3 = {
  'ids-ips': {
    extraSections: [
      { h: { ko: '능동 대응 (반응형)', en: 'Active response (reactive)' }, p: { ko: 'IDS 모드에서도 막을 수는 있습니다. FAC가 경보를 읽고 공격자 주소를 nft 세트 `fac_block4`에 시간 제한과 함께 넣으면, established 규칙과 정책보다 앞에 있는 `fac:ips:block-src`/`block-dst` 규칙이 다음 패킷부터 버립니다. 첫 요청은 이미 지나갔다는 점이 인라인과의 차이입니다. 공격자가 TCP 연결을 직접 열었으면, 안쪽이든 바깥쪽이든 그 주소를 막습니다. 관리자가 적은 SID는 연결이 없어도 막습니다. 안쪽 PC가 접속한 서버는 그 PC와 서버의 짝만 `fac_cut4`에 넣어 끊습니다(`fac:ips:cut`). SNI나 Host는 PC가 마음대로 적을 수 있어서, 그것만 믿고 서버를 모두에게 막으면 정상 서비스가 멈출 수 있기 때문입니다. FAC의 DNS 필터가 그 이름의 주소를 직접 알려 준 서버만 모두에게 막습니다.', en: 'Even in IDS mode you can block: FAC reads the alert and puts the attacker into the nft set `fac_block4` with a timeout, and the `fac:ips:block-src`/`block-dst` rules, placed before the established rule and the policies, drop it from the next packet on. Unlike inline, the first request has already gone through. If the attacker opened the TCP connection, that address is blocked, inside or outside. A SID the administrator listed blocks even without a connection. For a server an inside PC connected to, only the pair of that PC and the server goes into `fac_cut4` (`fac:ips:cut`): the PC can write any SNI or Host it likes, and trusting that text to block a server for everybody could take down a normal service. Only a server whose address FAC’s own DNS filter handed out for that name is blocked for everybody.' } },
    ],
    live: [
      { kind: 'ids-live', label: { ko: 'Suricata 켜고 공격 1번 → 경보 (임시)', en: 'Enable Suricata, one attack → alert (temporary)' } },
      { kind: 'ar-live', label: { ko: '능동 대응 전체 과정: 공격 → 격리 → 차단 → 해제 (임시)', en: 'Active response, full sequence: attack → quarantine → drop → release (temporary)' } },
    ],
    dropLive: ['ids'],
    labs: ['ids-detect', 'active-response'], terms: ['active-response'],
  },
  dns: {
    live: [{ kind: 'dns-filter-live', label: { ko: 'DNS 필터 켜고 판단 경로 보기 (임시)', en: 'Enable the DNS filter, see the decision path (temporary)' } }],
    labs: ['dns-filter'], terms: ['dns-redirect'],
  },
  'dns-deep': { labs: ['dns-filter'] },
  vpn: {
    live: [{ kind: 'vpn-live', label: { ko: '진짜 WireGuard 터널: 핸드셰이크 → 통과 → 끊기 (임시)', en: 'A real WireGuard tunnel: handshake → through → down (temporary)' } }],
    labs: ['vpn-road'], terms: ['wg-handshake'],
  },
  qos: {
    live: [{ kind: 'qos-live', label: { ko: '10 Mbit HTB 걸고 실시간 클래스 통계 (임시)', en: 'Apply a 10 Mbit HTB, live class stats (temporary)' } }],
    labs: ['qos-shaping'], terms: ['token-bucket'],
  },
  'app-id': {
    live: [{ kind: 'app-live', label: { ko: 'StreamCat 차단 → 동영상 실패, 웹 정상 (임시)', en: 'Block StreamCat → video fails, web works (temporary)' } }],
    labs: ['app-control'], terms: ['monitor-mode'],
  },
  'threat-intel': {
    live: [{ kind: 'c2-live', label: { ko: 'Suricata가 C2 SNI를 찾아 PC와 서버 사이 끊기 (임시)', en: 'Suricata finds the C2 SNI and cuts the PC off from that server (temporary)' } }],
    labs: ['c2-callback', 'threat-report'], terms: ['quarantine'],
  },
  segmentation: {
    live: [{ kind: 'quarantine-live', label: { ko: '침해된 DMZ 서버 격리하기 (임시)', en: 'Quarantine a compromised DMZ server (temporary)' } }],
    terms: ['quarantine'],
  },
  logs: { labs: ['threat-report'] },
  routing: { labs: ['safe-rollback'] },
};

export function upgradeV3(lessons) {
  for (const ls of lessons) {
    const u = UPGRADES_V3[ls.id];
    if (!u || ls._v3) continue;
    ls._v3 = true;
    if (u.extraSections) ls.sections = [...ls.sections, ...u.extraSections];
    if (u.dropLive) ls.live = (ls.live || []).filter((x) => !u.dropLive.includes(x.kind));
    if (u.live) ls.live = [...(ls.live || []), ...u.live];
    if (u.labs) ls.labs = [...new Set([...(ls.labs || []), ...u.labs])];
    if (u.terms) ls.terms = [...new Set([...(ls.terms || []), ...u.terms])];
  }
  return lessons;
}
