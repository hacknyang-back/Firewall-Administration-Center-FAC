# FAC 아키텍처

## v0.8.0 전용 수업

`scripts/classroom.py`는 일반 계정으로 loopback 소켓 하나를 연 뒤 unshare로 사용자·마운트·네트워크·PID 공간을 분리합니다. 임시 /run에서 기존 FAC와 Practice Lab을 시작합니다. 수업 터미널은 고정된 실험 동사를 처리합니다. HTTP/1.1 전용 서비스와 클라이언트는 `scripts/class_http.py`에 있습니다. 방화벽 변경은 기존 ApplyManager의 Lab 경로를 사용합니다. PID 1 종료로 수업 프로세스를 함께 종료합니다.

브라우저는 세션 인증 뒤 `GET /api/lab/classroom`으로 최근 6건과 상태를 읽습니다. 일반 설치본에서는 inactive입니다. 셸을 여는 API는 없습니다. 9000 이외의 서비스는 기존 서버가 응답에 넣은 자료만 표시합니다. nft 표와 저장 정책의 해시를 분리하고 두 측정 사이에 정책이 바뀌면 증분을 제외합니다. 전후 사이에 바뀌었다가 돌아오는 변경까지 증명하지는 못합니다. 이전 ApplyManager와 커널 규칙의 의미는 [RULES.md](RULES.md)에 있습니다.

HackNyang FAC · v0.1 코어 구조와 v0.2 엔진 확장

## 1. 전체 구조

```
 ┌──────────────────────── Browser (HTTPS :8443) ────────────────────────┐
 │  frontend/ (ES modules, no build)                                     │
 │  app.js shell+router ─ pages/*  (관리 콘솔 29개 화면)                    │
 │                      └ edu/*    (Easy Center · Learning Center)        │
 │  api.js  ──  REST /api/*  (X-FAC-Session, X-FAC-Request 헤더)         │
 └───────────────────────────────┬───────────────────────────────────────┘
                                 │
 ┌───────────────── backend/fac (FastAPI, uvicorn, root) ────────────────┐
 │ app.py        REST API, 인증, 정적 파일                                 │
 │ models.py     FacConfig (pydantic) ─ 값 검증 + 교차 참조 검증             │
 │ store.py      candidate.json / running[-lab].json / revisions / audit  │
 │ compiler/                                                             │
 │   nft.py      FacConfig → nftables 스크립트 (table inet fac)            │
 │   services.py tc(HTB) · dnsmasq · WireGuard · Suricata NFQ 스니펫        │
 │ engine/                                                               │
 │   runner.py   모든 외부 명령의 단일 관문 (argv, netns, 기록)               │
 │   apply.py    validate → apply → confirm / auto-rollback              │
 │   system.py   ip -j, /proc/net/dev, conntrack, nft -j, 커널 로그, 엔진     │
 │   simulator.py 순수 Python 패킷 경로 평가                                │
 │   live.py     커널의 규칙이 구성과 같은가                                │
 │   lab.py + lab_agent.py  네임스페이스 실습망 + 프로브/서버               │
 │   network.py  iproute2 (VLAN·주소·정적 라우트 proto 250)                 │
 │   capture.py  tcpdump (제한·검증·pcap)    ids.py  Suricata EVE           │
 └───────────────────────────────┬───────────────────────────────────────┘
                                 │ argv (ip netns exec <ns> 선택)
 ┌──────────────── Linux kernel / 엔진 ──────────────────────────────────┐
 │ nftables(table inet fac) · nf_conntrack · iproute2 · tc · tcpdump      │
 │ (선택) Suricata NFQUEUE · dnsmasq · WireGuard · TShark                 │
 └───────────────────────────────────────────────────────────────────────┘
```

후보·확정 구성과 리비전은 JSON 파일에 저장합니다. 실시간 상태는 커널과 연동 엔진에서 조회하며, v0.2부터 분석용 시계열과 이벤트는 내장 SQLite에 저장합니다. 엔진 연동과 분석 저장 구조는 [§10](#10-v02-엔진-플러그인-구조)을 참고하세요.

## 2. 대상(target): host vs lab

모든 엔진 호출은 `target_ns(target)`을 거칩니다.

| target | 네임스페이스 | 용도 |
|---|---|---|
| `host` | 없음(VM 자체) | 실제 방화벽 운영 |
| `lab` | `fac-fw` | 교육·검증용 실습망. 결과가 VM 자체 통신에 영향 없음 |

Lab 토폴로지 (`engine/lab.py`): `fac-fw` 안의 인터페이스 이름을 VMware 기본값(ens33/34/35)과 **동일하게** 만들어 같은 구성을 Lab과 실제 VM에 그대로 적용할 수 있습니다.

```
 fac-lan 192.168.10.10 ──eth0═ens34── fac-fw ──ens35═eth0── fac-dmz 172.16.10.10 (:8080, :22)
                                        │ens33 203.0.113.1
                                      eth0
                              fac-wan 203.0.113.50 (:80 :443 :22 udp/53)
```

각 호스트의 `lab_agent.py serve`는 접속마다 **서버가 본 출발지 IP**를 JSON으로 돌려주므로 NAT 효과가 실측됩니다.

## 3. 구성 모델과 저장

`FacConfig` = settings, zones, interfaces, addresses, services, policies(순서 = 평가 순서), nat, routes, qos, dns_filter, wireguard.

- 모든 수정은 **후보 구성**에 대해 수행되며 저장 직전에 전체 재검증(교차 참조 포함)됩니다. 잘못된 참조는 저장 자체가 거부됩니다.
- 적용 후 확인되면 해당 target의 running 파일과 리비전(`revisions/NNNNNN.json`, 메타: 사용자·시각·메시지·target)이 생성됩니다.
- `audit.log`에 로그인, CRUD, 적용, 확인, 롤백, 세션 종료, 캡처 등을 JSON Lines로 기록합니다.

## 4. 적용 파이프라인 (commit-confirmed)

```
 candidate ─► pydantic 검증 ─► compile_config ─► nft -c -f (커널 dry-run)
     │                                                │ 실패 → 오류 반환(로드 안 함)
     ▼                                                ▼
  snapshot = nft list table inet fac        nft -f candidate (원자적: table/delete table/table{...})
                                                      │
                               confirm_timeout > 0 ? ─┼─ 아니오 → 즉시 확정(리비전)
                                                      ▼ 예
                                  pending + Timer(timeout) ──► 시간 초과 → snapshot 복원
                                       │ 사용자 Confirm → running + revision
                                       │ 사용자 Rollback → snapshot 복원
```

- 원자적 교체 관용구: `table inet fac` → `delete table inet fac` → `table inet fac { ... }` 를 한 파일로 로드하면 하나의 netlink 트랜잭션으로 처리되어 중간 상태가 없습니다.
- 규칙과 지금의 차단 목록은 한 트랜잭션으로 싣습니다. 되돌릴 때도 같아서 차단이 비는 순간이 없습니다(v0.6.0).
- 확인하기 전에 커널의 규칙이 기다리는 구성과 같은지 견줍니다(`engine/live.py`: 빈 네임스페이스에 실은 것과 nft가 읽어 준 글을 비교). 다르면 거절하고 타이머는 남깁니다. 상태 막대도 이 답을 씁니다.
- 이 도식은 nftables 코어 적용 경로를 보여줍니다. v0.2 적용 관리자는 네트워크(iproute2), QoS(tc) 등 참여 엔진의 스냅샷도 복구합니다. 엔진별 흐름은 [§10](#10-v02-엔진-플러그인-구조)을 참고하세요.

## 5. 생성되는 nftables 구조

```
table inet fac
├─ chain input       filter/input  policy drop
│    ct est,rel accept (fac:sys:in-est) · ct invalid drop · lo · ICMP 필수 · ICMPv6
│    관리 포트 22/8443: mgmt 존 or iifname != WAN   (fac:sys:mgmt)
│    LAN/DMZ/Guest/Mgmt → DNS/DHCP · WireGuard 포트 · [rate-limited log] · drop
├─ chain forward     filter/forward policy drop
│    ct est,rel accept (fac:sys:est) · ct invalid drop
│    정책 순서대로: [log 규칙(limit 10/s)] + 판정 규칙 (fac:pol:<id>)
│      IPS 정책: ct mark set ct mark or 0x1 accept
│    [rate-limited log] · drop (fac:sys:fwd-default)
├─ chain output      filter/output  policy accept
├─ chain ips         filter/forward priority filter+10  (IPS 정책이 있을 때만)
│    ct mark & 0x1 → queue num N bypass   ← 응답 포함 모든 패킷을 Suricata로
├─ chain prerouting  nat/prerouting dstnat  DNAT (fac:nat:<id>)
└─ chain postrouting nat/postrouting srcnat SNAT/masquerade (fac:nat:<id>)
```

정책 하나는 (주소 패밀리 × 프로토콜 그룹) 개수만큼의 규칙이 됩니다. 예: TCP 포트 집합 + UDP 53 + ICMP → 3개 규칙. 모든 규칙에 `comment "fac:<kind>:<id>"`가 붙어 `nft -j` 카운터를 정책 단위로 합산합니다.

## 6. 시뮬레이터 vs 커널

`engine/simulator.py`는 netfilter 순서(prerouting DNAT → 라우팅 → forward 필터 → postrouting SNAT)를 Python으로 재현합니다. 라우팅/주소는 대상 네임스페이스의 `ip route get`과 실제 인터페이스 주소를 사용합니다. `tests/backend/test_lab_integration.py::test_simulator_agrees_with_kernel`이 6개 흐름에서 예측과 커널 실측이 같은지 매번 검증합니다.

v0.6.0부터는 둘 다를 따로 만든 정답지와 견줍니다([RULES.md](RULES.md), `tests/truth/`).

한계: 새 연결(NEW)만 평가하고, 앱 제어·DNS 필터·인라인 IPS는 보지 않으며(화면에 나옵니다), 정책 라우팅·ct helper·raw/mangle 체인·다른 테이블의 영향은 모델링하지 않음.

## 7. 프론트엔드

- 빌드 없는 ES 모듈. v0.2 컴포넌트: topology, pipeline, natviz, eventfeed, idsflow, engines, netplan, secviews (상세 `dev-notes/ui.md`).
- 기존: `core.js`(h 요소 빌더, i18n `t/registerStrings`, 토스트, 내비게이션, 테마), `state.js`(구성 캐시, 적용 상태 폴링 4초, 서버 시계 오프셋), `components/*`(table, overlay, form, charts(SVG), crud, applyflow, ui, icons), `pages/*`.
- 교육 영역 `edu/*`는 `ctx = {api, target, t, lang, h, navigate, toast, params}` 계약만으로 동작하며 동적 import로 로드됩니다.
- 상세: `DESIGN_GUIDE.md`.

## 8. 보안 설계

| 위협 | 대응 |
|---|---|
| 명령 주입 | argv 실행, 이름/인터페이스 정규식, BPF 문자 화이트리스트, nft 문자열 인용 |
| 세션·CSRF | 로그인 응답의 토큰을 탭의 `sessionStorage`에 두고 `X-FAC-Session` 헤더로 보냄(쿠키 없음) + 변경 요청에 `X-FAC-Request: 1` 필수 |
| 자기 차단(lock-out) | 확인 타이머 자동 롤백, 관리 포트 기본 허용(WAN 제외), `/api/disable` |
| 비밀번호 | scrypt(n=2^14), 설치 시 랜덤 초기 비밀번호, 파일 0600 |
| 경로 조작 | pcap 다운로드는 captures 디렉터리 내부만 |
| 권한 | root 필요(CAP_NET_ADMIN). 향후 권한 분리(헬퍼 프로세스) 검토 |

## 9. 디렉터리

```
fac/
├─ backend/fac/        FastAPI 앱, 모델, 컴파일러, 엔진
├─ frontend/           index.html, css/, js/, img/
├─ tests/              backend/(단위·Lab 통합), e2e/(GUI·교육 Playwright), test_content.py
├─ backend/fac/appliers/  엔진별 적용 플러그인   api/  기능 라우터   compiler/fragments/  nft 조각
├─ deploy/             fac.service, fac-dnsmasq.service, 90-fac.conf, fac-modules.conf, fac-rt_protos.conf
├─ docs/               설계·연구·검증 문서, screenshots/, research/*.json
├─ install.sh  run.sh  requirements*.txt  CLAUDE.md  README.md  PROJECT_STATUS.md  CHANGELOG.md
```

## 10. AI 탑승 (개발 브랜치)

`backend/fac/agent/`는 엔진이 아니라 기존 API의 사용자입니다. 제공자 CLI → `fac-mcp`(stdio) → `/api/agent/tools/*`(세션 토큰) → `ApplyManager`·`BlockManager` 순서로 호출하며 대상은 항상 `lab`입니다. 상세와 보안 경계: [AI_AGENT_BOARDING.md](AI_AGENT_BOARDING.md).

## 11. v0.2 엔진 플러그인 구조

```
           ┌──────────── ApplyManager (engine/apply.py) ─────────────┐
 config ──►│ validate: 모든 Applier.validate (nft -c, suricata -T,  │
           │           dnsmasq --test, wg 키 검사, tc/ip 사전검증)    │
           │ snapshot → apply (order 순) → 실패 시 역순 restore      │
           │ confirm 타이머(+60 s 연장) → 미확인 시 전 엔진 롤백       │
           └──────────────────────────────────────────────────────────┘
 appliers/: network(40) → nftables(50) → vpn(55), appctl(55) → dns(60), ips(60) → qos(70)
```

- **Applier**: `name, order, enabled(cfg), validate(ctx), snapshot(ctx), apply(ctx), restore(ctx, snap)`. `fac/appliers/`의 모듈을 자동 발견. 적용 상태(`/api/apply/status`)는 엔진별 단계·결과를 돌려주고 GUI 적용 타임라인이 그대로 그립니다.
- **nft 조각(fragment)**: `compiler/fragments/*.py`의 `fragment(cfg)`가 sets, chains, `input_pre/input/forward_pre/forward_post/prerouting/postrouting` 훅 규칙, 경고를 돌려주면 `compiler/nft.py`가 하나의 `table inet fac`에 합칩니다. 원자적 교체는 그대로 유지됩니다.
- **라우터**: `fac/api/*.py`의 `router`를 자동 등록, `setup(app)`으로 백그라운드 작업(EVE 폴러, 분석 샘플러) 시작/정지.
- **프로세스 감독**: `engine/procs.py`가 pidfile·reap으로 dnsmasq, suricata, wireguard-go, tcpdump를 관리(좀비 방지).
- **분석**: `engine/analytics.py` 샘플러가 conntrack/카운터/EVE/DNS 로그를 SQLite(`data/analytics.db`)에 주기 저장, `report.py`가 JSON/HTML/CSV 보고서 생성.
- **기능 감지와 대체**: 커널에 nft_queue가 없으면 IPS는 AF_PACKET IDS + 능동 차단, fq_codel/cake가 없으면 pfifo, wireguard 모듈이 없으면 wireguard-go. 대체 사실은 경고로 표시됩니다.
- **Practice Lab 확장**: 인터넷 사이트(203.0.113.60–66)와 권한 DNS(203.0.113.50), 원격 VPN 사용자 `fac-road`, `FAC_LAB_PREFIX`로 네임스페이스 접두어 분리(병렬 테스트).
- 상세 설계: `docs/dev-notes/security-engines.md`, `network-engines.md`, `ui.md`, `edu.md`, `qa.md`.
