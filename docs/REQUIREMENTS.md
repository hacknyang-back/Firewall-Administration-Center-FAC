# FAC 요구사항 명세 (REQUIREMENTS)

HackNyang **Firewall Administration Center (FAC)** v0.2.0 · 최초 작성 2026-12-05 (v0.1.0), v0.2.0 갱신 · Product Design: HackNyang

> v0.2.0에서 상태 열을 갱신했습니다. 표의 '구현 위치'는 v0.1 기준이며, v0.2 엔진의 실제 위치와 API는 §7과 `docs/dev-notes/*.md`를 보세요.

이 문서는 제품 연구(`PRODUCT_RESEARCH.md`), 엔진 연구(`ENGINE_RESEARCH.md`), 교육 콘텐츠 검증(`CONTENT_VERIFICATION.md`) 결과를 통합한 요구사항입니다. 각 요구사항은 ID, 우선순위, 현재 상태를 가집니다.

**우선순위**: P0 = 초기 릴리스 필수 · P1 = 다음 단계 · P2 = 이후 확장
**상태**: ✅ 구현+자동 테스트 · 🟢 구현(수동/화면 확인) · 🟡 부분 구현/미리보기만 · 🔵 VMware 실환경 검증 필요 · ⬜ 미구현

---

## 1. 제품 정의

| 항목 | 내용 |
|---|---|
| 목적 | Linux 오픈소스 엔진(nftables, conntrack, iproute2, tc, Suricata 등)을 하나의 GUI로 통합한 **독립 NGFW** 이면서, 실제 동작을 보고 만지며 배우는 **네트워크 보안 교육 소프트웨어** |
| 핵심 가치 | 재미 · 편의성 · 발견 · 체험 · 학습성 · 시각화 · 전문성 |
| 운영 환경 | VMware 기반 Linux VM (Ubuntu 24.04 LTS 권장, 22.04 LTS 실검증(v0.2.1), Debian 12 호환), vNIC 3개(WAN/LAN/DMZ) 권장 |
| 비의존성 | 상용 구독·유료 API 없음. 오프라인에서 핵심 기능과 실습 동작 |
| 브랜드 | 제품명 HackNyang FAC Aegis, 공식 마스코트(`docs/brand/aegis-card.webp`), 강조색 Firewall Orange `#E87532`, 한국어/영어, Light/Dark |
| 비목표 | 기존 상용 제품의 화면·명칭·상표 복제, TLS 가로채기, 하드웨어 오프로드 의존 기능 |

## 2. 사용자와 사용 시나리오

| 사용자 | 목표 | 대표 시나리오 |
|---|---|---|
| 네트워크/보안 관리자 | 실제 방화벽 운영 | 정책 작성 → 검증 → 적용 → 확인(자동 롤백 보호) → 카운터·세션으로 효과 확인 |
| 학습자(학생·입문자) | 원리 이해 | Easy Center 실습에서 버튼 한 번으로 실제 패킷을 보내고 허용/차단·NAT 변화를 눈으로 확인 |
| 강사 | 수업 진행 | Practice Lab(네임스페이스)으로 VM 1대에서 WAN/LAN/DMZ 환경 재현, Learning Center 애니메이션으로 설명 |

## 3. 설계 원칙 (연구 결과 반영)

1. **단일 평가 규칙**: 정책은 위에서 아래로, 첫 일치(first-match), 미일치 시 기본 차단. 예외 규칙 체계(“floating” 등) 없음. (PRODUCT_RESEARCH 요약 1)
2. **안전한 적용**: `nft -c` 커널 사전검증 → 원자적 교체 → 확인 없으면 자동 롤백 → 번호 매긴 리비전. (요약 4)
3. **1:1 투명성**: GUI 객체 하나가 읽을 수 있는 nft 규칙으로 컴파일되고, 모든 실행 명령을 CLI 콘솔에서 그대로 보여준다. (요약 9)
4. **예측 + 실측**: 시뮬레이터로 예측하고 Lab 프로브로 실제 커널 결과를 측정해 비교한다. (요약 2)
5. **FAC 소유 범위 한정**: `table inet fac`만 관리하고 다른 테이블(docker 등)은 건드리지 않는다.
6. **기능당 한 가지 경로**: 같은 기능을 여러 방식으로 제공하지 않는다.

---

## 4. 기능 요구사항

### 4.1 인터페이스·존·라우팅 (NET)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| NET-01 | 실제 인터페이스 목록(상태, MAC, MTU, 주소, 종류, VLAN, 통계)을 `ip -j -d addr`로 표시 | P0 | ✅ | `engine/system.py:get_links` |
| NET-02 | 존(WAN/LAN/DMZ/Guest/Mgmt/VPN/Custom) 정의, 인터페이스는 한 존에만 소속 | P0 | ✅ | `models.Zone`, 교차검증 |
| NET-03 | 관리 인터페이스 설정(주소, MTU, up/down, VLAN 802.1Q 생성) → iproute2 명령 계획 생성·적용 | P0 | ✅🔵 | `engine/network.py` (자동 롤백은 NET-08) |
| NET-04 | 정적 라우트 CRUD, FAC 라우트는 `proto 250`으로 태그해 다른 라우트와 분리 | P0 | ✅🔵 | `engine/network.py` |
| NET-05 | 라우팅 테이블 실시간 조회, `ip route get` 기반 경로 질의 | P0 | ✅ | `system.get_routes/route_get` |
| NET-06 | 네트워크 토폴로지 시각화(존→인터페이스, Lab 토폴로지) | P0 | 🟢 | `frontend/js/pages/network.js` |
| NET-07 | netplan과의 충돌 방지(FAC 관리 인터페이스는 netplan에서 제외 안내) | P1 | 🟡🔵 | ENGINE_RESEARCH F-33 |
| NET-08 | 네트워크 변경에도 확인/자동 롤백 적용 | P1 | ✅ | F-30 |
| NET-09 | DHCP 서버(dnsmasq) / 정책 기반 라우팅 / 멀티 WAN | P2 | ⬜ | |

### 4.2 방화벽 정책·객체 (POL)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| POL-01 | 주소 객체: host / network / range / group(중첩, 순환 방지), IPv4·IPv6 | P0 | ✅ | `models.AddressObject`, `compiler/nft.AddressResolver`. IPv6는 컴파일과 커널 사전검증까지 확인했고 실제 IPv6 트래픽은 미검증(Lab은 IPv4만 보냄) |
| POL-02 | 서비스 객체: tcp/udp(포트·범위), icmp, icmpv6, any | P0 | ✅ | `models.ServiceObject` |
| POL-03 | 존 기반 forward 정책, 첫 일치, 순서 변경(이동), 활성/비활성 | P0 | ✅ | `compile_policy`, `/api/policies/move` |
| POL-04 | 동작 accept / drop / reject(`icmpx admin-prohibited`) | P0 | ✅ | `_verdict` |
| POL-05 | 정책별 로그(별도 규칙, 초당 10개 rate limit) | P0 | ✅ | `LOG_LIMIT` |
| POL-06 | 정책별 실시간 적중 카운터(`comment "fac:pol:<id>"` ↔ `nft -j`) | P0 | ✅ | `parse_nft_counters` |
| POL-07 | 상태 기반: established/related 우선 허용, invalid 차단 | P0 | ✅ | forward/input 체인 머리 |
| POL-08 | 참조 무결성: 존재하지 않는 존/주소/서비스, 중복 ID/이름, 인터페이스 중복 소속 거부 | P0 | ✅ | `FacConfig._refs` |
| POL-09 | 방화벽 자신(input) 보호: 관리 포트(22, 8443)는 mgmt 존 또는 **WAN 제외** 인터페이스에서만 | P0 | ✅ | `fac:sys:mgmt` |
| POL-10 | 미사용/새/변경 정책 표시, 로그 → 정책 바로가기 | P1 | 🟡 | 카운터는 있음, 상태 배지 미구현 |
| POL-11 | 스케줄(시간대) 정책 | P2 | ⬜ | `Policy.schedule` 예약 필드 |
| POL-12 | 세션에 정책 ID 기록(`ct mark`/`ct label`) | P1 | ⬜ | PRODUCT_RESEARCH 요약 7 |
| POL-13 | 위협 인텔 차단 목록(Spamhaus DROP, Feodo) → nft set | P1 | ⬜ | 라이선스 표기 필요 |

### 4.3 NAT (NAT)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| NAT-01 | 마스커레이드(출구 인터페이스 주소로 SNAT) | P0 | ✅ | `compile_nat` |
| NAT-02 | 고정 SNAT | P0 | ✅ | |
| NAT-03 | DNAT(포트포워딩, 포트 변환 포함) | P0 | ✅ | Lab 실측 테스트 |
| NAT-04 | DNAT 후 forward 정책이 필요함을 경고/교육 | P0 | 🟢 | 컴파일 경고 + Easy Center 실습 6 |
| NAT-05 | NAT 전/후 IP:포트 시각화(규칙 및 conntrack orig/reply) | P0 | ✅ | NAT 화면, 세션 화면, 시뮬레이터 |
| NAT-06 | IPv6 NAT(NPTv6 등) | P2 | ⬜ | 컴파일 시 명시적 오류 |

### 4.4 적용·검증·복구 (CFG)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| CFG-01 | 후보(candidate) / 실행(running) 구성 분리, 대상(host/lab)별 running | P0 | ✅ | `store.py` |
| CFG-02 | 검증: 모델 검증 → 컴파일 → `nft -c -f` | P0 | ✅ | `ApplyManager.validate` |
| CFG-03 | 적용: 현재 `table inet fac` 스냅샷 → 원자적 로드 → ip_forward | P0 | ✅ | `ApplyManager.apply`, `appliers/forwarding.py`(규칙을 올린 다음 켜고, 첫 적용을 되돌리면 원래 값) |
| CFG-04 | 확인 대기 + 시간 초과 시 자동 롤백(기본 60초), 수동 롤백 | P0 | ✅ | Lab 테스트 `test_auto_rollback_on_timeout` |
| CFG-05 | 리비전 저장·조회·후보로 복원 | P0 | ✅ | `/api/revisions` |
| CFG-06 | 미적용 변경 표시, 변경 취소(discard) | P0 | ✅ | GUI “visor” 표시기 |
| CFG-07 | 감사 로그(누가·언제·무엇) | P0 | ✅ | `audit.log` |
| CFG-08 | 비상 해제(FAC 테이블 제거) | P0 | ✅ | `/api/disable` |
| CFG-09 | 리비전 간 구조적 diff(추가/삭제/변경), 생성된 nft diff | P1 | 🟡 | 룰셋 화면에서 live vs candidate 텍스트 diff만 |
| CFG-10 | 확인 시간 연장(+60초) | P1 | ✅ | |
| CFG-12 | 확정 구성을 복원하지 못하면 통과 통신을 막고 관리 존의 관리 접속만 유지, 화면에 표시하고 다시 시도. 부팅 때 차단 룰셋을 먼저 올림 | P0 | 🟡🔵 | `compiler/nft.py:compile_lockdown`, `deploy/fac-lockdown.service`. 네임스페이스 검증, 실제 재부팅 미검증 |
| CFG-13 | 확인은 새 연결에서 온 요청만 인정, 확인·롤백 요청에 적용 번호 | P0 | ✅🔵 | `app.py`, `engine/apply.py` |
| CFG-14 | 실습은 별도 실습 초안에서 진행(관리자 후보 구성과 분리, 호스트 적용 불가) | P0 | ✅ | `store.py:DRAFT` |
| CFG-11 | 구성 내보내기/가져오기(JSON) | P1 | 🟡 | `GET/PUT /api/config` API만 |

### 4.5 모니터링·분석 (MON)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| MON-01 | 대시보드: 시스템, 룰셋 상태, 정책 적중, 세션 통계, 기본 차단 수, 처리량, 엔진/IDS 상태 | P0 | ✅🟢 | `/api/dashboard` |
| MON-02 | 실시간 세션(conntrack, IPv4+IPv6, orig/reply 튜플, NAT 배지, 패킷/바이트) 및 세션 종료 | P0 | ✅ | `get_sessions`, `kill_session`. IPv6 세션은 파서 테스트까지, 실제 트래픽 미검증 |
| MON-03 | 인터페이스 처리량(bps/pps) 실시간 그래프 | P0 | ✅ | `get_throughput` (다중 뷰어 시 측정 창이 짧아짐: 알려진 제한) |
| MON-04 | 방화벽 로그(커널 로그 `FAC:` 접두사 파싱, journalctl → dmesg 대체, 실습 랩의 줄은 `LAB` 표시로 구분) | P0 | ✅🔵 | `get_fw_log` |
| MON-05 | ulogd2/NFLOG 기반 JSON 로그, 보존·검색 | P1 | ⬜ | 구현 없음. 방화벽 로그는 커널 로그(MON-04), 위협 이벤트 보존은 SQLite(`engine/analytics.py`) |
| MON-06 | 보고서(일/주간 상위 정책·호스트·차단) | P1 | ✅ | |
| MON-07 | 애플리케이션 가시성(nDPI/ntopng 연동) | P2 | ✅🔵 | nDPI 라이선스 검토 필요 |

### 4.6 보안 서비스 (SEC)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| SEC-01 | 정책 단위 IPS: 연결에 `ct mark` → 별도 `ips` 체인에서 **모든 패킷** NFQUEUE(fail-open `bypass`) | P0 | ✅🔵 | 컴파일 테스트 통과, 실제 Suricata 연동은 VM 검증 필요 |
| SEC-02 | Suricata 상태 및 EVE JSON 경보 조회/요약 | P0 | ✅ | `engine/ids.py` |
| SEC-03 | Suricata NFQ 설정 스니펫(fail-open, exception-policy ignore, midstream) | P0 | ✅🔵 | 미리보기 제공, 자동 설정/서비스 drop-in 미구현 (F-03) |
| SEC-04 | `nft_queue` 모듈 없을 때 IPS 정책 자동 비활성 + 경고 | P1 | ✅ | 경고만(F-02) |
| SEC-05 | DNS 필터: 차단 도메인 → dnsmasq `address=/dom/`(NXDOMAIN) 생성 | P0 | ✅🔵 | 설정 생성만, 서비스 적용 미구현 |
| SEC-06 | DNS 우회 차단(LAN DNS 강제 리다이렉트, DoT 853 차단) | P1 | ✅ | F-24 |
| SEC-07 | 애플리케이션 제어 | P2 | ✅🔵 | GUI에 계획 패널 |
| SEC-08 | ET Open 룰 관리(suricata-update), 경보 → 차단 승격 | P1 | ✅🔵 | |

### 4.7 VPN·QoS (VPN/QOS)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| VPN-01 | WireGuard 인터페이스/피어 설정, 설정 파일 생성, 수신 포트 input 허용 | P0 | ✅🔵 | 생성·미리보기, 키 생성/적용 미구현(F-25) |
| VPN-02 | wg 인터페이스가 존에 없으면 경고 | P0 | ✅ | 컴파일 경고 |
| QOS-01 | HTB + fq_codel 클래스, 서비스 포트로 flower 분류(IPv4/IPv6, 범위) | P0 | ✅🔵 | `tc` 명령 생성·미리보기, 적용 미구현 |
| QOS-02 | 다운로드(ingress/IFB) 셰이핑, cake 단순 모드 | P2 | ✅🔵 | F-21 |

### 4.8 도구 (TOOL)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| TOOL-01 | 패킷 흐름 시뮬레이터: ingress → conntrack → DNAT → 라우팅 → 정책 → SNAT → egress 단계별, 건너뛴 정책의 불일치 이유 표시 | P0 | ✅ | `engine/simulator.py`, 커널 대조 테스트 6종 |
| TOOL-02 | 패킷 캡처(tcpdump, 개수·시간 제한, BPF 필터 검증, pcap 다운로드) | P0 | ✅🔵 | `engine/capture.py` |
| TOOL-03 | CLI 콘솔: FAC가 실행한 실제 명령·결과 기록 | P0 | ✅ | `runner.history` |
| TOOL-04 | 룰셋 뷰어: 실행 중 vs 후보 비교, 구문 강조 | P0 | 🟢 | |
| TOOL-05 | TShark 기반 프로토콜 해석 | P1 | ⬜ | |

### 4.9 교육 (EDU)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| EDU-01 | Practice Lab: 네임스페이스로 WAN/LAN/DMZ + 방화벽 구성(VM 1대로 완결), 실제 서버 응답에 “서버가 본 출발지 IP” 포함 | P0 | ✅ | `engine/lab.py`, `lab_agent.py` |
| EDU-02 | Lab 프로브: 실제 트래픽 전송 → 결과, 증가한 규칙 카운터, conntrack 튜플 | P0 | ✅ | `lab.probe` |
| EDU-03 | Easy Center: 단계별 미션 실습 10종, 실제 API 실행·명령 표시·자동 검증·힌트·진행도 저장·구성 복원 | P0 | ✅ | `frontend/js/edu/easy.js`, `content/labs.js` |
| EDU-04 | Learning Center: 4개 트랙 15개 레슨, 애니메이션 다이어그램(재생/일시정지/단계), 실습 버튼, 퀴즈, 공식 레퍼런스 | P0 | ✅ | `learning.js`, `content/lessons.js` |
| EDU-05 | 용어집(ko/en, 검색) 54개 | P0 | ✅ | `content/glossary.js` |
| EDU-06 | 서브넷 계산기, tcpdump 줄 해석기, 로그 줄 해석기 | P0 | ✅ | `edu/widgets.js` |
| EDU-07 | 모든 레슨/실습의 사실 검증 기록 | P0 | ✅ | `CONTENT_VERIFICATION.md` |
| EDU-08 | 강사 모드(IP 마스킹, 진행 현황) | P2 | ⬜ | |

### 4.10 시스템 (SYS)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| SYS-01 | 로컬 관리자 로그인(scrypt), 헤더로 보내는 세션(`X-FAC-Session`, 탭마다 로그인, 최대 24시간), CSRF 헤더 | P0 | ✅ | `auth.py`, `app.py:user` |
| SYS-02 | HTTPS(자체 서명 인증서) | P0 | ✅ | `install.sh`, `run.sh --prod` |
| SYS-03 | 엔진 설치 상태·버전 | P0 | ✅ | `/api/engines` |
| SYS-04 | 비밀번호 변경(현재 비밀번호 확인, 다른 세션 종료) | P0 | ✅ | `/api/password` |
| SYS-05 | 다중 사용자/역할(읽기 전용, 학습자) | P1 | ⬜ | |
| SYS-06 | 백업/복원, 펌웨어식 업그레이드 | P1 | ⬜ | |
| SYS-07 | 로그인 시도 제한 | P1 | ✅ | `auth.py` |
| SYS-08 | 커지는 파일의 상한·회전: EVE 로그, 감사 로그(압축 보관), 캡처, 리비전 | P1 | ✅ | `engine/ids.py`, `store.py`, `engine/capture.py` |

### 4.11 AI 탑승 (AIB, 개발 브랜치)

| ID | 요구사항 | 우선 | 상태 | 구현 위치 |
|---|---|---|---|---|
| AIB-01 | AI 없이 모든 기능 동작, AI 세션은 동의 후 명시적으로 시작 | P0 | ✅ | `agent/session.py`, `pages/boarding.js` |
| AIB-02 | 제공자 2종(Claude Code, Codex CLI), 인증정보를 FAC에 저장하지 않음 | P0 | ✅ | `agent/providers.py` |
| AIB-03 | Lab 전용을 서버가 강제, 에이전트 토큰은 도구 경로만 허용 | P0 | ✅ | `agent/tools.py`, `api/agent.py` |
| AIB-04 | 변경은 관리자 승인 후 실행, 미확인·서비스 중단 시 자동 롤백 | P0 | ✅ | `ApplyManager.apply_config` |
| AIB-05 | AI 중지 / 실험 중지 / 기준 복원 분리, 사용자 조작권 회수 | P0 | ✅ | `agent/session.py` |
| AIB-06 | 행위자·제공자·세션·승인·결과 감사 기록과 내보내기 | P0 | ✅ | `audit.log`, `hacknyang-experiment/1` |
| AIB-07 | Mission 01: 탐지, 방어, 정상 서비스 유지를 FAC가 판정 | P1 | ✅ | `mission_start`, `mission_verify` |
| AIB-08 | 설치된 서비스에서 일반 계정으로 권한 전환 | P0 | ✅ | root 임시 인스턴스에서 두 제공자 8/8 (`tests/agent/verify_root.sh`). `/opt/fac`에서 두 제공자의 전체 흐름 통과(2026-12-11) |
| AIB-09 | Scout(Kali VM) 연동 | P1 | ⬜ | 08단계 (독립 사용 약 한 달 뒤) |
| AIB-10 | 중지·동시 실행·비정상 종료에도 세션 상태와 프로세스 정리 | P0 | ✅ | `test_agent_security.py`, `tests/agent/live_check.py` |
| AIB-11 | 제공자에게 필요한 데이터만 전송하고 목록을 공개 | P0 | ✅ | `agent/tools.py`, `docs/AI_AGENT_BOARDING.md` |
| AIB-12 | 배포·다중 사용자용 API 키 인증 검증 | P1 | ⬜ | 시험할 키 없음, 제공자 확인 필요 |

## 5. 비기능 요구사항

| ID | 요구사항 | 상태 |
|---|---|---|
| NFR-01 | 외부 명령은 항상 argv 리스트로 실행(셸 미사용), 이름·인터페이스·포트·BPF 입력은 정규식으로 검증 | ✅ |
| NFR-02 | GUI는 빌드 단계·CDN·외부 폰트 없이 오프라인 동작 (ES 모듈) | ✅ |
| NFR-03 | 한국어(기본)/영어, Light/Dark, 1024px 이상 레이아웃, 키보드 포커스, `prefers-reduced-motion` | 🟢 |
| NFR-04 | 설치: Ubuntu 24.04에서 `sudo ./install.sh` 한 번으로 서비스 기동 | ✅(컨테이너, systemd 제외) 🔵 |
| NFR-05 | 테스트: 순수 단위 + 커널 통합(netns) + GUI/교육 e2e | ✅ 114개 + Lab e2e 9개 |
| NFR-06 | 리소스: 핵심 기능 1 vCPU/1 GB, Suricata 사용 시 4 GB 권장 | 🔵 |

## 6. 수용 기준 (초기 릴리스)

1. `./run.sh --test` 전체 통과 (root 환경에서 Lab 통합 테스트 포함). ✅
2. 기본 구성 적용 후 Lab에서: LAN→인터넷 웹 허용 + 마스커레이드 확인, LAN→인터넷 SSH 기본 차단, WAN→DNAT→DMZ 8080 성공, DMZ→LAN 차단(정책 90). ✅
3. 잘못된 정책으로 적용 후 확인하지 않으면 60초(설정값) 뒤 이전 룰셋 복구. ✅
4. 시뮬레이터 예측과 커널 실측이 대표 6개 흐름에서 일치. ✅
5. VMware VM에서 실제 vNIC(ens33/34/35)로 동일 결과 → `USER_ACTIONS.md` 체크리스트. 🔵

---

## 7. v0.2.0 갱신 요약

v0.2.0의 목표는 v0.1에서 "설정 생성·미리보기"에 머물던 엔진을 **실제 엔진 연동**으로 끌어올리는 것이었습니다. 모든 엔진은 하나의 적용 파이프라인(검증 → 스냅샷 → 적용 → 확인/자동 롤백)에 플러그인(Applier)으로 참여합니다.

| ID | v0.2.0 구현 내용 | 구현 위치 | 검증 |
|---|---|---|---|
| SEC-01/03/04 | Suricata 7 관리(전용 suricata.yaml, `suricata -T` 검증, AF_PACKET IDS, NFQUEUE 인라인 IPS는 커널 지원 감지 후에만 생성, 미지원 시 IDS+능동 차단으로 자동 대체) | `engine/suricata.py`, `appliers/ips.py`, `compiler/fragments/ips.py` | 클라우드 IDS ✅ / 인라인 드롭 🔵 |
| SEC-02/08 | EVE 수집(경보·flow·dns·http·tls·stats) → SQLite, 룰 검색·SID별 활성/drop/block, FAC 로컬 룰 15개, suricata-update | `engine/ids.py`, `api/security.py` | ✅ (ET Open 다운로드는 🔵) |
| SEC-08+ | **능동 차단**: 경보 → 양방향 연결을 확인한 뒤 공격자 주소(`fac_block4/6`) 또는 그 PC와 서버의 짝(`fac_cut4/6`)을 nft 집합에(타임아웃), 수동 차단/해제, 보호 주소 제외 | `engine/ids.py` | ✅ 실제 Lab 차단·해제 |
| SEC-07 / MON-07 | 앱 제어 38종(14개 범주): IP/포트, DNS 학습(dnsmasq nftset), TLS SNI/HTTP Host, 허용/모니터/차단·존·스케줄, nDPI 오프라인 보고서 | `engine/appctl.py`, `content/apps.json`, `fragments/appctl.py` | ✅ Lab / 실제 인터넷 앱 🔵 |
| SEC-05/06 | dnsmasq DNS 필터: 범주 목록 10종, 사용자 차단/허용, 목록 가져오기(SSRF·크기 제한), NXDOMAIN/0.0.0.0, LAN DNS 강제 리다이렉트, DoT 차단, 질의 로그·통계 | `engine/dnsfilter.py`, `appliers/dns.py`, `fragments/dns.py` | ✅ Lab / 호스트 systemd 🔵 |
| VPN-01/02 | WireGuard: 키(0600), 커널 모듈 또는 wireguard-go, 피어·클라이언트 설정(개인키 1회 표시), 핸드셰이크·트래픽 상태, VPN 존, Lab 원격 사용자(fac-road) 실제 터널 | `engine/vpn.py`, `appliers/vpn.py` | ✅ wireguard-go / 커널 모드 🔵 |
| QOS-01/02 | tc HTB 실제 적용, 기능 감지 후 대체(fq_codel→sfq→pfifo, flower→u32), nft `meta priority` 분류, IFB 다운로드 셰이핑, 클래스 통계 | `engine/qos.py`, `appliers/qos.py` | ✅ 10Mbit 제한 시 9.6Mbit/s 실측 |
| NET-03/04/08 | 인터페이스(주소·MTU·VLAN)·정적 라우트 차분 적용, 게이트웨이 도달성 검증, 적용 후 검증, 확인 타이머 공유 자동 롤백 | `engine/network.py`, `appliers/network.py`, `api/netops.py` | ✅ / VLAN 🔵 |
| MON-03/05/06 | 백그라운드 샘플러(처리량·세션·상위 호스트/앱/정책·경보) SQLite 보존, 시계열·상위 N, 위협 이벤트 피드, 보고서 JSON/인쇄용 HTML(ko/en)/CSV | `engine/analytics.py`, `engine/report.py`, `api/analytics.py` | ✅ |
| CFG-09/10 | 엔진별 검증/적용/복구 결과, 확인 시간 +60초 연장, 충돌 후 미확인 적용 자동 복구, 부팅 시 복원 | `engine/apply.py` | ✅ (재부팅 🔵) |
| EDU | 방화벽 교육 과정 19단원(v0.7.0), Easy Center 31개 실습(엔진 실습 9개 포함), Learning Center 23개 레슨, 용어집 80개, 샌드박스 엔진 토글 | `frontend/js/edu/` | ✅ 실제 Lab e2e |
| SYS | `run.sh --doctor` 자가 진단(ko/en/json), `install.sh --with-all / --uninstall [--purge]` | `backend/fac/doctor.py`, `install.sh` | ✅ (systemd 🔵) |

남은 P1/P2: 다중 사용자/역할(SYS-05), 백업/복원(SYS-06), 리비전 구조적 diff(CFG-09 일부), 스케줄 정책(POL-11), 위협 인텔 목록 자동 갱신(POL-13), IPv6 NAT(NAT-06), TShark 해석(TOOL-05), 강사 모드(EDU-08).
