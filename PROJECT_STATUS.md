# PROJECT STATUS — HackNyang FAC Aegis v0.8.0

## v0.8.0 · 2027-01-02

[터미널 수업](docs/education/CLASSROOM.md), [근거표](docs/education/UNIT_EVIDENCE.md), [시험 결과와 미실시 범위](VERIFICATION.md#v080)를 기준으로 합니다. 정책과 설치 데이터 형식을 유지합니다. 이전 판의 성과는 아래 원문을 보존합니다.

## v0.7.0 당시 기록

최종 갱신: 2026-12-31. 이 문서는 v0.7.0을 설명합니다. v0.7.0은 레슨과 실습을 19단원의 **방화벽 교육 과정**으로 이은 버전이고, 방화벽 엔진의 동작은 v0.6.0(2026-12-27)과 같습니다. 설계는 `docs/education/MASTER_CURRICULUM.md`, 확인한 것과 고친 설명은 `docs/education/EDUCATION_VERIFICATION.md`, 돌리지 못한 검사는 `VERIFICATION.md` v0.7.0 절에 있습니다. 발행했는지는 [릴리스 목록](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/releases)이 기준입니다.

| 구분 | 상태 |
|---|---|
| 방화벽 교육 과정 (PART 5, 19단원, 한국어와 영어) | 완성. 저장한 예제 118개를 다시 돌려 다른 것 0. 실제 수업에서는 써 보지 않음 |
| 정답지 채점(정책, NAT, 앱, 차단, 열린 연결), 공격 채점, 깨 보기 | 모두 0 (`docs/verification/v0.6.0/README.md`) |
| 자동 테스트, 격리 네임스페이스의 실제 엔진 | 통과 (`VERIFICATION.md` v0.7.0 절) |
| 새 설치, 호스트 적용과 자동 복구, 강제 종료, v0.5.1에서 올리기, 실패한 올리기, 제거 | 일회용 우분투 22.04와 24.04에서 통과 (apt와 systemd 포함) |
| **재부팅, 실제 NIC, 실제 LAN** | **미검증** (폐기용 VM에서 `tests/vmware/verify_host_rollback.py`) |
| 실제 패킷 캡처, 실제 AI 제공자 연결 | 0.4.5부터 0.7.0까지 미검증 |
| Safari·Firefox·실제 휴대폰, 다른 장비의 성능 | 미검증 (헤드리스 Chromium만) |
| 이전 버전 사용자 | 업데이트 안내 게시 (`SECURITY.md`) |
| 전체 보안 점검 (2026-12-23) | 약점 51개 모두 수정 (높음 1, 중간 9, 낮음 41). 위험이 거의 없는 14개와 확인하지 못한 3개가 남음 |
| 전체 보안 점검 (2026-12-27) | 저장소 전체와 바꾼 곳. 나온 것을 고침 (`docs/security/2026-12-27-same-as-kernel.md`) |
| HackNyang 공통셋(HSF 1.3.0) | v0.5.0부터 포함 (디자인 네 가지). 남은 한계는 `NEXT.md` N7 |
| 라이선스 | Apache-2.0 (2026-12-25). HackNyang 이름과 고양이 그림은 제외 (`BRAND.md`) |
| 향후 검토 | AI 제공자 정책, v0.3.0 별도 패치 (`docs/ROADMAP.md`) |

이전 기록: 2026-12-12 (로컬 AI 연구 빌드 v0.4.0-local.2, 브랜드 수정판. AI 기능은 v0.4.0-local.1과 같음). 아래 §0 이후는 v0.2.1 시점 기록을 그대로 둡니다 · 요구사항별 상태는 `docs/REQUIREMENTS.md`(§7 v0.2.0 요약), 엔진별 상세는 `docs/dev-notes/*.md`.

> 2026-12-09 기능 전수 검증: `docs/verification/FUNCTIONAL_AUDIT.md`. 인벤토리 55개 중 54개를 실제 검증했고, 남은 1개는 dnsmasq nftset으로 OS 제한 때문에 BLOCKED입니다. 결함 13건(AUD-01~13)을 수정했으며 Critical·High는 없습니다. root 실행 2회와 재확인 1회의 결과는 `REGRESSION_REPORT.md`에 있습니다.

## 개발 진행도

| 단계 | 작업 | 상태 |
|---|---|---|
| 01 | Core Product Development | Completed |
| 02 | Development Environment | Completed |
| 03 | Enterprise UI/UX Redesign | Completed |
| 04 | Deep Functional Audit & Remediation | Completed |
| 05 | Security Assurance & Trust Center | Completed |
| 06 | Stable Baseline Release (v0.3.0) | Completed (2026-12-10, 태그 `v0.3.0`) |
| 07 | AI Agent Boarding | Completed. 설치본에서 두 제공자의 전체 흐름 확인 (2026-12-11) |
| 09-A | Standalone AI Security & Regression | Completed (2026-12-11, A3 포함) |
| 10-A | Local AI Research Release | Completed: 로컬 릴리스 `v0.4.0-local.1`, 브랜드 수정판 `v0.4.0-local.2` (2026-12-12, `docs/LOCAL_RELEASE.md`) |
| 10-B | GitHub Backup | Completed: 브랜치, 태그, 복구 패키지 보관 (2026-12-11). 이 저장소가 지금의 공식 공개 저장소 |
| 10-C | Aegis Hardening · v0.4.1 ~ v0.4.4 정식 릴리스 (안정성·정직한 화면·실습 분리, v0.4.3 공통 화면 틀, v0.4.4 HSF 1.2.0과 휴대폰 화면) | Completed (2026-12-23). 호스트·재부팅 검증 대기 |
| 10-E | 전체 보안 점검과 v0.4.5 (자동 차단의 증거 확인, 적용·설치 순서, 기록의 상한) | Completed (2026-12-23). 호스트·재부팅 검증 대기 |
| 10-F | 디자인 네 가지와 v0.5.0 (HSF 1.3.0, 화면만) | Completed (2026-12-25) |
| 10-H | 새 마스코트와 v0.5.1 | Completed (2026-12-26) |
| 10-I | 적은 정책과 커널이 같은지 채점하고 깨 보기, v0.6.0 | Completed (2026-12-27). 재부팅과 실제 LAN 대기 |
| 10-J | 방화벽 교육 과정 19단원, v0.7.0 (기능 개발을 닫은 뒤 소유자가 정한 예외) | Completed (2026-12-31) |
| 08 | Red Team / Blue Team Integration Validation | Planned. 두 제품을 약 한 달 따로 사용한 뒤 시작 |
| 09 | Final Security & Regression | Planned |
| 10 | AI-Integrated Product Release | Planned |

v0.3.0은 AI 기능이 없는 독립형 제품 기준선입니다. 단계별 커밋과 AI 브랜치 계획은 `DEV_LOG.md`, 단계별 검증 수치(날짜·커밋별)는 `VERIFICATION.md`에 있습니다.

## 0. v0.2.1 VMware 통합 검증 요약 (2026-12-06)

환경: VMware VM, Ubuntu 22.04.5, 커널 6.8.0-149, 2 vCPU / 3.8 GB RAM, Python 3.10.12, nftables 1.0.2, Suricata 6.0.4, dnsmasq 2.91(no-nftset), wireguard-tools + 커널 모듈, 관리 NIC `ens32` 1개(<VM>/24). 설치본 `/opt/fac` = 개발 소스(차이 없음), `fac.service` active/enabled, HTTPS 로그인 확인.

| 테스트 | 결과 |
|---|---|
| `pytest tests` (root, 커널·Lab·GUI e2e 포함) | **417 passed, 5 skipped, 0 failed** (최종 3회 중 1회는 `test_reports_period_kpis_toplists_exports` 1건 실패 → 같은 모듈 재실행 2회 9/9 통과, 아래 참고) |
| `FAC_EDU_LAB=1` 교육 e2e (실습 30개 + 엔진 실습 + 레슨 23개 한/영) | **52 passed** (부하가 큰 동시 실행에서 `udp-state` 1건 일시 실패 → 단독 재실행 통과) |
| 콘텐츠 (`tests/test_content.py`, node 필요) | 187 passed |
| UI 감사 `tests/e2e/ui_audit.py` (31화면 × 한/영 × Light/Dark × 1440/1024/390px = 372뷰) | 콘솔·API 오류 0, 잘림 0, 가로 넘침 0. 대비 미달은 장식 기호(→, ●, 줄번호)와 4.1~4.5:1의 작은 라벨 일부만 남음 |
| `run.sh --doctor` | 정상 31, 경고 0, 실패 0 |

skip 5개: `FAC_EDU_LAB=1` 전용 3개(test_edu_labs, test_edu_seclabs, test_edu_smoke 첫 ping → 위 교육 e2e에서 별도 실행해 통과), `test_dns_learning_fills_app_set_and_blocks`(Ubuntu dnsmasq no-nftset), 콘텐츠 신선도 1개(root PATH에 node 없음 → 일반 사용자로 실행해 187 passed).

불안정 테스트: `tests/e2e/test_gui_engines.py::test_reports_period_kpis_toplists_exports`는 분석 샘플러가 상위 목록 6개를 채웠는지에 의존합니다(단독 실행 시 데이터 부족으로 실패, 모듈 전체 실행 시 통과). 제품 결함이 아니라 테스트 데이터 타이밍 문제로 판단해 그대로 두었습니다. (v0.4.5에서 고쳤습니다. 시험용 트래픽을 두 샘플 사이에 흘려야 하는데 첫 샘플 전에 흘리고 있었습니다.)

v0.2.1에서 고친 실환경 오류는 `CHANGELOG.md` [0.2.1] 참고 (nft 1.0.2 집합 조회, Suricata 6 앱 룰, dnsmasq nftset 미지원, wireguard-go 이름, Suricata 소켓 경로 길이, doctor 오탐 3건, UI 9건).

## 1. 한눈에 보기

| 영역 | 상태 |
|---|---|
| 방화벽 코어 (nftables 정책·객체·NAT, conntrack, 시뮬레이터) | **실제 커널에서 검증** |
| 통합 적용 파이프라인 (7개 엔진 검증→적용→확인/자동 롤백, +60초 연장, 충돌 복구) | **실제 커널에서 검증** |
| Suricata IDS + 능동 차단, 앱 제어, 분석·보고서 | **Lab에서 실제 Suricata로 검증**, 인라인 NFQUEUE IPS는 VMware VM의 Lab에서 확인(V16). 실제 LAN에서는 미검증 |
| DNS 필터, WireGuard, QoS, 인터페이스·라우팅 롤백 | **Lab에서 실제 엔진으로 검증**, 커널 WireGuard·VLAN·fq_codel은 VMware 필요 |
| 관리 GUI v2 (위협 센터, 엔진 화면, 실시간 토폴로지, 패킷 흐름, NAT 맵) | **Playwright e2e 통과**, 한/영 × Light/Dark 전 화면 확인 |
| 교육 (방화벽 교육 과정 19단원, 실습 31개, 레슨 23개, 용어집 80개) | **실습 전부 실제 Lab e2e 통과** |
| 설치·진단 (`install.sh --with-all`, `--uninstall`, `run.sh --doctor`) | 컨테이너에서 실행 검증, systemd·재부팅은 VMware 필요 |

## 2. 테스트 결과 (클라우드 Ubuntu 24.04 컨테이너, root, kernel 6.18)

```
./run.sh --test                                   → 418 passed, 3 skipped (FAC_EDU_LAB=1 전용)
FAC_EDU_LAB=1 pytest tests/e2e/test_edu_seclabs.py tests/e2e/test_edu_labs.py → 38 passed (실제 Lab)
```

| 묶음 | 개수 | 내용 |
|---|---|---|
| 백엔드 단위 (모델·컴파일러·파서·시뮬레이터·각 엔진) | 105 | 순수 함수, 설정 생성기, 파서 |
| API | 9 | 인증, CSRF, CRUD, DNS API |
| 커널 통합 (Lab) | 39 | 방화벽, Suricata, 앱 제어, DNS, WireGuard, QoS, 라우팅 |
| **엔진 교차 통합** | 10 | 전 엔진 동시 적용 → 실효 확인 → 수동/자동 롤백 시 모든 엔진 원상 복구, 중간 실패 주입, 멱등성, 재시작·충돌 복구 |
| 보안 회귀 | 33 | 코드 리뷰에서 찾은 25건 수정 사항 |
| GUI e2e | 22 | 전 화면 오류 0, 엔진 화면 실데이터, 차단/해제, QoS 실측, 적용 흐름 |
| 교육 e2e + 콘텐츠 | 200 | 콘텐츠 스키마 187, 교육 화면 13 (+ 실제 Lab 실습 38은 opt-in) |

## 3. 성능 (Lab 대상)

| 측정 | 결과 |
|---|---|
| 전 엔진 최초 적용 (Suricata 기동 포함) | 2.6초 |
| 동일 설정 재적용 (재시작 없음) | 0.19–0.21초 |
| 적용 후 전 엔진 롤백 | 2.2초 |
| `/api/dashboard` / 세션 2000개 시 | p50 49ms / 86ms |
| `/api/sessions` (세션 2000개, 685KB) | p50 127ms |

## 4. 기능별 검증 상태

**클라우드** = 실제 엔진/커널로 검증 · **부분** = 코드+단위 테스트, 대체 경로만 검증 · **VMware** = VM에서 검증 필요

| 영역 | 기능 | 상태 |
|---|---|---|
| 방화벽 | 존·정책·객체·NAT, 원자적 적용, 확인/자동 롤백 | 클라우드 |
| 방화벽 | 부팅 시 복원(`FAC_RESTORE_ON_START`), 재부팅 지속성 | VMware |
| IDS | Suricata AF_PACKET, `suricata -T` 검증, 룰 핫 리로드, EVE 수집, 웹 공격·C2 탐지 | 클라우드 |
| IPS | 능동 차단(출발지/목적지 집합, 타임아웃, 보호 주소) | 클라우드 |
| IPS | NFQUEUE 인라인 드롭, fail-open | **VMware** (이 커널에 nft_queue 없음, 대체 경고 확인) |
| IPS | ET Open 룰셋 다운로드·메모리 | **VMware** (프록시 차단, 실패 처리 확인) |
| 앱 제어 | IP/SNI/DNS 학습 차단, 모니터 모드, nDPI 보고서 | 클라우드 |
| 앱 제어 | 실제 인터넷 앱(YouTube, QUIC 차단) | VMware |
| DNS 필터 | 범주·사용자 목록, 우회 리다이렉트, DoT 차단, 통계 | 클라우드 |
| DNS 필터 | 호스트 `fac-dnsmasq.service`, 실제 목록 URL, 세이프서치 | 부분 / VMware |
| WireGuard | 키·피어·원격 사용자 실제 터널·롤백 (wireguard-go) | 클라우드 |
| WireGuard | 커널 모듈, 휴대폰/노트북 클라이언트 | VMware |
| QoS | HTB 송신·IFB 수신 셰이핑 실측, 클래스 통계, 롤백 | 클라우드 (pfifo·u32 대체 사용) |
| QoS | fq_codel / cake / flower | VMware |
| 네트워크 | 주소·MTU·라우트 변경, 검증, 자동 롤백 | 클라우드 |
| 네트워크 | VLAN, 관리 주소 보호(실제 NIC), netplan 공존 | VMware |
| 분석 | 샘플러, 상위 N, 위협 피드, 보고서 HTML/CSV | 클라우드 |
| 분석 | 24시간·7일 장기 보존, 1만+ 세션 부하 | VMware |
| 설치 | `--with-all`, 재실행 멱등, `--uninstall [--purge]`, `--doctor` | 클라우드 |
| 설치 | systemd 유닛 기동·자동 시작 | VMware |

VMware 검증 절차: `docs/USER_ACTIONS.md` §4 (V1~V24), 세부 단계 `docs/dev-notes/security-engines.md` §5, `docs/dev-notes/network-engines.md` §4.3.

## 5. 보안 리뷰 (v0.2.0)

코드 리뷰로 25건을 찾아 모두 수정하고 회귀 테스트를 추가했습니다 (`docs/dev-notes/qa.md` §3). 주요 항목:
- 패킷 캡처 필터를 통한 tcpdump 옵션 주입(루트 명령 실행 가능) 차단
- 사용자 Suricata 룰의 lua 스크립트·파일 읽기/쓰기 키워드 금지
- WireGuard 개인키 API 노출 차단, 키·주소 필드 줄바꿈 주입 차단
- DNS 목록 URL 가져오기 SSRF·크기 제한
- 능동 차단이 방화벽·게이트웨이·관리 주소를 막지 않도록 보호
- 확인 타이머·연장 경쟁 상태, 좀비 프로세스, 처리량 이중 집계 수정
- 앱 제어 DNS 경보가 클라이언트를 격리하던 오류 수정(앱 집합에는 서버 주소만)

### 5.1 Security Assurance (2026-12-10)

공통 보안 검사 10개 분야를 실제 도구로 실행했습니다: Bandit, Semgrep, pip-audit, Gitleaks, OWASP ZAP, ClamAV, TShark, strace, SHA-256, pytest. 결과와 한계는 `docs/SECURITY_ASSURANCE_REPORT.md`(내부)와 `docs/SECURITY_AND_TRUST.md`(공개)에 있고, 콘솔 **시스템 › 보안 검증**과 `/trust.html`에도 같은 내용이 나옵니다.
- 수정(8건): SA-01 보안 헤더, SA-02 로그인 시도 제한, SA-03 사용자 이름 시간차, SA-04 기본 비밀번호(High), SA-05 Swagger CDN, SA-06 root PATH, SA-12 캡처 다운로드 500 오류, SA-13 Lab 상태 동시 요청 500 오류
- 검증 대상 커밋 `a96266f`. v0.3.0은 여기에 버전 문자열·보안 검증 화면 문구·모바일 CSS만 더했습니다(`VERIFICATION.md`)
- 위험 수용: SA-07 CSP 인라인 스타일, SA-08 자체 서명 TLS, SA-09 API 스키마 공개, SA-11 단일 역할
- 환경 위험: SA-10 OS 보안 업데이트 대기(python3.10), Suricata 6.0.4
- 설치본 `/opt/fac` 반영: 2026-12-10 v0.3.0 설치, 릴리스 SHA-256 목록과 468개 파일 일치(`VERIFICATION.md` §설치본 반영 검증)

## 6. 알려진 제한

- (v0.4.3) 호스트 적용, 자동 롤백, 재부팅, 실제 NIC는 실제 장비에서 확인하지 않았습니다.
- (v0.4.3) 첫 화면이 v0.4.2보다 약 60~76 ms 늦게 그려지고, 숨겼던 탭이 다시 보이면 요청이 한꺼번에 몰립니다(개발 VM 측정).
- (v0.4.3) 확인·롤백·연장은 차례로 처리하므로, 앞의 요청(예: "+60초")이 서버 응답 없이 멈추면 뒤에 누른 확인이나 롤백은 그 요청이 끝날 때까지 보내지지 않습니다. 쓰기 요청에는 시간 제한이 없습니다. 이때도 서버가 기한에 자동으로 롤백합니다(출시 뒤 검토에서 확인, 다음 버전 후보).
- (v0.4.2) 브라우저 탭마다 로그인해야 합니다. 새로고침은 화면 파일을 매번 확인하므로 이전보다 느립니다.
- (v0.4.2) FAC가 관리 NIC의 주소를 직접 설정한 장비에서 FAC가 뜨지 않으면 콘솔로만 복구할 수 있습니다(적용 전에 경고).
- (v0.4.2) 서머타임이 있는 지역에서는 전환 뒤 다음 적용까지 시간 규칙이 1시간 어긋납니다.
- 능동 차단은 반응형이라 첫 공격 요청은 통과합니다. 첫 패킷부터 막으려면 VM에서 인라인 IPS(NFQUEUE)를 사용하세요.
- ECH 또는 QUIC 사용 시 SNI 기반 앱 식별이 어렵습니다(`block_quic` 옵션 제공).
- 사용자 Suricata 룰은 성능에 큰 영향을 줄 수 있습니다(관리자 전용 기능).
- 세션 조회 비용은 conntrack 크기에 비례합니다(2000개에서 127ms). 1만 개 이상은 VM에서 측정이 필요합니다.
- v0.1 형식의 인라인 WireGuard 개인키는 API에서는 가려지지만 설정 저장소에는 남아 있습니다. 해당 값을 지우면 0600 키 파일 방식으로 전환됩니다.
- 실습 Lab의 방화벽 로그는 커널 로그를 공유하므로 같은 머신의 다른 Lab 로그가 섞일 수 있습니다.
- (v0.2.1) ET Open 사용 시 2 vCPU VM에서 검증(`suricata -T`)만 약 140초, 적용 전체 약 130초 이상 걸리고 Suricata가 약 720 MB를 사용합니다. 검증 제한 시간은 180초이므로 더 느린 VM에서는 vCPU를 늘리세요. RAM 4 GB 이상 권장.
- (v0.2.1) Ubuntu 22.04: dnsmasq가 nftset 없이 빌드되어 앱 제어 DNS 학습이 동작하지 않습니다(경고 표시). Suricata 6.0은 bittorrent-dht 등 일부 앱 프로토콜 룰을 생략합니다.
- (v0.2.1) 매우 부하가 큰 상태에서 교육 실습의 conntrack 조회가 늦어 검증이 한 번 실패할 수 있습니다(“다시 검증”으로 통과).

- (07단계 개발 브랜치) AI 탑승은 실습 Lab만 다룹니다. 설치된 서비스에서는 `FAC_AGENT_USER`와 root 소유의 프로그램 파일이 필요합니다(`docs/AI_AGENT_BOARDING.md`).
- (09-A) 구독 로그인으로 여러 사람이 쓰거나 배포하는 것은 확인된 사용 방식이 아닙니다. API 키 로그인은 검증하지 못했습니다. 실제 사용량 한도와 세션 중 로그인 만료도 시험하지 못했습니다(`docs/SECURITY_AND_TRUST.md` A11, A12).

## 7. 다음 단계 (제안)

현재 우선순위는 [NEXT.md](NEXT.md)와 [docs/ROADMAP.md](docs/ROADMAP.md)를 봅니다. 아래는 이전에 적어 둔 후보입니다.

1. VMware 검증 V1~V24 실행 후 아래 표에 기록
2. 다중 사용자·역할(관리자/학습자)
3. 리비전 간 구조적 비교, 정책 사용 현황(미사용/신규) 배지
4. 위협 인텔 목록(Spamhaus DROP 등) 자동 갱신과 라이선스 표기
5. 강사 모드(학생 진행 현황, IP 마스킹)
6. AI 탑승: `v0.4.0-local.1`을 직접 사용하며 `docs/USER_FEEDBACK.md`에 기록. Python 3.10 보안 업데이트는 별도 진행. Scout와의 연동(08단계)은 두 제품을 약 한 달 직접 사용한 뒤 진행

## 8. VMware 검증 기록

판정: ✅ 실제 검증 · 🟡 격리 Lab(네임스페이스)에서 검증, 실제 NIC/클라이언트 미검증 · ☐ 미검증(사용자 작업 필요) · ❌ 실패

| # | 항목 | 결과 | 2026-12-06 메모 |
|---|---|---|---|
| V1 | 설치·서비스 | ✅ (재부팅 자동 시작 ☐) | `install.sh` 재실행 멱등, active/enabled, HTTPS 로그인 |
| V2 | sysctl | ✅ (재부팅 후 ☐) | ip_forward=1, nf_conntrack_acct=1, `/etc/sysctl.d/90-fac.conf` |
| V3/V4 | 호스트 적용·자동 롤백 | ☐ | 관리 접속 보호를 위해 자동 실행 안 함 → `tests/vmware/verify_host_rollback.py` (USER_ACTIONS §4.1). 동일 로직 Lab ✅ |
| V5–V8 | LAN 클라이언트·기본 차단·DNAT·관리 포트 | 🟡 | Lab 통합 테스트 통과. 실제 vNIC(ens33/34/35) 없음 |
| V9–V10 | 방화벽 로그·패킷 캡처 | 🟡 | Lab/GUI e2e 통과 |
| V11 | IDS/IPS | 🟡 | Suricata 6.0.4 실제 탐지·능동 차단 (Lab) |
| V12–V14 | DNS 필터·WireGuard·QoS | 🟡 | Lab 실제 엔진 |
| V15 | 실습 콘텐츠 | ✅ | 30개 실습 전부 실제 Lab에서 검증 통과 (v0.7.0에서 31개) |
| V16 | 인라인 IPS (NFQUEUE) | 🟡 | nft_queue 사용 가능, `drop_sids` 지정 시 Nikto 요청 첫 패킷부터 차단, 일반 요청 통과 (ET Open 적재 상태 포함) |
| V17 | ET Open | ✅ | 다운로드 9.2초, 69,542개 중 53,565개 활성, Lab 로드 53,580개·실패 0. `suricata -T` 139초, RSS 약 720 MB, 전체 적용 129초 (2 vCPU) |
| V18 | 실제 인터넷 앱 제어 | ☐ | LAN 클라이언트 VM + 인터넷 경유 NIC 필요 |
| V19 | 호스트 DNS 필터 | ☐ | LAN NIC 필요. Lab 🟡. Ubuntu dnsmasq no-nftset → 앱 DNS 학습 꺼짐(경고) |
| V20 | 커널 WireGuard | 🟡 | 커널 모듈 1.0.0, Lab 원격 사용자 실제 터널. 휴대폰 클라이언트 ☐ |
| V21 | QoS fq_codel/flower + iperf3 | ✅ | leaf fq_codel, 분류기 flower, iperf3 9.5 Mbit/s (ceil 10) — Lab 경로 |
| V22 | VLAN + 자동 롤백 | 🟡 | `ens34.100` 802.1Q id 100 생성 → 미확인 시 롤백으로 제거 (Lab veth, 실제 트렁크 ☐) |
| V23 | 재부팅 복원 | ☐ | 재부팅 필요 (사용자 작업). 부팅 차단 룰셋(`fac-lockdown.service`)과 복원 뒤 상태: `verify_host_rollback.py state` |
| V24 | 세션 1만 개 | ✅ | conntrack 10,001개: `/api/dashboard` p50 304 ms, `/api/sessions` p50 362 ms (692 KB) |

검증 스크립트: `tests/vmware/verify_vm.py` (V20~V22, V24), `tests/vmware/verify_host_rollback.py` (V3/V4).
