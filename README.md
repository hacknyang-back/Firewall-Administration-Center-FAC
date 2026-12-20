<div align="center">
  <img src="docs/screenshots/readme/aegis.svg" width="120" alt="HackNyang FAC Aegis 마스코트. 은색 로봇 고양이 머리와 붉은 방패">
  <h1>HackNyang FAC Aegis</h1>
  <p><strong>Firewall Administration Center</strong></p>
  <p>Linux 커널 방화벽을 웹에서 운영하고, 정책이 실제 패킷에 남기는 결과를 직접 확인하는 보안 콘솔 겸 실습 환경</p>
  <p>
    <img src="https://img.shields.io/badge/version-v0.4.0--local.2-D7263D" alt="v0.4.0-local.2">
    <img src="https://img.shields.io/badge/Ubuntu-22.04_%2F_24.04-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 22.04 / 24.04">
    <img src="https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
    <img src="https://img.shields.io/badge/FastAPI-REST-009688?logo=fastapi&logoColor=white" alt="FastAPI">
    <img src="https://img.shields.io/badge/nftables-table_inet_fac-B3202F" alt="nftables table inet fac">
    <img src="https://img.shields.io/badge/한국어_%2F_English-Light_%2F_Dark-E87532" alt="한국어와 영어, 라이트와 다크 테마">
  </p>
  <p><a href="#주요-기능">주요 기능</a> · <a href="#아키텍처">아키텍처</a> · <a href="#화면-갤러리">화면</a> · <a href="#교육-시스템">교육</a> · <a href="#검증-기록">검증 기록</a> · <a href="#security--trust">Security &amp; Trust</a> · <a href="#개발-진행도와-로드맵">로드맵</a> · <a href="#빠른-시작">빠른 시작</a></p>
</div>

<br>

FAC는 존·주소·서비스 객체와 정책을 하나의 nftables 룰셋으로 컴파일해 Linux 커널에 적용합니다. 운영자는 콘솔에서 **어떤 규칙에 적중했는지**, **NAT가 주소와 포트를 어떻게 바꿨는지**, **적용 결과를 언제 확정해야 하는지** 확인합니다. 학습자는 같은 콘솔에서 적용 대상을 **Practice Lab**으로 바꿔, 네트워크 네임스페이스 안의 실제 트래픽으로 결과를 비교합니다.

> [!NOTE]
> **v0.3.0은 안정 기준선(Stable Baseline)입니다.** UI/UX 고도화, 기능 전수 검증, 보안 검증을 마친 **독립형 제품**이며 AI 기능은 들어 있지 않습니다. 다음 단계인 AI Agent Boarding은 이 기준선 위에서 별도 브랜치로 개발합니다([로드맵](#개발-진행도와-로드맵)). 콘솔과 설치 경로에는 제품 이름이 `HackNyang FAC`로 표시되며, Aegis는 이 제품의 마스코트입니다.

![실습 랩을 대상으로 처리량, 세션, 차단 패킷, 보안 엔진 상태, 실시간 토폴로지, 위협 스트림을 보여 주는 대시보드](docs/screenshots/readme/dashboard.webp)

## 주요 기능

| 영역 | 하는 일 | 엔진 | 상태 |
| --- | --- | --- | --- |
| 방화벽 정책 | 존 간 허용·차단·거부 정책, 위에서부터 처음 일치한 하나만 적용, 정책별 적중 카운터·로그 | nftables | 구현 |
| 존·객체 관리 | 존, 주소·서비스 객체, 참조 무결성 검사 | – | 구현 |
| 라우팅·NAT | 인터페이스·VLAN·정적 경로 변경(계획 비교 후 적용), DNAT·SNAT·마스커레이드, 변환 전후 맵 | iproute2, nftables | 구현 |
| 연결 추적 | 원래 방향과 응답 방향으로 나눈 세션 목록, 존 쌍 집계, 세션 강제 종료 | conntrack | 구현 |
| IDS/IPS | AF_PACKET 복사본 검사(IDS), NFQUEUE 인라인 검사(IPS), ET Open, 능동 차단 세트 | Suricata | 구현 (첫 공격 패킷은 IDS 모드에서 통과) |
| DNS 필터 | 범주·사용자 목록 차단, 질의 로그, 도메인 테스트 | dnsmasq | 구현 |
| 애플리케이션 제어 | 38개 앱 카탈로그, SNI·DNS·포트 기반 식별 | nftables, Suricata | 구현 (Ubuntu 22.04 dnsmasq는 nftset 미지원 → DNS 학습 꺼짐) |
| WireGuard VPN | 피어·클라이언트 설정, 핸드셰이크·전송량 | WireGuard (커널 또는 wireguard-go) | 구현 (휴대폰 클라이언트 실측 전) |
| QoS | tc HTB 클래스, IFB 수신 셰이핑, fq_codel | tc | 구현 |
| 패킷 캡처 | 인터페이스·필터 지정 캡처, pcap 내려받기 | tcpdump | 구현 |
| 위협 관리 | IDS 경보·격리·앱·DNS·방화벽 차단을 한 흐름으로, 격리 해제 | Suricata EVE, nftables | 구현 |
| 구성 관리·롤백 | 검증 → 스냅샷 → 적용 → 60초 안에 확인하지 않으면 자동 복구, 리비전 비교·복원 | 모든 엔진 공통 | 구현 (호스트 대상 롤백은 별도 NIC 장비에서 실측 전) |
| 모니터링·보고서 | 대시보드, 트래픽 추이, 방화벽·감사 로그, 기간별 보고서 | SQLite 샘플러 | 구현 |
| Learning Center | 23개 레슨, 애니메이션, 퀴즈, 실시간 엔진 버튼, 공식 레퍼런스 | – | 구현 |
| Easy Center | 미션 맵의 30개 실습(엔진·운영 실습 9개 포함), 예측 → 실행 → 검증, 배지 | Practice Lab | 구현 |
| Practice Lab | 한 VM 안에 WAN·LAN·DMZ와 인터넷 사이트 7개를 네임스페이스로 구성 | netns, veth | 구현 |
| Security & Trust | 보안 검사 10개 분야의 결과, 수정 이력, 남은 위험을 콘솔과 로그인 전 페이지에 공개 | – | 구현 (v0.3.0) |

> 별도의 "Mission Center" 메뉴는 없습니다. 미션은 Easy Center의 **미션 맵**에서 고릅니다. 역할 분리(관리자·학습자), HA·구성 동기화, 패키지(.deb/OVA)는 아직 없습니다. 전체 목록: [알려진 제한](PROJECT_STATUS.md#6-알려진-제한)

## 아키텍처

```mermaid
flowchart LR
    USER["사용자<br/>운영자 · 학습자"] -->|"HTTPS"| UI["Web Console<br/>관리 콘솔 · Easy/Learning Center<br/>빌드 없는 ES 모듈"]
    UI -->|"REST · 세션 헤더 + CSRF 헤더"| API["Backend API<br/>FastAPI · 구성 검증 · 감사 로그"]
    API --> APPLY["적용 관리자<br/>검증 → 스냅샷 → 적용 → 확인 또는 자동 복구"]
    APPLY --> ENG["Linux Security Engines<br/>nftables · iproute2 · tc · Suricata<br/>dnsmasq · WireGuard · tcpdump"]
    ENG --> STATE["실제 시스템 상태<br/>Host 커널 또는 Practice Lab 네임스페이스"]
    STATE -->|"conntrack · nft 카운터 · EVE · ip · tc 읽기"| API
    API --> STORE["후보·확정 구성과 리비전 (JSON)<br/>트래픽 샘플 (SQLite)"]
```

콘솔이 보여 주는 값은 화면이 계산한 값이 아니라 커널과 엔진에서 읽은 값입니다. 모든 외부 명령은 셸 없이 인자 목록으로 실행하며(`engine/runner.py`), FAC는 nftables의 `table inet fac`만 소유합니다. 설치형 서비스는 커널과 엔진을 다루기 위해 root로 동작합니다. [아키텍처 상세](docs/ARCHITECTURE.md)

## 화면 갤러리

아래 화면은 v0.3.0과 같은 UI로 촬영했으므로 사이드바에 이전 로고(주황 고양이)가 보입니다. 마스코트와 제품명은 v0.4.0-local.2에서 새 공식 디자인으로 바뀌었고, 화면 갤러리는 다시 촬영하지 않았습니다. 대시보드·정책·NAT·토폴로지·세션·위협 센터·실습 화면은 **2026-12-09 기능 감사의 root 실행 중 Practice Lab**에서 캡처했습니다. 그래서 주소는 Lab의 문서용 주소(203.0.113.0/24 등)이고, 하단 버전 표기는 당시 값인 v0.2.1입니다. 미션 맵과 Learning Center는 UI 고도화 결과 캡처, Security & Trust는 v0.3.0 화면입니다.

### 정책과 NAT

| 방화벽 정책 | NAT |
| --- | --- |
| [![LAN, WAN, DMZ 사이 정책 4개와 기본 차단 정책, 정책별 적중 카운터가 있는 방화벽 정책 목록](docs/screenshots/readme/policies.webp)](docs/screenshots/readme/policies.webp) | [![DNAT 포트 포워딩과 마스커레이드 규칙의 변환 전후 주소를 보여 주는 NAT 화면](docs/screenshots/readme/nat.webp)](docs/screenshots/readme/nat.webp) |

### 네트워크와 세션

| 네트워크 토폴로지 | 세션 (conntrack) |
| --- | --- |
| [![인터넷 사이트 7개와 WAN, FAC 방화벽, LAN, DMZ를 잇는 실시간 토폴로지와 존 간 세션 매트릭스](docs/screenshots/readme/topology.webp)](docs/screenshots/readme/topology.webp) | [![LAN에서 WAN으로 나간 HTTP 세션 5개의 원래 방향, 응답 방향, SNAT 변환을 보여 주는 세션 목록](docs/screenshots/readme/sessions.webp)](docs/screenshots/readme/sessions.webp) |

### 위협 대응과 실습

| 위협 센터 · IDS/IPS 처리 과정 | Practice Lab에서 IDS 경보 읽기 |
| --- | --- |
| [![Suricata 경보 4건, 격리 2건, 수집부터 차단 집행까지 IDS/IPS 처리 단계와 실시간 카운터를 보여 주는 위협 센터](docs/screenshots/readme/threats.webp)](docs/screenshots/readme/threats.webp) | [![Easy Center 실습에서 직접 일으킨 Suricata 경보의 EVE JSON 필드를 풀이하고 실습망 지도를 함께 보여 주는 화면](docs/screenshots/readme/practice-lab.webp)](docs/screenshots/readme/practice-lab.webp) |

### Security & Trust

[![검증한 커밋, 배포 빌드와의 차이, 공통 검사 10개 중 PASS 9와 ACCEPTED RISK 1, 미해결 중대 위험 없음을 보여 주는 보안 검증 화면](docs/screenshots/readme/trust.webp)](docs/screenshots/readme/trust.webp)

<details>
<summary>이전 버전에서 촬영한 화면 (v0.2.x, UI 고도화 이전)</summary>
<br>

[DNS 필터](docs/screenshots/v2-dns-dark-en.png) · [앱 제어](docs/screenshots/v2-appctrl-light-ko.png) · [QoS](docs/screenshots/v2-qos-light-ko.png) · [적용 확인 타이머](docs/screenshots/v2-apply-countdown-dark-ko.png) · [시뮬레이터](docs/screenshots/simulator-light-ko.png) · [UI 고도화 전후 비교](docs/ui/README.md)

</details>

## 교육 시스템

| 영역 | 학습 흐름 |
| --- | --- |
| **Easy Center** | 미션 맵에서 **30개 실습**을 고르고, 결과를 예측한 뒤 실행·검증합니다. 이 중 **9개**는 IDS, DNS, VPN, QoS, 자동 롤백 등 엔진 및 운영 실습입니다. |
| **Learning Center** | **23개 레슨**에서 패킷 흐름, DNS, TLS SNI 등 개념을 애니메이션·퀴즈로 익힙니다. 지원 레슨에서는 엔진을 직접 조작하고 공식 레퍼런스를 확인합니다. |
| **Practice Lab** | 한 VM 안의 Linux 네트워크 네임스페이스로 WAN·LAN·DMZ와 테스트 서버를 구성합니다. 접속 결과와 서버가 본 출발지 주소로 정책·NAT의 효과를 확인합니다. 호스트 방화벽은 건드리지 않습니다. |

| Easy Center · 미션 맵 | Learning Center |
| --- | --- |
| [![방화벽 기초, NAT, 상태와 세션, 응용 계층 트랙으로 나뉜 Easy Center 미션 맵](docs/screenshots/readme/easy.webp)](docs/screenshots/readme/easy.webp) | [![분야별 레슨을 고르는 Learning Center](docs/screenshots/readme/learn.webp)](docs/screenshots/readme/learn.webp) |

[교육 콘텐츠 사실 검증](docs/CONTENT_VERIFICATION.md)

## 검증 기록

v0.3.0까지의 검증은 **서로 다른 날짜와 커밋에서** 실행했습니다. 아래 수치를 한 빌드에 대한 한 번의 검사로 읽지 마세요. 환경은 VMware Ubuntu 22.04.5 VM(2 vCPU, 관리 NIC 1개)이며 상세 근거는 [VERIFICATION.md](VERIFICATION.md)에 있습니다.

| 단계 | 일자 · 커밋 | 결과 |
| --- | --- | --- |
| UI/UX 화면 감사 | 2026-12-09 · `6b2448e` | **372개 화면**(31개 경로 × 한/영 × Light/Dark × 화면 폭 3종) 자동 감사, 문제 120 → 0 화면 |
| 기능 전수 검증 | 2026-12-09 · `50d9a19`~`114fe70` | 기능 인벤토리 **55개** 중 **54개** 실측 검증(1개는 Ubuntu dnsmasq nftset 미지원으로 BLOCKED), 결함 **13건** 발견·수정(Critical·High 없음) |
| root 통합 테스트 | 2026-12-09 · 수정 후 2차 실행 | 백엔드(커널·Lab·엔진) **390 통과**, 3 skip · e2e(GUI·교육 실습 전체) **76/76 통과** |
| GUI/API ↔ 커널 대조 | 2026-12-09 · `08ab081` | **28/28 PASS** (재확인 실행) |
| 보안 검증 | 2026-12-10 · `a96266f` | 공통 검사 **10개 분야 모두 실행**, **PASS 9 · ACCEPTED RISK 1**, 보안 문제 **8건 수정**, OWASP ZAP 인증 스캔 HTTP 요청 **44,848건** |
| v0.3.0 릴리스 회귀 | 2026-12-10 · v0.3.0 | 바뀐 범위만 재실행: 비 root 백엔드 181 통과·0 실패, GUI·교육·Trust e2e 21 통과·1 skip |
| v0.3.0 설치 반영 | 2026-12-10 · v0.3.0 | 기존 v0.2.1 설치본에 반영. `/opt/fac` 468개 파일 SHA-256 일치, doctor 정상 32·경고 0·실패 0, HTTPS 로그인, GET API 58/58, GUI 메뉴 30/30, 설정·데이터·호스트 방화벽 변화 없음 |

**검증하지 않은 것**: 호스트 대상 적용·자동 롤백(V3/V4), 실제 NIC·VLAN 트렁크·휴대폰 VPN 클라이언트, 재부팅 후 복원, 수동 침투 테스트·외부 감사. 관리 NIC 하나뿐인 VM이라 자동화로 실행하지 않았습니다.

## Security & Trust

FAC는 보안 검사 결과를 점수 하나로 요약하지 않고, **무엇을 어떤 도구로 검사했고 무엇을 고쳤으며 무엇을 검사하지 못했는지** 공개합니다. 이 기록은 안전을 보장하는 인증이 아닙니다.

- **검증 대상**: 소스 커밋 `a96266f` (2026-12-10 00:39 KST 검사 완료). v0.3.0은 여기서 버전 문자열, 보안 검증 화면 문구, 모바일 배치 CSS만 바꾼 빌드입니다. 서버 인증·API·엔진 코드는 같습니다.
- **판정**: PASS 9, ACCEPTED RISK 1(DAST: CSP의 인라인 스타일 허용). FAIL 0, 해결되지 않은 Critical·High 위험 없음.

| 분야 | 도구 | 결과 |
| --- | --- | --- |
| 01 SAST | Bandit 1.9.4, Semgrep 1.188.0 | PASS: 경고 27건 모두 오탐 또는 의도된 동작 |
| 02 SCA | pip-audit 2.10.1 | PASS: 알려진 취약점 0 (런타임 15, 개발 25 패키지) |
| 03 비밀정보 | Gitleaks 8.30.1 | PASS: 이력·배포 트리 0건 (wg(8) 공개 예시 키 1개만 예외) |
| 04 DAST | OWASP ZAP 2.17.1 | **ACCEPTED RISK**: High 1종 오탐 확인, CSP `style-src 'unsafe-inline'` 수용 |
| 05 악성코드 | ClamAV 1.5.4 | PASS: 2,803개 파일 감염 0 |
| 06 네트워크 | TShark 3.6.2, Chrome | PASS: 외부 연결 0, 화면 32개 CSP 위반 0 |
| 07 행위 | strace 5.16 | PASS: 시스템 경로 도구만 실행, 데이터 폴더 밖 쓰기 0 |
| 08 무결성 | SHA-256 | PASS: 빌드 파일 436개 목록 |
| 09 입력 검증 | pytest | PASS: 68개 |
| 10 접근 통제 | pytest | PASS: 20개, 로그인 없이 열리는 API는 login·logout·session 3개 |

**수정한 보안 문제 (8건)**: 기본 관리자 비밀번호 제거(High, 조건부), 보안 헤더(CSP 등) 추가, 로그인 시도 제한, Swagger UI 외부 CDN 스크립트 기본 비활성, 응답 시간으로 사용자 이름 추측 차단, root 실행 시 명령 검색 경로 고정, 긴 캡처 이름 500 오류, Lab 상태 동시 요청 500 오류.

**남은 위험**: OS 패키지 보안 업데이트 대기(python3.10, 환경 위험), 자체 서명 TLS 인증서, 공개된 API 스키마, 관리자 역할 하나뿐(각각 위험 수용). DAST와 행위 관찰은 루프백만 있는 격리 네임스페이스에서 합성 데이터로 실행했으며 root 엔진 경로와 실제 호스트는 대상이 아니었습니다.

| 어디서 보나 | 위치 |
| --- | --- |
| 콘솔 | **시스템 › 보안 검증** · 로그인 전 `https://<VM-IP>:8443/trust.html` |
| 공개 보고서 | [docs/SECURITY_AND_TRUST.md](docs/SECURITY_AND_TRUST.md) (화면과 같은 데이터에서 생성) |
| 상세 보고서 | [docs/SECURITY_ASSURANCE_REPORT.md](docs/SECURITY_ASSURANCE_REPORT.md) (공격 표면, 판단 근거, 재실행 방법) |
| 공개 증거 | [frontend/data/security-trust.json](frontend/data/security-trust.json) · [frontend/data/evidence/20261210/](frontend/data/evidence/20261210/) (사용자 경로 제거, 비밀 검사 통과) |
| 검사 스크립트 | [tests/security/](tests/security/) (sudo 없이 재실행) |

원본 로그와 패킷 캡처는 일회용 테스트 세션 쿠키가 들어 있어 저장소에 올리지 않았습니다.

## 개발 진행도와 로드맵

| 단계 | 작업 | 상태 |
| --- | --- | --- |
| 01 | Core Product Development | Completed |
| 02 | Development Environment | Completed |
| 03 | Enterprise UI/UX Redesign | Completed |
| 04 | Deep Functional Audit & Remediation | Completed |
| 05 | Security Assurance & Trust Center | Completed |
| 06 | Stable Baseline Release (v0.3.0) | Completed |
| 07 | AI Agent Boarding | Completed (`feature/ai-agent-boarding`) |
| 09-A | Standalone AI Security & Regression | Completed |
| 08 | Red Team / Blue Team Integration Validation | Planned. 두 제품을 약 한 달 따로 사용한 뒤 시작 |
| 09 | Final Security & Regression | Planned |
| 10-A | Local AI Research Release | 로컬 릴리스 `v0.4.0-local.2`, 공개 배포 아님 ([기록](docs/LOCAL_RELEASE.md)) |
| 10-B | Private GitHub Backup | Completed |
| 10 | AI-Integrated Product Release | Planned |

### 다음 방향: AI Agent Boarding (개발 브랜치)

AI 에이전트가 방화벽 엔진을 대체하는 것이 아니라, 이미 검증된 FAC API와 적용·복구 체계를 **도구로 사용**하게 하는 방향입니다. v0.3.0에는 들어 있지 않으며 `feature/ai-agent-boarding` 브랜치에서 개발합니다. 구조, 설정, 한계는 [AI 탑승 문서](docs/AI_AGENT_BOARDING.md)에 있습니다.

- Claude Code, Codex 기반 에이전트를 FAC API에 연동
- 에이전트가 호출할 수 있는 도구와 권한의 범위를 제한
- 에이전트의 모든 행동을 감사 로그에 기록
- 중요한 정책 변경은 사용자 승인 후 적용, 기존 검증 → 적용 → 자동 롤백 흐름 사용
- HackNyang KSC Scout와 격리된 환경에서 Red Team / Blue Team 실증
- AI 연동 이후 보안 검사 재실행 (09-A 완료, 결과는 개발 브랜치의 [보안 검증 현황](docs/SECURITY_AND_TRUST.md))

v0.3.0 태그는 AI 연동 이전의 독립형 제품으로 돌아올 수 있는 기준점입니다. 개발 기록: [DEV_LOG.md](DEV_LOG.md)

## 빠른 시작

전용 VMware VM에서 시작합니다. **Ubuntu Server 22.04.5 LTS**는 통합 검증 환경입니다. Ubuntu Server 24.04 LTS 구성과 WAN·LAN·DMZ 어댑터 예시는 [VM 준비 안내](docs/USER_ACTIONS.md#1-vm-준비)를 참고하세요. ET Open을 쓰면 RAM 4 GB 이상을 권장합니다.

### 1. 설치와 환경 진단

```bash
git clone --branch v0.3.0 https://github.com/hacknyang-back/firewall-administration-center.git
cd firewall-administration-center
sudo ./install.sh --with-all
sudo /opt/fac/run.sh --doctor
```

`--with-all`은 Suricata, dnsmasq, WireGuard 등 선택 엔진을 함께 설치합니다. 기본 설치 경로는 `/opt/fac`, 서비스는 `fac.service`입니다. 이미 설치한 VM에서 다시 실행하면 데이터, 구성, TLS 키, 관리자 비밀번호를 그대로 둔 채 프로그램만 바꿉니다. [설치 옵션과 백업·복원](docs/RESTORE.md)

받은 파일을 확인하려면 [GitHub Release](https://github.com/hacknyang-back/firewall-administration-center/releases/tag/v0.3.0)의 `SHA256SUMS-v0.3.0.txt`로 설치본을 대조합니다.

```bash
tests/security/integrity.sh check SHA256SUMS-v0.3.0.txt /opt/fac
```

### 2. 최초 로그인

브라우저에서 `https://<VM-IP>:8443`를 열고 **`admin`**으로 로그인합니다. 기본 설치는 자체 서명 인증서를 씁니다. 새 설치에서 만든 무작위 초기 비밀번호는 VM에서 확인합니다.

```bash
sudo cat /etc/fac/initial-admin-password
```

로그인한 뒤 **시스템 › 관리자**에서 비밀번호를 바꾸고 초기 비밀번호 파일을 지웁니다. 같은 주소에서 5분 안에 로그인을 10번 실패하면 잠시 막힙니다.

> [!IMPORTANT]
> 정책을 처음 적용할 때는 상단 **적용 대상 → 실습 랩**을 고르세요. **호스트**로 적용하면 VM의 실제 방화벽과 네트워크 설정이 바뀝니다. 비상시 VM 콘솔에서 `sudo nft delete table inet fac`로 FAC 규칙만 지울 수 있습니다. 지운 뒤에는 **필터 없이 라우팅**되므로 원인을 고치고 다시 적용하세요.
>
> 확정한 구성을 복원하지 못하면 FAC는 통과 통신을 막고 관리 존의 관리 접속만 남깁니다. 화면 위쪽 경고의 **다시 시도**로 복원합니다.

### 개발 실행

```bash
pip install -r requirements-dev.txt
sudo ./run.sh --dev          # http://127.0.0.1:8080, 로그인 없음, 데이터 ./data
sudo ./run.sh --test         # 전체 테스트 (root면 커널 통합 테스트 포함)
```

API 스키마는 `/api/openapi.json`입니다. Swagger UI(`/api/docs`)는 외부 CDN 스크립트를 불러오므로 `FAC_API_DOCS=1`일 때만 켜집니다. 스크립트에서 쓸 때는 `POST /api/login` 응답의 `token`을 `X-FAC-Session` 헤더로 보내고, 값을 바꾸는 요청에는 `X-FAC-Request: 1`도 보냅니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [VM 준비와 사용자 작업](docs/USER_ACTIONS.md) · [복원 가이드](docs/RESTORE.md) | VMware 구성, 설치 옵션, 검증 절차, 데이터 백업·복원 |
| [VERIFICATION.md](VERIFICATION.md) · [기능 전수 검증](docs/verification/FUNCTIONAL_AUDIT.md) · [회귀 보고서](docs/verification/REGRESSION_REPORT.md) | 단계별 검증 결과와 증거 위치 |
| [Security & Trust](docs/SECURITY_AND_TRUST.md) · [보안 검증 상세](docs/SECURITY_ASSURANCE_REPORT.md) | 보안 검사, 수정 이력, 남은 위험 |
| [프로젝트 상태](PROJECT_STATUS.md) · [변경 이력](CHANGELOG.md) · [개발 기록](DEV_LOG.md) | 구현 현황, 버전별 변경, 단계별 개발 기록 |
| [아키텍처](docs/ARCHITECTURE.md) · [개발 노트](docs/dev-notes/) · [개발 환경](CLAUDE.md) | 적용 관리자, 엔진 연동, UI와 교육 구조, 테스트 방법 |
| [요구사항](docs/REQUIREMENTS.md) · [설계 가이드](docs/DESIGN_GUIDE.md) · [UI 고도화](docs/ui/README.md) | 제품 범위와 UI 원칙 |
| [제품 연구](docs/PRODUCT_RESEARCH.md) · [엔진 연구](docs/ENGINE_RESEARCH.md) · [레퍼런스 매핑](docs/REFERENCE_MAPPING.md) | 설계 근거와 공식 자료 |

FAC 자체 라이선스는 미정입니다. 연동 엔진은 배포판 패키지로 설치되며 각 엔진의 라이선스를 따릅니다. 언급된 제품명은 각 소유자의 상표이며 FAC는 이들과 관련이 없습니다.

<div align="center">
  <img src="docs/screenshots/readme/aegis.svg" width="40" alt=""><br><sub>Aegis가 지키는 HackNyang FAC · Product design by HackNyang</sub>
</div>
