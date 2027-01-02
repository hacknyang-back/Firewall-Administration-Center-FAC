# HackNyang FAC · Aegis · 이지스

**격리 실습에서 방화벽 규칙과 실제 HTTP 응답을 대조합니다.**

[다운로드 v0.8.0](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/releases/tag/v0.8.0)　·　Ubuntu 22.04 / 24.04　·　[English](README.en.md)

**빠른 시작**　전용 VM에서 설치 안내를 따라 install.sh를 실행하고 상태 진단 후 실습 모드를 선택합니다.

19단원 과정에서 기존 연결과 새 연결의 결과를 예측한 뒤 요청 번호로 기록을 맞춰 보세요.

<p align="center"><img src="docs/screenshots/readme/classroom.png" width="620" alt="HackNyang FAC · Aegis · 이지스 — 격리 실습에서 방화벽 규칙과 실제 HTTP 응답을 대조합니다."></p>

<details>
<summary><strong>설치 파일과 SHA-256</strong></summary>

#### [v0.8.0](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/releases/tag/v0.8.0) · 2027-01-01 UTC

- [fac-aegis-v0.8.0.tar.gz](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/releases/download/v0.8.0/fac-aegis-v0.8.0.tar.gz)  
  SHA-256 `82de3111fe1aae1f968c9389fd88a3f0fd7d52a2e2ee7d95a880cc2e03f1479e`

[fac-aegis-v0.8.0.tar.gz.sha256](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/releases/download/v0.8.0/fac-aegis-v0.8.0.tar.gz.sha256) · [SHA256SUMS-v0.8.0.txt](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/releases/download/v0.8.0/SHA256SUMS-v0.8.0.txt)

실행 전 받은 파일의 SHA-256을 위 값과 대조하세요.

</details>

<details>
<summary><strong>검증 결과와 한계 · 개발 기록</strong></summary>

로컬 1,080건 통과·1건 제외. 61분 9초 동안 고유 요청 2,009건을 관찰했고 브라우저와 시험 도구의 합산 메모리가 늘었습니다. 물리 NIC는 미검증입니다.

[설치·사용](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/blob/3c7a7e954b4b4bed6be267b047b821ba78d4217f9689479ab5f9e662835284d6/README.md) · [검증](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/blob/3c7a7e954b4b4bed6be267b047b821ba78d4217f9689479ab5f9e662835284d6/docs/verification/v0.8.0/README.md) · [개발 기록](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/blob/3c7a7e954b4b4bed6be267b047b821ba78d4217f9689479ab5f9e662835284d6/CHANGELOG.md) · [계획·남은 검증](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/blob/3c7a7e954b4b4bed6be267b047b821ba78d4217f9689479ab5f9e662835284d6/docs/ROADMAP.md)

</details>

---

> **상세 사용법과 개발 기록**

<div align="center">
  <img src="docs/screenshots/readme/hero.webp" width="100%" alt="HackNyang FAC Aegis. 붉은 방패를 든 둥근 고양이 마스코트와 대시보드 화면">
  <h1>HackNyang FAC Aegis (이지스)</h1>
  <p><strong>Firewall Administration Center</strong></p>
  <p>Linux 커널 방화벽을 웹에서 운영하고, 정책이 실제 패킷에 남기는 결과를 직접 확인하는 보안 콘솔 겸 실습 환경</p>
  <p>
    <img src="https://img.shields.io/badge/version-v0.8.0-D7263D" alt="v0.8.0">
    <img src="https://img.shields.io/badge/Ubuntu-22.04_%2F_24.04-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 22.04 / 24.04">
    <img src="https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
    <img src="https://img.shields.io/badge/FastAPI-REST-009688?logo=fastapi&logoColor=white" alt="FastAPI">
    <img src="https://img.shields.io/badge/nftables-table_inet_fac-B3202F" alt="nftables table inet fac">
    <img src="https://img.shields.io/badge/한국어_%2F_English-Light_%2F_Dark-E87532" alt="한국어와 영어, 라이트와 다크 테마">
  </p>
  <p><a href="#디자인-네-가지-v050">디자인</a> · <a href="#v04에서-달라진-것">v0.4</a> · <a href="#주요-기능">주요 기능</a> · <a href="#아키텍처">아키텍처</a> · <a href="#화면-갤러리">화면</a> · <a href="#교육-시스템">교육</a> · <a href="#검증-기록">검증 기록</a> · <a href="#security--trust">Security &amp; Trust</a> · <a href="#개발-진행도와-로드맵">로드맵</a> · <a href="#빠른-시작">빠른 시작</a></p>
</div>

<br>

FAC는 존·주소·서비스 객체와 정책을 하나의 nftables 룰셋으로 컴파일해 Linux 커널에 적용합니다. 운영자는 콘솔에서 **어떤 규칙에 적중했는지**, **NAT가 주소와 포트를 어떻게 바꿨는지**, **적용 결과를 언제 확정해야 하는지** 확인합니다. 학습자는 같은 콘솔에서 적용 대상을 **Practice Lab**으로 바꿔, 네트워크 네임스페이스 안의 실제 트래픽으로 결과를 비교합니다.

## v0.8.0 · 터미널과 나란히 보는 실험실

![같은 차단 정책에서 기존 연결은 HTTP 200, 새 연결은 응답 미확인. 출발 포트와 규칙 증분이 다릅니다.](docs/screenshots/readme/classroom.png)

**허용했는데 웹이 열리지 않는다면?** LAN PC의 다음 홉, 새 연결에 적용할 규칙, 서버가 본 주소와 실제 응답을 요청 번호로 대조합니다. 같은 소켓을 유지한 채 규칙을 바꾸고, 새 포트로 다시 요청합니다. 별도 설치본과 기존 방화벽은 바꾸지 않습니다.

Ubuntu 22.04의 일반 계정으로 소스 폴더에서 실행합니다. 사용자 네임스페이스·iproute2·nftables가 필요합니다. 세션 대조에는 conntrack을 사용합니다.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -c constraints.txt -r requirements.txt
.venv/bin/python scripts/classroom.py
```

임시 주소로 로그인 → LAN에서 WAN의 9000으로 예상 기록 → 터미널에서 `probe lan wan 9000` → 네 칸을 대조합니다. `exit`로 종료합니다. 열 수 없는 환경에서는 기존 FAC의 교육 과정 15단원에서 저장한 결과로 이어갑니다.

[다섯 장면](docs/education/CLASSROOM.md) · [50분 진행표](docs/education/INSTRUCTOR_GUIDE.md) · [단원별 근거](docs/education/UNIT_EVIDENCE.md) · [학생 A4 PDF](docs/education/STUDENT.pdf) · [90분 과제](docs/education/FIREWALL_PROJECT.md) · [강사용 채점표](docs/education/GRADING.md) · [검증과 한계](VERIFICATION.md#v080)

> [!WARNING]
> **이전 버전을 쓰고 있다면 v0.8.0으로 올리세요.** v0.6.0에서 적은 정책과 커널이 다르게 움직이던 곳을 고쳤습니다([점검 기록](docs/security/2026-12-27-same-as-kernel.md)). 포트를 적은 any 서비스는 올리면 그 포트로 좁아집니다. v0.4.4 이하는 특히 급합니다. 2026-12-23에 v0.4.4 전체를 보안 점검해 찾은 약점 51개를 고쳤습니다. IDS와 자동 차단, 앱 제어를 쓰고 있다면 특히 그렇습니다. 올릴 때 달라지는 동작: [업데이트 안내](SECURITY.md) · 무엇을 어떻게 고쳤나: [점검 기록](docs/security/2026-12-23-cloudflare-security-audit.md)

> [!IMPORTANT]
> **재부팅과 실제 LAN은 아직 확인하지 않았습니다.** v0.6.0의 설치, 호스트 방화벽 적용, 자동 복구, 업그레이드, 제거는 일회용 우분투 22.04와 24.04에서 확인했습니다. 재부팅, 실제 네트워크 카드, 사람들이 만드는 통신은 확인하지 못했습니다. 운영 장비에 쓰기 전에 폐기할 수 있는 VM에서 먼저 시험하세요. [나중에 확인할 것](docs/TO_VERIFY.md)

![실습 랩을 대상으로 처리량, 세션, 차단 패킷, 보안 엔진 상태, 실시간 토폴로지, 위협 스트림을 보여 주는 대시보드](docs/screenshots/readme/dashboard.webp)

## 디자인 네 가지 (v0.5.0)

위쪽 막대의 화면 모양 버튼에서 고릅니다. 고르지 않으면 지금까지와 같은 클래식입니다. 고른 모양은 그 브라우저에만 저장되고, 네 가지 모두 밝은 화면과 어두운 화면이 있습니다. 어느 모양에서도 위험, 적용 대기, 롤백까지 남은 시간이 가장 먼저 보입니다. 방화벽의 적용·확인·자동 복구는 v0.4.5와 같습니다.

| 클래식 (기본) | 엠버 |
| --- | --- |
| ![클래식 대시보드](docs/screenshots/readme/design-classic.webp) | ![엠버 대시보드](docs/screenshots/readme/design-ember.webp) |
| **아레나**: 게임 화면 같은 판과 큰 숫자 | **한 화면**: 스크롤 없이 모든 상태를 한 장에 |
| ![아레나 대시보드](docs/screenshots/readme/design-arena.webp) | ![한 화면 대시보드](docs/screenshots/readme/design-dense.webp) |

그림의 수치는 화면을 보여 주기 위한 예시 데이터입니다.

## v0.4에서 달라진 것

**v0.4.5** (2026-12-23)는 제품 전체를 보안 점검해 찾은 **약점 51개**(높음 1, 중간 9, 낮음 41)를 고친 버전입니다. 가장 크게 바뀐 것은 자동 차단입니다. IDS 경보는 패킷이 한 말을 옮겨 적은 것이라, 이제 **방화벽이 직접 본 것**(커널의 연결 기록, FAC의 DNS 기록)으로 확인한 뒤에만 막습니다. 증거가 약하면 서버를 모두에게 막는 대신 한 PC와 한 서버 사이만 끊습니다. 언제 어떤 도구로 점검해 무엇을 찾고 어떻게 고쳤는지는 [점검 기록](docs/security/2026-12-23-cloudflare-security-audit.md)에 배우는 자료로 남겼습니다.

**v0.4.4** (2026-12-23)는 공통 화면 틀을 HackNyang Shared Foundation 1.2.0으로 올리고 **좁은 화면**을 고친 버전입니다. 33개 화면 모두 320px 너비까지 옆으로 넘치지 않고, 위쪽 막대는 많아도 두 줄이며, 적용 상태와 확인 버튼이 늘 보입니다. 서버가 "+60초"에 답하지 않아도 확인과 롤백은 기다리지 않고 바로 갑니다. 클래식은 옅은 바탕 위의 흰 카드로 바뀌었습니다. 방화벽 적용·확인·자동 복구의 동작은 v0.4.3과 같습니다.

**v0.4.3** (2026-12-23)은 관리 콘솔을 HackNyang 제품 공통 화면 틀로 옮긴 버전입니다. 메뉴와 위쪽 막대가 공통 틀이 되었고, **클래식**(기본)과 **엠버** 두 모양을 각각 밝게·어둡게 고를 수 있습니다. FAC의 주황색(Firewall Orange)과 이지스 마스코트, 메뉴는 그대로입니다. 확인 대기·롤백·차단 경고는 본문 맨 위에 고정되어 휴대폰 너비에서도 확인 버튼이 보입니다. 숨긴 탭은 갱신을 멈추고, 읽기가 멈추면 이유를 보여 줍니다. 방화벽 적용·확인·자동 복구의 동작과 보안 수정은 v0.4.2와 같습니다.

**v0.4.2** (2026-12-21)는 요일을 지정한 앱 제어 스케줄과 IDS 이벤트 읽기를 고쳤습니다. v0.4.1에서 올렸다면 구성을 한 번 다시 적용하세요. 아래는 v0.4.0-local.2 이전과 비교한 전체 변화입니다.

**방화벽이 고장 났을 때의 동작을 먼저 정했습니다.** 확정한 구성을 복원하지 못하면 통과 통신을 막고, 관리 존의 관리 접속과 복구 방법은 남깁니다.

```mermaid
flowchart LR
    EDIT["후보 구성 편집"] --> CHECK["엔진별 검증<br/>바뀌는 항목 표시"]
    CHECK --> SNAP["복구 지점 저장"]
    SNAP --> APPLY["적용"]
    APPLY --> ASK{"60초 안에<br/>새 연결로 확인?"}
    ASK -->|"예"| DONE["확정<br/>리비전 저장"]
    ASK -->|"아니요"| BACK["이전 구성으로 자동 복구"]
    BACK -->|"복구 실패"| LOCK["차단 상태<br/>관리 접속만 유지"]
    BOOT["부팅"] --> LOCK
    LOCK -->|"확정 구성 복원"| DONE
```

| 영역 | 이전 | v0.4.5 |
| --- | --- | --- |
| 부팅과 복원 | FAC 서비스가 뜬 뒤 규칙을 올림 | 차단 룰셋을 먼저 올리고 확정 구성으로 바꿈. DNS·IPS 같은 보조 엔진은 실패해도 방화벽과 분리해 표시 |
| 적용 창 | 엔진별 검증 결과 | 적용 대상과 **바뀌는 항목 목록**을 함께 보여 주고, 확인은 새 연결에서만 인정 |
| 로그인 | 브라우저 전체가 세션 하나를 공유 | **탭마다 로그인**. 비밀번호를 바꾸면 다른 세션 종료 |
| 실습 | 관리자 구성과 같은 초안을 사용 | 분리된 실습 초안. "차단" 단계는 규칙 적중까지 확인해야 통과 |
| 화면의 값 | 읽지 못한 값이 0이나 정상으로 보일 수 있음 | "알 수 없음", "연결 끊김", "실제와 다름"으로 구분 |
| 앱 제어 스케줄 | 시간대에 따라 설정과 다른 시각에 동작 | 서버의 현지 요일과 시각 기준, 자정을 넘는 스케줄도 시작 요일을 따름 |
| 자동 차단 | IDS 경보에 적힌 주소를 그대로 막음 | 양쪽이 주고받은 연결인지, 그 이름이 그 서버인지 확인한 뒤 막음. 아니면 그 PC와 그 서버 사이만 끊음 |
| 네트워크 전달 | 설치할 때부터 켜짐 | 규칙을 올린 다음에 켜고, 첫 적용을 되돌리거나 지우면 원래대로 |
| 접근성 | 출발지·목적지·서비스 선택에 마우스 필요 | 키보드만으로 정책을 만들 수 있음 |
| 장기 운영 | 로그·캡처·리비전에 상한 없음 | 상한과 회전. 감사 로그는 지우지 않고 압축 |
| 화면 틀 | FAC 전용 메뉴와 상단 막대, 라이트·다크 | HackNyang 공통 틀, 클래식·엠버 × 밝게·어둡게. 숨긴 탭은 갱신 멈춤, 읽기 30초 제한과 실패 이유 표시. 휴대폰 너비 320px까지 맞음 |

| 확인한 것 | 이전 | v0.4.5 |
| --- | --- | --- |
| 백엔드·커널·보안 시험 | 497개 통과 | **649개 통과**, 실패 0 |
| 실제 Lab에서 자동으로 끝까지 실행하는 실습 | 30개 중 25개 | **30개 모두** |
| 화면 감사 | 372개 화면 | **720개 화면**(클래식 480, 엠버 240), 문제 0 |
| 대시보드 CPU (v0.4.2 대비, 2026-12-22 측정) | 150 ms/s | **60 ms/s** |
| 첫 화면 그리기 (v0.4.2 대비, 2026-12-22 측정) | 316 ms | **376 ms** (공통 틀의 CSS·JS를 더 읽어 느려짐) |
| 메모리 (v0.4.1에서 측정) | 62.8 MB | 63.0 MB |
| 새로고침 (v0.4.1에서 측정) | 약 0.6초 | 약 0.9~1.6초 (업그레이드 뒤 옛 화면 파일이 섞이지 않게 매번 확인) |

| 적용 전: 대상과 바뀌는 항목 | 적용 후: 확인 또는 자동 복구 |
| --- | --- |
| [![실습 랩에 적용하기 전에 정책 20번이 바뀐다는 목록과 엔진 7개의 검증 결과를 보여 주는 적용 창](docs/screenshots/readme/apply.webp)](docs/screenshots/readme/apply.webp) | [![확인할 때까지 남은 초를 세고, 연장·롤백·확인 버튼을 보여 주는 창](docs/screenshots/readme/confirm.webp)](docs/screenshots/readme/confirm.webp) |

전체 목록: [CHANGELOG.md](CHANGELOG.md)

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
| 구성 관리·롤백 | 검증 → 스냅샷 → 적용 → 60초 안에 확인하지 않으면 자동 복구, 리비전 비교·복원. 복원에 실패하면 차단하고 관리 접속 유지 | 모든 엔진 공통 | 구현 (**실제 호스트에서 미검증**) |
| 모니터링·보고서 | 대시보드, 트래픽 추이, 방화벽·감사 로그, 기간별 보고서 | SQLite 샘플러 | 구현 |
| 방화벽 교육 과정 | PART 5개, 19단원. 예상 → 실제 패킷 → 커널의 증거로 배움. 결과는 모두 실제로 돌려 얻은 것 | 격리된 네임스페이스, Practice Lab | 구현 (v0.7.0) |
| Learning Center | 23개 레슨, 애니메이션, 퀴즈, 실시간 엔진 버튼, 공식 레퍼런스 | – | 구현 |
| Easy Center | 미션 맵의 31개 실습(엔진·운영 실습 9개 포함), 예측 → 실행 → 검증, 배지 | Practice Lab | 구현 |
| Practice Lab | 한 VM 안에 WAN·LAN·DMZ와 인터넷 사이트 7개를 네임스페이스로 구성 | netns, veth | 구현 |
| AI 탑승 (선택) | Claude Code나 Codex CLI가 **실습 Lab만** 관측하고 방어를 제안. 변경은 관리자 승인 뒤 같은 적용·복구 흐름으로 실행 | fac-mcp (MCP) | 선택 설치 (`--with-agent`), 본인 계정 사용만 확인 |
| Security & Trust | 보안 검사 10개 분야의 결과, 수정 이력, 남은 위험을 콘솔과 로그인 전 페이지에 공개 | – | 구현 (v0.3.0) |

> 별도의 "Mission Center" 메뉴는 없습니다. 미션은 Easy Center의 **미션 맵**에서 고릅니다. 역할 분리(관리자·학습자), HA·구성 동기화, 패키지(.deb/OVA)는 아직 없습니다. 전체 목록: [알려진 제한](PROJECT_STATUS.md#6-알려진-제한)

## 아키텍처

```mermaid
flowchart LR
    USER["사용자<br/>운영자 · 학습자"] -->|"HTTPS"| UI["Web Console<br/>관리 콘솔 · Easy/Learning Center<br/>빌드 없는 ES 모듈 · HSF 공통 틀"]
    UI -->|"REST · 세션 헤더 + CSRF 헤더"| API["Backend API<br/>FastAPI · 구성 검증 · 감사 로그"]
    API --> APPLY["적용 관리자<br/>검증 → 스냅샷 → 적용 → 확인 또는 자동 복구"]
    APPLY --> ENG["Linux Security Engines<br/>nftables · iproute2 · tc · Suricata<br/>dnsmasq · WireGuard · tcpdump"]
    ENG --> STATE["실제 시스템 상태<br/>Host 커널 또는 Practice Lab 네임스페이스"]
    STATE -->|"conntrack · nft 카운터 · EVE · ip · tc 읽기"| API
    API --> STORE["후보·확정 구성과 리비전 (JSON)<br/>트래픽 샘플 (SQLite)"]
```

콘솔이 보여 주는 값은 화면이 계산한 값이 아니라 커널과 엔진에서 읽은 값입니다. 모든 외부 명령은 셸 없이 인자 목록으로 실행하며(`engine/runner.py`), FAC는 nftables의 `table inet fac`만 소유합니다. 설치형 서비스는 커널과 엔진을 다루기 위해 root로 동작합니다. [아키텍처 상세](docs/ARCHITECTURE.md)

## 화면 갤러리

모두 **v0.4.4에서 촬영한 실제 화면**입니다(2026-12-23, 클래식 모양). 격리된 Practice Lab에서 실제 nftables, conntrack, Suricata, dnsmasq에 테스트 트래픽을 흘리며 촬영했습니다. 주소는 문서용 주소(203.0.113.0/24 등)입니다.

### 정책과 NAT

| 방화벽 정책 | NAT |
| --- | --- |
| [![LAN, WAN, DMZ 사이 정책 4개와 기본 차단 정책, 정책별 적중 카운터가 있는 방화벽 정책 목록](docs/screenshots/readme/policies.webp)](docs/screenshots/readme/policies.webp) | [![DNAT 포트 포워딩과 마스커레이드 규칙의 변환 전후 주소를 보여 주는 NAT 화면](docs/screenshots/readme/nat.webp)](docs/screenshots/readme/nat.webp) |

### 네트워크와 세션

| 네트워크 토폴로지 | 세션 (conntrack) |
| --- | --- |
| [![인터넷 사이트 7개와 WAN, FAC 방화벽, LAN, DMZ를 잇는 실시간 토폴로지와 존 간 세션 매트릭스](docs/screenshots/readme/topology.webp)](docs/screenshots/readme/topology.webp) | [![LAN에서 WAN으로 나간 HTTP 세션들의 원래 방향, 응답 방향, SNAT 변환을 보여 주는 세션 목록](docs/screenshots/readme/sessions.webp)](docs/screenshots/readme/sessions.webp) |

### 위협 대응과 실습

| 위협 센터 · IDS/IPS 처리 과정 | Practice Lab에서 IDS 경보 읽기 |
| --- | --- |
| [![Suricata 경보와 격리된 주소, 수집부터 차단 집행까지 IDS/IPS 처리 단계와 실시간 카운터를 보여 주는 위협 센터](docs/screenshots/readme/threats.webp)](docs/screenshots/readme/threats.webp) | [![Easy Center 실습에서 직접 일으킨 Suricata 경보의 EVE JSON 필드를 풀이하고 실습망 지도를 함께 보여 주는 화면](docs/screenshots/readme/practice-lab.webp)](docs/screenshots/readme/practice-lab.webp) |

### 시뮬레이터와 보안 검증

| 정책 시뮬레이터 | Security & Trust |
| --- | --- |
| [![출발지와 목적지를 넣으면 어떤 정책에 걸리는지 보여 주는 정책 시뮬레이터](docs/screenshots/readme/simulator.webp)](docs/screenshots/readme/simulator.webp) | [![실행 중인 버전이 보안 검사를 한 버전과 다르다고 알리는 보안 검증 화면](docs/screenshots/readme/trust.webp)](docs/screenshots/readme/trust.webp) |

<details>
<summary>이전 버전에서 촬영한 화면 (v0.2.x, UI 고도화 이전)</summary>
<br>

[DNS 필터](docs/screenshots/v2-dns-dark-en.png) · [앱 제어](docs/screenshots/v2-appctrl-light-ko.png) · [QoS](docs/screenshots/v2-qos-light-ko.png) · [적용 확인 타이머](docs/screenshots/v2-apply-countdown-dark-ko.png) · [시뮬레이터](docs/screenshots/simulator-light-ko.png) · [UI 고도화 전후 비교](docs/ui/README.md)

</details>

## 교육 시스템

| 영역 | 학습 흐름 |
| --- | --- |
| **방화벽 교육 과정** (v0.7.0) | **PART 5개, 19단원.** "방화벽이란"부터 종합 프로젝트까지 순서대로 배웁니다. 레슨과 실습을 단원에 이어 두었고, 단원마다 실제로 돌려 저장한 명령과 결과, 흔한 오해, 면접 질문이 있습니다. |
| **Easy Center** | 미션 맵에서 **31개 실습**을 고르고, 결과를 예측한 뒤 실행·검증합니다. 이 중 **9개**는 IDS, DNS, VPN, QoS, 자동 롤백 등 엔진 및 운영 실습입니다. |
| **Learning Center** | **23개 레슨**에서 패킷 흐름, DNS, TLS SNI 등 개념을 애니메이션·퀴즈로 익힙니다. 지원 레슨에서는 엔진을 직접 조작하고 공식 레퍼런스를 확인합니다. |
| **Practice Lab** | 한 VM 안의 Linux 네트워크 네임스페이스로 WAN·LAN·DMZ와 테스트 서버를 구성합니다. 접속 결과와 서버가 본 출발지 주소로 정책·NAT의 효과를 확인합니다. 호스트 방화벽은 건드리지 않습니다. |

| 방화벽 교육 과정 · 목차 | 15단원 · 내 예상, 시뮬레이터, 실제 패킷, 증거 |
| --- | --- |
| [![PART 5개와 19단원을 순서대로 보여 주는 방화벽 교육 과정의 목차](docs/screenshots/readme/academy.webp)](docs/screenshots/readme/academy.webp) | [![같은 접속을 내 예상, 시뮬레이터, 실제 패킷, 증거의 네 칸으로 견주는 15단원](docs/screenshots/readme/academy-verify.webp)](docs/screenshots/readme/academy-verify.webp) |

수업에 쓰는 문서: [과정 설계서](docs/education/MASTER_CURRICULUM.md) · [강사용 안내](docs/education/INSTRUCTOR_GUIDE.md) · [종합 프로젝트](docs/education/FIREWALL_PROJECT.md) · [레슨과 실습의 연결표](docs/education/CONTENT_MAPPING.md) · [무엇을 어떻게 확인했나, 무엇이 틀렸었나](docs/education/EDUCATION_VERIFICATION.md)

| Easy Center · 미션 맵 | Learning Center |
| --- | --- |
| [![방화벽 기초, NAT, 상태와 세션, 응용 계층 트랙으로 나뉜 Easy Center 미션 맵](docs/screenshots/readme/easy.webp)](docs/screenshots/readme/easy.webp) | [![분야별 레슨을 고르는 Learning Center](docs/screenshots/readme/learn.webp)](docs/screenshots/readme/learn.webp) |

[교육 콘텐츠 사실 검증](docs/CONTENT_VERIFICATION.md)

## 검증 기록

검증은 **서로 다른 날짜와 커밋에서** 실행했습니다. 아래 수치를 한 빌드에 대한 한 번의 검사로 읽지 마세요. 상세 근거는 [VERIFICATION.md](VERIFICATION.md)에 있습니다.

| 단계 | 일자 · 커밋 | 결과 |
| --- | --- | --- |
| UI/UX 화면 감사 | 2026-12-09 · `6b2448e` | **372개 화면**(31개 경로 × 한/영 × Light/Dark × 화면 폭 3종) 자동 감사, 문제 120 → 0 화면 |
| 기능 전수 검증 | 2026-12-09 · `50d9a19`~`114fe70` | 기능 인벤토리 **55개** 중 **54개** 실측 검증(1개는 Ubuntu dnsmasq nftset 미지원으로 BLOCKED), 결함 **13건** 발견·수정(Critical·High 없음) |
| root 통합 테스트 | 2026-12-09 · 수정 후 2차 실행 | 백엔드(커널·Lab·엔진) **390 통과**, 3 skip · e2e(GUI·교육 실습 전체) **76/76 통과** |
| GUI/API ↔ 커널 대조 | 2026-12-09 · `08ab081` | **28/28 PASS** (재확인 실행) |
| 보안 검증 | 2026-12-10 · `a96266f` | 공통 검사 **10개 분야 모두 실행**, **PASS 9 · ACCEPTED RISK 1**, 보안 문제 **8건 수정**, OWASP ZAP 인증 스캔 HTTP 요청 **44,848건** |
| v0.3.0 릴리스 회귀 | 2026-12-10 · v0.3.0 | 바뀐 범위만 재실행: 비 root 백엔드 181 통과·0 실패, GUI·교육·Trust e2e 21 통과·1 skip |
| v0.3.0 설치 반영 | 2026-12-10 · v0.3.0 | 기존 v0.2.1 설치본에 반영. `/opt/fac` 468개 파일 SHA-256 일치, doctor 정상 32·경고 0·실패 0, HTTPS 로그인, GET API 58/58, GUI 메뉴 30/30, 설정·데이터·호스트 방화벽 변화 없음 |
| **v0.4.1 릴리스** | 2026-12-21 · v0.4.1 | 백엔드·통합 **549 통과**, 브라우저·실습 **114 통과**, 실패 0 · 화면 480개 문제 0 · 새 설치와 업그레이드를 격리 환경에서 확인 |
| **v0.4.2 릴리스** | 2026-12-21 · v0.4.2 | 백엔드·통합 **552 통과**, 브라우저·실습 **114 통과**, 실패 0 · 화면 80개 재확인 문제 0 · 배포 파일로 새 설치, v0.3.0과 v0.4.1에서 업그레이드를 격리 환경에서 확인 |
| **v0.4.3 릴리스** | 2026-12-23 · v0.4.3 | 백엔드·통합 **556 통과**, 브라우저·실습 **132 통과**, 실패 0 · 화면 720개(클래식·엠버) 문제 0 · 출시 전 검토에서 결함 2건 수정 · 새 설치와 v0.4.2에서 업그레이드를 격리 환경에서 확인 |
| **v0.4.4 릴리스** | 2026-12-23 · v0.4.4 | 백엔드·통합 **557 통과**, 브라우저·실습 **151 통과**, 실패 0 · 화면 720개(클래식·엠버) 문제 0, 320px 너비 넘침 0 · 새 설치, v0.4.3에서 업그레이드, 복구 패키지를 격리 환경에서 확인 |
| **v0.4.5 릴리스** | 2026-12-23 · v0.4.5 | 전체 보안 점검에서 찾은 약점 **51개 수정** · 백엔드·통합 **649 통과**, 브라우저·실습 **159 통과**, 실패 0 · 화면 720개 문제 0 · 새 설치와 v0.4.4에서 업그레이드를 격리 환경에서 확인 |
| **v0.5.0 릴리스** | 2026-12-25 · v0.5.0 | 화면만 변경 · 전체 시험 **821 통과**(실제 엔진과 실습 30개 포함), 실패 0 · 디자인 네 가지 화면 점검 문제 0 · 새 설치, v0.4.5에서 업그레이드, 되돌리기를 격리 환경에서 확인 · [자세히](VERIFICATION.md#v050-릴리스-검증-2026-12-25) |
| **v0.5.1 릴리스** | 2026-12-26 · v0.5.1 | 마스코트 그림만 변경 · [VERIFICATION.md](VERIFICATION.md#v051-릴리스-검증-2026-12-26) |
| **v0.6.0 릴리스** | 2026-12-27 · v0.6.0 | 정답지 채점 28,000개: 샌 것 50 → **0**, 잘못 막은 것 21 → **0**, 커널이 거절한 구성 369 → **0** · 일회용 우분투 22.04와 24.04에서 설치, 호스트 적용과 자동 복구, 업그레이드, 제거 통과 · 전체 시험 912 통과, 실패 0, 건너뜀 2 · [결과](VERIFICATION.md#v060-릴리스-검증-2026-12-27) |
| **v0.8.0** | 2027-01-02 | 전용 터미널 실험, 익명 보고서, 복구와 실측 [검증 범위](docs/verification/v0.8.0/README.md) |
| **v0.7.0** | 2026-12-31 · v0.7.0 | 방화벽 교육 과정 19단원, 새 실습 1개 · 저장한 예제 118개(명령 533개)를 다시 돌려 다른 것 0 · 전체 시험 1,072 통과, 실패 0 · 교재의 틀린 설명을 찾아 고침 · [자세히](VERIFICATION.md#v070-검증-2026-12-31) |

**검증하지 않은 것**: 재부팅 뒤 복원, 실제 LAN, 실제 NIC·VLAN 트렁크·휴대폰 VPN 클라이언트, Safari·Firefox·실제 휴대폰 화면, 다른 장비의 성능, 수동 침투 테스트·외부 감사. 할 일과 합격 기준은 [나중에 확인할 것](docs/TO_VERIFY.md)에 순서대로 적었습니다.

## Security & Trust

FAC는 보안 검사 결과를 점수 하나로 요약하지 않고, **무엇을 어떤 도구로 검사했고 무엇을 고쳤으며 무엇을 검사하지 못했는지** 공개합니다. 이 기록은 안전을 보장하는 인증이 아닙니다.

- **AI 전체 점검** (2026-12-23, v0.4.4 코드): Cloudflare의 security-audit 스킬로 점검하고 코드에서 다시 확인해 약점 51개를 v0.4.5에서 고쳤습니다. [점검 기록](docs/security/2026-12-23-cloudflare-security-audit.md)
- **v0.4.5에서 다시 한 검사** (2026-12-23): Bandit(High 0), Semgrep(바뀐 파일 68개, v0.4.4보다 늘어난 8건은 모두 문제없음), Gitleaks(전체 이력 0건), 입력 검증과 접근 통제 시험. 의존성은 v0.4.4와 같아 같은 날의 pip-audit 결과(알려진 취약점 0)를 그대로 씁니다
- **다시 하지 않은 검사**: OWASP ZAP(DAST), ClamAV, strace 행위 관찰, 실제 AI 제공자 연결. 마지막 실행은 2026-12-10입니다. 그래서 콘솔의 보안 검증 화면은 "검증한 버전과 다름"을 표시합니다.
- **마지막 전체 검사**: 2026-12-10, 커밋 `20d6190`. 공통 검사 10개 분야를 실행해 PASS 7, FIXED 2, ACCEPTED RISK 1(CSP의 인라인 스타일 허용).

| 분야 | 마지막 전체 검사 (2026-12-10, `20d6190`) | v0.4.5 |
| --- | --- | --- |
| SAST (Bandit, Semgrep) | PASS | 다시 실행 |
| 의존성 (pip-audit) | PASS | v0.4.4와 같은 의존성 (같은 날 실행) |
| 비밀정보 (Gitleaks) | PASS | 다시 실행 |
| DAST (OWASP ZAP) | ACCEPTED RISK | 미실행 |
| 악성코드 (ClamAV) | PASS | 미실행 |
| 네트워크·행위 관찰 (TShark, strace) | PASS | 미실행 |
| 무결성 (SHA-256) | PASS | 다시 실행 (새 설치, 업그레이드) |
| 입력 검증, 접근 통제 (pytest) | FIXED | 다시 실행 |

**남은 위험**: OS 패키지 보안 업데이트(python3.10, 환경 위험), 자체 서명 TLS 인증서, 공개된 API 스키마, 관리자 역할 하나뿐(각각 위험 수용), AI 제공자의 배포 조건 미확인(SA-23). DAST와 행위 관찰은 루프백만 있는 격리 네임스페이스에서 합성 데이터로 실행했으며 root 엔진 경로와 실제 호스트는 대상이 아니었습니다.

| 어디서 보나 | 위치 |
| --- | --- |
| 업데이트 안내, 취약점 신고 | [SECURITY.md](SECURITY.md) |
| 전체 점검 기록 (무엇이 약점이었고 어떻게 고쳤나) | [docs/security/](docs/security/2026-12-23-cloudflare-security-audit.md) |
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
| 07 | AI Agent Boarding | Completed |
| 09-A | Standalone AI Security & Regression | Completed |
| 10-A | Local AI Research Release (`v0.4.0-local.1`, `local.2`) | Completed ([기록](docs/LOCAL_RELEASE.md)) |
| 10-B | GitHub Backup | Completed |
| 10-C | Aegis Hardening · **v0.4.1 ~ v0.4.4 정식 릴리스** (v0.4.3: HackNyang 공통셋 화면 틀, v0.4.4: HSF 1.2.0과 휴대폰 화면) | Completed. 실제 호스트 검증 대기 |
| 10-E | 전체 보안 점검과 **v0.4.5** (약점 51개 수정, [점검 기록](docs/security/2026-12-23-cloudflare-security-audit.md)) | Completed. 실제 호스트 검증 대기 |
| 10-F | 디자인 네 가지 · **v0.5.0** (HSF 1.3.0) | Completed. 실제 호스트 검증 대기 |
| 10-H | 새 마스코트 · **v0.5.1** | Completed |
| 10-I | 적은 정책과 커널이 같은지 채점하고 깨 보기 · **v0.6.0** ([규칙](docs/RULES.md), [숫자](docs/verification/v0.6.0/README.md)) | Completed. 재부팅과 실제 LAN 대기 |
| 10-J | 방화벽 교육 과정 19단원 · **v0.7.0** ([설계서](docs/education/MASTER_CURRICULUM.md), [검증](docs/education/EDUCATION_VERIFICATION.md)) | Completed. 소유자가 정한 예외 |
| 10-K | 터미널 수업 · **v0.8.0** ([다섯 장면](docs/education/CLASSROOM.md), [실기 조건](docs/education/VM_CHECK.md)) |
| 08 | Red Team / Blue Team Integration Validation | Planned. 두 제품을 약 한 달 따로 사용한 뒤 시작 |
| 09 | Final Security & Regression | Planned |
| 10 | AI-Integrated Product Release | Planned |

### 남은 검증과 다음 작업

| ID | 항목 | 상태 |
| --- | --- | --- |
| N1 | 실제 기계에서 방화벽 적용과 복구 검증 | 일회용 우분투 22.04와 24.04에서 통과 (v0.6.0). 실제 LAN은 대기 |
| N2 | 재부팅과 장애 상황 검증 | 대기 |
| N3 | 실제 패킷 캡처 검증 | 대기 |
| N4 | 탭별 로그인의 사용성 개선 검토 (현재 방식 유지) | 사용 기록 수집 |
| N5 | 공개판 v0.3.0 후속 보안 대응 | [업데이트 안내](SECURITY.md) 게시 |
| N6 | 실사용에서 발견되는 추가 개선 사항 | 상시 |
| N7 | 첫 화면 속도 | v0.6.0에서 느린 회선의 첫 그림이 약 78 ms 빨라짐. 이 컴퓨터 안에서는 차이 없음 |
| N8 | v0.4.5의 새 차단 방식을 실제 트래픽에서 확인 | 대기 |
| N9 | HSF 1.3.0(디자인 4가지) 적용 | v0.5.0에 포함 |
| N10 | 보안 점검에서 남겨 둔 것 정리 | 예정 |
| N11 | 라이선스(Apache-2.0), 개발 기록과 발행 문 | v0.5.1에 포함 |

방화벽 판정은 그대로 두고 v0.8.0에서 전용 터미널 수업을 추가했습니다. AI 제공자 정책과 v0.3.0 별도 패치 여부는 [향후 검토 사항](docs/ROADMAP.md#향후-검토-사항-소유자-결정)입니다. 실행 순서와 명령은 [NEXT.md](NEXT.md), 완료 기준은 [ROADMAP](docs/ROADMAP.md), 진행 상황은 [GitHub Issues](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/issues)에 있습니다.

### AI 탑승 (선택 기능)

AI 에이전트가 방화벽 엔진을 대체하지 않습니다. 검증된 FAC의 적용·복구 체계를 **도구로 사용**합니다. 범위는 실습 Lab뿐이며 호스트 방화벽은 다루지 않습니다.

- 도구 12개만 호출할 수 있고, 적용 대상은 서버가 Lab으로 고정합니다.
- 변경은 사용자 승인 뒤에만 적용하고 모든 행동을 감사 로그에 남깁니다.
- **본인 컴퓨터에서 본인 계정으로 쓰는 경우만 확인했습니다.** 여러 사람이 쓰거나 다른 사람에게 배포하려면 제공자 조건을 먼저 확인하세요.

구조, 설정, 한계는 [AI 탑승 문서](docs/AI_AGENT_BOARDING.md)에 있습니다. AI가 없는 기준선은 `v0.3.0` 태그로 보존하지만, 사용은 최신 릴리스를 권합니다. 어댑터는 기본 설치에 들어가지 않습니다.

## 빠른 시작

전용 VMware VM에서 시작합니다. **Ubuntu Server 22.04.5 LTS**는 통합 검증 환경입니다. Ubuntu Server 24.04 LTS 구성과 WAN·LAN·DMZ 어댑터 예시는 [VM 준비 안내](docs/USER_ACTIONS.md#1-vm-준비)를 참고하세요. ET Open을 쓰면 RAM 4 GB 이상을 권장합니다.

### 1. 설치와 환경 진단

```bash
git clone --branch v0.8.0 https://github.com/hacknyang-back/Firewall-Administration-Center-FAC.git
cd Firewall-Administration-Center-FAC
sudo ./install.sh --with-all
sudo /opt/fac/run.sh --doctor
```

`--with-all`은 Suricata, dnsmasq, WireGuard 등 선택 엔진을 함께 설치합니다. 기본 설치 경로는 `/opt/fac`, 서비스는 `fac.service`입니다. 이미 설치한 VM에서 다시 실행하면 데이터, 구성, TLS 키, 관리자 비밀번호를 그대로 둔 채 프로그램만 바꿉니다. [설치 옵션과 백업·복원](docs/RESTORE.md)

받은 파일을 확인하려면 [GitHub Release](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/releases/tag/v0.8.0)의 `SHA256SUMS-v0.8.0.txt`로 설치본을 대조합니다.

```bash
tests/security/integrity.sh check SHA256SUMS-v0.8.0.txt /opt/fac
```

### 2. 최초 로그인

브라우저에서 `https://<VM-IP>:8443`를 열고 **`admin`**으로 로그인합니다. 기본 설치는 자체 서명 인증서를 씁니다. 새 설치에서 만든 무작위 초기 비밀번호는 VM에서 확인합니다.

```bash
sudo cat /etc/fac/initial-admin-password
```

로그인은 브라우저 탭마다 합니다. 로그인한 뒤 **시스템 › 관리자**에서 비밀번호를 바꾸고 초기 비밀번호 파일을 지웁니다. 같은 주소에서 5분 안에 로그인을 10번 실패하면 잠시 막힙니다.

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
| [NEXT](NEXT.md) · [로드맵](docs/ROADMAP.md) · [보안 정책과 업데이트 안내](SECURITY.md) | 다음 할 일, 완료 기준, 이전 버전 사용자 안내 |
| [프로젝트 상태](PROJECT_STATUS.md) · [변경 이력](CHANGELOG.md) · [개발 기록](DEV_LOG.md) | 구현 현황, 버전별 변경, 단계별 개발 기록 |
| [아키텍처](docs/ARCHITECTURE.md) · [개발 노트](docs/dev-notes/) · [개발 환경](CLAUDE.md) | 적용 관리자, 엔진 연동, UI와 교육 구조, 테스트 방법 |
| [요구사항](docs/REQUIREMENTS.md) · [설계 가이드](docs/DESIGN_GUIDE.md) · [UI 고도화](docs/ui/README.md) | 제품 범위와 UI 원칙 |
| [제품 연구](docs/PRODUCT_RESEARCH.md) · [엔진 연구](docs/ENGINE_RESEARCH.md) · [레퍼런스 매핑](docs/REFERENCE_MAPPING.md) | 설계 근거와 공식 자료 |

## 라이선스

[Apache License 2.0](LICENSE)입니다. 누구나 무료로 쓰고, 고치고, 나눠 줄 수 있습니다. 나눠 줄 때는 `LICENSE`와 [NOTICE](NOTICE)를 함께 넣고, 고친 파일에는 고쳤다고 적어 주세요. HackNyang 이름과 고양이 그림은 이 라이선스에 들어 있지 않습니다([이름과 그림](BRAND.md)).

연동 엔진은 배포판 패키지로 설치되며 각 엔진의 라이선스를 따릅니다. 언급된 제품명은 각 소유자의 상표이며 FAC는 이들과 관련이 없습니다.

<div align="center">
  <img src="docs/brand/aegis.png" width="56" alt=""><br><sub>Aegis가 지키는 HackNyang FAC · Product design by HackNyang</sub>
</div>
