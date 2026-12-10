# VERIFICATION — HackNyang FAC

이 문서는 v0.3.0까지 실행한 검증을 **단계별로, 실행한 날짜와 커밋 그대로** 모은 색인입니다. 각 줄의 결과는 그 커밋에 대한 것이며, 서로 다른 날짜와 커밋에서 나온 수치를 합쳐 하나의 최종 빌드 결과로 읽으면 안 됩니다.

공통 환경: VMware VM, Ubuntu 22.04.5, 커널 6.8.0-149, 2 vCPU, 관리 NIC `ens32` 1개. 관리 NIC 하나뿐이라 호스트 대상 적용은 자동화로 실행하지 않았습니다.

## 단계별 결과

| 단계 | 일자 | 대상 커밋 | 결과 | 근거 |
| --- | --- | --- | --- | --- |
| v0.2.1 VMware 통합 검증 | 2026-12-06 | `f4c186f` (v0.2.1) | root 통합 417 통과·5 skip, 교육 e2e 52 통과, doctor 정상 31 | [PROJECT_STATUS.md §0](PROJECT_STATUS.md), §8 |
| 03 UI/UX 화면 감사 | 2026-12-09 | `6b2448e` | `tests/e2e/ui_audit.py` 372개 화면(31개 경로 × 한/영 × Light/Dark × 1440/1024/390px), 문제 120 → 0 화면 | [docs/ui/README.md](docs/ui/README.md) |
| 04 기능 전수 검증 | 2026-12-09 | `50d9a19`, `2b42d35`, `08ab081`, `114fe70` | 인벤토리 55개 중 54개 실측 검증, 1개 BLOCKED(Ubuntu dnsmasq nftset 미지원). 결함 13건(AUD-01~13) 수정, Critical·High 없음 | [FUNCTIONAL_AUDIT.md](docs/verification/FUNCTIONAL_AUDIT.md), [REMEDIATION_REPORT.md](docs/verification/REMEDIATION_REPORT.md) |
| 04 root 통합 (수정 후 2차) | 2026-12-09 | `2b42d35` 수정 반영 | 백엔드(커널·Lab·Suricata·dnsmasq·WireGuard·QoS) 390 통과·3 skip, e2e(GUI·교육 실습 전체) 76/76 | [REGRESSION_REPORT.md](docs/verification/REGRESSION_REPORT.md), `docs/verification/evidence/root-20261209-2309/` |
| 04 GUI/API ↔ 커널 대조 | 2026-12-09 | `08ab081` | 28/28 PASS, Lab 정리 후 남은 네임스페이스 0 | `docs/verification/evidence/root-20261209-2309-recheck/` |
| 05 보안 검증 | 2026-12-10 | `a96266f` | 공통 검사 10개 분야 실행, PASS 9·ACCEPTED RISK 1, 보안 문제 8건 수정, ZAP 인증 스캔 요청 44,848건, 비 root 백엔드 419개 중 367 통과·0 실패·52 skip, GUI·교육·Trust e2e 21 통과·1 skip | v0.3.0 태그의 `docs/SECURITY_AND_TRUST.md`, [SECURITY_ASSURANCE_REPORT.md](docs/SECURITY_ASSURANCE_REPORT.md) |
| 09-A AI 보안과 회귀 (개발 브랜치) | 2026-12-10 | `20d6190` | 아래 [09-A](#09-a-독립형-제품의-ai-보안과-회귀-2026-12-10-개발-브랜치) | [SECURITY_AND_TRUST.md](docs/SECURITY_AND_TRUST.md) |

## v0.3.0 릴리스와 검증 커밋의 관계

- **보안 검사 대상**: `a96266f` (2026-12-10 00:36 커밋, 00:39 검사 완료). 공개 증거의 `frontend/data/evidence/20261210/SHA256SUMS`는 이 커밋의 파일 436개 목록입니다.
- **v0.3.0 릴리스(태그 `v0.3.0`)**: `a96266f`에 다음만 더한 빌드입니다.
  - 제품 파일 3개: `backend/fac/__init__.py`(버전 0.3.0), `frontend/js/pages/trust.js`(보안 검증 화면의 "배포 빌드" 문구), `frontend/css/app.css`(보안 검증 화면 모바일 1열 배치)
  - 생성된 공개 데이터(`frontend/data/`), 문서, 스크린샷, `VERSION`, 테스트·검사 스크립트
  - 원격 `master`의 문서 커밋 4개 병합(README, `docs/RESTORE.md`, `.gitignore`, 테스트 skip 조건)
- 제품 파일 목록은 `tests/security/build_trust_data.py`가 `git diff`로 계산하고, 검토 목록(`assessment.json`)과 다르면 공개 데이터를 만들지 않습니다.
- 릴리스 전체 파일의 SHA-256 목록은 GitHub Release의 `SHA256SUMS-v0.3.0.txt`입니다. 검증 커밋 목록과 섞어 쓰지 않습니다.

## v0.3.0 릴리스 회귀 (2026-12-10)

전체 root 테스트와 전체 보안 검사는 다시 실행하지 않았습니다. 바뀐 범위(버전 문자열, 보안 검증 화면, 문서, 병합된 테스트 skip 조건)에 해당하는 검사만 실행했습니다.

| 검사 | 결과 |
| --- | --- |
| 비 root 백엔드 전체 `pytest tests/backend` | 181 통과, 0 실패, 52 skip(root·커널 필요). 05단계보다 26개(보안 회귀)·1개(`test_version`) 늘어난 수 |
| GUI·교육·Trust e2e (`test_gui_smoke.py`, `test_edu_smoke.py`, `test_trust.py`) | 22개 중 21 통과, 1 skip(root·실제 Lab 필요) |
| 공개 대상 비밀정보 검사 (Gitleaks, 원격 `master` 이후 커밋 범위와 릴리스 트리) | Gitleaks 8.30.1: 원격 `master` 이후 커밋 범위와 릴리스 트리 모두 0건. 추가로 키·pcap·`.env`·사용자 데이터 파일 0개. 기능 감사 증거(`docs/verification/evidence/`)의 테스트 로그에는 개발 VM의 홈 경로, 호스트명, 관리망 주소(192.168.111.0/24, 이미 v0.2.1 문서에 공개)가 있으며 비밀정보는 없음 |

## 설치본 반영 검증

2026-12-10 04:02 KST, 기존 v0.2.1 설치본에 릴리스 압축 파일(`git archive v0.3.0`)에서 `install.sh --skip-packages`로 반영했습니다(apt 미실행, OS 패키지 변경 없음, 설치 전 `/etc/fac`·`/var/lib/fac` 백업).

| 확인 | 결과 |
| --- | --- |
| 설치본 무결성 | `/opt/fac`와 `SHA256SUMS-v0.3.0.txt`: 468개 중 다른 파일 0, 이전 버전이 남긴 파일 0 |
| 서비스 | `fac.service` active/enabled, `/api/session` 버전 0.3.0 |
| Doctor | 정상 32, 경고 0, 실패 0 |
| HTTPS 로그인·API | 로그인 200, 매개변수 없는 GET API 58/58, 로그아웃 200 |
| GUI | 메뉴 30/30 콘솔 오류 없이 표시, API 실패 0. Security & Trust 콘솔·공개 `/trust.html` 모두 검사 16행, 버전 불일치 경고 없음 |
| 보존 | 설치 전후 같음: 설정·데이터 파일 해시, `/etc/fac`, 리비전 수, 인터페이스, 경로, ip_forward, 서비스 상태 |
| 호스트 방화벽 | nftables 룰셋이 설치 전후 모두 비어 있음(확정된 호스트 구성 없음). FAC가 호스트 방화벽을 바꾸지 않음 |

릴리스: [v0.3.0](https://github.com/hacknyang-back/firewall-administration-center/releases/tag/v0.3.0) (첨부 파일 해시를 내려받아 다시 확인함).

## 07 AI Agent Boarding (2026-12-10, 개발 브랜치)

실행 위치는 이 VM의 비특권 네임스페이스 안 실제 Lab(nftables, conntrack, Suricata)입니다. 제공자는 이 VM에 로그인된 실제 CLI 계정으로 호출했습니다. 설치된 서비스(`/opt/fac`)에는 반영하지 않았습니다.

| 확인 | Claude Code 2.1.340 | Codex CLI 0.174.0 |
| --- | --- | --- |
| 연결, 도구 호출, 화면 표시 | 확인 | 확인 |
| 제안 → 승인 → 적용 → 재관측 | 확인 (IDS 켜기, 주소 차단) | 확인 (IDS 켜기, 주소 차단) |
| Mission 01 | 통과. 탐지 1232 ms, 10분 차단, 서비스 3개 유지 | 통과. 탐지 1118 ms, 1분 차단, 서비스 3개 유지 |
| 응답 중 AI 중지 | 0.14초, 남은 프로세스·폴더 없음 | 호출 한도 초과로 자동 종료 확인 |

Codex의 Mission 01은 앞서 두 번 통과하지 못했습니다. 한 번은 도구 호출 한도(10회)에 걸렸고, 한 번은 센서가 진단 요청을 탐지하지 못해 FAC가 라운드를 실패로 기록했습니다. 두 번째 경우는 서버만 다시 시작해 이전 Lab의 Suricata가 남아 있던 검사 환경에서 일어났고, Lab까지 정리하도록 실행기를 고친 뒤에는 탐지됐습니다.

| 공통 확인 | 결과 |
| --- | --- |
| 중지 후 이전 토큰 | 도구·설정·적용 API 모두 401 |
| 사용자 조작권 회수 | AI의 제안 거부, 관측은 유지 |
| 실험 중지, 기준 상태 복원 | 활성 차단 해제, 설정 해시 일치, 서비스 이상 없음 |
| 전부 차단하는 정책 승인 | FAC가 서비스 중단을 감지해 자동 롤백 (실제 Lab 테스트) |
| 비 root 회귀 `tests/backend tests/test_content.py` | 398 통과, 0 실패, 57 skip(root·커널 필요) |
| `test_agent.py` + 실제 Lab | 35 통과, 0 실패 |
| e2e 전체 | 33 통과, 0 실패, 7 skip(root·실제 Lab 필요) |

### root 환경 검증 (2026-12-10, 저장소 소유자가 직접 실행)

`sudo tests/agent/verify_root.sh guru claude`와 `... guru codex`를 커밋 `e6ffc56`의 작업 트리에서 실행한 결과입니다. 원본 출력은 보관하지 않았고, 소유자가 전달한 결과를 그대로 옮겼습니다.

| 확인 | Claude Code | Codex CLI |
| --- | --- | --- |
| 전체 결과 | PASS, 8/8 | PASS, 8/8 |
| 실제 계정 인증과 실제 AI 응답 | PASS | PASS |
| HTTPS를 통한 fac-mcp 도구 호출 | PASS | PASS |
| AI 프로세스 권한 | UID 1000, root 아님 | UID 1000, root 아님 |
| 중지 후 프로세스·임시 폴더 | 남지 않음 | 남지 않음 |
| Lab 기준 상태 복원 | PASS | PASS |

이 검증은 `/opt`에 만든 **임시 root 소유 인스턴스**(포트 18444, 별도 Lab)에서 했습니다. 설치된 서비스 `/opt/fac`에 STEP 07 기능을 배포한 결과가 아닙니다. 같은 날 `/opt/fac`의 소유권과 쓰기 권한도 소유자가 수정했고, root가 아닌 소유자 0개, group/other 쓰기 가능 0개, 서비스 active/enabled를 확인했습니다.

### 화면 조작 검증과 설치 예행연습 (2026-12-10)

- `tests/agent/ui_check.py`로 AI 탑승 센터의 실제 버튼을 조작했습니다(비특권 네임스페이스의 실제 Lab, 실제 제공자). 두 제공자 모두 연결 확인, 제안 → 승인 → 확정, 사용자 모드의 제안 거부, 응답 중 AI 중지(Claude 0.18초, Codex 0.51초), 실험 중지, 기준 상태 복원을 통과했고 콘솔 오류는 없었습니다.
- Codex의 첫 시도에서는 "탐지 전용" 지시가 Lab의 자동 대응 설정과 맞지 않는다며 AI가 제안을 보류했습니다. 지시문을 고친 뒤 통과했습니다.
- `tests/agent/install_dev.sh`를 설치된 v0.3.0의 복사본으로 격리 환경에서 예행연습했습니다: 설치 실패 시 v0.3.0 자동 복귀, 정상 설치, 수동 복귀를 확인했습니다. 이때 느슨한 umask에서 pip 파일에 group 쓰기 권한이 생기는 결함을 찾아 `install.sh`를 고쳤습니다.

확인하지 않은 것: `/opt/fac` 설치본에서의 동작(`sudo tests/agent/install_dev.sh` 실행 전), 실제 사용량 한도·로그인 만료(모의 응답만), root 통합 테스트 전체.

## 09-A 독립형 제품의 AI 보안과 회귀 (2026-12-10, 개발 브랜치)

대상 커밋 `20d6190`. 아래는 모두 이 커밋에서 새로 실행한 결과입니다. 검사 항목, 발견 사항, 증거는 [SECURITY_AND_TRUST.md](docs/SECURITY_AND_TRUST.md)에 있습니다.

| 확인 | 결과 |
| --- | --- |
| 실제 Claude Code 2.1.340, Codex CLI 0.174.0 (`tests/agent/live_check.py`, 실제 Lab) | 각 25/25 통과: 화면 조작 전체, 관측 데이터 속 지시문, CLI와 FAC 강제 종료, 실제 연결 차단과 복구, 동시 시작, 로그인 없음 |
| AI 탑승 테스트 + 실제 Lab (비특권 네임스페이스) | 64 통과, 0 실패 |
| 백엔드·교육 콘텐츠 회귀 (비 root) | 426 통과, 0 실패, 58 skip(root·커널 필요) |
| 설치본 `/opt/fac` (v0.3.0) 무결성 | 릴리스 목록 468개 파일과 모두 일치 |
| AI 세션 중 외부 연결 | `api.anthropic.com`, `chatgpt.com`만 |

같은 코드로 확정 직전에 확인한 것(이후 바뀐 것은 검사 도구와 보안 검증 화면뿐): e2e 전체 34 통과, 0 실패, 7 skip(root·실제 Lab 필요). 화면 7개(대시보드, Lab, 정책, IDS, 감사 로그, AI 탑승, 보안 검증)를 한/영, 밝은/어두운 테마, 3개 크기로 점검한 84개 조합에서 문제 0건.

### 설치본 확인에서 나온 실패와 수정 (2026-12-11)

소유자가 `install_dev.sh`를 실행한 결과 파일 일치(499개), root 권한, Doctor 정상 32개, 로그인, Lab 생성과 적용은 통과했고 **두 제공자의 AI 흐름은 실패**했습니다.

- 증상: 승인 카드가 나타나지 않아 시간 초과. 화면 기록에는 `fac-mcp did not start`(Claude)와 `exited with code 1`(Codex), 도구 호출 0건.
- 원인: 설치 경로의 결함. `install_dev.sh`가 쓰는 임시 폴더의 권한 `700`을 `install.sh`가 `/opt/fac`에 그대로 옮겨 AI 계정이 어댑터를 열 수 없었습니다. AI의 판단이나 승인 기능의 문제가 아닙니다. 검증 스크립트는 화면의 오류를 보지 않고 "AI가 제안을 보류"로 잘못 표시했습니다.
- 이전 검증에서 놓친 이유: 임시 root 인스턴스(`verify_root.sh`)는 폴더를 `755`로 따로 만들었고, 비특권 Lab은 한 계정만 쓰며, 설치 예행연습은 AI 세션까지 실행하지 않았습니다.
- 수정 뒤: 새 테스트 4개(수정 전 모두 실패), AI 탑승 테스트 68 통과·6 skip, 격리된 실제 Lab에서 두 제공자의 제안 → 승인 → 확정 → 중지 → 복원 통과. 이 Lab에는 ET Open 규칙이 없어 아래 두 번째 문제는 드러나지 않았습니다.

**권한을 고친 설치본의 두 번째 점검 (00:38, `install_dev.sh --ui`)**: 실패

| 확인 | Claude Code | Codex |
| --- | --- | --- |
| 연결 확인 | 통과 | 통과 |
| 실제 도구 호출과 제안, 승인 전 변경 없음 | 통과 (도구 호출 4회) | 실행 못 함 |
| 승인 → 적용 → 확정 → 중지 → 복원 | **실패**: 적용이 120초 안에 끝나지 않음 | 실행 못 함: Claude의 변경이 아직 실행 중이라 세션 시작이 거부됨 |
| 호스트 방화벽·네트워크·설정·기존 데이터 유지, Lab·세션 폴더 정리 | 통과 | 통과 |

- 원인: 제품 결함(SA-25). 설치본에는 ET Open 규칙이 있어 `suricata -T`가 약 160초 걸리는데 fac-mcp는 100초만 기다렸습니다. AI는 시간 초과를 받고 제안을 다시 보냈고, 검증 두 개가 겹쳐 더 느려졌습니다. 승인 뒤에는 같은 규칙을 한 번 더 검증했습니다. 점검 스크립트의 대기 시간도 이 규칙 집합에는 짧았습니다.
- "AI가 제안을 보류"로 표시된 두 실행은 모두 AI의 선택이 아니었습니다. 앞의 것은 어댑터 시작 실패, 이번 것은 시간 초과입니다. AI가 실제로 제안 대신 설명만 한 경우는 이 점검들에서 확인되지 않았습니다.
- 수정(`a7c98ee`): 대기 시간을 fac-mcp 240초, Codex 250초, 한 차례 360초로 늘림. 검증 중인 제안이 있으면 두 번째 제안을 거부. 통과한 같은 내용은 다시 검증하지 않음.
- 수정 뒤: 같은 종류의 규칙 53,624개를 넣은 격리된 실제 Lab에서 Claude Code 2.1.340과 Codex CLI 0.174.0이 제안 → 승인 → 적용 → 확정 → AI 중지 → 실험 중지 → 기준 복원을 모두 통과. AI 탑승·IPS 테스트 92개 통과. **고친 코드는 아직 `/opt/fac`에 설치하지 않았습니다.**

**`/opt/fac` 읽기 권한 확인** (`chmod -R go-w,a+rX`의 영향만)

- 프로그램 파일 499개는 모두 커밋 `da239b1`의 파일이고 내용이 같습니다(그 밖에는 Python이 만든 `.pyc` 53개와 `.venv`뿐). 개인키, 환경 파일, 계정 파일, 로그, 데이터베이스, 패킷 파일, `.git`은 없습니다. 이름이 걸린 것은 공개 CA 목록과 라이브러리 소스뿐입니다.
- `/etc/fac`과 `/var/lib/fac`은 `700 root`, 백업 파일은 `600 root`로 그대로이며 일반 계정으로 열리지 않습니다. 폴더 밖을 가리키는 링크는 시스템 `python3` 하나이고 setuid 파일은 없습니다.

**첫 설치에서만 나온 `routes` 차이** (`anycast fe80:: dev ens32`)

- 커널이 IPv6 포워딩이 켜진 인터페이스에 자동으로 두는 항목입니다. `install.sh`는 `net.ipv6.conf.all.forwarding = 1`을 적용하며 v0.3.0도 같습니다.
- 격리된 네임스페이스에서 재현했습니다. `all` 값은 1이고 인터페이스 값만 0이면 이 항목이 없고, 같은 값을 다시 쓰면 생기며, 한 번 더 써도 바뀌지 않습니다. 첫 설치에서만 나온 것과 맞습니다.
- 설치 전에 `ens32`의 값이 왜 꺼져 있었는지는 기록이 없습니다. 12-10 20:51에 VM이 절전에서 깨어나며 NetworkManager가 `ens32`를 다시 구성한 것이 유력하지만 추정입니다. 주소와 방화벽 규칙은 바뀌지 않았습니다.

실행하지 못한 것
- 고친 코드(`a7c98ee`)를 설치한 서비스에서 승인 뒤의 흐름과 Codex 전체 흐름(A3): 관리자 권한이 필요해 소유자가 `sudo tests/agent/install_dev.sh`로 확인해야 합니다.
- 실제 사용량 한도, 세션 중 로그인 만료, API 키 로그인.
- root 통합 테스트 전체와 나머지 화면의 전수 점검은 04단계 결과를 유지하고 다시 실행하지 않았습니다.

## 검증하지 않은 항목

- 호스트 대상 적용·자동 롤백(V3/V4), 실제 NIC·VLAN 트렁크(V5–V8), 실제 클라이언트·휴대폰 VPN(V18–V20), 재부팅 후 복원(V23)
- root 엔진 경로에 대한 DAST·행위 관찰(격리 네임스페이스 안 사용자 권한으로만 실행)
- 수동 침투 테스트, 장시간 퍼징, 외부 감사, 코드 서명
