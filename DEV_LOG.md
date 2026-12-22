# DEV LOG — HackNyang FAC

단계별 개발 기록입니다. 기능 단위 변경은 [CHANGELOG.md](CHANGELOG.md), 검증 수치는 [VERIFICATION.md](VERIFICATION.md)를 봅니다.

| 단계 | 작업 | 기간 | 주요 커밋·태그 | 상태 |
| --- | --- | --- | --- | --- |
| 01 | Core Product Development | ~2026-12-06 | v0.1.0, v0.2.0 `53c3611`, 태그 `v0.2.1` `f4c186f` | Completed |
| 02 | Development Environment | 2026-12-06 ~ 12-07 | VMware Ubuntu 22.04 개발 VM, 비 root 개발(`.venv`), `docs/RESTORE.md` `8fb425e`, README 쇼케이스 `4d79136` | Completed |
| 03 | Enterprise UI/UX Redesign | 2026-12-09 | `6b2448e` | Completed |
| 04 | Deep Functional Audit & Remediation | 2026-12-09 | `50d9a19`, `2b42d35`, `08ab081`, `114fe70` | Completed |
| 05 | Security Assurance & Trust Center | 2026-12-10 | `b1427b6`, `60f6432`, `a96266f`(검증 대상), `fc55ec4` | Completed |
| 06 | Stable Baseline Release | 2026-12-10 | 태그 `v0.3.0` `0533174` | Completed |
| 07 | AI Agent Boarding | 2026-12-10 ~ 12-11 | `feature/ai-agent-boarding`: `66fed5b`부터 | Completed |
| 09-A | Standalone AI Security & Regression | 2026-12-10 | `22082db`, `caa86b9`, `020d6aa`, `20d6190`(검증 대상) | Completed (SA-24 `7019040`, SA-25~28 `b9c6d66` 수정) |
| 10-A | Local AI Research Release | 2026-12-11 | 태그 `v0.4.0-local.1`, 브랜드 수정판 `v0.4.0-local.2` (이전: `v0.4.0-checkpoint.1`) | Completed ([LOCAL_RELEASE.md](docs/LOCAL_RELEASE.md)) |
| 10-B | GitHub Backup | 2026-12-11 | `firewall-administration-center-ai` (지금의 공식 공개 저장소 `Firewall-Administration-Center-FAC`) | Completed |
| 10-C | Aegis Hardening · v0.4.1, v0.4.2, v0.4.3 Release | 2026-12-20 ~ 12-23 | `d467345`부터 `21490d1`까지, 태그 `v0.4.1`, `v0.4.2`, `v0.4.3` | Completed (실제 호스트 검증 대기) |
| 08 | Red Team / Blue Team Integration Validation | – | – | Planned (두 제품을 약 한 달 따로 사용한 뒤) |
| 09 | Final Security & Regression | – | – | Planned |
| 10 | AI-Integrated Product Release | – | – | Planned |

## 06 Stable Baseline Release

- 03~05단계는 v0.2.1 태그에서 갈라진 `ui/enterprise-refresh` 브랜치에서 진행했습니다. 그동안 원격 `master`에 문서 커밋 4개가 쌓여 이를 병합했습니다(강제 푸시나 이력 재작성 없음).
- 버전을 0.3.0으로 올렸습니다(SemVer minor: 화면·보안 동작 변경, 기존 구성과 호환). `VERSION`, `backend/fac/__init__.py`, CHANGELOG, README 배지가 같은지 `tests/backend/test_version.py`가 확인합니다.
- 보안 검증 대상 커밋 `a96266f`와 릴리스의 차이는 [VERIFICATION.md](VERIFICATION.md#v030-릴리스와-검증-커밋의-관계)에 있습니다.

## 07 AI Agent Boarding (FAC Aegis)

- v0.3.0 이후 `master`(`eb866a0`)에서 `feature/ai-agent-boarding`을 만들어 진행했습니다. 태그와 `master`는 그대로이고 푸시하지 않았습니다.
- 먼저 Claude Code로 관측 → 제안 → 승인 → 적용 → 재확인의 한 줄기를 완성한 뒤 Codex CLI를 같은 구조에 연결했습니다. 제공자별 코드는 `agent/providers.py`에만 있습니다.
- CLI 내장 도구는 옵션만 믿지 않고 측정했습니다. Claude는 시작 이벤트의 도구 목록, Codex는 모델 서버로 보내는 요청 내용을 확인했습니다.
- sudo 없이 실제 Lab을 쓰기 위해 비특권 네임스페이스 실행기(`tests/agent/rootless_lab.py`)를 만들었습니다. 이 환경에서는 dnsmasq가 필요한 통합 테스트 등 18건이 실패하는데, v0.3.0에서도 같은 18건이 실패하므로 이번 변경의 회귀가 아닙니다.
- 커밋별 보안 리뷰 지적을 반영했습니다: 작업 폴더 소유권 이전 순서, 공유 초안(candidate) 노출, 프로그램 파일 쓰기 권한 검사 범위(화면 파일 포함), 업그레이드 설치의 소유자·권한.

- 소유자가 root 임시 인스턴스에서 두 제공자를 검증했습니다(각 8/8). `/opt/fac`에 배포한 것은 아닙니다.
- 개발 중의 버전은 `0.4.0.dev0`이었고 로컬 릴리스부터 `0.4.0-local.1`입니다. 설치본이 v0.3.0으로 보이지 않게 하고, 보안 검증 화면이 "검증한 버전과 다름"을 표시하게 하기 위해서입니다.
- 설치본 반영은 `tests/agent/install_dev.sh`가 백업, 설치, 비교, 실패 시 복귀까지 처리합니다.

## 09-A Standalone AI Security & Regression (FAC Aegis)

- 통합(08단계) 전에 FAC를 독립형 제품으로 먼저 마무리하기 위한 단계입니다. 다른 제품과의 연동이나 가상 네트워크 변경은 하지 않았습니다.
- 결함은 주로 코드 검토와 **실제 제공자 실행**에서 나왔습니다(SA-15~SA-21). 예: 중지와 같은 순간에 들어온 도구 호출이 끝난 세션을 다시 "관찰 중"으로 바꾸는 결함은 Codex 실제 실행에서 드러났습니다.
- `tests/agent/live_check.py`가 화면 조작, 프롬프트 주입, CLI·FAC 강제 종료, 연결 장애, 로그인 없음을 실제 CLI로 한 번에 실행합니다. 보안 검증 기록은 이 결과가 같은 커밋의 것이 아니면 만들어지지 않습니다.
- Security & Trust에 "AI 보안 검증" 표와 `FIXED` 상태를 추가했습니다. 05단계 증거(`evidence/20261210/`)는 그대로 두고 새 증거는 날짜와 커밋으로 나눕니다.

- 설치본 점검에서 나온 두 결함(SA-24 폴더 권한, SA-25 시간 제한)은 개발용 Lab과 설치본의 차이에서 왔습니다. Lab은 한 계정만 쓰고 ET Open 규칙이 없었습니다. 실제 제공자 점검에는 설치본과 같은 규칙 집합, 하나의 FAC, 이전 세션을 갖춰야 합니다. 제한 시간을 늘린 첫 수정이 원인을 가린 것이 교훈입니다.

## 10-A · 10-B 로컬 보존과 비공개 백업

- 설치본 재확인이 끝나지 않은 동안 `v0.4.0-checkpoint.1`로 먼저 보존했고, A3을 통과한 뒤 `v0.4.0-local.1`을 만들었습니다.
- 비공개 저장소는 `private-backup` 원격으로만 등록했습니다. `origin`(공개 저장소), `master`, `v0.3.0`은 그대로입니다.
- 복구 패키지는 `tests/release/make_package.sh`로 만듭니다.

## AI Agent Boarding 준비 (07단계 이전)

- **기준선**: 태그 `v0.3.0`(AI 연동 이전의 독립형 제품). 태그와 그 커밋은 지우거나 옮기지 않습니다.
- **브랜치 계획**: `master`는 v0.3.0 기준선과 그 문서·수정만 받습니다. AI 개발은 `v0.3.0`에서 `feature/ai-agent-boarding` 브랜치를 새로 만들어 진행하고, 검증을 마친 뒤에만 병합합니다. 독립형 제품으로 돌아가려면 `git checkout v0.3.0` 후 `sudo ./install.sh`를 실행합니다.
- **설치 환경 (2026-12-10)**: `/opt/fac` = v0.3.0(릴리스 SHA-256 목록과 468개 파일 일치), `fac.service` active/enabled, 데이터 `/var/lib/fac`·설정 `/etc/fac` 유지, 설치 전 백업 `/var/backups/fac-pre-0.3.0-20261210-040209.tgz`. 호스트에는 nftables 룰셋이 적재되어 있지 않으며(확정된 호스트 구성 없음) 설치 전후 같음. OS 패키지는 바꾸지 않았음(python3.10 보안 업데이트 대기).
- **원칙**: AI 에이전트는 기존 FAC API와 검증 → 적용 → 자동 롤백 흐름을 도구로 사용합니다. 방화벽 엔진을 대체하지 않으며, 중요한 정책 변경은 사용자 승인 후 적용하고 모든 행동을 감사 로그에 남깁니다.

## 브랜드 수정판 v0.4.0-local.2 (2026-12-12)

- 공식 기준 이미지(`docs/brand/FAC_Prompt_Official_Reference.png`)에 맞춰 마스코트를 하나로 통일하고 제품명을 `HackNyang FAC Aegis (이지스)`로 정리했습니다. 기능, 레이아웃, 백엔드, AI 탑승, 보안 로직은 그대로입니다.
- 마스코트가 네 군데에 따로 있었습니다(정적 SVG, 교육 영역의 인라인 SVG, README의 빨간 Aegis, 토폴로지의 귀 장식). 이제 `test_brand.py`가 정적 SVG와 인라인 SVG의 일치를 지킵니다.
- 백엔드와 설치 스크립트의 문자열(보고서 파일의 머리말, `--doctor` 제목, 생성된 설정의 주석, 서비스 설명)은 "백엔드 변경 금지"에 따라 `HackNyang FAC` 그대로입니다.

## 10-C Aegis Hardening과 v0.4.1 (2026-12-20 ~ 12-21)

- 새 기능보다 **이미 있는 약속이 실패 상황에서도 지켜지는지**를 봤습니다. 적용과 복구, 부팅, 세션, 실습 판정, 화면의 값, 장기 운영 순서로 고쳤습니다.
- 설계 결정:
  - 복원 실패를 감지해 막는 대신, 부팅 때 먼저 막고 성공하면 풉니다. FAC가 뜨지 않는 경우도 같은 방법으로 덮습니다.
  - 확인은 새로 접속할 수 있다는 증명이어야 하므로 새 연결에서 온 것만 인정합니다.
  - 실습 초안을 서버에서 관리자 구성과 나눴습니다.
  - 세션을 쿠키에서 헤더로 옮겼습니다. 대가로 탭마다 로그인합니다.
- 배운 것:
  - "실패하면 통과"인 시험은 실패한 이유까지 확인해야 합니다. 그렇지 않으면 서버가 멈춰도 차단에 성공한 것처럼 보입니다.
  - 문법 검사를 통과한 규칙도 커널이 저장한 값은 다를 수 있습니다. 시간 조건이 그랬습니다.
  - 시험 환경의 한계를 제품 결함으로 착각하기 쉽습니다. 캡처 실패를 경합으로 보고 넣은 재시도 코드를, 실제 오류 문구를 확인한 뒤 되돌렸습니다.
  - 화면 감사가 보지 않는 상태(서랍, 창, 끊긴 서버, 중간 너비)에는 문제가 남습니다. 감사 범위를 넓히자 가려진 버튼이 나왔습니다.
- 릴리스 준비에서 설치 프로그램을 격리 환경에서 실행해 `--skip-packages`의 오류를 하나 더 찾아 고쳤습니다.
- 작업은 `improve/fac-aegis-hardening`에서 하고 기본 브랜치로 fast-forward 했습니다. 이전 태그, 릴리스, 이력은 바꾸지 않았습니다.

### v0.4.2 (2026-12-21)

- v0.4.1 공개 직후의 자동 코드 검토가 두 가지를 지적했고, 격리 환경의 커널과 시험으로 확인한 뒤 고쳤습니다(`381bbcc`). 앱 제어 스케줄의 요일과 IDS 이벤트 읽기입니다.
- 배운 것: 시각 조건을 고칠 때 시각만 시험하고 요일은 시험하지 않았습니다. 시간 규칙은 이제 다섯 시간대에서 시각과 요일을 함께 커널로 확인합니다.
- v0.4.1 태그와 배포 파일은 그대로 두고 새 버전으로 냈습니다.

### v0.4.3 (2026-12-22 ~ 12-23)

- HackNyang 제품 공통 화면 틀(HSF 1.0.0)을 원본 그대로 넣고(`0480427`) FAC의 주황색과 마스코트를 유지했습니다. 공통 문서의 안정화·경량화·디자인 기준을 적용하고 v0.4.2와 같은 장비에서 번갈아 쟀습니다. 화면 갱신 비용은 줄었고(대시보드 CPU 150 → 60 ms/s), 첫 화면은 약 60~76 ms 느려졌습니다.
- 작업 중 시험이 잡은 결함: 서버가 답하지 않으면 확인 대기 창의 남은 시간이 멈췄습니다. 좁은 화면에서 언어 전환이 사라졌습니다.
- 출시 전 릴리스 차이 검토(v0.4.2의 교훈)에서 결함 2건을 더 찾아 고쳤습니다(`21490d1`). 적용 창을 Esc로 닫으면 다시 열 수 없었고, "+60초" 처리 중에 누른 확인이 보내지지 않았습니다. 둘 다 이번 작업에서 새로 만든 "한 번에 하나" 규칙에서 나왔습니다.
- 배운 것: 동작을 하나로 묶는 잠금은 "같은 동작의 중복"과 "다른 동작의 차례"를 구분해야 합니다. 시험이 둘 다 통과한 것은 같은 동작의 중복만 시험했기 때문입니다.
- 공통 감사 도구의 누수 검사는 느린 장비에서 실패할 수 있습니다(v0.4.2도 같음). 기다린 뒤 다시 세어 쌓이지 않음을 확인하고 그대로 기록했습니다.
- 개발은 여기서 끝납니다.
