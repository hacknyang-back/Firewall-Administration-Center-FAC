# Changelog

형식: [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/), 버전: [SemVer](https://semver.org/lang/ko/)

## [Unreleased] — HackNyang 공통셋 HSF 1.1.0

`improve/hsf-1.1.0` 브랜치의 작업이며 아직 릴리스가 아닙니다. 바뀐 것은 화면 파일뿐이고 서버(적용, 확인 기한, 자동 롤백)는 v0.4.3과 같습니다. 주황색, 마스코트, 버튼 색도 그대로입니다([검증](VERIFICATION.md#hsf-110-적용-검증-2026-12-23-개발-브랜치)).

### 고친 것
- "+60초" 요청이 서버 응답 없이 멈춰도 **확인과 롤백이 기다리지 않고 바로 갑니다.** 롤백은 응답 없는 확인도 기다리지 않습니다. 두 요청은 버튼을 누를 때 화면에 있던 변경만 가리킵니다
- "+60초"에 10초 동안 답이 없으면 늘어났는지 알 수 없다고 알리고, 다시 누를 수 있게 합니다
- 320px 너비에서 화면 밖으로 나가던 "화면 모드" 버튼이 둘째 줄에 보입니다

### 가볍게
- 숨겼던 탭이 다시 보이면 적용 상태(확인 대기)를 가장 먼저 읽고, 나머지는 때가 지난 것만 차례로 읽습니다. 화면의 읽기는 한 화면에서 한 번에 4개, 모두 합쳐 5개까지만 보내, 읽기가 멈춰도 확인이나 롤백에 쓸 연결이 남습니다
- 시작할 때 AI 탑승 상태를 두 번 묻던 것을 한 번으로 줄였습니다
- HSF 1.1.0이 안내하는 태그 배치를 적용했습니다. `<head>`에는 저장된 모드를 적용하는 1KB 파일만 두고, 나머지 공통 스크립트는 본문 끝으로 옮겼습니다

### 화면에서 달라지는 것
- 클래식 밝은 화면의 표 머리줄이 조금 밝아졌습니다(HSF 1.1.0의 대비 수정)

### 알려진 한계
- **첫 화면은 v0.4.3보다 빨라지지 않았습니다.** 번갈아 60번씩 재서 평균 7~8 ms 늦었습니다(오차 약 6 ms). 대시보드의 첫 값은 반대로 약 30 ms 빨리 나옵니다
- 오래 숨겼던 대시보드가 다시 보일 때 1.5초 안에 읽는 수는 17건으로 같습니다. 모두 서로 다른 값이라 줄이지 않고, 한꺼번에 보내지 않게만 했습니다
- 확인, 롤백, 적용 요청에는 화면 쪽 시간 제한이 없습니다. 답이 없으면 버튼이 처리 중으로 남고, 서버가 기한에 자동으로 롤백합니다

## [0.4.3] - 2026-12-23 — HackNyang 공통셋(HSF 1.0.0) 화면 틀

관리 콘솔의 틀을 HackNyang Shared Foundation 1.0.0으로 바꿨습니다. 방화벽 적용·확인·자동 복구의 동작과 보안 수정은 v0.4.2와 같습니다. 호스트 적용, 자동 롤백, 재부팅, 실제 NIC는 이 버전에서도 미검증입니다([VERIFICATION.md](VERIFICATION.md#v043-릴리스-검증-2026-12-23), [개발 중 검증](VERIFICATION.md#hacknyang-공통셋-적용-검증-2026-12-22)).

### 화면
- 메뉴와 위쪽 막대가 공통 틀입니다. 모양은 **클래식**(기본)과 **엠버** 두 가지, 각각 밝게·어둡게를 고를 수 있습니다(위쪽 오른쪽 버튼). 메뉴는 모두 그대로 있습니다
- 적용 대상, 적용 상태, 언어 전환은 위쪽 막대에, 확인 대기·롤백·차단 경고는 본문 맨 위에 고정됩니다. 휴대폰 너비에서도 확인 버튼이 화면 안에 있습니다
- 브랜드 주황(Firewall Orange)과 이지스 마스코트는 그대로입니다. 밝은 화면에서 작은 표시는 대비 기준을 맞추려고 한 단계 진한 주황을 씁니다
- 메뉴 아래의 버전 표시는 정보 화면으로만 옮겼습니다
- 860px 이하 화면에서는 언어 전환이 다른 언어 버튼 하나로 바뀝니다

### 안정성
- 읽기 요청은 30초가 지나면 멈추고, 연결 불가·시간 초과·권한 없음·서버 오류를 구분해 보여 줍니다
- 대시보드 요약을 읽지 못하면 "실시간" 대신 마지막으로 읽은 시각을 알립니다. AI 탑승과 실습 랩 상태도 읽지 못했을 때 이전 값을 지우지 않습니다
- 확인·롤백·연장은 한 번에 하나씩 차례로 처리됩니다. 같은 버튼을 다시 눌러도 요청은 한 번만 가고, 처리 중에 다른 버튼을 누르면 앞의 것이 끝난 뒤 실행됩니다
- 적용 창은 두 번 열리지 않습니다. Esc나 창 바깥을 눌러 닫은 뒤에도 다시 열 수 있습니다(출시 전 검토에서 찾아 고침)

### 가볍게
- 탭이 보이지 않을 때는 화면 갱신과 상태 조회를 멈추고, 다시 보이면 바로 한 번 읽습니다. 확인 기한과 자동 롤백은 서버가 지키므로 탭을 숨겨도 같습니다
- 토폴로지 애니메이션이 매 프레임 선 모양을 다시 계산하지 않고, 통신이 없으면 멈춥니다(초당 그리기 60회 → 2회)
- 화면 파일(JS·CSS)을 압축해 보냅니다. API 응답은 압축하지 않습니다
- 계속 깜박이던 표시(실시간 점, 적용되지 않은 변경 점)는 멈춘 표시로 바꿨습니다

### 알려진 한계
- 첫 화면이 v0.4.2보다 약 60–76 ms 늦게 그려집니다(같은 VM에서 측정). 공통 틀의 CSS·JS를 더 읽기 때문으로 보입니다
- 숨겼던 탭이 다시 보이면 멈췄던 읽기를 한꺼번에 새로 읽어, 1.5초 안에 요청이 몰립니다(대시보드에서 17건)
- 확인·롤백·연장은 차례로 처리하므로, 앞의 요청(예: "+60초")이 서버 응답 없이 멈추면 뒤에 누른 확인이나 롤백은 그 요청이 끝날 때까지 보내지지 않습니다. 쓰기 요청에는 시간 제한이 없습니다. 이때도 서버가 기한에 자동으로 롤백합니다(출시 뒤 검토에서 확인, 다음 버전 후보)
- 교육 메뉴의 부제가 빠졌고, 420px 이하 화면에서는 밝기 버튼과 상태 점을 숨깁니다(모양 메뉴에서 밝게·어둡게를 고를 수 있습니다)

## [0.4.2] - 2026-12-21 — 앱 제어 스케줄과 IDS 이벤트 수정

v0.4.1에서 확인한 결함 두 가지를 고쳤습니다. 새 기능은 없습니다. **이전 버전을 쓰고 있다면 0.4.2로 올리세요**([업데이트 안내](SECURITY.md)). 호스트 적용, 재부팅, 실제 NIC는 이 버전에서도 미검증입니다([VERIFICATION.md](VERIFICATION.md#v042-릴리스-검증-2026-12-21)).

### 수정
- 요일을 지정한 앱 제어 스케줄이 모든 시간대에서 서버의 현지 요일과 시각을 따릅니다. 요일 스케줄을 쓴다면 업데이트한 뒤 **한 번 다시 적용하세요**(바뀐 것이 없어도 적용할 수 있습니다). 서머타임이 바뀐 뒤에도 한 번 다시 적용합니다
- IDS 이벤트 로그를 교체한 뒤에도 새 로그를 계속 읽습니다

## [0.4.1] - 2026-12-21 — 안정성·보안 종합 개선, 정식 릴리스

0.4 계열의 첫 정식 릴리스입니다. 0.4.0은 로컬 연구 빌드(`0.4.0-local.1`, `local.2`)로만 있었습니다. **v0.3.0과 v0.4.0-local.x를 쓰고 있다면 0.4.1로 올리세요**([업데이트 안내](SECURITY.md)).

**호스트 적용, 재부팅, 실제 NIC는 이 버전에서 미검증입니다.** 격리 네임스페이스의 실제 엔진과 자동 테스트로 확인했습니다([VERIFICATION.md](VERIFICATION.md#v041-릴리스-검증-2026-12-21)).

### 업그레이드할 때 달라지는 것
- 업그레이드한 뒤 브라우저에서 강력 새로고침(Ctrl+Shift+R)을 한 번 하세요. 이전 화면 파일이 남아 있을 수 있습니다
- 브라우저 탭마다 로그인합니다. API 스크립트는 `X-FAC-Session` 헤더를 보내야 합니다
- 부팅 때 먼저 도는 `fac-lockdown.service`가 추가됩니다. 확정한 호스트 구성이 있는 장비에서만 동작합니다
- 데이터, 구성, TLS 키, 관리자 비밀번호는 그대로입니다. `fac.env`에 남아 있던 초기 비밀번호 줄은 지웁니다

### 적용과 복원
- 확정 구성을 복원하지 못하면 통과 통신을 막고 관리 존의 관리 접속만 유지합니다. 화면에 이유와 다시 시도 버튼, 콘솔 복구 명령을 보입니다
- 부팅 때 `fac-lockdown.service`가 차단 룰셋을 먼저 올리고 FAC가 확정 구성으로 바꿉니다. 확정한 구성이 없으면 동작하지 않습니다
- 보조 엔진(DNS·IPS·VPN·QoS)의 실패는 방화벽과 주소 설정에 영향을 주지 않고 따로 표시됩니다
- 확인은 새 연결에서 온 요청만 인정하고, 확인·롤백 요청은 적용 번호를 담습니다. 남은 시간은 서버 응답과 관계없이 흐릅니다
- 적용 창에 대상과 바뀌는 항목 목록을 보입니다. 주소·경로도 같은 적용 절차로만 바뀝니다
- `tests/vmware/verify_host_rollback.py`: 폐기용 VM에서 자동 롤백과 재부팅 뒤 상태 확인

### 실습과 로그인
- 실습은 관리자 후보 구성과 분리된 실습 초안에서 진행합니다
- "차단" 단계와 로그 단계는 방화벽 규칙의 적중을 확인해야 통과합니다
- 세션은 헤더로 보냅니다. **브라우저 탭마다 로그인합니다.** API를 직접 쓰는 스크립트는 로그인 응답의 `token`을 `X-FAC-Session` 헤더로 보내야 합니다
- 비밀번호를 바꾸려면 현재 비밀번호가 필요하고 다른 세션은 끝납니다

### 화면
- 읽지 못한 값은 0이 아니라 "알 수 없음"으로, 저장된 구성과 커널이 다르면 다르다고 표시합니다
- 처음 여는 브라우저는 대상을 고르게 하고, 다른 탭에서 바꾼 대상을 따라갑니다
- 출발지·목적지·서비스 목록을 키보드로 고를 수 있고, 쓰던 양식은 닫기 전에 묻습니다
- 시뮬레이터가 평가하지 않는 규칙을 결과에 표시합니다
- 캡처가 실패하면 "0패킷" 대신 실패 이유를 보입니다 (도구 화면, 실습, 레슨)
- 좁은 화면에서도 상단 표시줄의 버튼이 서로 가리지 않습니다
- 앱 제어 스케줄은 서버의 현지 시각으로 동작하고, 자정을 넘는 스케줄은 시작한 요일을 따릅니다

### 운영
- 상한과 회전: EVE 로그 100 MB(이전 1개 보관), 캡처 50개·500 MB, 리비전 500개. 감사 로그는 5 MB마다 나눠 압축하고 지우지 않습니다
- AI 탑승 어댑터(`mcp`)는 선택 설치입니다: `install.sh --with-agent` (`FAC_AGENT_USER`가 이미 설정된 설치는 업그레이드 때 함께 설치)
- AI 제안 카드에 현재 값 → 바뀔 값을 보입니다. 되돌리지 못한 변경은 열린 상태로 남고 다시 시도할 수 있으며, 사람이 만든 차단은 AI가 바꾸지 않습니다
- 화면 파일은 열 때마다 새 버전인지 확인합니다
- `install.sh --skip-packages`가 보안 엔진 준비(커널 모듈, ET Open, 자체 점검)를 건너뛰던 문제 수정
- 시험은 항상 별도 이름(`fact-*`)의 Lab을 씁니다. `tests/e2e/ui_audit.py`는 서랍·창·Lab·응답 없는 서버를 포함하고, 발견이 있으면 1로 끝납니다

## [0.4.0-local.2] - 브랜드 수정판 (공개 배포 아님)

- 공식 브랜드 기준 이미지(`docs/brand/FAC_Prompt_Official_Reference.png`)에 맞춰 마스코트를 교체: 은색 로봇 고양이 머리, 붉은 귀 안쪽, 붉은 눈의 어두운 바이저, 흰 십자가 있는 붉은 방패. 사이드바, 로그인, About, 대시보드 이지 센터 카드, 공개 보안 검증 페이지, 파비콘, 이지 센터의 표정 있는 마스코트(기본·성공·실패), README
- 제품명을 `HackNyang FAC Aegis (이지스)`로 통일하고 부제는 `Firewall Administration Center`. 화면 제목, 로그인, About, 보고서 화면 제목, 공개 보안 검증 페이지에 반영
- 로고 문구의 `FAC`만 공식 이미지의 붉은색(`--brand-red`). 화면의 강조색(Firewall Orange)과 레이아웃, 기능, 백엔드, 보안 로직은 그대로
- 교육 영역 마스코트의 `>_` 커서 깜빡임을 눈 깜빡임으로 대체
- 이전 로고 기준 이미지는 `docs/brand/previous-logo-v0.3.jpg`로 이동. 테스트 추가: `tests/backend/test_brand.py`, `tests/e2e/test_brand_ui.py`

## [0.4.0-local.1] - 로컬 연구 빌드 (공개 배포 아님) — AI Agent Boarding (`feature/ai-agent-boarding`)

- AI 탑승 센터: Claude Code 또는 Codex CLI가 실습 Lab을 관측하고 방어를 제안. 변경은 관리자 승인 → 기존 적용·자동 롤백 흐름으로만 실행 ([docs/AI_AGENT_BOARDING.md](docs/AI_AGENT_BOARDING.md))
- fac-mcp 어댑터(공식 MCP Python SDK, 새 의존성 `mcp>=2.3,<3`)와 도구 12개, 세션 토큰, 시간·호출 한도
- AI 중지, 실험 중지, 기준 상태 복원을 분리. 적용 뒤 정상 서비스가 끊기면 자동 롤백
- Mission 01(탐지 → 방어 → 서비스 유지)과 실험 기록 내려받기(`hacknyang-experiment/1`)
- 감사 로그에 AI 제공자, 세션, 승인자 표시
- `install.sh`: 프로그램 파일 소유자를 root로 고정하고 group/other 쓰기 권한 제거, 내부 보안 증거 폴더(`.security`)를 설치 대상에서 제외
- AI 보안 점검(09-A)에서 찾은 결함 수정: 중지와 겹친 요청이 끝난 세션을 바꿈, 강제 종료 뒤 남는 CLI와 세션 폴더, 디스크가 가득 차면 AI 중지 실패, 연결 장애가 일반 오류로 표시됨, 측정 전 확정 (SA-15~SA-21)
- CLI를 `setpriv --no-new-privs`로 실행, 규칙의 설명·메모와 사용자 이름은 제공자에게 보내지 않음
- Security & Trust: AI 보안 검증 표, `FIXED` 상태
- `install.sh`: 원본 폴더의 권한(예: `700`)이 `/opt/fac`에 그대로 옮겨져 AI 계정이 fac-mcp를 실행하지 못하던 문제 수정. 연결 확인이 이 상태를 세션 시작 전에 알려 주고, 도구 없이 이어지는 응답은 중단
- ET Open처럼 큰 규칙 집합에서 AI 제안이 화면에 나타나지 않던 문제 수정 (SA-25): 15초가 넘는 검증은 AI의 호출과 분리해 "FAC가 검증 중" 카드로 표시하고, 끝나면 승인 대기로 바꾸거나 AI에 실패를 알림. 규칙 검증은 한 번에 하나만 실행하고 통과한 같은 규칙은 다시 검증하지 않음
- FAC(root)가 AI 계정 소유 폴더로 이동하지 않음 (SA-26), 승인 뒤 바뀐 Lab 설정 위에 적용하지 않음 (SA-27), AI의 차단 제안이 "차단 제외" 목록을 지킴 (SA-28)
- 점검 스크립트: 이전의 같은 이름 세션을 새 세션으로 착각하던 문제 수정, 설치 뒤 `routes` 차이를 인터페이스별 IPv6 포워딩 값으로 판정
- `constraints.txt`(검증한 Python 패키지 버전), 복구 패키지 스크립트 `tests/release/make_package.sh`, `docs/LOCAL_RELEASE.md`, `docs/USER_FEEDBACK.md`
- `tests/security/run_observe.sh`: 검사 뒤 서버와 strace가 남던 문제 수정

## [0.3.0] - 2026-12-10 — 안정 기준선 (AI Agent Boarding 이전 독립형 제품)

UI/UX 고도화, 기능 전수 검증과 결함 수정, 보안 검증과 Security & Trust 화면을 묶은 릴리스입니다. 보안 검사 대상은 소스 커밋 `a96266f`이고, 0.3.0은 여기에 버전 문자열, 보안 검증 화면 문구("배포 빌드")와 모바일 배치 CSS만 더했습니다(서버·엔진 코드 동일). 검증 기록: [VERIFICATION.md](VERIFICATION.md).

- 버전 표기: `VERSION` 파일 추가(`backend/fac/__init__.py`와 같음, `tests/backend/test_version.py`가 확인)
- 원격 `master`의 문서 커밋(README 쇼케이스, `docs/RESTORE.md`, `.gitignore` 강화)을 병합

### Security Assurance & Trust Center ([공개 보고서](docs/SECURITY_AND_TRUST.md))

- 모든 응답에 보안 헤더: CSP(스크립트는 FAC 자체 파일만), X-Frame-Options, X-Content-Type-Options, Referrer-Policy. 인라인 스크립트를 `js/theme-init.js`, `js/edu-dev.js`로 분리 (SA-01)
- 로그인 시도 제한: 같은 주소에서 5분 안에 10번 실패하면 429, 화면 안내 추가 (SA-02)
- 없는 사용자도 scrypt를 계산해 응답 시간으로 사용자 이름을 추측할 수 없게 함 (SA-03)
- 기본 관리자 비밀번호 제거: `FAC_ADMIN_PASSWORD`가 없으면 무작위 비밀번호를 데이터 폴더 `initial-admin-password`(0600)에 저장 (SA-04)
- Swagger UI(`/api/docs`)는 `FAC_API_DOCS=1`일 때만, ReDoc 제거(외부 CDN 스크립트) (SA-05)
- root로 실행하면 명령 검색 PATH를 시스템 경로로 고정 (SA-06)
- 캡처 다운로드에 아주 긴 이름을 주면 500 대신 404 (SA-12), Lab 상태 읽기와 Lab 삭제가 겹칠 때 500 오류 수정 (SA-13). 둘 다 인증된 ZAP 재스캔에서 발견
- 보안 검증 화면: 시스템 › 보안 검증, 로그인 전 `/trust.html`, 데이터 `frontend/data/security-trust.json`
- 보안 검사 스크립트 `tests/security/` (ZAP·관찰은 격리 네트워크 네임스페이스에서 sudo 없이 실행)
- 보안 검증 화면 모바일 배치(1열), "설치본" 항목을 "배포 빌드"(검증 커밋과 릴리스의 차이)로 변경

### 기능 전수 검증과 수정 ([docs/verification/](docs/verification/))

- 룰셋 뷰어: 읽기 실패(권한·네임스페이스)를 "테이블 없음"과 구분해 오류로 표시. `/api/ruleset`에 `loaded`, `error` 추가 (AUD-02)
- 분석 샘플러: conntrack 읽기 실패를 세션 0으로 저장하지 않음, 오류 상태 유지 (AUD-03)
- 변경 취소: 실행 설정이 없으면 409로 원인 안내(거짓 성공 제거) (AUD-04)
- 네트워크 검증: 대상 상태를 읽지 못하면 실패 항목 보고 (AUD-05)
- doctor: root 없이 실행해도 종료하지 않고 "확인하지 못함" 보고, TLS 오탐 제거 (AUD-06)
- 시뮬레이터: Lab이 꺼져 있어도 고정 Lab 토폴로지로 예측 (AUD-07)
- 없는 리비전 조회·복원 404 (AUD-08), 중복 Cache-Control 미들웨어 제거 (AUD-09)
- 실습 프로브: 이 연결의 conntrack 항목을 먼저 반환(부하 시 "conntrack 없음" 오표시, udp-state) (AUD-10)
- 룰셋 뷰어: nft의 여러 줄 set·`tcp dport` 축약·`meta nfproto` 생략을 같은 룰로 비교(같은 룰셋의 "+4/-10" 오표시) (AUD-11)
- 감사 증거 판정 문자열 수정(AUD-12), `test_edu_smoke` Lab 정리(AUD-13), root 감사 스크립트 호스트 sysctl 비교 추가
- 테스트: `nft -c` 커널 테스트가 nft 1.0.2 비 root에서 skip (AUD-01), 재발 방지 테스트 7개, root 증거 스크립트 `tests/vmware/functional_audit_root.sh`·`audit_evidence.py`

### UI/UX 고도화 ([docs/ui/README.md](docs/ui/README.md))

- 로컬 글꼴 번들: Pretendard Variable, JetBrains Mono(Latin) — `frontend/fonts/`, SIL OFL 1.1.
- 사이드바: 그룹 접기/펼치기(저장), 데스크톱 아이콘 레일, 활성 상태 강화, 존·IDS 아이콘 구분.
- 상단바: 작업/환경 묶음 분리, 420px에서 2줄·가로 스크롤 제거, 교육 페이지 이동 경로 수정.
- 공용 표: 페이지 이동(25/50/100/250행), 실시간 갱신 시 페이지 유지.
- 상태 체계: 콜아웃·토스트 상태 막대, 글자 있는 실시간 배지, 구분되는 오류 상태.
- 수정: `hidden` 속성이 무시되어 드로어에 빈 오류 상자가 보이던 문제, 세션 화면이 커널 읽기 실패를 "세션 없음"으로 보이던 문제, 차트 x축 중복 라벨, 대시보드 행 높이, 모바일 다열 그리드, 대비 문제(UI 감사 120 → 0 화면).
- 교육: 미션 맵 포트 그림 가독성, 잘못된 레슨 주소 안내.
- 테스트: `test_table_pagination`, `test_sidebar_groups_and_rail_persist`. 상세·전후 캡처: `docs/ui/README.md`.

## [0.2.1] - 2026-12-06 — VMware 통합 검증 및 안정화 (Ubuntu 22.04)

실제 VMware VM(Ubuntu 22.04.5, 커널 6.8, Python 3.10, nft 1.0.2, Suricata 6.0.4, dnsmasq 2.91 no-nftset)에서 검증하며 찾은 오류 수정. 신규 기능 없음.

### 수정 (엔진·호환성)
- **능동 차단이 화면·검증에서 보이지 않던 문제**: nft 1.0.2는 `list sets`에 원소를 출력하지 않아 `kernel_set_elements`가 빈 집합을 반환. `list table inet fac`로 조회(`engine/ids.py`).
- **Suricata 6.0 룰 로드 실패**: 엔진이 모르는 `app-layer-protocol`(예: bittorrent-dht) 앱 룰 때문에 `suricata -T`가 실패해 IDS/앱 제어 적용 전체가 실패. 설치된 Suricata의 `--list-app-layer-protos`로 지원 프로토콜만 생성(`suricata.app_layer_protos`, `supported_app_rule`).
- **dnsmasq nftset 미지원 빌드**: Ubuntu dnsmasq는 `no-nftset`이라 앱 제어가 켜지면 DNS 엔진 검증이 실패. 미지원이면 nftset 줄을 넣지 않고 경고("DNS 학습 꺼짐, IP/포트/SNI는 동작")(`appctl.dnsmasq_nftset_supported`).
- **wireguard-go 실행 파일 이름**: Ubuntu 22.04 패키지는 `/usr/bin/wireguard`. 두 이름 모두 인식(`network.wireguard_go_bin`, doctor).
- **doctor**: Python 3.10을 실패로 표시하던 기준 수정(3.10+ 검증 완료), `sudo run.sh --doctor`에서 `/etc/fac/fac.env`의 TLS 인증서를 읽지 못해 "TLS 미설정"으로 오탐하던 문제, ufw가 꺼져 있어도 `ufw.service`(oneshot)가 active라서 충돌 경고를 내던 문제 수정(`LC_ALL=C ufw status`로 확인).
- **IDS 적용 검증**: Suricata 유닉스 소켓 경로가 108바이트(AF_UNIX 한도)를 넘으면 엔진은 뜨지만 제어 소켓이 없어 준비 대기 시간 초과로 실패하던 문제 → 검증 단계에서 명확한 오류("짧은 FAC_DATA_DIR 사용").

### 수정 (UI/UX)
- 로그인 화면의 초기 계정 안내가 실제(설치 시 무작위 비밀번호)와 달리 `admin / hacknyang`으로 표시되던 문제 → `sudo cat /etc/fac/initial-admin-password` 안내.
- 900px 이하 화면에서 사이드바가 본문을 덮던 레이아웃 → 메뉴 버튼으로 여는 서랍(aria-expanded, Esc로 닫기).
- 글자 대비(WCAG 4.5:1): `--text-3`, 스코프 보조 글자, 사이드바 그룹/하단, 코드 줄번호 색 조정. 밝은 테마에서 주황 글자는 `--accent-ink`(진한 주황)로, 주황 버튼 글자는 검정으로(어두운 테마와 동일).
- QoS 화면이 "tc가 설치되어 있지 않음"으로 잘못 표시(트리 미적용을 미설치로 해석) → `/api/qos/status`에 `tc` 필드 추가.
- 어두운 스코프 안의 빈 상태 제목이 밝은 테마에서 보이지 않던 문제.
- 대상에 없는 인터페이스(예: ens32만 있는 VM에서 ens33~35) 구분: 존 화면은 빨간 점선 태그 + "대상에 없음", 토폴로지는 점선·흐린 링크와 포트, 카드에 "대상에 없음" 표시.
- 토폴로지 방화벽 노드의 포트 이름이 부제목과 겹치던 문제(포트 수에 따라 노드 높이 조정).
- 알 수 없는 경로에서 상단 경로 표시가 "null 404"로 나오던 문제.

### 테스트·도구
- `tests/e2e/ui_audit.py`: 31개 화면 × 한/영 × Light/Dark × 3개 화면 크기(372개 뷰)에서 콘솔/API 오류, 잘림, 대비, 가로 넘침 검사.
- 단위 테스트: `test_supported_app_rule_filters_unknown_protocols`.
- `tests/vmware/verify_vm.py`(V20~V22, V24), `tests/vmware/verify_host_rollback.py`(V3/V4, 사용자 실행).
- 통합 테스트를 nft 1.0.2 출력(`queue flags bypass to 0`)과 nftset 미지원 dnsmasq에 맞게 보완.

## [0.2.0] - 2026-12-05 — 실제 보안 엔진 연동

### 추가
- **엔진 플러그인 구조**: 모든 엔진이 하나의 검증 → 스냅샷 → 적용 → 확인/자동 롤백 흐름에 참여(`engine/apply.py` Applier, `appliers/`), nft 조각 제공자(`compiler/fragments/`), 기능 라우터 자동 등록(`api/`), 프로세스 감독(`engine/procs.py`). 확인 시간 +60초 연장, 엔진별 검증/적용/복구 결과, 충돌 후 미확인 적용 자동 복구, 부팅 시 복원.
- **Suricata IDS/IPS**: FAC 전용 설정·`suricata -T` 검증, AF_PACKET IDS, NFQUEUE 인라인 IPS(커널 지원 감지), FAC 로컬 룰 15개 + suricata-update, 룰 검색·SID별 제어, EVE 수집·통계, **능동 차단**(`fac_block4/6`, 타임아웃, 수동 차단/해제).
- **애플리케이션 제어**: 38개 앱/14개 범주, IP·포트·DNS 학습(dnsmasq nftset)·TLS SNI·HTTP Host, 허용/모니터/차단·존·스케줄, nDPI 오프라인 보고서.
- **DNS 필터**: dnsmasq 리졸버 관리, 범주 목록 10종, 사용자 차단/허용, 목록 가져오기, LAN DNS 강제 리다이렉트, DoT 차단, 질의 로그·통계.
- **WireGuard VPN**: 키 관리(0600), 커널/wireguard-go, 피어·클라이언트 설정, 실시간 상태, Lab 원격 사용자(`fac-road`) 실제 터널.
- **QoS**: tc HTB 실제 적용, 기능 감지 대체, nft 분류, IFB 다운로드 셰이핑, 클래스 통계.
- **네트워크 변경**: 인터페이스·VLAN·라우트 차분 적용, 사전 검증, 적용 후 검증, 자동 롤백.
- **분석·보고서**: 백그라운드 샘플러(SQLite), 시계열·상위 N·위협 이벤트, 보고서 JSON/인쇄용 HTML(ko/en)/CSV.
- **Practice Lab 확장**: 인터넷 사이트 7개와 권한 있는 DNS 서버, HTTP/DNS/TLS(SNI)/대역폭 도구, 원격 VPN 사용자, `FAC_LAB_PREFIX`로 Lab 격리.
- **GUI v2**: 디자인 시스템 개편, 실시간 WAN/LAN/DMZ 토폴로지, 패킷 흐름 + 실제 패킷 결과 겹쳐 보기, NAT 변환 맵, 위협 센터·IDS/IPS 처리 과정 시각화, 앱 트래픽 분석, DNS·VPN·QoS·보고서 화면, 엔진별 적용 타임라인, 명령 팔레트(Ctrl+K).
- **교육 v2**: Easy Center 30개 실습(엔진 실습 9개: IDS 탐지, 능동 차단, C2, DNS 필터, 앱 제어, VPN, QoS, 안전한 변경·자동 롤백, 보고서), 미션 맵·XP·배지, 예측 후 실행, 샌드박스(엔진 토글 포함). Learning Center 23개 레슨(EVE 읽기, 변경 관리 등 신규 8개), 실시간 엔진 버튼, 애니메이션 다수. 용어집 80개.
- **설치·운영**: `install.sh --with-all / --skip-packages / --no-rules / --uninstall [--purge]`, systemd 유닛(fac-dnsmasq 등), 커널 모듈·sysctl 설정, `run.sh --doctor`(ko/en/json).
- **테스트**: 418개(엔진 교차 통합 10, 보안 회귀 33, GUI 엔진 e2e 포함) + 실제 Lab 교육 e2e 38개.

### 보안
- 코드 리뷰 25건 수정: tcpdump 옵션 주입, Suricata 룰 lua/파일 키워드, WireGuard 키 노출·필드 주입, DNS 목록 SSRF, 능동 차단 보호 주소, 확인 타이머 경쟁, 좀비 프로세스 등 (`docs/dev-notes/qa.md`).

### 수정
- 앱 제어 DNS 경보가 클라이언트를 앱 집합에 넣던 문제, CIDR 키 라우트 수정/삭제 405, DNS 통계 범주 오분류, API 응답 캐시, CLI 기록 정렬.

## [0.1.0] - 2026-12-05 — 초기 릴리스

### 추가
- **연구**: 6개 NGFW/가시성 제품 연구(`docs/PRODUCT_RESEARCH.md`), 13개+ Linux 엔진 연구와 FAC 구현 검토 34건(`docs/ENGINE_RESEARCH.md`).
- **설계 문서**: REQUIREMENTS, ARCHITECTURE, DESIGN_GUIDE, REFERENCE_MAPPING, CONTENT_VERIFICATION, USER_ACTIONS.
- **백엔드(FastAPI)**: 구성 모델·교차 검증, nftables 컴파일러(`table inet fac`), validate/apply/confirm/자동 rollback/리비전, conntrack·라우트·인터페이스·처리량·카운터·커널 로그, 패킷 흐름 시뮬레이터, tcpdump 캡처, Suricata EVE 조회, tc/dnsmasq/WireGuard/Suricata 설정 생성, iproute2 계획, 인증·감사 로그.
- **Practice Lab**: 네트워크 네임스페이스로 WAN/LAN/DMZ + 방화벽 구성, 실제 트래픽 프로브.
- **GUI**: 관리 콘솔 29개 화면, 한국어/영어, Light/Dark, HackNyang 고양이 브랜딩, 커밋 표시기와 확인 카운트다운.
- **교육**: Easy Center 실습 10종, Learning Center 15개 레슨(애니메이션·퀴즈·공식 레퍼런스), 용어집 54개, 서브넷 계산기·tcpdump/로그 해석기.
- **배포**: `install.sh`, `run.sh`, systemd 유닛, sysctl 설정.
- **테스트**: 단위·커널 통합·GUI/교육 e2e·콘텐츠 검사 (114 통과).

### 연구 결과로 수정한 사항 (개발 중)
- IPS가 첫 패킷만 검사하던 문제: `ct mark` + 별도 `ips` 체인(priority filter+10)으로 응답 포함 전체 흐름을 NFQUEUE로 전달.
- 로그를 별도 rate-limited 규칙으로 분리(판정 규칙에 limit를 넣지 않음).
- 관리 포트(22/8443)가 WAN에 열리던 기본값 수정.
- conntrack IPv6 세션 누락, 세션 패킷/바이트 0 문제(`nf_conntrack_acct`) 수정.
- input/forward 카운터 comment 충돌(`fac:sys:in-est`로 분리), NAT 규칙에 `meta nfproto ipv4`.
- 캡처 결과를 네임스페이스 안에서 다시 읽고 `-tt` 형식으로 파싱.
- 방화벽 로그: journald가 비어 있으면 dmesg로 대체.
- running 구성을 대상(host/lab)별로 분리, 적용 상태에 서버 시각·남은 시간 포함, 비인증 `/api/session`, 로그아웃 CSRF 검사.
- tc: IPv6 분류, 포트 범위, 16진 classid, HTB quantum. dnsmasq: `domain-needed`, `bogus-priv`, 전용 로그 파일. Suricata 스니펫: `exception-policy: ignore`, `midstream: true`.
