# FAC 디자인 가이드

HackNyang FAC v0.1.0 · Product Design: HackNyang

## 1. 브랜드

| 요소 | 값 |
|---|---|
| 대표 색 | **Firewall Orange `#E87532`** (`--fac-orange`) · hover `#D0611F` · press `#A94B14` · soft `#FDEBDD` |
| 캐릭터 | **공식 기준 이미지** `docs/brand/FAC_Prompt_Official_Reference.png`: 은색 로봇 고양이 머리(`#D5DADF`→`#8E979F`), 붉은 귀 안쪽(`#F5503F`), 어두운 바이저(`#060D15`) 안의 붉은 눈(`#F0585C`), 흰 십자가 있는 붉은 방패(`#FF4F54`→`#E02A36`) |
| 로고 문구 | `HackNyang`(흰색) `FAC`(붉은색 `--brand-red` `#EE4B54`) `Aegis`. 부제 `Firewall Administration Center`. 붉은색은 로고 문구에만 쓰고 화면의 강조색은 Firewall Orange 그대로 |
| 로고 파일 | `frontend/img/hacknyang-cat.svg` (공식 기준 이미지 `docs/brand/FAC_Prompt_Official_Reference.png`를 벡터로 재구성) |
| 표기 | 제품명 “HackNyang FAC Aegis (이지스)”, 부제 “Firewall Administration Center”, 줄임말 “FAC”. 기존 제품의 이름·아이콘·화면 구성은 사용하지 않음 |

### 고양이 사용 규칙
- 사이드바 브랜드, 로그인 화면, 빈 상태/오류 상태, Easy Center 안내자에 사용.
- 교육 영역에서는 표정 변화(성공 시 초록 `^ ^` 눈과 흔들기, 실패 시 `X` 눈과 기울기)와 눈 깜빡임으로 피드백. 방패는 머리와 따로 움직이지 않는다. `prefers-reduced-motion`이면 애니메이션 정지.
- 관리 화면의 데이터 영역에는 넣지 않는다(전문성 유지).

## 2. 시그니처 요소: “Visor”
마스코트의 어두운 바이저에서 가져온 짙은 둥근 패널.
- 상단바의 **커밋 표시기**: `>_ 실행 중 = 후보 구성` / 미적용 변경 시 주황 점 + 검증·적용 버튼 / 확인 대기 시 카운트다운.
- 교육 영역의 미션 브리핑, 실제 CLI 출력 패널.

## 3. 색상 토큰 (`css/tokens.css`, `css/app.css`)

| 의미 | 토큰 | 용도 |
|---|---|---|
| 허용 | `--ok` #1F9D55 | accept 칩, 정상 |
| 차단 | `--deny` #D64545 | drop 칩, 기본 차단 |
| 거부 | `--reject` #C2410C | reject 칩 |
| 경고 | `--warn` #D99A06 | 미적용 변경, 경고 |
| 정보 | `--info` #2F6FDE | Lab 모드 배너 |
| NAT | `--nat` #8B5CF6 | 주소 변환(전/후 표시) |
| IPS | `--ips` #DB2777 | 검사 대상 |

각 의미색은 `*-soft`(배경)와 `*-ink`(글자) 쌍이 Light/Dark별로 정의되어 대비를 유지합니다. **의미색을 장식에 쓰지 않는다**: 주황은 브랜드·주요 동작, 초록/빨강은 허용/차단에만.

테마: `<html data-theme="light|dark">`. 기본값은 `prefers-color-scheme`, 선택은 localStorage에 저장. 첫 페인트 전에 인라인 스크립트로 적용해 깜빡임 방지.

## 4. 타이포그래피
- UI: **Pretendard Variable** (`frontend/fonts/PretendardVariable.woff2`, SIL OFL 1.1, 로컬 번들) → Noto Sans KR → system-ui
- 코드/주소/포트: **JetBrains Mono** (`frontend/fonts/JetBrainsMono-latin-wght.woff2`, Latin 부분집합, SIL OFL 1.1) → D2Coding → ui-monospace. 한글은 Pretendard로 대체.
- 라이선스 전문: `frontend/fonts/LICENSE-*.txt`. 외부 웹폰트 링크·CDN은 사용하지 않는다(오프라인 VM에서도 동일하게 보임).
- 크기 스케일: 11.5 / 12.5 / 13.5(기본) / 15 / 19 / 24px. 숫자는 `tnum`(고정폭 숫자).
- 한국어 줄바꿈: `word-break: keep-all`.

## 5. 레이아웃
- 사이드바 236px(짙은 그래파이트) + 상단바 56px + 본문. 사이드바 그룹은 접기/펼치기(상태 저장), 데스크톱에서 64px 아이콘 레일로 접을 수 있음(`body.nav-rail`). 현재 페이지가 속한 그룹은 항상 펼쳐짐.
- ≤900px: 사이드바는 드로어. ≤640px: 상단바 2줄(페이지·언어·테마 / 적용 대상·커밋 표시기), 페이지 그리드는 1열.
- 사이드바 상단에 **Easy Center / Learning Center 타일**을 항상 노출(교육이 제품의 절반임을 표현).
- 메뉴 그룹: 개요 · 네트워크 · 정책 및 객체 · 모니터 · 보안 · VPN 및 QoS · 도구 · 시스템.
- 밀도: 표 행 36px. 1440px 기준 설계, 1024px까지 깨지지 않음.
- Lab 대상일 때 파란 정보 배너로 “격리된 네임스페이스에서 동작” 명시.

## 6. 컴포넌트
| 컴포넌트 | 파일 | 규칙 |
|---|---|---|
| 페이지 헤더 | `components/ui.js:pageHead` | 제목 + 한 줄 설명 + 우측 동작 |
| 칩 | `ui.js:chip` | 동작/상태 표시, 의미색 soft/ink |
| 표 | `components/table.js` | 정렬, 필터, 빈 상태, 행 hover, 페이지 이동(25/50/100/250행, 기본 50, 실시간 갱신 시 현재 페이지 유지) |
| 드로어/모달 | `components/overlay.js` | 포커스 트랩, Esc 닫기 |
| 폼 | `components/form.js` | 검색형 다중 선택(객체 선택), 토글, 리스트 입력 |
| 차트 | `components/charts.js` | 직접 그린 SVG: 선 차트(크로스헤어 툴팁), 스파크라인, 막대 목록 |
| CLI 공개 | `ui.js:cliBox` | 동작 결과의 실제 명령을 접이식으로 표시 |
| 코드 블록 | `ui.js:codeBlock` | nft 구문 강조 |
| 적용 흐름 | `components/applyflow.js` | 검증 → 적용 → 카운트다운 모달 → 확인/롤백 |

## 7. 시각화 원칙
1. **변화는 전/후로**: NAT는 항상 `원래 IP:포트 → 변환 IP:포트`를 나란히(보라색).
2. **판정은 색 + 글자**: 색만으로 의미를 전달하지 않는다(접근성).
3. **실제 데이터 우선**: 그래프·카운터는 커널 값. 교육용 예시 데이터는 “예시” 표기.
4. **애니메이션은 설명을 위해서만**: 패킷 흐름, NAT 재작성, IPS 보류/판정 등. 재생/일시정지/단계 이동 제공.

## 8. 문구(i18n)
- 기본 한국어, 영어 전환. 각 페이지 모듈이 `registerStrings('ko'|'en', {...})`로 자체 문자열 등록, 교육 콘텐츠는 `{ko, en}` 객체.
- 기술 용어(nftables, conntrack, DNAT 등)는 번역하지 않고, 처음 등장 시 용어집으로 연결.
- 오류 메시지는 “무슨 일이 → 왜 → 다음 행동” 순서.

## 9. 스크린샷
`docs/screenshots/` 참고: dashboard(light-ko/dark-en), policies, nat, sessions, simulator, ruleset, topology, lab-probe, login, edu-*.

## v0.2 갱신

GUI v2의 토큰, 컴포넌트(topology, pipeline, natviz, eventfeed, idsflow, engines, netplan), 화면 구성과 ko/en·Light/Dark 검증 결과는 [dev-notes/ui.md](dev-notes/ui.md)에 정리되어 있습니다. 교육 v2 디자인은 [dev-notes/edu.md](dev-notes/edu.md).

## v0.2.2 UI 고도화 (엔터프라이즈 정리)

- **상태 어휘 통일**: ok / warn / bad(deny) / info / off. LED·칩·콜아웃·토스트가 같은 색 토큰을 쓰고, 콜아웃과 토스트는 왼쪽 색 막대 + 아이콘 색으로도 상태를 표시(색만으로 전달하지 않음).
- **실시간 표시**: 페이지 제목 옆 점 대신 글자가 있는 `실시간/Live` 배지(`common.live`).
- **오류 상태**: 고양이 + 빨간 경고 배지, 오류 원문은 고정폭 상자. 빈 상태와 시각적으로 구분.
- **데이터 정직성**: 커널 읽기 실패(예: 권한 없음)를 "세션 없음"으로 보여 주지 않고 경고 콜아웃으로 원인을 표시.
- 상세 변경 내역과 전후 캡처: [ui/README.md](ui/README.md).
