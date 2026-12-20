# 보안 정책과 업데이트 안내

## v0.3.0, v0.4.0-local.x 사용자: 0.4.1로 업데이트하세요

**대상**: v0.4.1보다 앞선 모든 버전. 직접 확인한 것은 v0.3.0과 v0.4.0-local.2이며, 그 이전 버전도 해당한다고 보세요.

이전 버전에는 **방화벽 규칙의 적용·복구·시작 과정**과 **로그인 세션 처리**에서 보호가 기대보다 약해질 수 있는 문제가 있습니다. v0.4.1에서 고쳤습니다. 방화벽으로 실제 통신을 지키고 있다면 업데이트를 권합니다. 실습 Lab으로만 쓰는 경우에도 로그인 처리 개선은 해당합니다.

재현 방법은 사용자가 업데이트할 시간을 위해 공개하지 않습니다.

| 사용 중인 버전 | 할 일 |
| --- | --- |
| v0.3.0 이하 | v0.4.1로 올립니다. AI 탑승 어댑터는 선택 설치라 기본 설치에 들어가지 않습니다 |
| v0.4.0-local.x | v0.4.1로 올립니다 |
| 올릴 수 없는 경우 | 아래 "업데이트 전까지"를 따릅니다. v0.3.x용 별도 패치는 현재 없으며, 후속 대응은 [로드맵](docs/ROADMAP.md)에서 관리합니다 |

### 업데이트 방법

VM 스냅샷을 만들고 **VM 콘솔에 접속할 수 있는 상태**에서 진행하세요. 데이터, 구성, TLS 키, 관리자 비밀번호는 유지됩니다.

```bash
git clone --branch v0.4.1 https://github.com/hacknyang-back/Firewall-Administration-Center-FAC.git
cd Firewall-Administration-Center-FAC
sudo ./install.sh                                # 기존에 쓰던 옵션이 있으면 함께 적습니다
curl -sk https://127.0.0.1:8443/api/session      # "version":"0.4.1"
sudo /opt/fac/run.sh --doctor
```

업데이트 뒤에는 브라우저에서 **강력 새로고침(Ctrl+Shift+R)을 한 번** 하고 다시 로그인합니다. 이전 버전의 화면 파일이 브라우저에 남아 있으면 로그인이 되지 않을 수 있습니다. 이제 브라우저 탭마다 로그인하며, API 스크립트는 `X-FAC-Session` 헤더를 보내야 합니다([사용법](README.md#개발-실행)).

v0.4.1의 호스트 적용과 재부팅 동작은 **아직 실제 장비에서 검증하지 않았습니다**([NEXT.md](NEXT.md)). 운영 장비라면 폐기할 수 있는 VM에서 먼저 확인하세요.

### 업데이트 전까지

- 관리 포트(8443, 22)는 신뢰하는 관리망에서만 닿게 하고, FAC에만 의존하지 말고 상위 장비에서도 막습니다.
- FAC를 다시 시작하거나 재부팅한 뒤, 그리고 정책을 적용한 뒤에는 `sudo nft list table inet fac`으로 규칙이 올라와 있는지 확인합니다.
- FAC 관리에는 전용 브라우저 프로필을 쓰고, 작업이 끝나면 로그아웃합니다.
- 원격으로 정책을 바꿀 때는 VM 콘솔 접속을 확보해 둡니다.

## 지원 버전

| 버전 | 보안 수정 |
| --- | --- |
| 0.4.1 (최신 릴리스) | 예 |
| 0.4.0-local.x, 0.3.0 이하 | 아니요. 0.4.1로 올리세요 |

## 취약점 신고

FAC는 root로 방화벽을 바꾸는 프로그램입니다. 공격 방법이 담긴 **공개 이슈는 올리지 마세요.** 저장소 *Security* 탭에 "Report a vulnerability"가 있으면 그것을 쓰고, 없으면 **세부 내용 없이** `security contact request`라는 제목의 이슈만 남겨 주세요. 비공개로 이어서 받겠습니다.

Please do not open a public issue with exploit details. Use *Security → Report a vulnerability* if available, or open an issue titled `security contact request` without details.

## 공개 범위

검사 결과, 수정한 문제의 요약, 남은 위험은 [Security & Trust](docs/SECURITY_AND_TRUST.md)와 콘솔의 **시스템 › 보안 검증**에 있습니다. 자체 검사의 기록이며 안전을 보장하는 인증이 아닙니다.
