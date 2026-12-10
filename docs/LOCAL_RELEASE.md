# 로컬 AI 연구 빌드 (STEP 10-A)

AI 탑승을 포함한 FAC Aegis를 개인 연구와 교육 준비용으로 보존한 기록입니다. 공개 릴리스가 아닙니다.

## 상태: 개발 체크포인트

| 항목 | 값 |
| --- | --- |
| 태그 | `v0.4.0-checkpoint.1` (로컬과 비공개 백업 저장소) |
| 버전 문자열 | `0.4.0.dev0` |
| 마지막 제품 코드 커밋 | `a7c98ee` |
| 전체 보안 검사를 한 커밋 | `20d6190` (2026-12-10) |
| 현재 `/opt/fac` | `da239b1` + 폴더 읽기 권한 수정. **체크포인트와 같은 코드가 아님** |
| 공개 안정판 | `v0.3.0` (AI 기능 없음, 변경 없음) |

`v0.4.0-local.1`은 쓰지 않았습니다. 고친 코드가 설치된 서비스에서 승인 → 적용 → 확정 → 중지 → 복원(A3)을 아직 확인하지 못했기 때문입니다. 설치에는 관리자 권한이 필요합니다.

## 무엇을 어디서 확인했나

| 대상 | 커밋 | 결과 |
| --- | --- | --- |
| 전체 보안 검사, 회귀, 실제 제공자 25개 항목 × 2 | `20d6190` | 통과 ([SECURITY_AND_TRUST.md](SECURITY_AND_TRUST.md)) |
| 설치본 첫 점검 | `da239b1` | 실패: AI 계정이 어댑터를 실행하지 못함 (SA-24) |
| 설치본 두 번째 점검 (권한 수정 뒤) | `da239b1` | 관측과 제안 통과, 승인 뒤 시간 초과로 실패 (SA-25) |
| ET Open 규칙을 넣은 격리된 Lab, 두 제공자 화면 흐름 | `a7c98ee` | 통과 |
| AI 탑승·IPS 테스트 (격리된 실제 Lab) | `a7c98ee` + 테스트 수정 | 92개 통과 |

설치본과 체크포인트에서 다른 제품 파일: `install.sh`, `backend/fac/agent/{mcp_server,providers,session}.py`, `backend/fac/engine/suricata.py`, `frontend/js/pages/boarding.js`. 나머지 차이는 문서, 테스트, 보안 검증 기록입니다.

## 로컬 릴리스로 올리는 방법

```bash
cd ~/firewall-administration-center
sudo tests/agent/install_dev.sh guru      # 백업 → 설치 → 비교 → 두 제공자 화면 점검, 약 20분
```

`RESULT PASS`가 나오면 A3을 닫고(`tests/security/assessment.json` → 기록 재생성) `v0.4.0-local.1` 태그를 만듭니다. 실패하면 출력된 `summary.txt`를 봅니다. 이전 프로그램으로 돌아가려면 `sudo tests/agent/install_dev.sh --rollback <백업 파일>`을 실행합니다.

첫 설치에서 `routes` 비교 하나가 다르게 나올 수 있습니다. 이유는 [VERIFICATION.md](../VERIFICATION.md)에 있습니다.

## 보존한 것

- 의존성 버전: [constraints.txt](../constraints.txt). 설치된 서비스의 Python 패키지도 같은 버전입니다.
- 무결성: `tests/security/integrity.sh make v0.4.0-checkpoint.1 <파일>`로 목록을 만들고 `check <파일> /opt/fac`으로 대조합니다. 복구 패키지 안의 `SHA256SUMS.txt`는 패키지의 모든 파일을 담습니다.
- 복구 패키지: `tests/release/make_package.sh <태그> <폴더>`. 설치 방법은 [RESTORE.md](RESTORE.md) §5에 있습니다.

확인한 OS 패키지(Ubuntu 22.04): nftables 1.0.2, conntrack 1.4.6, iproute2 5.15.0, tcpdump 4.99.1, Suricata 6.0.4, suricata-update 1.2.3, dnsmasq-base 2.91, wireguard-tools 1.0.20210914, tshark 3.6.2, libndpi-bin 4.2.

## 별도로 남긴 과제

- Python 3.10 보안 업데이트(SA-10): 이번 작업에서 제외. 먼저 대상 패키지를 확인하고 따로 진행합니다.
- AI 제공사 이용 조건에 따른 공개 배포 적합성(A12, SA-23), API 키 로그인
- 저장소에 라이선스 파일이 없음: 공개 배포 전에 정해야 합니다.
- 08단계(KSC Scout 연동): 두 제품을 따로 사용한 뒤 시작합니다.
