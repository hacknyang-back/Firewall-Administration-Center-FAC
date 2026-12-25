# 로컬 AI 연구 빌드 (STEP 10-A)

> 과거 기록입니다. 현재 릴리스는 **v0.5.0**이며, 이 빌드를 쓰고 있다면 올리세요([업데이트 안내](../SECURITY.md)). 아래의 "비공개 저장소"는 이름을 바꿔 공개한 지금의 [FAC 저장소](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC)입니다.

AI 탑승을 포함한 FAC Aegis를 개인 연구와 교육 준비용으로 보존한 기록입니다. 당시에는 공개 릴리스가 아니었습니다.

## 상태: 브랜드 수정판 `v0.4.0-local.2` (2026-12-12)

`v0.4.0-local.2`는 `v0.4.0-local.1`에 브랜드(마스코트 이미지, 제품명 표기)만 바꾼 빌드입니다. AI 탑승, 백엔드, 보안 로직은 같습니다. 설치된 서비스는 아직 `0.4.0-local.1`이며, 바꾸려면 아래 설치 명령을 다시 실행합니다. `v0.4.0-local.1` 태그와 Release는 그대로 보존합니다.

## `v0.4.0-local.1` (2026-12-11)

| 항목 | 값 |
| --- | --- |
| 태그 | `v0.4.0-local.1` (로컬과 비공개 백업 저장소) |
| 마지막 제품 코드 커밋 | `b9c6d66` |
| 설치해서 확인한 커밋 | `ce04fc6`. 태그와의 차이는 문서와 보안 검증 기록뿐 |
| 전체 보안 검사를 한 커밋 | `20d6190` (2026-12-10). 이후 바뀐 코드는 해당 범위만 확인 |
| 이전 보존 지점 | `v0.4.0-checkpoint.1` (개발 체크포인트, 알려진 결함 있음) |
| 공개 안정판 | `v0.3.0` (AI 기능 없음, 변경 없음) |

## 무엇을 어디서 확인했나

| 대상 | 커밋 | 결과 |
| --- | --- | --- |
| 전체 보안 검사, 회귀, 실제 제공자 25개 항목 × 2 | `20d6190` | 통과 ([SECURITY_AND_TRUST.md](SECURITY_AND_TRUST.md)) |
| 설치된 서비스에서 두 제공자의 전체 흐름 | `ce04fc6` | 통과 (앞선 세 번의 실패와 원인은 [VERIFICATION.md](../VERIFICATION.md)) |
| ET Open 규칙을 넣은 격리된 Lab, 두 제공자와 Codex 단독 | `b9c6d66` | 통과 |
| AI 탑승·IPS 테스트 (격리된 실제 Lab) | `b9c6d66` | 97개 통과 |

## 설치와 복귀

```bash
cd ~/firewall-administration-center
sudo tests/agent/install_dev.sh guru                      # 백업 → 설치 → 비교 → 두 제공자 화면 점검
sudo tests/agent/install_dev.sh --rollback <백업 파일>    # 이전 프로그램으로 (데이터와 설정 유지)
```

## 보존한 것

- 의존성 버전: [constraints.txt](../constraints.txt). 설치된 서비스의 Python 패키지도 같은 버전입니다.
- 무결성: `tests/security/integrity.sh make v0.4.0-local.1 <파일>`로 목록을 만들고 `check <파일> /opt/fac`으로 대조합니다. 복구 패키지 안의 `SHA256SUMS.txt`는 패키지의 모든 파일을 담습니다.
- 복구 패키지: `tests/release/make_package.sh <태그> <폴더>`. 설치 방법은 [RESTORE.md](RESTORE.md) §5에 있습니다.

확인한 OS 패키지(Ubuntu 22.04): nftables 1.0.2, conntrack 1.4.6, iproute2 5.15.0, tcpdump 4.99.1, Suricata 6.0.4, suricata-update 1.2.3, dnsmasq-base 2.91, wireguard-tools 1.0.20210914, tshark 3.6.2, libndpi-bin 4.2.

## 별도로 남긴 과제

- Python 3.10 보안 업데이트(SA-10): 이번 작업에서 제외. 먼저 대상 패키지를 확인하고 따로 진행합니다.
- AI 제공사 이용 조건에 따른 공개 배포 적합성(A12, SA-23), API 키 로그인
- 저장소에 라이선스 파일이 없음: 공개 배포 전에 정해야 합니다. (2026-12-25에 Apache-2.0으로 정함)
- 08단계(KSC Scout 연동): 두 제품을 따로 사용한 뒤 시작합니다.
