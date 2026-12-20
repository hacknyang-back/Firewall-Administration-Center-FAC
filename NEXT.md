# NEXT — v0.4.1 이후 할 일

작성 2026-12-21. 기능 개발은 v0.4.1에서 끝났습니다. 다음 일은 **실제 VMware VM에서의 검증**입니다. 장기 계획은 [docs/ROADMAP.md](docs/ROADMAP.md), 현황은 [PROJECT_STATUS.md](PROJECT_STATUS.md)에 있습니다.

## 지금 상태

| 구분 | 상태 |
| --- | --- |
| 격리 네임스페이스의 실제 엔진, 자동 테스트, 화면 감사 | 통과 ([VERIFICATION.md](VERIFICATION.md#v041-릴리스-검증-2026-12-21)) |
| 새 설치, v0.3.0·v0.4.0-local.2에서 업그레이드 | 격리 환경에서 통과 (apt와 systemd 단계는 제외) |
| **호스트 방화벽 적용, 자동 복구, 재부팅, 실제 NIC** | **미검증** |

## 1. 실제 VMware 환경에서 방화벽 적용과 복구 검증 (N1)

폐기할 수 있는 Ubuntu 22.04 또는 24.04 VM의 **콘솔**에서 합니다. vNIC 3개를 권합니다([VM 준비](docs/USER_ACTIONS.md#1-vm-준비)).

```bash
cd /opt/fac
sudo .venv/bin/python tests/vmware/verify_host_rollback.py rollback --this-is-a-disposable-vm
```

- 확인하지 않으면 이전 구성으로 돌아오는지, 그동안 관리 접속이 유지되는지 봅니다.
- 이어서 화면에서 같은 흐름(적용 → 확인, 적용 → 시간 초과)을 손으로 해 봅니다.

## 2. 재부팅과 장애 상황 검증 (N2)

```bash
sudo .venv/bin/python tests/vmware/verify_host_rollback.py state    # 바꾸는 것 없음
systemctl status fac fac-lockdown
```

- 구성을 확정한 뒤 재부팅해 규칙, DNS, VPN, QoS가 돌아오는지 봅니다.
- 서비스가 뜨지 않는 상태로 부팅했을 때 통과 통신이 막히고 관리 접속이 남는지 봅니다.
- FAC가 관리 NIC의 주소를 직접 설정한 장비에서 FAC가 뜨지 않으면 콘솔로만 복구할 수 있습니다. 이 경우를 따로 확인합니다.
- 부팅 때 차단이 유지되는 시간을 잽니다.

## 3. 실제 패킷 캡처 검증 (N3)

이번 자동 시험은 캡처 저장 부분에 시험용 대역을 썼습니다. 설치한 VM에서 root로 **도구 › 패킷 캡처**를 실행해 목록, 내려받기, Wireshark로 열기까지 확인합니다. 일부러 실패시켜 이유가 보이는지도 봅니다.

## 4. 탭별 로그인의 사용성 검토 (N4)

v0.4.1은 탭마다 로그인하는 방식을 **유지합니다**. 수업과 운영에서 써 보고 불편을 [docs/USER_FEEDBACK.md](docs/USER_FEEDBACK.md)에 적은 뒤, 보안을 낮추지 않는 개선이 필요한지 정합니다.

## 5. 공개판 v0.3.0 후속 보안 대응 (N5)

현재 대응은 v0.4.1로의 [업데이트 안내](SECURITY.md)입니다. v0.3.x용 별도 패치를 낼지, 이전 버전 안내를 어떻게 정리할지는 저장소 소유자가 정합니다. 공개 문서와 이슈에는 재현 방법을 적지 않습니다.

## 6. 실사용에서 발견되는 개선 사항 (N6)

[docs/USER_FEEDBACK.md](docs/USER_FEEDBACK.md)나 GitHub 이슈에 모읍니다. 비밀번호, 토큰, 실제 IP는 적지 않습니다.

## 소유자가 정할 것

- **라이선스**: 저장소에 라이선스 파일이 없습니다. 정하기 전에는 다른 사람이 쓰거나 고쳐 배포할 권리가 분명하지 않습니다.
- **AI 탑승의 배포 조건**: 본인 컴퓨터에서 본인 계정으로 쓰는 경우만 확인했습니다. 여러 사람이 쓰거나 제품에 포함해 배포하려면 API 키 방식 검증과 제공자 조건 확인이 필요합니다(SA-23).

## 다시 할 검사

Gitleaks, Bandit, Semgrep, pip-audit은 0.4.1에서 다시 했습니다. **OWASP ZAP, ClamAV, 실행 행위 관찰(strace)과 실제 Claude Code·Codex 계정 연결은 다시 하지 않았습니다.** 그래서 콘솔의 보안 검증 화면은 "검증한 버전과 다름"을 표시합니다. `tests/security/`의 스크립트로 다시 실행하고 데이터를 새로 만들면 사라집니다.

## 하지 말 것

공개된 태그·릴리스 변경, 강제 push, 개발 장비나 운영 중인 장비에서 호스트 적용 시험, 공개 이슈에 재현 방법 게시.
