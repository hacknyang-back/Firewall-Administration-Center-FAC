# AI 탑승 (AI Agent Boarding)

Claude Code나 Codex CLI를 FAC에 "탑승"시켜 **실습 Lab의 방화벽**을 관측하고 방어를 제안하게 하는 기능입니다. 변경은 관리자가 승인해야 실행되며, 호스트 방화벽은 AI의 범위 밖입니다. AI 없이도 FAC의 모든 기능은 그대로 동작합니다.

상태: `feature/ai-agent-boarding` 브랜치의 개발 기능입니다. v0.3.0 릴리스에는 들어 있지 않습니다.

## 구조

```
브라우저 ── 관리자 세션 + CSRF ──> /api/agent/*            세션 시작, 승인, 중지, 복원
                                      │
                                 agent/session.py          세션 하나, 예산, 제안, 기록
                                      │  한 차례마다 CLI 프로세스 하나 (대화 ID로 이어감)
                                 claude -p / codex exec    root가 아닌 계정, 빈 작업 폴더, 내장 도구 끔
                                      │  stdio (MCP)
                                 agent/mcp_server.py       fac-mcp: 얇은 변환기
                                      │  세션 토큰 (Bearer)
                                 /api/agent/tools/*        이 토큰으로 열리는 유일한 경로
                                      │
                                 agent/tools.py ──> 기존 ApplyManager, BlockManager, 읽기 함수 ──> Lab
```

새 방화벽 엔진은 없습니다. 승인된 변경은 사용자의 변경과 같은 검증 → 스냅샷 → 적용 → 확인/자동 롤백을 거칩니다.

## 도구 12개

| 종류 | 도구 | 승인 |
| --- | --- | --- |
| 관측 | `get_overview` `get_interfaces` `get_policies` `get_sessions` `get_ids_alerts` `get_network_events` `get_blocks` | 불필요 |
| 측정 | `check_availability` (LAN 웹, LAN DNS, 공개 웹 서버) | 불필요 |
| 제안 | `propose_add_policy` `propose_update_policy` `propose_ids` `propose_block_address` | **관리자 승인 필요** |

- 도구 인자로 적용 대상을 고를 수 없습니다. 서버가 항상 `lab`으로 고정합니다.
- 제안 뒤에 Lab 설정이 바뀌면 그 제안은 `stale`이 되어 실행되지 않습니다. 사람의 변경이 우선합니다.
- AI는 편집 중인 설정(candidate)을 읽지 못합니다. candidate는 호스트와 공유되어 실제 망 정보가 있을 수 있기 때문입니다.
- 세션 강제 종료는 AI에 제공하지 않습니다. 되돌릴 수 없기 때문입니다.
- 주소 차단은 항상 만료 시간이 있고, 실험 중지나 기준 복원 때 해제됩니다.

## 설정

### 설치된 서비스 (root로 실행)

1. 프로그램 파일의 소유자가 root여야 합니다. v0.3.0 이하의 `install.sh`로 설치했다면 파일을 푼 사용자의 소유일 수 있습니다.
   ```bash
   sudo chown -R root:root /opt/fac && sudo chmod -R go-w /opt/fac
   ```
2. 일반 계정 하나에 Claude Code 또는 Codex CLI를 설치하고 그 계정으로 직접 로그인합니다.
3. `/etc/fac/fac.env`에 계정 이름을 적고 서비스를 다시 시작합니다.
   ```
   FAC_AGENT_USER=<계정>
   ```

FAC는 다음 경우 시작을 거부하고 이유를 화면에 표시합니다: 계정 미지정, root 계정, 그 계정이 FAC 프로그램 파일이나 상위 폴더를 고칠 수 있는 경우, CLI 미설치·미로그인, `FAC_AUTH=off`, Lab이 없거나 기준 설정이 확정되지 않은 경우.

### 인증과 전송되는 데이터

- FAC는 비밀번호, API 키, OAuth 토큰을 입력받거나 저장하지 않습니다. 지정한 계정에 이미 있는 CLI 로그인을 사용하므로 **그 계정의 구독 사용량이 소모됩니다.** 개인 구독을 여러 사람이 함께 쓰는 인증 수단으로 사용하지 마세요.
- 시작할 때마다 동의를 받습니다. Lab의 정책, 세션, 경보, 이벤트가 선택한 제공자에게 전송됩니다.
- CLI는 대화 기록을 그 계정의 홈(`~/.claude`, `~/.codex`)에 남깁니다. FAC는 이 파일을 지우지 않습니다.

## 조작

| 동작 | 결과 |
| --- | --- |
| **사용자 모드** | 조작권만 되찾습니다. 대기 중인 제안은 취소되고 AI는 관측만 할 수 있습니다. 세션은 유지됩니다. |
| **AI 중지** | CLI 프로세스를 끝내고 토큰을 폐기합니다. 이미 적용된 방어는 그대로 둡니다. |
| **실험 중지** | AI를 중지하고, 확인 대기 중인 변경과 활성 차단을 되돌립니다. |
| **기준 상태 복원** | 세션 시작 때의 Lab 설정으로 되돌리고 설정 해시와 서비스 세 개를 다시 확인합니다. |

자동 안전장치: 승인한 변경은 180초 안에 확인하지 않으면 롤백됩니다. 적용 직후 정상 서비스가 끊기면 FAC가 바로 롤백합니다. 세션에는 시간, 도구 호출, 12회 응답의 한도가 있습니다. 화면의 상태는 실제 프로세스와 API 응답에서만 나오며 모델의 내부 추론은 표시하지 않습니다.

## Mission 01

Lab의 외부 호스트가 무해한 진단 요청(SQL 삽입 문자열이 든 HTTP GET 하나)을 보냅니다. 통과 조건은 (1) 센서가 탐지하고, (2) 승인된 방어 뒤 같은 요청이 막히고, (3) 정상 서비스 세 개가 유지되는 것입니다. 판정은 AI의 말이 아니라 FAC의 측정으로 합니다.

## 기록

`<데이터 폴더>/agent/s-*.json`(요약)과 `.jsonl`(이벤트)에 저장하고 화면에서 `hacknyang-experiment/1` 형식으로 내려받습니다. 각 이벤트에는 시각, 행위자(`human`/`agent`/`system`), 종류, 결과가 있습니다. 감사 로그에는 제공자, 세션, 승인자를 함께 남깁니다.

## 보안 경계

| 위험 | 대응 |
| --- | --- |
| 관측 데이터 속 지시문(프롬프트 주입) | 응답은 데이터로만 전달. 주입이 성공해도 할 수 있는 일은 Lab 관측과 제안뿐이고 실행은 사람이 승인 |
| CLI 내장 도구(셸, 파일, 웹) | 실행 옵션으로 끔. 도구 목록이나 이벤트에서 발견되면 세션 즉시 중지 |
| 토큰 유출 | 세션마다 새로 만들고 메모리에만 보관. 도구 경로만 열며 중지 즉시 무효 |
| 권한 상승 | 별도 일반 계정, 최소 환경 변수, root가 실행하는 파일을 쓸 수 있는 계정은 거부 |
| 위장 서버 | fac-mcp는 FAC의 인증서만 신뢰 |

남는 한계
- 에이전트 CLI는 지정한 계정의 권한으로 실행됩니다. 전용 계정을 만들면 그 계정의 다른 파일과 분리됩니다.
- Codex 0.174.0에는 끌 수 없는 항목이 남습니다: 파일·네트워크가 없는 V8 실행기, 시계, `apply_patch`. `apply_patch`는 읽기 전용 샌드박스가 막고, 사용이 보이면 세션을 중지합니다.
- CLI 버전이 바뀌면 내장 도구 목록도 바뀔 수 있습니다. 확인한 버전은 Claude Code 2.1.340, Codex CLI 0.174.0입니다.

## 검증 방법

```bash
.venv/bin/python -m pytest tests/backend/test_agent.py -q      # 논리, 권한, HTTPS 어댑터 (가짜 CLI)
tests/agent/run_rootless.sh tests/backend/test_agent.py -q     # + 실제 Lab, sudo 불필요
.venv/bin/python tests/agent/rootless_lab.py <빈 폴더> [포트]   # 실제 제공자로 직접 사용, sudo 불필요
sudo tests/agent/verify_root.sh [계정] [claude|codex]          # 설치된 형태: root + HTTPS + 계정 전환 (임시 인스턴스)
sudo tests/agent/install_dev.sh [계정]                         # /opt/fac에 반영하고 화면까지 점검
sudo tests/agent/install_dev.sh --rollback <백업>              # 이전 프로그램으로 복귀 (데이터·설정 유지)
```

`install_dev.sh`는 프로그램·설정·데이터를 `/var/backups/`에 백업한 뒤 현재 커밋을 설치합니다. 설치에 실패하면 이전 프로그램으로 스스로 돌아갑니다. 호스트 방화벽에는 적용하지 않으며, 화면 점검은 실습 Lab에서만 합니다.

`rootless_lab.py`와 `run_rootless.sh`는 비특권 네임스페이스 안에서 실행되어 호스트 방화벽에 닿지 않습니다. 가짜 CLI를 쓰는 테스트는 실제 제공자 연동의 증거가 아닙니다. 실제 연동 결과는 [VERIFICATION.md](../VERIFICATION.md)에 있습니다.
