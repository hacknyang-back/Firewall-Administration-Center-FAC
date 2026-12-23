# AI 탑승 (AI Agent Boarding)

Claude Code나 Codex CLI를 FAC에 "탑승"시켜 **실습 Lab의 방화벽**을 관측하고 방어를 제안하게 하는 기능입니다. 변경은 관리자가 승인해야 실행되며, 호스트 방화벽은 AI의 범위 밖입니다. AI 없이도 FAC의 모든 기능은 그대로 동작합니다.

상태: v0.4.1부터 들어 있는 **선택 기능**입니다(`--with-agent`). v0.3.0에는 없습니다. 본인 컴퓨터에서 본인 계정으로 쓰는 경우만 확인했으며, 실제 제공자 연결은 0.4.1에서 다시 시험하지 않았습니다.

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

0. 어댑터는 선택 설치입니다: `sudo ./install.sh --with-agent` (개발 환경은 `requirements-dev.txt`에 포함).
1. 프로그램 파일의 소유자가 root여야 합니다. v0.3.0 이하의 `install.sh`로 설치했다면 파일을 푼 사용자의 소유일 수 있습니다.
   ```bash
   sudo chown -R root:root /opt/fac && sudo chmod -R go-w /opt/fac && sudo chmod -R a+rX /opt/fac/backend /opt/fac/.venv
   ```
   AI 계정은 이 파일을 고칠 수 없어야 하지만 **읽을 수는 있어야** 합니다(fac-mcp 어댑터를 그 계정이 실행). 백업이나 키처럼 다른 파일이 `/opt/fac`에 있을 수 있으므로 필요한 두 폴더만 엽니다. 읽지 못하면 연결 확인에서 "어댑터를 시작하지 못했습니다"가 표시됩니다.
2. 일반 계정 하나에 Claude Code 또는 Codex CLI를 설치하고 그 계정으로 직접 로그인합니다.
3. `/etc/fac/fac.env`에 계정 이름을 적고 서비스를 다시 시작합니다.
   ```
   FAC_AGENT_USER=<계정>
   ```

FAC는 다음 경우 시작을 거부하고 이유를 화면에 표시합니다: 계정 미지정, root 계정, 그 계정이 FAC 프로그램 파일이나 상위 폴더를 고칠 수 있는 경우, CLI 미설치·미로그인, `FAC_AUTH=off`, Lab이 없거나 기준 설정이 확정되지 않은 경우.

### 인증과 전송되는 데이터

- FAC는 비밀번호, API 키, OAuth 토큰을 입력받거나 저장하지 않습니다. 지정한 계정에 이미 있는 CLI 로그인을 사용하므로 **그 계정의 사용량이 소모됩니다.**
- 시작할 때마다 동의를 받고, 동의한 시각을 세션 기록과 감사 로그에 남깁니다.
- CLI는 대화 기록을 그 계정의 홈(`~/.claude`, `~/.codex`)에 남깁니다. FAC는 이 파일을 지우지 않습니다.

제공자에게 전송되는 것 (AI가 해당 도구를 호출했을 때만)

| 도구 | 내용 |
| --- | --- |
| (시작할 때) | 사용자가 적은 실험 이름과 목표, 이후의 메시지, FAC의 안내문 |
| `get_overview` | Lab 구성도(이름, 주소), 방화벽·IDS 상태, 개수, 대기 중인 변경의 메시지 |
| `get_interfaces` | Lab 방화벽의 인터페이스, 주소, 경로, 트래픽 카운터 |
| `get_policies` | 정책과 NAT 규칙, 존·주소·서비스 객체의 이름과 값, 적중 수 |
| `get_sessions` | Lab의 현재 연결(주소, 포트, 상태) |
| `get_ids_alerts` `get_network_events` | Suricata 경보와 HTTP·DNS·TLS 이벤트(주소, 호스트 이름, URL, User-Agent) |
| `get_blocks` `check_availability` | 차단 주소와 사유, 정상 서비스 측정 결과 |

보내지 않는 것: 호스트 방화벽의 설정과 상태, 편집 중인 설정(candidate), 규칙의 설명과 메모, 사용자 이름, 감사 로그, WireGuard 키, 비밀번호와 토큰. **Lab에 적용한 구성에 실제 주소나 이름을 넣으면 그 값은 전송됩니다.**

### 어떤 로그인을 써도 되나

공식 문서를 읽은 결과이며 법률 자문이 아닙니다(2026-12-10 확인).

| 사용 방식 | 판단 |
| --- | --- |
| 계정 소유자가 자기 컴퓨터의 FAC에서 자기 로그인을 사용 | 검증한 방식. 수정하지 않은 공식 CLI를 그대로 실행 |
| 여러 사람이 쓰는 서버, 교실, 다른 사람에게 배포한 제품 | 구독 로그인을 쓰지 마세요. 두 제공자 모두 API 키를 권하며, [Anthropic](https://code.claude.com/docs/en/legal-and-compliance)은 제3자 제품이 사용자의 구독 자격으로 요청을 보내는 것을 허용하지 않습니다. [OpenAI](https://learn.chatgpt.com/docs/auth.md)도 CLI 자동화에는 API 키를 권합니다 |

API 키 로그인은 키가 없어 아직 검증하지 못했습니다. 배포 전에 이 방식의 검증과 제공자 확인이 필요합니다. Claude Code 문서는 앞으로 `-p` 실행의 기본값이 OAuth 로그인을 쓰지 않는 방식으로 바뀔 수 있다고 알리므로, CLI를 올리면 연결을 다시 확인하세요.

## 조작

| 동작 | 결과 |
| --- | --- |
| **사용자 모드** | 조작권만 되찾습니다. 대기 중인 제안은 취소되고 AI는 관측만 할 수 있습니다. 세션은 유지됩니다. |
| **AI 중지** | CLI 프로세스를 끝내고 토큰을 폐기합니다. 이미 적용된 방어는 그대로 둡니다. |
| **실험 중지** | AI를 중지하고, 확인 대기 중인 변경과 활성 차단을 되돌립니다. |
| **기준 상태 복원** | 세션 시작 때의 Lab 설정으로 되돌리고 설정 해시와 서비스 세 개를 다시 확인합니다. |

자동 안전장치: 승인한 변경은 180초 안에 확인하지 않으면 롤백됩니다. 적용 직후 정상 서비스가 끊기면 FAC가 바로 롤백합니다. 확정 버튼은 정상 서비스 측정이 끝나야 켜집니다. 변경이 확인을 기다리는 동안(최대 180초) 다른 변경은 적용할 수 없습니다. 세션에는 시간, 도구 호출, 12회 응답의 한도가 있습니다. 화면의 상태는 실제 프로세스와 API 응답에서만 나오며 모델의 내부 추론은 표시하지 않습니다.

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
| 중지와 겹친 요청, 동시 시작·제안 | 잠금 안에서 세션과 상태를 다시 확인. 끝난 세션은 바뀌지 않음 |
| FAC나 CLI의 비정상 종료 | 다음 시작 때 남은 프로세스와 세션 폴더를 정리하고 세션을 종료로 기록 |
| CLI 프로세스의 권한 상승 | `setpriv --no-new-privs`로 실행해 setuid 프로그램도 권한을 얻지 못함 |
| 비정상 입력 | 도구 인자의 형식·크기 제한, 대화 ID 형식 확인. AI의 글은 화면에 글자로만 표시 |
| 위장 서버 | fac-mcp는 FAC의 인증서만 신뢰 |

남는 한계
- ET Open 규칙을 쓰면 IDS 제안의 검증에 1~3분이 걸립니다. 15초가 넘으면 도구는 "접수됨"으로 답하고 검증은 계속됩니다. 카드는 "FAC가 검증 중"에서 승인 대기로 바뀌며, 실패하면 AI가 이유를 받습니다.
- 주입 방어는 모델이 아니라 도구 범위와 관리자 승인에 의존합니다. 제안의 이유와 근거가 실제 경보·세션과 맞는지 확인하고 승인하세요.
- Claude Code는 연결이 끊기면 자체 재시도를 하므로 오류가 약 3분 뒤에 표시됩니다. 그동안에도 AI 중지는 됩니다.
- 에이전트 CLI는 지정한 계정의 권한으로 실행됩니다. 전용 계정을 만들면 그 계정의 다른 파일과 분리됩니다.
- Codex 0.174.0에는 끌 수 없는 항목이 남습니다: 파일·네트워크가 없는 V8 실행기, 시계, `apply_patch`. `apply_patch`는 읽기 전용 샌드박스가 막고, 사용이 보이면 세션을 중지합니다.
- CLI 버전이 바뀌면 내장 도구 목록도 바뀔 수 있습니다. 확인한 버전은 Claude Code 2.1.340, Codex CLI 0.174.0입니다.

## 검증 방법

```bash
.venv/bin/python -m pytest tests/backend/test_agent.py -q      # 논리, 권한, HTTPS 어댑터 (가짜 CLI)
tests/agent/run_rootless.sh tests/backend/test_agent.py tests/backend/test_agent_security.py -q   # + 실제 Lab, sudo 불필요
.venv/bin/python tests/agent/live_check.py <결과.json>          # 실제 제공자: 화면 조작, 주입, 강제 종료, 연결 장애 (사용량 소모)
.venv/bin/python tests/agent/rootless_lab.py <빈 폴더> [포트]   # 실제 제공자로 직접 사용, sudo 불필요
sudo tests/agent/verify_root.sh [계정] [claude|codex]          # 설치된 형태: root + HTTPS + 계정 전환 (임시 인스턴스)
sudo tests/agent/install_dev.sh [계정]                         # /opt/fac에 반영하고 화면까지 점검
sudo tests/agent/install_dev.sh --rollback <백업>              # 이전 프로그램으로 복귀 (데이터·설정 유지)
```

`install_dev.sh`는 프로그램·설정·데이터를 `/var/backups/`에 백업한 뒤 현재 커밋을 설치합니다. 설치에 실패하면 이전 프로그램으로 스스로 돌아갑니다. 호스트 방화벽에는 적용하지 않으며, 화면 점검은 실습 Lab에서만 합니다.

`rootless_lab.py`와 `run_rootless.sh`는 비특권 네임스페이스 안에서 실행되어 호스트 방화벽에 닿지 않습니다. 가짜 CLI를 쓰는 테스트는 실제 제공자 연동의 증거가 아닙니다. 실제 연동 결과는 [VERIFICATION.md](../VERIFICATION.md)에 있습니다.
