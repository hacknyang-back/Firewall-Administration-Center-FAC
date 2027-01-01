# 새 Ubuntu에서 FAC 복원하기 (RESTORE)

수업만 하려면 [전용 무권한 터미널](education/CLASSROOM.md)을 사용합니다. 아래의 시스템 설치와 운영 배포는 수업의 전제 조건이 아닙니다. v0.7.0에서 올릴 때는 미확정 변경을 먼저 정리하고 [업데이트와 실패 복원](../SECURITY.md)을 따릅니다. 같은 브라우저 프로필과 주소에서 이전 진도를 확인합니다.

이 저장소만 있으면 새 Ubuntu 22.04 / 24.04 VM에 FAC를 다시 설치할 수 있습니다.
**운영 데이터(비밀번호, 설정, 키)는 Git에 없습니다.** 필요하면 아래 §3의 백업 파일을 따로 보관하세요.

## 1. 준비

- Ubuntu Server 22.04 또는 24.04 (VMware 권장 구성: `docs/USER_ACTIONS.md` §1)
- 인터넷 연결 (apt 패키지, Python 패키지, 선택적으로 ET Open 룰)
- 2 vCPU 이상, RAM 4 GB 이상 (ET Open 사용 시)

## 2. 설치 (저장소만으로)

```bash
sudo apt-get update && sudo apt-get install -y git
git clone --branch v0.8.0 https://github.com/hacknyang-back/Firewall-Administration-Center-FAC.git
cd Firewall-Administration-Center-FAC
sudo ./install.sh --with-all            # 엔진 전체 + /opt/fac + fac.service
sudo /opt/fac/run.sh --doctor           # "실패 0" 확인
```

- 브라우저: `https://<VM-IP>:8443` (자체 서명 인증서) → `admin` / `sudo cat /etc/fac/initial-admin-password`
- 이미 설치한 VM을 새 버전으로 올릴 때는 [업데이트 방법](../SECURITY.md#업데이트-방법)을 따릅니다. 데이터는 그대로 남습니다.
- `install.sh` 옵션: `--with-all`, `--skip-packages`, `--no-rules`, `--no-service`, `--dev`, `--uninstall [--purge]`
- 설치 경로는 환경 변수로 바꿀 수 있습니다: `FAC_PREFIX`(/opt/fac), `FAC_DATA`(/var/lib/fac), `FAC_ETC`(/etc/fac)
- 개발·테스트 환경: `python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt`, 그다음 `sudo .venv/bin/python -m pytest tests -q`

## 3. Git에 없는 운영 데이터 (별도 백업 필요)

| 경로 | 내용 | 없으면 |
|---|---|---|
| `/etc/fac/fac.env` | 포트, TLS 경로, 초기 관리자 비밀번호, `FAC_RESTORE_ON_START` | 설치 시 새로 생성 |
| `/etc/fac/initial-admin-password` | 최초 비밀번호 (변경 후 삭제 권장) | 새 무작위 비밀번호 |
| `/etc/fac/tls/fac.key`, `fac.crt` | HTTPS 개인키·인증서 | 새 자체 서명 인증서 (브라우저 경고 다시 승인) |
| `/var/lib/fac/users.json` | 관리자 계정 (scrypt 해시) | 초기 비밀번호로 새 계정 |
| `/var/lib/fac/candidate.json`, `running*.json`, `revisions/` | 방화벽·엔진 설정과 리비전 | 기본 예제 설정 |
| `/var/lib/fac/**/wg*.key` (vpn 폴더) | WireGuard 서버 개인키 | 새 키 → **모든 VPN 클라이언트 재설정** |
| `/var/lib/fac/audit.log`, `analytics.db` | 감사 로그, 통계 | 이력 없음 |
| `/var/lib/fac/suricata/update/` | ET Open 룰 | GUI 또는 `suricata-update`로 다시 다운로드 |

백업 (기존 VM에서, 결과 파일은 **비공개 장소**에 보관하고 GitHub에 올리지 마세요):

```bash
sudo systemctl stop fac
sudo sh -c 'umask 077; tar czf fac-backup-$(date +%F).tgz --exclude=/var/lib/fac/suricata/update /etc/fac /var/lib/fac'  # root만 읽는 파일
sudo systemctl start fac
```

복원 (새 VM에서 §2 설치 후):

```bash
sudo systemctl stop fac
sudo tar xzf fac-backup-YYYY-MM-DD.tgz -C /
sudo chmod 700 /etc/fac /var/lib/fac
sudo systemctl start fac && sudo /opt/fac/run.sh --doctor
```

복원한 설정의 인터페이스 이름(ens33/34/35 등)이 새 VM과 다르면 **네트워크 > 존**에서 이름을 바꾸세요.
대상이 **호스트**인 설정은 적용 후 60초 안에 확인하지 않으면 자동으로 롤백됩니다.

## 4. 문제 해결

| 증상 | 조치 |
|---|---|
| 접속 불가 / 방화벽 때문에 막힘 | 콘솔에서 `sudo nft delete table inet fac` (FAC 규칙만 제거) |
| 서비스 오류 | `journalctl -u fac -n 100`, `sudo /opt/fac/run.sh --doctor` |
| Ubuntu 22.04 경고 | dnsmasq no-nftset(앱 DNS 학습 꺼짐), Suricata 6 일부 앱 룰 생략: 정상 동작 (`docs/USER_ACTIONS.md` §4.1) |
| 배포판 `suricata.service` 실패 상태 | FAC가 Suricata를 직접 실행하므로 `sudo systemctl disable --now suricata` |
| 제거 | `sudo ./install.sh --uninstall` (데이터까지: `--purge`) |

## 5. 복구 패키지로 설치 (PyPI 접속 없이)

GitHub Release의 복구 패키지에는 소스, Git 이력, 검증한 버전의 Python 패키지가 들어 있습니다.

새 Ubuntu 22.04 VM (x86_64, 2 vCPU·RAM 4 GB 이상, apt용 인터넷 연결):

```bash
TAG=v0.8.0
for f in "fac-aegis-$TAG.tar.gz" "fac-aegis-$TAG.tar.gz.sha256"; do
  curl -fLO "https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/releases/download/$TAG/$f"
done
sha256sum -c "fac-aegis-$TAG.tar.gz.sha256"
tar xzf "fac-aegis-$TAG.tar.gz" && cd "fac-aegis-$TAG"
sha256sum --quiet -c SHA256SUMS.txt && echo OK
cd source
sudo env PIP_NO_INDEX=1 PIP_FIND_LINKS="$PWD/../wheels" PIP_CONSTRAINT="$PWD/constraints.txt" ./install.sh --with-all
sudo /opt/fac/run.sh --doctor
```

- Python 패키지는 `wheels/`에서 설치하므로 PyPI에 접속하지 않습니다. Ubuntu 24.04처럼 Python 버전이 다르면 `PIP_NO_INDEX`와 `PIP_FIND_LINKS`를 빼고 실행하세요.
- Git 이력: `git clone -b feature/ai-agent-boarding repository.bundle fac`
- 이전 릴리스(`v0.4.0-local.1`, `v0.4.0-local.2`, `v0.4.1` ~ `v0.4.5`)와 체크포인트도 같은 저장소의 Release에 보존합니다. 새로 설치할 때는 쓰지 마세요([업데이트 안내](../SECURITY.md)).
- 운영 데이터는 패키지에 없습니다. 새 비밀번호와 인증서가 만들어지며, 이전 데이터는 §3의 백업에서 복원합니다.

AI 탑승을 쓰려면 설치할 때 `--with-agent`를 더하고, 일반 계정으로 공식 안내에 따라 Claude Code 또는 Codex CLI를 설치하고 **본인 계정으로 로그인**한 뒤:

```bash
echo "FAC_AGENT_USER=$USER" | sudo tee -a /etc/fac/fac.env >/dev/null
sudo systemctl restart fac
```

v0.6.0에서는 태그를 새로 받아 `install.sh`로 설치하는 것을 일회용 우분투 22.04와 24.04에서 처음부터 끝까지 확인했습니다. 위의 패키지에서 PyPI 없이 설치하는 길은 체크섬, 파일 일치, 프로그램이 켜지는 것까지만 확인했습니다(2026-12-27).
