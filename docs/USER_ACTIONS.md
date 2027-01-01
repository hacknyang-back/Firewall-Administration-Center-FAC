# 사용자 작업 안내 (USER_ACTIONS)

수업만 하려면 [전용 무권한 터미널](education/CLASSROOM.md)을 사용합니다. 아래의 시스템 설치와 운영 배포는 수업의 전제 조건이 아닙니다. v0.7.0에서 올릴 때는 미확정 변경을 먼저 정리하고 [업데이트와 실패 복원](../SECURITY.md)을 따릅니다. 같은 브라우저 프로필과 주소에서 이전 진도를 확인합니다.

클라우드 개발 환경에서는 할 수 없고 **VMware에서 직접 해야 하는 일**을 순서대로 정리했습니다. 각 단계의 결과는 `PROJECT_STATUS.md`의 “VMware 검증 항목”에 체크하고, 이어서 로컬 Claude Code CLI로 개발을 계속하면 됩니다.

## 1. VM 준비

| 항목 | 권장값 |
|---|---|
| OS | Ubuntu Server 24.04 LTS 또는 **22.04 LTS(v0.2.1에서 실제 검증)**, Debian 12도 가능 |
| vCPU / RAM / Disk | 2 / 4 GB(Suricata 사용 시) / 20 GB |
| 네트워크 어댑터 1 (ens33) | **NAT** → WAN |
| 네트워크 어댑터 2 (ens34) | **Host-only** 또는 LAN Segment “FAC-LAN” → LAN |
| 네트워크 어댑터 3 (ens35) | LAN Segment “FAC-DMZ” → DMZ |

> 인터페이스 이름이 ens33/34/35가 아니면 설치 후 GUI의 **네트워크 > 존**에서 이름만 바꾸면 됩니다. (`ip -br link`로 확인)

netplan 예시 (`/etc/netplan/50-fac.yaml`, ens33은 DHCP 유지):
```yaml
network:
  version: 2
  ethernets:
    ens33: { dhcp4: true }
    ens34: { addresses: [192.168.10.1/24] }
    ens35: { addresses: [172.16.10.1/24] }
```
`sudo netplan apply`

## 2. 설치

```bash
git clone --branch v0.8.0 https://github.com/hacknyang-back/Firewall-Administration-Center-FAC.git
cd Firewall-Administration-Center-FAC
sudo ./install.sh                # 핵심 엔진 + 서비스
# 또는 전체 엔진:  sudo ./install.sh --with-all
```
- 출력된 주소 `https://<VM-IP>:8443` 접속(자체 서명 인증서 경고는 “계속”).
- 초기 비밀번호: `sudo cat /etc/fac/initial-admin-password` → 로그인 후 **시스템 > 관리자**에서 변경하고 파일 삭제.
- ufw가 켜져 있으면 끄기 권장: `sudo ufw disable` (다른 테이블이 FAC의 허용을 덮어쓸 수 있음).

설치 옵션(v0.2): `--with-all`(Suricata·dnsmasq·WireGuard·TShark·nDPI), `--skip-packages`, `--no-rules`(룰 다운로드 생략), `--uninstall [--purge]`. 설치 후 `sudo /opt/fac/run.sh --doctor`.

## 3. 안전하게 첫 적용

1. 상단 **적용 대상**을 먼저 **실습 랩**으로 두고 **네트워크 > 실습 랩 > 랩 만들기** → 적용 → 확인. VM 통신에 영향 없음.
2. 익숙해지면 대상을 **호스트**로 바꾸고 적용. **60초 안에 “확인”** 을 누르지 않으면 자동으로 이전 상태로 돌아갑니다. GUI 접속이 끊기면 그냥 60초 기다리세요.
3. 비상 시 콘솔에서: `sudo nft delete table inet fac` (FAC 규칙만 제거).

## 4. VMware에서 검증할 항목 (체크리스트)

| # | 검증 | 방법 | 기대 결과 |
|---|---|---|---|
| V1 | 설치·서비스 | `systemctl status fac` | active (running), 재부팅 후 자동 시작 |
| V2 | sysctl 지속 | 재부팅 후 `sysctl net.ipv4.ip_forward net.netfilter.nf_conntrack_acct` | 둘 다 1 (v0.4.5부터 `ip_forward`는 FAC가 시작하면서 켭니다. 확정한 설정이 없으면 0) |
| V3 | 호스트 적용 | 대상=호스트, 적용 → 확인 | `sudo nft list table inet fac` 에 규칙 존재 |
| V4 | 자동 롤백 | 정책 10 비활성 → 적용 → 확인 누르지 않기 | 60초 후 이전 룰셋 복구, 감사 로그에 rollback |
| V5 | LAN 클라이언트 | LAN 세그먼트에 VM 하나 더(192.168.10.10, GW .1) → 웹 접속 | 허용, 세션 화면에 SNAT 배지 |
| V6 | 기본 차단 | LAN 클라이언트에서 `ssh <외부>` | 차단, 기본 차단 카운터 증가, 방화벽 로그에 `FAC:FWD:D` |
| V7 | DNAT | 호스트 PC → `http://<WAN IP>:80` (DMZ 서버 8080 구동) | DMZ 서버 응답, 세션의 orig/reply 튜플 |
| V8 | 관리 포트 | WAN 쪽에서 `https://<WAN IP>:8443` | 차단 (LAN 쪽에서는 접속 가능) |
| V9 | 방화벽 로그 | **모니터 > 방화벽 로그** | journalctl 기반 항목 표시 |
| V10 | 패킷 캡처 | 도구 > 패킷 캡처 (ens34, `icmp`) | 패킷 목록, pcap 다운로드 후 Wireshark로 열림 |
| V11 | IPS | `--with-suricata` 설치 → `sudo suricata-update` → Suricata NFQ 모드(아래) → 정책 10에 IPS 켜기 → 적용 | `nft list table inet fac`에 `chain ips`, `/var/log/suricata/eve.json` 경보 표시 |
| V12 | DNS 필터 | 생성된 dnsmasq 설정을 `/etc/dnsmasq.d/fac.conf`로 복사, dnsmasq 재시작 | 차단 도메인 NXDOMAIN |
| V13 | WireGuard | `wg genkey` 로 키 생성 → 설정 → `wg setconf` | 피어 핸드셰이크 (`wg show`) |
| V14 | QoS | 생성된 tc 명령 실행 | `tc -s class show dev ens33` 클래스별 통계 |
| V15 | 실습 콘텐츠 | Easy Center 31개 실습 | 모두 “검증 통과” |
| V16 | 인라인 IPS | `sudo modprobe nft_queue` → 보안 > IPS 모드 “인라인” → 적용 | `nft list table inet fac`에 `queue`, drop 룰 적중 시 연결 차단 |
| V17 | ET Open 룰 | `sudo suricata-update` → IPS 룰 화면 | 룰 수 수만 개, `suricata -T` 통과, CPU 사용량 기록 |
| V18 | 실제 앱 제어 | LAN 클라이언트에서 YouTube/Netflix 접속, 앱 정책 차단 | 앱 트래픽 화면에 식별, 차단 시 접속 실패 |
| V19 | 호스트 DNS 필터 | 대상=호스트 DNS 필터 켜기(systemd-resolved 53 충돌 확인) | LAN 클라이언트 차단 도메인 NXDOMAIN, 질의 로그 |
| V20 | 커널 WireGuard | `modprobe wireguard` 후 VPN 적용, 휴대폰 클라이언트 QR | `wg show` 핸드셰이크, 원격 접속 |
| V21 | QoS 실측 | fq_codel/flower 지원 확인, LAN에서 `iperf3` | 클래스별 대역 제한이 설정과 일치 |
| V22 | VLAN | `modprobe 8021q`, 인터페이스 > VLAN 추가 → 적용 | `ip -d link`에 VLAN, 미확인 시 롤백 |
| V23 | 재부팅 복원 | 전 엔진 적용·확인 후 재부팅 | 서비스·룰·dnsmasq·WireGuard·tc 모두 복원 |
| V24 | 세션 1만 개 | 부하 도구로 동시 세션 1만 | 대시보드·세션 화면 응답 2초 이내 |

상세 절차: `docs/dev-notes/security-engines.md` §5, `docs/dev-notes/network-engines.md` §4.3. 설치 후 먼저 `sudo /opt/fac/run.sh --doctor`로 엔진·커널 기능을 확인하세요.

v0.2부터 FAC가 Suricata를 직접 실행합니다(IDS: AF_PACKET, 인라인: NFQUEUE). 배포판 suricata 서비스와 함께 쓰려면 참고용 drop-in (ENGINE_RESEARCH F-03):
```bash
sudo systemctl edit suricata
# [Service]
# ExecStart=
# ExecStart=/usr/bin/suricata -D -q 0 -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid
sudo systemctl restart suricata
```
`nft_queue` 커널 모듈 확인: `sudo modprobe nft_queue && lsmod | grep nft_queue`

## 4.1 v0.2.1 사용자 직접 실행 항목 (호스트 네트워크에 영향)

자동 검증에서 제외한 항목입니다. 관리 접속(ens32)이 끊길 수 있으므로 **VM 콘솔**에서 실행하세요.

| 항목 | 명령 | 확인 |
|---|---|---|
| V3/V4 호스트 적용·자동 롤백 | 폐기용 VM의 콘솔에서 `cd /opt/fac && sudo .venv/bin/python tests/vmware/verify_host_rollback.py rollback --this-is-a-disposable-vm` | `apply_ok`, `ping_gw_during`, `gui_during`, `last_event=rolled_back`, `restored=true` |
| V23 재부팅 복원 | GUI에서 대상=호스트 적용 → **확인** → `sudo reboot` | `sudo .venv/bin/python tests/vmware/verify_host_rollback.py state`(바꾸는 것 없음), `systemctl status fac fac-lockdown`, `/opt/fac/run.sh --doctor` |
| V5~V8, V18, V19 | ens33(NAT)·ens34(LAN segment) vNIC 추가 + LAN 클라이언트 VM | §4 표의 기대 결과 |
| V20 실제 클라이언트 | 휴대폰/노트북 WireGuard 앱으로 QR 연결 (UDP 51820이 VM에 도달해야 함) | `wg show` 핸드셰이크 |

Ubuntu 22.04 참고 (v0.2.1에서 확인):
- dnsmasq 패키지가 `no-nftset` 빌드라 앱 제어의 **DNS 학습**은 꺼집니다(경고 표시). IP·포트·TLS SNI·HTTP Host 탐지는 동작합니다.
- Suricata 6.0.4는 일부 앱 프로토콜(bittorrent-dht 등)을 모르므로 해당 앱 룰은 생성하지 않습니다.
- wireguard-go 실행 파일 이름은 `wireguard`입니다(FAC가 자동 인식). 커널 6.8에는 WireGuard 모듈이 있어 커널 모드로 동작합니다.
- 설치 직후 배포판 `suricata.service`가 실패 상태일 수 있습니다. FAC는 Suricata를 직접 실행하므로 `sudo systemctl disable --now suricata`로 꺼두면 됩니다.

## 5. 로컬 Claude Code CLI로 이어가기

```bash
cd /opt/fac          # 또는 압축을 푼 위치
claude               # CLAUDE.md를 자동으로 읽습니다
```
첫 요청 예시:
- “PROJECT_STATUS.md의 VMware 검증 항목 V1~V8을 같이 점검하자.”
- “V16~V24 결과를 PROJECT_STATUS에 기록하고 실패 항목을 고쳐줘.”

Git 저장소로 관리하려면: `git init && git add -A && git commit -m "FAC v0.2.0"` (ZIP에는 `.git`이 포함되지 않습니다).

## 6. 결정이 필요한 사항

| 주제 | 선택지 | 권장 |
|---|---|---|
| nDPI 사용 | 라이선스 변경(2026-08) 검토 후 도입 / Suricata app-layer만 사용 | 판매 계획이 있으면 법률 검토 전까지 보류 |
| 배포 형태 | ZIP + install.sh / .deb 패키지 / OVA 이미지 | 교육 배포가 목표면 이후 OVA |
| 관리자 계정 | 단일 admin / 역할 분리(관리자·학습자) | 수업 사용 시 역할 분리(SYS-05) |
