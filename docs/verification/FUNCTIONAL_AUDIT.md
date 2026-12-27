# FUNCTIONAL_AUDIT — HackNyang FAC (Aegis) 기능 전수 검증

- 대상: HackNyang FAC v0.2.1 + UI 고도화(`6b2448e`), 브랜치 `ui/enterprise-refresh`. 감사 커밋: `50d9a19`, `2b42d35`, `08ab081`, 마무리 커밋
- 환경: VMware VM, Ubuntu 22.04.5, 커널 6.8.0-149, Python 3.10.12, nftables 1.0.2, Suricata 6.0.4, dnsmasq 2.91(no-nftset), wireguard-tools 1.0.20210914 + 커널 모듈, iproute2 5.15. NIC는 관리용 `ens32` 1개(<VM>/24)
- 기간: 2026-12-09
- 관련 문서: [REMEDIATION_REPORT.md](REMEDIATION_REPORT.md)(발견 문제와 수정), [REGRESSION_REPORT.md](REGRESSION_REPORT.md)(회귀 결과)

## 1. 검증 범위와 원칙

| 구분 | 내용 |
|---|---|
| 제품 범위 | GUI 31개 화면(7개 메뉴 그룹 + 교육 2개), REST API 118개 경로, 적용 엔진 6종(network, nftables, vpn, appctl, dns/ips, qos), Practice Lab(netns), 교육 콘텐츠(Easy Center 실습, Learning Center 레슨) |
| 비 root (Claude Code 직접 실행) | GUI 실제 조작(Playwright, 인증 켬), API 호출, 컴파일 결과 대조, 호스트 읽기 전용 상태 대조, 실패 경로(권한 없음·네임스페이스 없음·잘못된 입력), 전체 자동 테스트 |
| root (사용자 실행) | `tests/vmware/functional_audit_root.sh` 2회 실행(수정 전·후). Claude Code에는 sudo 권한을 주지 않음 |
| 호스트 보호 | 호스트 대상 적용·해제 없음. 감사용 Lab 접두사만 사용(`fa`, `fs`, `fv`, `fe`, 교육 모듈 `edu`/`edu2`, `ge`, `gv`) |
| 호스트 상태 비교 | 실행 전후 `nft list ruleset` 해시, 라우팅, 주소, `ip_forward`, netns를 비교. 2차 실행 결과 "host state unchanged" |
| 제외 | 호스트 대상 적용·롤백(V3/V4), 실제 클라이언트 VM과 추가 vNIC가 필요한 항목, 재부팅 복원, AI/MCP 연동 |

호스트 상태 비교의 빈틈과 보완:
- Lab 생성은 호스트 전역 sysctl `net.netfilter.nf_log_all_netns=1`도 씁니다(`lab.py:152`). 이 값은 처음 비교 항목에 없었습니다.
- 이 VM에서는 설치 프로그램이 `/etc/sysctl.d/90-fac.conf`로 이미 1로 설정해 두었으므로 값이 바뀐 것은 아닙니다.
- 앞으로 놓치지 않도록 이 값과 `nf_conntrack_acct`를 비교 항목에 추가했습니다.

검증 수준(요청서 05):

| 수준 | 의미 |
|---|---|
| L1 | 화면 표시 |
| L2 | 조작이 API로 전달됨 |
| L3 | 실제 엔진 실행 |
| L4 | 실제 시스템 상태 변화 |
| L5 | GUI·로그·통계에 반영 |
| L6 | 실패·복구 처리 |

상태:

| 상태 | 의미 |
|---|---|
| PASS | 실제로 실행해 결과를 확인함 |
| FIXED | 결함을 발견해 수정하고 재검증함 |
| PARTIAL | 일부 수준만 확인함 |
| BLOCKED | 환경 때문에 실행할 수 없음 |
| N/A | 해당 없음 |

이전 기록(2026-12-06)은 이번 감사에서 다시 실행한 경우에만 근거로 썼습니다.

## 2. 근거 자료 (`docs/verification/evidence/`)

| 근거 | 위치 | 내용 |
|---|---|---|
| GUI 흐름 | `nonroot/gui_flows.py`, `.json` | 인증 켠 임시 서버에서 브라우저로 로그인, 정책 생성·이동·비활성·삭제, 객체 검증, 시뮬레이터, 룰셋 뷰어, 후보 취소, CSV 보고서, 비밀번호 변경, 감사 로그를 실행. 19/19 |
| API 실패 경로 | `nonroot/failpaths.py`, `.json` | root 없이 모든 엔진 엔드포인트를 호출해, 실패가 실패로 보고되는지 확인 |
| API 추가 점검 | `nonroot/api_more.py`, `.json` | VPN 개인키 비저장, 리비전, 시뮬레이터, DNS 분류, QoS 계획 |
| 호스트 읽기 전용 대조 | `nonroot/host_readonly.txt` | `/api/interfaces`·`/api/routes`·`/api/system`과 `ip -j addr`·`ip route`·`/proc` 일치 |
| UI 전수 | `nonroot/ui_audit_report.json` | 372화면, 콘솔·API 오류·잘림·넘침 0 |
| root 1차 (수정 전) | `root-20261209-2249/` | 백엔드 389/2 skip, e2e 75/1 fail(udp-state), 커널 대조 22/23, `fs-*` netns 잔존 → AUD-10·11 발견 |
| root 2차 (수정 후) | `root-20261209-2309/` | 백엔드 390/3 skip, e2e 76/76, VMware V20–V22·V24 PASS, 커널 대조 22/23(판정 스크립트 오류 1, AUD-12), host state unchanged |
| root 재확인 (판정 수정 후) | `root-20261209-2309-recheck/` | `audit_evidence.py` 단독 실행 **28/28 PASS**, Lab 정리 완료 (아래 4절) |

## 3. 기능 인벤토리

### A. 네트워크 및 방화벽

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 상태 |
|---|---|---|---|---|---|---|
| A-01 | 네트워크 › 인터페이스 | 인터페이스 인식, 상태, IP | `GET /api/interfaces`, `/api/net/state` | `ip -j -d addr` | 호스트: API와 커널의 이름·상태·IPv4가 같음. Lab: 토폴로지와 인터페이스 화면(root e2e) | PASS |
| A-02 | 네트워크 › 인터페이스 | 인터페이스·VLAN 설정 적용과 검증 | `/api/net/plan`, `/api/network/apply`, `/api/net/verify` | iproute2 | `test_network_change_auto_rollback`, `test_network_invalid_gateway_rejected`, V22(ens34.100 생성 → 롤백으로 제거), `test_route_plan_apply_extend_rollback`. 상태를 읽지 못할 때 "정상"으로 보고하던 결함은 수정 | PASS (AUD-05 FIXED) |
| A-03 | 네트워크 › 존 | 존 CRUD, 인터페이스 매핑 | `/api/config/zones` | 컴파일러 | 컴파일 결과의 iif/oif가 ens33/34/35와 같음, `test_zone_isolation` | PASS |
| A-04 | 정책 › 주소·서비스 객체 | CRUD, 입력 검증, 사용 중 삭제 거부 | `/api/config/addresses`, `/services` | `FacConfig._refs` | GUI에서 `999.1.1.1` 거부·오류 표시, 사용 중인 `LAN_NET` 삭제 시 422, `test_create_address_object_via_ui` | PASS |
| A-05 | 정책 › 방화벽 정책 | 생성·수정·삭제·활성 토글 | `/api/config/policies` | 컴파일러 `fac:pol:<id>` | GUI로 생성하면 컴파일 결과에 `counter drop comment "fac:pol:50"`, 비활성화하면 규칙 제거, 삭제 반영 | PASS |
| A-06 | 정책 › 방화벽 정책 | 정책 순서 | `POST /api/policies/move` | nft forward 체인 순서 | GUI 이동 결과가 컴파일 순서와 같음. 커널 순서 `[10,20,30,90]`도 GUI와 같음(`policy.order_matches_kernel`) | PASS |
| A-07 | 시스템 › 구성 | 정책 검증 | `POST /api/validate` | `nft -c -f` | root `test_kernel_accepts_ruleset`, `test_bad_ruleset_rejected_before_load`. root 없음은 `ok:false stage kernel`로 보고 | PASS |
| A-08 | 도구 › 룰셋 뷰어 | 실행 룰셋과 후보 비교 | `/api/ruleset`, `/api/compile` | `nft list table inet fac` | `ruleset.api_equals_kernel`(3,858자 일치), 재확인 `gui.ruleset_identical_chip`(칩 "같습니다", 변경 0줄), 실제 커널 출력 고정 자료 e2e | FIXED (AUD-02, AUD-11, 판정 AUD-12) |
| A-09 | 정책 | 커널 적용, 허용·차단 | `POST /api/apply` | nft | 실제 프로브 4종(허용, DNAT, 정책 90 차단, 기본 차단)과 해당 카운터 증가, `test_allow_and_masquerade`, `test_default_deny` | PASS |
| A-10 | 정책 | 적중 카운터 | `GET /api/counters` | `nft -j list table` | API와 커널의 `fac:pol:*` 카운터 차이 0(`counters.api_equals_kernel`) | PASS |
| A-11 | 모니터 › 세션 | 세션 조회와 종료 | `GET /api/sessions`, `POST /api/sessions/kill` | conntrack | 조회: API 수와 conntrack 수 일치, 세션 화면에 실제 DNAT·SNAT 표시. 종료: API로 DNAT 세션 종료 → conntrack "1 flow entries have been deleted", 같은 튜플 조회 결과 없음(`sessions.kill_removes_conntrack_entry`) | PASS |
| A-12 | 모니터 › 방화벽 로그 | 로그와 실제 트래픽 | `GET /api/logs/firewall` | journalctl -k (`FAC:` 접두사) | 화면 표시는 root e2e로 확인. DMZ→LAN tcp/22 차단 뒤 정책 90 로그(`FAC:P90:D`, SRC 172.16.10.10, DPT 22) 4건 → 6건(`fwlog.policy90_drop_logged`) | PASS |

### B. 라우팅 및 NAT

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 상태 |
|---|---|---|---|---|---|---|
| B-01 | 네트워크 › 라우팅 | 라우팅 조회 | `GET /api/routes` | `ip -j route` | 호스트 API와 `ip route` 일치 | PASS |
| B-02 | 네트워크 › 라우팅 | 경로 설정·게이트웨이 검증 | `/api/config/routes`, `/api/net/verify` | iproute2 | `test_route_plan_apply_extend_rollback`(10.20.0.0/16 추가 → 롤백), `test_network_invalid_gateway_rejected` | PASS |
| B-03 | 대시보드/시스템 | IPv4 포워딩 상태 | `GET /api/system` | `/proc/sys/net/ipv4/ip_forward` | API `true`, 커널 1 | PASS |
| B-04 | 정책 › NAT | DNAT·SNAT·Masquerade 규칙 | `/api/config/nat` | 컴파일러 `fac:nat:<id>` | 커널에 `fac:nat:100`, `fac:nat:200` 존재 | PASS |
| B-05 | 정책 › NAT | 실제 주소 변환, conntrack | `/api/lab/probe`, `/api/sessions` | nft nat + conntrack | WAN→203.0.113.1:80 요청이 DMZ 172.16.10.10:8080에서 응답. conntrack reply src 172.16.10.10. LAN→WAN은 SNAT 203.0.113.1. `test_dnat_port_forward_and_conntrack` | PASS |
| B-06 | 도구 › 시뮬레이터 | 패킷 흐름 예측 | `POST /api/simulate` | `engine/simulator.py` | `test_simulator_agrees_with_kernel` 6건, `test_simulator_real_probe_overlay`. Lab이 꺼졌을 때 모두 "no route"가 되던 결함 수정 | PASS (AUD-07 FIXED) |
| B-07 | 네트워크 › 토폴로지 | 실시간 토폴로지 | `/api/lab`, `/api/sessions` | netns + conntrack | `test_topology_renders_and_animates_with_lab`, 스크린샷(존별 세션 수, 인터페이스 처리량) | PASS |

### C. IDS/IPS 및 보안 서비스

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 상태 |
|---|---|---|---|---|---|---|
| C-01 | 보안 › IDS/IPS | 설치 상태와 버전 | `/api/security/status` | `suricata -V` | 6.0.4 | PASS |
| C-02 | 보안 › IDS/IPS | 시작·중지·재적재, 설정 검증 | `/api/security/ids/*` | Suricata, unix socket | `test_engine_running`, `test_disable_ids_stops_engine`, `test_rollback_restores_engine_state`. root가 없으면 "not ready"·409로 정직하게 보고 | PASS |
| C-03 | 보안 › IDS/IPS | 룰셋(ET Open) | `POST /api/security/rules/update` | 다운로드 + suricata 적재 | 69,602개 중 53,624개 활성 | PASS |
| C-04 | 보안 › IDS/IPS, 위협 센터 | 안전한 테스트 트래픽 탐지, EVE와 일치, GUI 반영 | `/api/security/alerts`, `/eve/events` | EVE 폴러 | `test_web_attack_detected_and_attacker_blocked`, `test_c2_tls_and_dns_detected_server_blocked`, `test_threat_center_real_events_and_drawer`, 교육 실습 `ids-detect`·`c2-callback` | PASS |
| C-05 | 보안 › IDS/IPS | NFQUEUE 인라인 IPS | `/api/apply`(policy `ips:true`) | nft `queue` + Suricata NFQ | doctor "inline IPS possible". `test_ips_mode_inline_or_fallback`가 인라인 경로를 실행: 일반 요청은 통과하고, Nikto 요청은 Suricata가 직접 차단(active response 없음) | PASS |
| C-06 | 보안 › 위협 센터 | 격리와 해제, 정상 트래픽 유지 | `/api/security/blocks` | nft set `fac_block4/6` | API 추가 → 커널 set에 원소 → 해제 시 제거(`block.add_and_remove_in_kernel`), `test_blocks_survive_reapply_and_suricata_reloads`, 교육 실습 `active-response` | PASS |

### D. DNS 및 애플리케이션 제어

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 상태 |
|---|---|---|---|---|---|---|
| D-01 | 보안 › DNS 필터 | 카테고리·목록·분류 | `/api/dns/categories`, `/check` | blocklist 인덱스 | 분류 응답 | PASS |
| D-02 | 보안 › DNS 필터 | dnsmasq 관리, 실제 질의, 로그 | `/api/dns/*` | dnsmasq (fw netns) | `test_dns_filter_blocks_redirects_and_counts`, `test_dns_dot_blocked`, 교육 실습 `dns-filter` | PASS |
| D-03 | 보안 › 앱 제어 | 주소·SNI·HTTP Host 차단과 모니터 | `/api/security/apps/rules` | Suricata 앱 룰, nft | `test_app_block_by_address`, `test_app_block_by_tls_sni`, `test_app_monitor_counts_without_blocking`, 교육 실습 `app-control` | PASS |
| D-04 | 보안 › 앱 제어 | nDPI 분석 | `/api/security/apps/ndpi` | `ndpiReader` | `test_ndpi_offline_report` | PASS |
| D-05 | 보안 › 앱 제어 | DNS 응답 기반 앱 학습(nftset) | dnsmasq nftset | dnsmasq 빌드 옵션 | Ubuntu dnsmasq 2.91이 `no-nftset`으로 빌드되어 `test_dns_learning_fills_app_set_and_blocks` skip. doctor가 경고로 표시하며, 지원하는 것처럼 꾸미지 않음 | BLOCKED (OS 제한) |

### E. VPN 및 QoS

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 상태 |
|---|---|---|---|---|---|---|
| E-01 | 서비스 › VPN | 피어 관리, 클라이언트 설정 | `/api/vpn/peers*` | `wg genkey` | 개인키는 응답에 한 번만 포함, 데이터 디렉터리에 저장 안 함, 다시 받은 설정에는 자리표시자만 | PASS |
| E-02 | 서비스 › VPN | 서버 키 교체 | `/api/vpn/keys/rotate` | `wg` | 새 공개키 반환 | PASS |
| E-03 | 서비스 › VPN | 터널 상태와 실제 통신 | `/api/vpn/status`, `/lab/road/*` | WireGuard 커널 모듈 1.0.0 | V20, `test_wireguard_road_warrior_tunnel`, `test_wireguard_rollback_removes_interface`, 교육 실습 `vpn-road`(10.99.0.2로 통신하고, 끊으면 접근 불가) | PASS |
| E-04 | 서비스 › QoS | 정책 → tc 계획 | `/api/qos/plan` | tc 명령 생성 | `test_qos_live_classes_caps_plan_and_lab_test`. 비활성일 때 `eth0`이 표시되는 문제(OBS-03) | PASS |
| E-05 | 서비스 › QoS | tc 적용과 커널 일치, 통계, 해제 | `/api/apply`, `/api/qos/*` | HTB + fq_codel + flower, IFB | V21(iperf3 9.49 Mbit/s, ceil 10), `test_qos_shapes_real_traffic`, `test_qos_download_shaping_via_ifb`, `test_qos_rollback_restores_previous_tree` | PASS |

### F. 모니터링 및 보고서

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 상태 |
|---|---|---|---|---|---|---|
| F-01 | 대시보드 | 실시간 상태 | `/api/dashboard` | system readers | `test_dashboard_engine_status_and_app_donut`, `test_dashboard_components`, V24(conntrack 10,001개에서 p50 314 ms) | PASS |
| F-02 | 모니터 › 트래픽 | 통계·차트·집계 | `/api/analytics/*` | SQLite 샘플러 | `test_analytics_sampler_in_lab`. 읽지 못한 세션 수를 0으로 저장하던 결함 수정 | PASS (AUD-03 FIXED) |
| F-03 | 도구 › 패킷 캡처 | tcpdump 캡처, pcap 다운로드 | `/api/capture`, `/api/captures/{name}` | tcpdump | 실패 경로 정직 보고. Lab fw `ens34`에서 프로브 중 4패킷(첫 패킷 192.168.10.10 → 203.0.113.50:80 SYN), 내려받은 파일이 pcap 형식(466바이트)(`capture.real_packets_and_pcap`) | PASS |
| F-04 | 보안 › 위협 센터 | 보안 이벤트 | `/api/security/alerts/summary` | EVE | `test_threat_center_real_events_and_drawer` | PASS |
| F-05 | 모니터 › 감사 로그 | 사용자 조작 기록 | `/api/logs/audit` | `audit.log` | 로그인 실패, 비밀번호, 정책 조작 기록 | PASS |
| F-06 | 모니터 › 보고서 | HTML·CSV·JSON | `/api/reports/*` | 분석 DB | `test_reports_period_kpis_toplists_exports`(Lab 실데이터), GUI CSV 다운로드 | PASS |
| F-07 | 도구 › CLI 콘솔 | 실행 명령 기록(읽기 전용) | `/api/cli/history` | runner 기록 | 화면과 API | PASS |

### G. 설정 관리 및 복구

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 상태 |
|---|---|---|---|---|---|---|
| G-01 | 시스템 › 구성 | 후보 설정 저장 | `PUT /api/config` | `candidate.json` | GUI 흐름에서 저장 후 다시 조회해도 같음 | PASS |
| G-02 | 시스템 › 구성 | 변경 취소 | `POST /api/config/discard` | 후보를 실행 설정으로 되돌림 | 실행 설정이 없을 때의 거짓 성공 수정. 정상 경로: 정책 77이 든 후보를 취소하면 Lab 실행 설정 `[10,20,30,90]`으로 돌아감(`config.discard_to_running`) | FIXED (AUD-04) · 정상 경로 PASS |
| G-03 | 시스템 › 구성 | 리비전 조회·복원 | `/api/revisions*` | `revisions/*.json` | 없는 리비전에서 500이 나던 것을 404로 수정. 정상 경로: 정책 77을 다시 넣은 후보에 리비전 1을 복원하면 `[10,20,30,90]`(`revision.restore_to_candidate`) | FIXED (AUD-08) · 정상 경로 PASS |
| G-04 | 시스템 › 구성 | 적용·확인·자동 롤백·연장·수동 롤백 | `/api/apply`, `/confirm*`, `/rollback` | ApplyManager + 엔진 스냅샷 | `apply.auto_rollback`, `test_auto_rollback_restores_every_engine`, `test_manual_rollback_restores_every_engine`, `test_failure_mid_apply_restores_previous_engines`, GUI +60초 연장 | PASS |
| G-05 | 시스템 › 구성 | 비상 해제 | `POST /api/disable` | `nft delete table inet fac` | `disable.table_removed`. 이후 GUI는 오류가 아니라 "테이블 없음"으로 표시 | PASS |
| G-06 | 시스템 | 서비스 재시작·크래시 후 유지 | — | 마커 파일 | `test_server_restart_keeps_engines_and_status`, `test_unconfirmed_apply_rolled_back_after_crash` | PASS |
| G-07 | 시스템 › 엔진 | doctor 환경 점검 | `run.sh --doctor` | 각 엔진 | root: 정상 32 / 경고 0 / 실패 0. root 없이 실행하면 비정상 종료하던 결함 수정 | PASS (AUD-06 FIXED) |
| G-08 | 시스템 › 관리 | 로그인, 비밀번호 변경, 로그아웃 | `/api/login`, `/password`, `/logout` | scrypt, 세션 | GUI 흐름. 모든 경로에 로그인 필요(`test_every_api_route_requires_login`) | PASS |

### H. Learning Center 및 Practice Lab

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 상태 |
|---|---|---|---|---|---|---|
| H-01 | 교육 › Learning Center | 학습 주제, 용어집, 애니메이션 | 정적 | — | 콘텐츠 188 passed(참고문헌 최신성 포함), `test_quiz_and_glossary`, `test_v2_widgets`. L3–L4는 N/A | PASS |
| H-02 | 교육 › Learning Center | 레슨 안의 실제 실행 | `/api/*` | netns + 엔진 | `test_lesson_engine_live_button` 12건 | PASS |
| H-03 | 교육 › Easy Center | 미션 시작·진행·종료·초기화 | `/api/lab/*`, `/api/apply` | netns + 엔진 | `test_lab_end_to_end` 16개 실습, `test_engine_lab_end_to_end` 9개, `test_sandbox_engine_toggles_restore`, `test_lab_first_ping_end_to_end`. `udp-state`가 부하 시 "conntrack 없음"으로 표시되던 결함 수정 | PASS (AUD-10 FIXED) |
| H-04 | 네트워크 › 실습 랩 | Lab 생성·삭제·정리 | `/api/lab/create`, `/destroy` | `ip netns`, veth | `lab.destroyed_cleanly`, 2차 실행 netns 잔존 0. 1차에서 테스트 정리가 빠져 `fs-*`가 남던 문제 수정 | PASS |
| H-05 | 교육 | 교육 시뮬레이션과 실제 커널 구분 | — | — | 시뮬레이터는 "예측", Lab 실행은 "서버가 실제로 실행한 명령"으로 구분 표시 | PASS |

### S. 보안 관찰 (Security Assurance 단계로 이관)

| ID | 항목 | 현재 상태 |
|---|---|---|
| SEC-A1 | CSP, X-Frame-Options, X-Content-Type-Options | 없음(기존 CSP 미구현 사항) |
| SEC-A2 | 로그인 시도 제한 | 없음 |
| SEC-A3 | 사용자 열거 타이밍 | 없는 사용자는 scrypt를 건너뜀 |
| SEC-A4 | TLS | 자체 서명(설치 기본) |

## 4. root 재확인 (최소 범위)

2차 root 실행에서 남은 실패 1건은 판정 스크립트의 문자열 오류였습니다(AUD-12). 전체 스크립트는 다시 돌리지 않았습니다. 판정을 고친 `audit_evidence.py`만 한 번 실행했고, 그때 기존 root 실행에서 직접 단언하지 않았던 5개 항목을 함께 검사했습니다.

```bash
sudo PYTHONPATH=backend .venv/bin/python tests/vmware/audit_evidence.py docs/verification/evidence/root-20261209-2309-recheck
```

결과(`root-20261209-2309-recheck/audit_evidence.json`): **28/28 PASS**. Lab(`fe-*`)은 정리됐고 남은 네임스페이스는 없습니다.

| 검사 | 결과 |
|---|---|
| `gui.ruleset_identical_chip` | 칩 `["실행 중인 룰과 후보 룰이 같습니다 (카운터 제외)"]`, 변경 0줄 |
| `sessions.kill_removes_conntrack_entry` | `conntrack -D … 1 flow entries have been deleted`, 다시 조회해도 없음 |
| `fwlog.policy90_drop_logged` | 정책 90 차단 로그 4 → 6 |
| `capture.real_packets_and_pcap` | 4패킷, pcap 466바이트(형식 확인) |
| `config.discard_to_running` | 후보 `[10, 20, 30, 90]` |
| `revision.restore_to_candidate` | 리비전 1 복원 → `[10, 20, 30, 90]` |
| 나머지 22개 | 1·2차와 같게 PASS. 적용, 커널 일치, 프로브 4종, 카운터, 세션, DNAT, 격리, 자동 롤백, 비상 해제, 정리 |

## 5. 설치본(/opt/fac)

- 설치본 백엔드는 `f4c186f`, 프런트엔드는 UI 커밋 이전 상태입니다. 이번 감사의 수정은 들어 있지 않습니다.
- 반영하려면 `sudo ./install.sh`를 다시 실행해야 합니다. 운영 서비스가 재시작되므로 사용자가 결정합니다.
- 운영 서비스: `fac.service` active, 8443 TLS 1.3, 인증 없는 `/api/config`는 401, 개발용 기본 비밀번호 거부.

## 6. 검증 범위 요약

| 구분 | 항목 |
|---|---|
| 실제 검증 완료 | 인벤토리 55개 중 54개. Practice Lab에서 커널 상태(nft·conntrack·tc·WireGuard·Suricata·dnsmasq·커널 로그·tcpdump)와 GUI·API를 대조함 |
| 환경상 검증 불가 | D-05: Ubuntu dnsmasq no-nftset 빌드라 DNS 기반 앱 학습 불가. 아래 실제 장비 항목 |
| 실제 장비·사용자 작업 필요 | 호스트 대상 적용·롤백(V3/V4, 관리망 보호), 실제 vNIC와 클라이언트 VM(V5–V8, V18–V20 단말), 재부팅 복원(V23) |
| 미수정 표시 문제(Low) | OBS-03 QoS 비활성 시 `eth0` 표시, OBS-05 Lab 접두사 사용 시 `fac-fw` 표시 |
| 설치본 | `/opt/fac`에 감사 수정 미반영. 반영은 `sudo ./install.sh`(사용자 판단) |
| 다음 단계(5번 Security Assurance & Trust Center) | SEC-A1~A4: CSP 등 보안 헤더, 로그인 시도 제한, 사용자 열거 타이밍, 자체 서명 TLS |
| 범위 밖 | AI/MCP 연동 |

모든 데이터 경로 검증은 Practice Lab(veth/netns) 기준입니다. 실제 물리 NIC 경로에서 같은 결과가 나오는지는 이번 감사에서 증명하지 않았습니다.
