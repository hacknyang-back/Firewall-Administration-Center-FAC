# 교육 콘텐츠 검증 기록 (Easy Center / Learning Center)

> 방화벽 교육 과정(v0.7.0)과 그때 고친 레슨·실습의 확인은 [EDUCATION_VERIFICATION.md](education/EDUCATION_VERIFICATION.md)에 있습니다. 아래는 레슨과 실습을 처음 만들 때의 기록이며, 그때 확인했다고 적었어도 v0.7.0에서 틀린 것으로 밝혀진 설명이 있습니다.

작성일: 2026-12-05 · 대상: `frontend/js/edu/**`, `frontend/css/edu.css`

이 문서는 HackNyang FAC 교육 영역의 **모든 수업(15개)과 실습(10개)**에 대해
어떤 사실 주장을 했는지, 어떤 공식 자료로 확인했는지, 어떻게 확인했는지(문서 확인 / 실습망 실제 실행 / 시뮬레이터),
그리고 결과(✅ 확인 / ⚠️ 부분 확인·주의)를 기록합니다.

## 검증 방법

| 방법 | 설명 |
|---|---|
| **문서** | 공식 URL을 실제로 가져와(WebFetch) 페이지 존재와 해당 주장 문구를 확인 |
| **실습** | `FAC_AUTH=off` 백엔드 + 실제 네트워크 네임스페이스(fac-fw/lan/wan/dmz)에서 API로 패킷을 보내 결과 확인 |
| **시뮬** | `POST /api/simulate` 결과와 실제 probe 결과를 비교 |
| **커널** | 실습 네임스페이스 안에서 `/proc/sys`, `nft -c` 등으로 직접 확인 |

- 참고 URL 49개 중 **48개를 직접 가져와 존재를 확인**했습니다. 1개(WireGuard 백서 PDF)는 세션의 웹 요청 한도가 소진되어 가져오지 못했습니다(⚠️, 공식 도메인 www.wireguard.com의 정식 경로).
- 기계 판독용 목록: `frontend/js/edu/content/references.json` (`tests/test_content.py`가 검사).
- 실습 10개는 Playwright로 **UI의 모든 단계 버튼을 실제로 눌러** 50개 확인(Verify)이 모두 통과했습니다(아래 "실습 검증" 참조).

---

## 수업별 검증

### 1. osi — OSI/TCP-IP 계층과 패킷 구조
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| 인터넷은 링크·인터넷·전송·응용 4계층 모델(RFC 1122/1123) | https://www.rfc-editor.org/rfc/rfc1122 | 문서 (RFC 1122은 link/IP/transport, 응용은 RFC 1123) | ✅ |
| IPv4 헤더 최소 20바이트, TTL·Protocol 필드 | https://www.rfc-editor.org/rfc/rfc791 | 문서 | ✅ |
| UDP 헤더 8바이트(16비트 × 4) | https://www.rfc-editor.org/rfc/rfc768 | 문서 | ✅ |
| TCP 헤더 옵션 없이 20바이트 | https://www.rfc-editor.org/rfc/rfc9293 | 문서(페이지 존재·헤더 형식 절) | ✅ |
| 실제 연결의 5-튜플 표시 | — | 실습: probe LAN→WAN tcp/80 → `local` 192.168.10.10:포트, conntrack orig 튜플 일치 | ✅ |

### 2. subnet — IP 주소와 서브넷
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| CIDR 표기와 프리픽스 | https://www.rfc-editor.org/rfc/rfc4632 | 문서 | ✅ |
| 사설 대역 10/8, 172.16/12, 192.168/16 | https://www.rfc-editor.org/rfc/rfc1918 | 문서 | ✅ |
| 203.0.113.0/24는 문서용 대역 | https://www.rfc-editor.org/rfc/rfc5737 | 문서 | ✅ |
| /24 = 254 호스트, /26 = 62, 192.168.10.77/25 → .0 | — | 계산기 위젯 단위 테스트(`tests/e2e/test_edu_smoke.py::test_subnet_calculator`) | ✅ |
| fac-fw 연결 네트워크가 /24 세 개 | — | 실습: `GET /api/routes?target=lab` | ✅ |

### 3. tcp — TCP 3-way 핸드셰이크와 상태
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| SYN-SENT / SYN-RECEIVED / ESTABLISHED / TIME-WAIT, TIME-WAIT = 2×MSL | https://www.rfc-editor.org/rfc/rfc9293 | 문서 | ✅ |
| 리눅스 TCP 소켓 문서 | https://man7.org/linux/man-pages/man7/tcp.7.html | 문서(존재) | ✅ |
| `ss`로 소켓 상태 확인 | https://man7.org/linux/man-pages/man8/ss.8.html | 문서(존재) | ✅ |
| 연결 종료 후 conntrack에 TIME_WAIT 표시 | — | 실습 1 4단계: `TIME_WAIT ASSURED` 관찰 | ✅ |
| drop된 SYN은 재전송 후 타임아웃 | — | 실습 2: `timeout`, fwd-default 카운터 +2(재전송 포함) | ✅ |

### 4. routing — 라우팅과 경로 조회
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| `ip route get` 으로 경로 조회 | https://man7.org/linux/man-pages/man8/ip-route.8.html | 문서 | ✅ |
| `net.ipv4.ip_forward`가 인터페이스 간 포워딩을 켬(기본 0) | https://docs.kernel.org/networking/ip-sysctl.html | 문서 + 커널(`fac-fw`에서 1 확인) | ✅ |
| 최장 프리픽스 일치 | https://lartc.org/howto/ , RFC 4632 | 문서(일반 원리) | ✅ |
| DNAT(prerouting) 후 경로 조회 | nftables Netfilter hooks | 시뮬: `dnat` 단계 다음 `routing` 단계 | ✅ |
| 그림의 기본 경로 `default via 203.0.113.254` | — | **교육용 가상 예시**(실습망 fac-fw에는 기본 경로가 없음, 화면 문구로 실제 라우팅 표 보기 버튼 제공) | ⚠️ 예시 |

### 5. netfilter — Netfilter 훅과 패킷 경로
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| 훅 prerouting/input/forward/output/postrouting + ingress/egress | https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks | 문서 | ✅ |
| base chain의 type/hook/priority/policy | https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains | 문서 | ✅ |
| 우선순위 이름 dstnat(-100), filter(0), srcnat(100) | https://www.netfilter.org/projects/nftables/manpage.html | 문서(Table 6) | ✅ |
| 한 파일의 명령은 하나의 트랜잭션(원자적) | https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement | 문서(위키는 `flush table` 예, FAC는 `delete table` 사용 — 본문에 명시) | ✅ |
| FAC 체인 5개와 comment `fac:*` | — | 실습: `GET /api/compile` 출력 확인 | ✅ |

### 6. conntrack — 상태 기반 검사
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| ct state new/established/related/invalid(+untracked) | https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation | 문서 | ✅ |
| TCP ESTABLISHED 기본 432000초(5일), TIME_WAIT 120초 | https://docs.kernel.org/networking/nf_conntrack-sysctl.html | 문서 + 커널(`fac-fw`의 /proc 값 432000 / 120) | ✅ |
| conntrack 도구 | https://conntrack-tools.netfilter.org/manual.html | 문서(존재) | ✅ |
| 정책은 첫 패킷만, 나머지는 established 규칙 | — | 실습 8: 정책 10 +1, fac:sys:est +7~14 | ✅ |
| NAT 시 orig/reply 튜플이 비대칭 | — | 실습 5·6: reply dst 203.0.113.1 / reply src 172.16.10.10:8080 | ✅ |

### 7. policy — 정책, 존, 첫 일치
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| 방화벽 정책 일반 원칙(기본 차단, 최소 권한) | https://csrc.nist.gov/pubs/sp/800/41/r1/final | 문서 | ✅ |
| 규칙 순서·insert/add | https://wiki.nftables.org/wiki-nftables/index.php/Simple_rule_management | 문서 | ✅ |
| `reject with icmpx` | https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes | 문서 + 커널(`nft -c` 통과) | ✅ |
| 첫 일치·섀도잉 | — | 실습 4: 정책 5가 위면 차단(fac:pol:5), 아래면 통과(fac:pol:10) | ✅ |
| 존 → iifname/oifname 컴파일 | — | 실습: compile 결과 | ✅ |
| reject 시 클라이언트는 즉시 "No route to host" | — | 실습 10: 1ms, `[Errno 113] No route to host` vs drop 2003ms | ✅ |

### 8. objects — 주소/서비스 객체
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| 익명 집합 `{ a, b }` | https://wiki.nftables.org/wiki-nftables/index.php/Sets | 문서 | ✅ |
| 포트 번호 공식 레지스트리(22=ssh) | https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml | 문서 | ✅ |
| RFC1918 그룹 → `ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }`, 정책 10 → tcp 한 줄 + udp 한 줄 | — | 실습: compile 결과 | ✅ |

### 9. nat — SNAT/마스커레이드/DNAT
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| masquerade는 postrouting, 출력 인터페이스 주소 자동 사용; dnat는 prerouting | https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT) | 문서 | ✅ |
| NAPT 정의 | https://www.rfc-editor.org/rfc/rfc3022 | 문서 | ✅ |
| NAT 동작 요구사항 | https://www.rfc-editor.org/rfc/rfc4787 | 문서(존재) | ✅ |
| 서버가 본 출발지 = 203.0.113.1 | — | 실습 5: `seen_src` 203.0.113.1 | ✅ |
| NAT 끄면 정책은 허용하나 응답 불가 | — | 실습 5: fac:pol:10 hit + timeout | ✅ |
| DNAT 후 서버는 원 출발지를 봄 | — | 실습 6: `seen_src` 203.0.113.50, 응답 서버 fac-dmz:8080 | ✅ |

### 10. dns — DNS와 DNS 필터링
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| DNS 개념·재귀 질의 | https://www.rfc-editor.org/rfc/rfc1034 | 문서 | ✅ |
| UDP/TCP 53, UDP 512바이트 제한 | https://www.rfc-editor.org/rfc/rfc1035 | 문서 | ✅ |
| `address=/domain/`(주소 없음) → 도메인과 하위 전체 NXDOMAIN | https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html | 문서(인용 확인) | ✅ |
| LAN → 인터넷 UDP 53 허용(정책 10) | — | 실습 probe udp/53 성공 | ✅ |

### 11. ids-ips — IDS vs IPS, Suricata NFQUEUE
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| `queue num`과 `bypass`(듣는 프로그램이 없으면 accept) | https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace | 문서(인용 확인) | ✅ |
| Suricata 리눅스 인라인 IPS 설정 문서 | https://docs.suricata.io/en/latest/setting-up-ipsinline-for-linux.html | 문서: 페이지 존재(제목 "Setting up IPS with Netfilter"). 요약 도구로는 `-q 0` 문구를 확인하지 못함 | ⚠️ |
| EVE JSON, 기본 파일명 eve.json | https://docs.suricata.io/en/latest/output/eve/eve-json-output.html | 문서 | ✅ |
| 규칙 동작 alert/drop/pass | https://docs.suricata.io/en/latest/rules/intro.html | 문서 | ✅ |
| FAC가 IPS 정책을 `queue num 0 bypass`로 컴파일 | — | 코드(compiler/nft.py) 확인 | ✅ |
| 이 실행 환경에서 queue 규칙 로드 | — | 커널: `nft -c`가 `queue` 표현식에 "No such file or directory"(nft_queue 모듈 없음) | ⚠️ 환경 제한 |

### 12. vpn — VPN과 WireGuard
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| AllowedIPs = 송신 라우팅표 + 수신 출발지 ACL(암호키 라우팅) | https://www.wireguard.com/ | 문서 | ✅ |
| 51820은 공식 예제 포트(기본 고정 포트 아님 → 본문을 "관례/예제·FAC 기본값"으로 수정) | https://www.wireguard.com/ | 문서 | ✅(수정 반영) |
| `wg genkey`, `ip link add dev wg0 type wireguard` | https://www.wireguard.com/quickstart/ | 문서 | ✅ |
| 백서 | https://www.wireguard.com/papers/wireguard.pdf | 웹 요청 한도 소진으로 미확인 | ⚠️ |

### 13. qos — tc HTB와 fq_codel
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| HTB rate/ceil/prio, default 클래스 | https://man7.org/linux/man-pages/man8/tc-htb.8.html | 문서 | ✅ |
| fq_codel 기본 target 5ms, interval 100ms | https://man7.org/linux/man-pages/man8/tc-fq_codel.8.html , https://www.rfc-editor.org/rfc/rfc8290 | 문서(두 곳) | ✅ |
| LARTC qdisc 장 | https://lartc.org/howto/lartc.qdisc.html | 문서(존재, 분류형 qdisc 개념) | ✅ |
| FAC는 미분류 트래픽을 1:99로 | — | 코드(compiler/services.py) | ✅ |
| 그림의 클래스 값(voice 10/web 50) | — | 교육용 예시 값 | ⚠️ 예시 |

### 14. capture — 패킷 캡처와 tcpdump
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| 플래그 표기 S/F/P/R/`.`(ACK) | https://www.tcpdump.org/manpages/tcpdump.1.html | 문서 | ✅ |
| `host`/`net`/`port` 필터 | https://www.tcpdump.org/manpages/pcap-filter.7.html | 문서 | ✅ |
| ntopng | https://www.ntop.org/products/traffic-analysis/ntop/ | 문서(존재) | ✅ |
| 실제 캡처 줄 | — | 실습: `POST /api/capture`(target=lab) + 동시 probe. 실제 줄을 해부 위젯에 로드 | ✅ (인터페이스 이름 버그 ⚠️, 아래 백엔드 이슈 2) |

### 15. logs — 로그와 사고 트리아지
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| `log prefix` 사용 | https://wiki.nftables.org/wiki-nftables/index.php/Logging_traffic | 문서 | ✅ |
| `journalctl -k`, `--grep` | https://man7.org/linux/man-pages/man1/journalctl.1.html | 문서 | ✅ |
| NIST SP 800-61 Rev.3 (CSF 2.0 Detect/Respond로 정리 — 본문 수정 반영) | https://csrc.nist.gov/pubs/sp/800/61/r3/final | 문서 | ✅(수정 반영) |
| NIST SP 800-92 로그 관리 | https://csrc.nist.gov/pubs/sp/800/92/final | 문서 | ✅ |
| FAC 로그 접두어 `FAC:P90:D`, `FAC:FWD:D`, `FAC:IN:D` (실습 랩에서는 뒤에 `LAB`) | — | 코드 + compile 결과 | ✅ |
| 실제 커널 로그 읽기 | — | 실습: `GET /api/logs/firewall` → 이 컨테이너에서는 항목 0개(커널 로그 접근 불가). UI는 안내 문구 + 예시 로그로 대체 | ⚠️ 환경 제한 |

---

## 실습 검증 (실제 실습망, Playwright로 UI 단계 전체 실행)

실행: `python3 -m uvicorn --factory fac.app:create_app --port 8282` (FAC_AUTH=off, FAC_DATA_DIR=/tmp/fac-edu), 브라우저에서 각 단계 버튼 → 자동 Verify.
같은 머신에서 다른 FAC 서버(포트 8181)가 동시에 실습망을 쓰고 있었기 때문에, 카운터에 다른 트래픽이 섞여도 통과하도록 검증 조건을 "필요한 카운터가 증가했는가" 중심으로 설계했습니다.

| 실습 | 검증한 사실(실제 값) | 결과 |
|---|---|---|
| 1 first-ping | 네임스페이스 4개·서버 3개 생성, 적용 후 fac:pol:10 존재, 핑 성공 + fac:pol:10 증가, TCP 80 conntrack `192.168.10.10:55068 → 203.0.113.50:80 (TIME_WAIT)` | ✅ 4/4 |
| 2 default-deny | SSH 타임아웃, fac:sys:fwd-default +2, 컴파일 룰셋 마지막 줄 확인 | ✅ 4/4 |
| 3 first-policy | 변경 전 차단 → EDU_SSH(tcp/22) → 정책 15 `iifname "ens34" oifname "ens33" ip saddr 192.168.10.0/24 tcp dport 22 counter accept` → 적용 → 통과(서버가 본 출발지 203.0.113.1) → 스냅샷 복구 | ✅ 7/7 |
| 4 policy-order | 정책 5를 맨 위: fac:pol:5로 차단 / 아래로 이동: fac:pol:10으로 통과 / 복구 | ✅ 6/6 |
| 5 masquerade | NAT 켬: seen_src 203.0.113.1 / NAT 200 끔: fac-fw에서 규칙 사라짐, 정책 10은 허용했지만 응답 없음 / 복구 | ✅ 6/6 |
| 6 port-forward | 시뮬 예측 172.16.10.10:8080 accept, 실제 응답 fac-dmz:8080, conntrack orig dst 203.0.113.1:80 ↔ reply src 172.16.10.10:8080, :8080 직접 접속은 fac:sys:in-default | ✅ 4/4 |
| 7 zone-isolation | DMZ→LAN fac:pol:90 차단, LAN→DMZ fac:pol:20 허용, DMZ→인터넷 기본 차단 | ✅ 4/4 |
| 8 stateful | 정책 10 +1, established +7~14, DMZ→WAN 새 연결 차단, ASSURED 세션 확인 | ✅ 4/4 |
| 9 sim-vs-real | 예측 DROP = 실제 DROP, 예측 172.16.10.10:8080 = 실제 fac-dmz:8080 | ✅ 4/4 |
| 10 drop-vs-reject | drop 2003ms 타임아웃 vs reject 1ms `No route to host`(fac:pol:16) / 복구 | ✅ 5/5 |

모든 실습 후 후보 설정이 원래대로 복구됨을 확인: 정책 `[10, 20, 30, 90]`, NAT `100, 200` 활성, 서비스 7개.

자동 테스트: `pytest -q tests/test_content.py tests/e2e/test_edu_smoke.py` → 61 통과, 1 건너뜀(실습 실행 테스트는 `FAC_EDU_LAB=1`일 때만; 실행 시 통과).

---

## 발견한 백엔드 이슈 (수정 제안)

1. **`fac:sys:est` / `fac:sys:invalid` 카운터가 input과 forward 체인에서 합산됨** — `parse_nft_counters`가 comment 기준으로 합치므로 같은 comment를 쓰는 두 체인의 값이 섞이고 `chain`은 처음 본 체인(input)으로 표시됩니다. 제안: `compiler/nft.py`에서 forward 쪽 comment를 `fac:sys:fwd-est`, `fac:sys:fwd-invalid`로 바꾸거나, `parse_nft_counters`의 키를 `f"{chain}:{comment}"`로 분리.
2. **캡처 결과의 인터페이스 이름이 틀림 + 파서 미스매치** — `capture.capture()`가 pcap을 다시 읽을 때 `runner.run([... "-r", pcap], record=False)`를 **네임스페이스 없이** 실행해 LINUX_SLL2의 ifindex가 호스트 기준 이름(ifb0/ifb1 등)으로 풀립니다. 또 `-tttt`는 "날짜 시각" 두 토큰을 출력해 `parse_tcpdump_line`의 정규식(`^(\S+)\s+...`)이 모든 줄을 해석하지 못합니다(`raw`만 반환). 제안: `rd = runner.run([...], ns=ns, record=False)` 그리고 `-tttt` 대신 `-tt`(epoch) 사용 또는 정규식을 `^(\S+ \S+)\s+`로 수정.
3. **IPS(queue) 규칙 적용 실패 가능성** — 이 환경의 커널에는 nft_queue가 없어 `queue num 0 bypass`가 `nft -c`에서 "No such file or directory"로 실패합니다. IPS를 켠 정책이 하나라도 있으면 전체 적용이 실패합니다. 제안: validate 단계에서 이 오류를 감지해 "nfnetlink_queue/nft_queue 커널 모듈 필요(modprobe nft_queue)" 안내 메시지로 변환하고, `/api/engines`에 커널 지원 여부를 표시.
4. **실습망은 서버 프로세스 간 공유 자원** — `/api/lab/create`는 기존 fac-* 네임스페이스를 지우고 다시 만들며, pid 파일은 각 서버의 `FAC_DATA_DIR`에 있습니다. 두 FAC 서버가 같은 머신에서 돌면 서로의 실습망과 규칙을 덮어씁니다(개발 중 실제로 관찰). 제안: `lab.status()`가 네임스페이스 소유자(data dir 해시)를 `/run/fac-lab.owner` 등에 기록·표시하고, 다른 소유자가 있으면 create 시 409 반환.
5. (참고) `/api/logs/firewall`은 컨테이너에서 커널 로그를 읽지 못하면 `entries: []`만 돌려줍니다. 원인 표시를 위해 journalctl 실패 시 `error` 필드를 채워 주면 UI가 더 정확히 안내할 수 있습니다.

## 스크린샷

`docs/screenshots/`:
- `edu-easy-gallery-ko-light.png` — 실제 셸 `#/easy` (한국어, 라이트)
- `edu-lab-runner-en-dark.png` — 실습 6 진행 화면(실제 probe 결과, conntrack 튜플, 토폴로지)
- `edu-learning-index-en-dark.png` — 러닝 센터 커리큘럼
- `edu-lesson-nat-ko-light.png` — NAT 수업 애니메이션(마스커레이드 단계)
- `edu-lesson-ips-en-dark.png` — IPS 수업 애니메이션(NFQUEUE 보류 단계)
- `edu-subnet-mobile-ko.png` — 모바일 폭 서브넷 계산기

---

## 부록: 위 이슈의 처리 결과 (2026-12-05 통합 단계)

| 이슈 | 처리 |
|---|---|
| 1. `fac:sys:est`/`invalid` 카운터 합산 | 해결: input 체인 comment를 `fac:sys:in-est`, `fac:sys:in-invalid`로 분리. 실습 `stateful` 설명 문구 갱신 |
| 2. 캡처 재읽기 네임스페이스·시각 형식 | 해결: `ns=ns`로 재읽기, `-tt` 사용, 파서 테스트 추가 |
| 3. nft_queue 없는 커널에서 IPS 정책 적용 실패 | 부분: 컴파일 경고 추가, IPS 구조를 `ct mark` + `ips` 체인으로 변경. 모듈 자동 감지·비활성은 미구현(REQUIREMENTS SEC-04) |
| 4. Lab 공유 | 미해결(알려진 제한, PROJECT_STATUS §5) |
| 5. 방화벽 로그 빈 결과 | 해결: journald 결과가 비면 dmesg로 대체 |

---

# v0.2 추가분 (2026-12-05): 새 수업 6개, 새 실습 11개, 기존 콘텐츠 보강

규모: 수업 15 → **21**, 실습 10 → **21**, 용어 54 → **69**. 기계 판독용 목록은 `frontend/js/edu/content/references.json`입니다(`node export-references.mjs`로 재생성하며, `tests/test_content.py`가 최신인지 검사).

## 검증 방법 (v0.2)

| 방법 | 설명 |
|---|---|
| **문서** | 공식 URL을 WebFetch/WebSearch로 확인했습니다. 이 세션의 셸 curl은 프록시가 403으로 막아 웹 도구만 썼습니다. |
| **실습** | `FAC_LAB_PREFIX=edu` 격리 네임스페이스(edu-fw/lan/wan/dmz)에서 `/api/lab/{probe,http,dns,tls,bulk}`로 실제 트래픽을 보냈습니다. |
| **UI e2e** | `FAC_EDU_LAB=1 FAC_LAB_PREFIX=edu pytest tests/e2e/test_edu_labs.py`로 16개 실습의 모든 단계 버튼을 실제로 눌렀습니다. 결과는 **16/16 통과**이고, 실습 후 스냅샷과 `edu lab` 잔여물이 0개인지도 확인했습니다. |
| **캡처** | `/api/capture`의 pcap을 브라우저에서 직접 파싱(`pcap.js`)해 ClientHello의 SNI 바이트 위치를 확인했습니다. |

## 새 수업

### http-vhost: HTTP와 가상 호스트
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| HTTP/1.1 클라이언트는 모든 요청에 Host 헤더를 보내야 함(MUST) | https://www.rfc-editor.org/rfc/rfc9112 §3.2 | 문서(원문 문장 확인) | ✅ |
| HTTP/2·3은 `:authority` 의사 헤더 사용 | https://www.rfc-editor.org/rfc/rfc9110 §7.2 | 문서 | ✅ |
| Suricata는 `http.host` 버퍼로 Host를 검사 | https://docs.suricata.io/en/latest/rules/http-keywords.html | 문서(목차 8.15) | ✅ |
| 같은 IP:80에서 Host만 바꾸면 L3/L4 정책은 똑같이 판정하고, 서버만 다르게 응답 | — | 실습: `/lab/http` 203.0.113.50에 Host 2개를 보냄 → 둘 다 `fac:pol:10`, 서버 응답의 `host`만 다름 | ✅ |

### dns-deep: 재귀, 캐시, NXDOMAIN, 필터링
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| 재귀 리졸버가 위임(referral)을 따라 최종 답을 찾음 | https://www.rfc-editor.org/rfc/rfc1034 §4.3.1 | 문서 | ✅ |
| NXDOMAIN = RCODE 3 | https://www.rfc-editor.org/rfc/rfc1035 §4.1.1 | 문서 | ✅ |
| 부정 응답 캐시(SOA 기반 TTL) | https://www.rfc-editor.org/rfc/rfc2308 | 문서 | ✅ |
| 용어(stub/recursive/authoritative) | https://www.rfc-editor.org/rfc/rfc9499 | 문서 | ✅ |
| DoH는 HTTPS(443)로 DNS를 보냄 | https://www.rfc-editor.org/rfc/rfc8484 | 문서 | ✅ |
| 실습 DNS는 TTL 60, 없는 이름은 NXDOMAIN | — | 실습: `/lab/dns` www.example.com → A 203.0.113.60, nope.example → NXDOMAIN | ✅ |
| "잠깐 DNS 차단" 버튼이 원래 후보 설정을 그대로 복구 | — | 실습: Playwright로 버튼을 누르기 전과 후의 `/api/config`가 동일한지 비교 | ✅ |

### tls-sni: TLS 핸드셰이크와 SNI
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| TLS 1.3은 ServerHello 이후(EncryptedExtensions, Certificate…)를 암호화 | https://www.rfc-editor.org/rfc/rfc8446 §2 | 문서 | ✅ |
| SNI는 `server_name` 확장(타입 0) | https://www.rfc-editor.org/rfc/rfc6066 §3 | 문서 | ✅ |
| ECH는 RFC 9849(2026년 3월), 확장 코드 0xfe0d | https://www.rfc-editor.org/rfc/rfc9849 | 문서(WebSearch로 발행 확인) | ✅ |
| Suricata `tls.sni` 키워드 | https://docs.suricata.io/en/latest/rules/tls-keywords.html | 문서(목차 8.20) | ✅ |
| 방화벽에서 캡처한 ClientHello에 SNI가 평문으로 있음 | — | 실습: ens34 캡처 → `tlsSni()`로 `chat.meowtalk.example` 바이트 위치를 hex 뷰에 표시 | ✅ |
| ClientHello 바이트 만들기 위젯: 레코드 16 03 01, 핸드셰이크 타입 01 | RFC 8446 §5.1, §4 | 코드 검토 + e2e(SNI ASCII가 정확히 일치) | ✅ |

### app-id: 포트, DNS, SNI, DPI
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| 포트 번호는 IANA 등록이 있을 뿐 강제되지 않음 | https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml | 문서 | ✅ |
| Suricata는 app-layer 프로토콜을 포트와 무관하게 감지(`app-layer-protocol`) | https://docs.suricata.io/en/latest/rules/app-layer.html | 문서(목차 8.46) | ✅ |
| nDPI는 페이로드 기반 프로토콜 식별 라이브러리 | https://www.ntop.org/guides/nDPI/what_is_ndpi.html | 문서 | ✅ |
| BitTorrent 핸드셰이크는 `\x13BitTorrent protocol`로 시작 | (BEP 3, 공식 호스트 목록 밖이라 참고 링크로는 넣지 않음) | 일반 지식 | ⚠️ |

### threat-intel: 위협 인텔리전스와 차단 목록
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| 위협 정보 공유 지침 | https://csrc.nist.gov/pubs/sp/800/150/final | 문서 | ✅ |
| nftables 집합: 해시/구간 조회, 원소 `timeout` | https://wiki.nftables.org/wiki-nftables/index.php/Sets | 문서(v0.1에서 확인) | ✅ |
| Suricata IP 평판 | https://docs.suricata.io/en/latest/reputation/ipreputation/ip-reputation.html | 문서 | ✅ |
| 지표 차단 정책(EDU_BADCAT + 정책 8, log)이 C2 비콘을 막음 | — | 실습: "잠깐 넣고 비콘" 버튼 → 차단, 판정 규칙 `fac:pol:8`, 실행 후 설정 원복 | ✅ |

### segmentation: 네트워크 분리와 제로 트러스트
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| PDP가 결정하고 PEP가 집행 | https://csrc.nist.gov/pubs/sp/800/207/final | 문서 | ✅ |
| 명시적으로 허용한 것만 통과(deny by default) 권고 | https://csrc.nist.gov/pubs/sp/800/41/r1/final | 문서(v0.1에서 확인) | ✅ |
| 기본 설정에서 DMZ→LAN, DMZ→인터넷은 차단, WAN→공개 웹은 허용 | — | 실습: 세 probe(차단, 차단, 허용) | ✅ |

## 기존 수업 보강
| 수업 | 보강 | 검증 |
|---|---|---|
| tcp | 프레임마다 클라이언트·서버·conntrack 상태 표 | 상태 이름은 RFC 9293 §3.3.2 표기와 conntrack 상태 문자열에 맞춤(v0.1 실습 1에서 실제 TIME_WAIT 관찰) ✅ |
| conntrack | conntrack 항목이 채워지는 표(UNREPLIED → ESTABLISHED [ASSURED]) | 실습 `udp-state`, `stateful`의 실제 conntrack 출력과 대조 ✅ |
| nat | IP/TCP 헤더 필드 변환 전/후 표(SNAT/DNAT) | 실습 `masquerade`, `port-forward`의 orig/reply 튜플과 대조 ✅ |
| routing | 최장 일치 게임(`lpm`) | 순수 함수 `lpm()`; e2e에서 정답 행이 강조되는지 확인 ✅ |
| ids-ips | 시그니처 매칭 IDS vs IPS(`http.uri`, `http.user_agent`) | Suricata HTTP 키워드 문서와 대조 ✅ |
| vpn | 암호키 라우팅(AllowedIPs = 송신 라우팅 + 수신 출발지 검사) | https://www.wireguard.com/ "Cryptokey Routing" 절(v0.1 참고 자료) ✅ |
| qos | 토큰 버킷 시뮬레이터와 HTB 빌려 쓰기, 실제 3초 다운로드 측정 | tc-htb(8) 의미(rate 보장, ceil까지 차용) ✅. 시뮬레이터는 개념 모델(policer 관점)임을 화면에 표시 ⚠️ |
| dns | 실습 DNS에 진짜 질의 버튼 | 실습 ✅ |

## 새 실습 (모두 UI e2e로 끝까지 통과)

| 실습 | 트랙 | 확인하는 사실 | 실제 증거 |
|---|---|---|---|
| dns-policy | 응용 | DNS(UDP 53)만 막으면 이름 접속은 실패하고 IP 접속은 됨 | `/lab/dns` 타임아웃 + `fac:pol:6` 적중, `/lab/http` IP 직접 접속 200 |
| http-vhost | 응용 | 같은 IP라도 Host로 사이트가 갈림. 방화벽 판정은 동일 | 두 요청 모두 `fac:pol:10`, 서버 `host` 다름, 시뮬레이터에 Host 정보 없음 |
| ip-vs-name | 응용 | IP 차단은 같은 IP의 다른 이름까지 막고, 다른 IP로 우회됨 | EDU_WWW + 정책 7: example.com도 차단(부수 피해), .65 경유로 같은 Host 접속 성공 |
| tls-sni | 응용 | SNI는 평문, 가짜 SNI도 연결됨 | ens34 캡처에서 SNI 바이트 추출, 가짜 SNI로 `connected` |
| egress-c2 | 응용 | 나가는 C2 비콘을 지표로 차단하고 로그로 증거 확보 | 정책 8 적용 후 비콘 차단, www는 정상, 로그에 `FAC:P8:D` |
| dmz-least-priv | 기초 | DNAT로 SSH를 노출하면 위험, 정책 삭제로 닫힘 | DNAT 101 + 정책 31 → 22 도달, 31 삭제 후 차단, 웹(8080)은 유지 |
| shadow-hunt | 기초 | 위쪽의 넓은 허용이 아래 차단을 가림(shadowing) | 정책 12가 적중 0, 맨 위로 옮긴 뒤 `fac:pol:12` 적중 |
| udp-state | 상태 | UDP도 conntrack 항목과 타임아웃이 있고, 강제로 지울 수 있음 | conntrack TTL 두 번 읽기, `/sessions/kill` 후 항목 사라짐 |
| bulk-baseline | 상태 | 대용량 흐름은 카운터·세션 바이트로 드러남 | 3초 동안 `fac:sys:est` 카운터 시계열, 세션 바이트 순위 |
| find-the-rule | 트러블 | 로그로 막은 규칙을 찾고 최소 범위 정책으로 해결 | `FAC:FWD:D` 로그 → 시뮬레이터 → 정책 12 → `FAC:P12:A` |
| broken-office | 트러블(도전) | 장애 2개(DNS 누락, HTTPS 차단 정책)를 진단·수리 | 채점: DNS, TLS, HTTP 성공, SSH는 계속 차단, any/any 허용 없음 |

기존 실습 보강:
- 10개 모두 트랙, 경로 강조, 목표 목록을 갖췄습니다.
- first-ping은 서버 수 판정을 고쳤습니다.
- masquerade는 비교 단계가 두 번의 실제 실행 결과를 나란히 보여 줍니다.

## 알려진 주의점 (v0.2)
- ⚠️ BitTorrent 핸드셰이크 문자열은 공식 호스트 목록 밖의 자료(BEP 3)라 본문 예시로만 썼습니다.
- ⚠️ 토큰 버킷 위젯은 교육용 개념 모델입니다. 실제 tc HTB의 큐잉·quantum 동작은 단순화했습니다.

## 스크린샷 (v0.2)
- `edu-v2-mission-map-ko-light.png`: 미션 맵(패치 패널 랙, 포트 정보 패널, 배지)
- `edu-v2-sandbox-en-dark.png`: 자유 실험실 TLS 실행 결과(판정 규칙, conntrack, SNAT 튜플, 실행 명령)
- `edu-v2-lesson-dns-deep-ko-light.png`: DNS 수업의 리졸버 캐시 표 애니메이션
- `edu-v2-lesson-tls-sni-ko-dark.png`: ClientHello 바이트 위젯과 실제 캡처에서 꺼낸 SNI
- `edu-v2-learn-index-en-light.png`: 6개 트랙 21개 수업 목록
- `edu-v2-mobile-map-ko-dark.png`: 모바일 폭(390px) 미션 맵
- `edu-v2-widgets-qos-en-dark.png`: 토큰 버킷(버스트)과 HTB 빌려 쓰기 위젯

# v0.2-phase2 추가분 (2026-12-05): 실제 엔진 실습 9개, 새 수업 2개, 엔진 라이브 버튼 11종

규모: 수업 21 → **23**, 실습 21 → **30**(새 트랙 "보안 서비스" secsvc 7개, "운영과 안전" opsafe 2개), 용어 69 → **80**.
모든 동작은 실제 API(`/api/security`, `/api/dns`, `/api/vpn/lab/road/*`, `/api/qos`, `/api/apply`, `/api/confirm`, `/api/reports`)를
실습 네임스페이스(`FAC_LAB_PREFIX=edu2`)에만 호출합니다. 호스트 방화벽은 건드리지 않습니다(`tests/test_content.py::test_lab_safety_no_host_target`).

## 검증 방법 (phase2)

| 방법 | 설명 |
|---|---|
| **UI e2e (실습)** | `FAC_EDU_LAB=1 FAC_LAB_PREFIX=edu2 pytest tests/e2e/test_edu_seclabs.py`: 9개 실습의 모든 단계를 브라우저로 눌러 자동 검증이 전부 통과(**9/9**). 끝난 뒤 후보 설정의 `edu lab` 정책·NAT 0개, 격리 세트에 실습 IP 0개, 확인 대기(pending) 없음, road 클라이언트 연결 해제, 스냅샷 키 0개를 확인. 엔진 바이너리(suricata, dnsmasq, wg)가 없으면 실패가 아니라 skip. |
| **UI e2e (수업)** | 같은 파일의 `test_lesson_engine_live_button`: 9개 수업의 엔진 라이브 버튼 **12/12** 통과. 실행 후 같은 잔여물 검사. |
| **UI e2e (샌드박스)** | `test_sandbox_engine_toggles_restore`: IDS, DNS 필터, 앱 차단 스위치를 켜면 `/api/config`에 반영되고, 샌드박스를 떠나면 세 섹션이 시작 전과 **바이트 단위로 같게** 복원. |
| **기존 회귀** | `tests/e2e/test_edu_labs.py` + `test_edu_smoke.py` **30/30** 통과, `tests/test_content.py` **187/187** 통과. |
| **문서** | 새 참고 링크는 WebFetch로 확인(셸 curl은 프록시 403). |

## 실습별 실제 증거 (2026-12-05, 클라우드 컨테이너, Suricata 7.0.3 / dnsmasq / wireguard-go)

| 실습 | 확인하는 사실 | 실제 측정 | 결과 |
|---|---|---|---|
| ids-detect | IDS 없이는 공격이 기록 없이 통과, IDS 모드에서는 통과 + 경보 | 1차: HTTP 200, 경보 0개 → `ips.enabled=true, mode=ids` 적용(`suricata -T` 검증 후 시작) → 2차: HTTP 200 + EVE 경보 **SID 9000001**(severity 1, action allowed). EVE 필드(flow_id, src/dest, http.user_agent) 카드로 해석 | ✅ |
| active-response | 경보 → `fac_block4` 격리 → 다음 패킷 차단 → 해제 후 복구 | `nft add element inet fac fac_block4 { 203.0.113.50 timeout 600s }`, `fac:ips:block-src` 카운터 증가(3 pkts), 해제 후 HTTP 200. NFQUEUE 점검: 이 커널은 `nft -c` queue 문을 거부 → FAC가 IDS+능동 대응으로 자동 대체(경고) | ✅ / 인라인 IPS ⚠️VMware |
| c2-callback | C2 이름 질의(SID 9000010)와 TLS SNI `c2.badcat.example`(SID 9000011, fac_action block) → 192.168.10.10과 203.0.113.66 사이 차단(`fac_cut4`, v0.4.5) | 경보 2종 수신, 다음 비콘이 `fac:ips:cut`에서 차단, `target:src_ip` 의미(감염 PC = 피해자) 설명 | ✅ |
| dns-filter | 카테고리 차단 NXDOMAIN, 53번 우회 강제 리다이렉트, 허용 목록 우선 | `ads.tracker.example` → NXDOMAIN(category ads), `www.example.com` → 203.0.113.60. 203.0.113.50 직접 질의 → 여전히 NXDOMAIN, `fac:dns:redirect` +1. 허용 목록 후 NOERROR 203.0.113.61(`allowed_by`). 통계: 질의 3, 차단 1 | ✅ |
| app-control | StreamCat 동영상만 차단, 웹은 정상, monitor 모드는 기록만 | SNI `video.streamcat.example`(203.0.113.62) 차단 / www 정상, monitor 전환 후 둘 다 통과 + 앱 적중 기록, 앱별 트래픽 표 | ✅ |
| vpn-road | 터널 없이는 LAN SSH 불가, 핸드셰이크 후 10.99.0.2 → 192.168.10.10:22 통과, 끊으면 다시 불가 | `/api/vpn/lab/road/setup|connect|probe|disconnect`, 핸드셰이크 0 s 전, rx/tx 308 B / 220 B. 이 환경은 커널 모듈 없이 **wireguard-go(userspace)** | ✅ / 커널 WireGuard ⚠️VMware |
| qos-shaping | 기준 → 10 Mbit HTB → 측정값 ≈ 상한 → 클래스 통계 → 제거 | 기준 약 8958 Mbit/s(veth), 셰이핑 중 **9.66 Mbit/s**, Web 클래스 rate 6 → ceil 10 차용, overlimits 152, 제거 후 복귀 | ✅ |
| safe-rollback | 짧은 확인 대기 + 아무것도 안 하면 자동 롤백, +60 s 연장 1회, 확인 | 20 s 창에서 잘못된 경로(203.0.113.0/25 via DMZ) → 서비스 끊김 → `rolled_back`(confirm timeout expired) → 서비스 복구. 좋은 변경은 extend 후 confirm | ✅ |
| threat-report | 경보·차단을 만들고 1시간 요약 + 인쇄용 HTML 보고서 | `/api/reports/summary?period=1h` totals/상위 서명/공격자, `/api/reports/1h.html` HTTP 200(스크립트 없는 HTML, sandbox iframe으로 미리보기), CSV 링크 | ✅ |

## 새 수업

### eve: Suricata EVE 이벤트 읽기
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| eve.json 한 줄 = 한 JSON 이벤트, `event_type`으로 종류 구분, 같은 연결은 같은 `flow_id` | https://docs.suricata.io/en/latest/output/eve/eve-json-format.html | 문서(15.1.2.1.1 flow_id, 15.1.2.1.2 event_type) + 실습(eve-events 버튼으로 dns/tls/http/alert 이벤트 수신) | ✅ |
| msg, sid, classtype, metadata, target 키워드 | https://docs.suricata.io/en/latest/rules/meta.html | 문서(8.2.1, 8.2.2, 8.2.5, 8.2.8, 8.2.9) | ✅ |
| `http.user_agent` 스티키 버퍼 | https://docs.suricata.io/en/latest/rules/http-keywords.html | 문서(8.15.16) + 실습(SID 9000001 일치) | ✅ |
| EVE 출력 설정 | https://docs.suricata.io/en/latest/output/eve/eve-json-output.html | 문서(v0.2 phase1에서 확인) | ✅ |

### change-mgmt: 변경 관리, 적용 후 확인과 롤백
| 주장 | 출처 | 방법 | 결과 |
|---|---|---|---|
| nft 규칙셋 교체는 원자적 | https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement | 문서(v0.1 확인) | ✅ |
| 구성 변경은 계획·검증·승인 절차로 관리 | https://csrc.nist.gov/pubs/sp/800/128/upd1/final | 문서(제목 확인) | ✅ |
| 확인하지 않으면 모든 엔진 스냅샷이 역순으로 복원 | — | 실습: rollback-live 버튼(12 s 창) → 카운트다운 중 서비스 끊김 → `rolled_back` 후 복구, 후보 설정 원복 | ✅ |

## 기존 수업에 추가한 엔진 라이브 버튼

| 수업 | 버튼(kind) | 시각화 |
|---|---|---|
| ids-ips | `ids-live`, `ar-live` | 검사 파이프라인 추적(캡처→디코드→탐지→경보→대응→집행), 능동 대응 한 바퀴(측정값), 격리 표 + 카운터 |
| eve | `ids-live`, `eve-events` | EVE 카드(필드 주석), 규칙 일치 강조 |
| dns | `dns-filter-live` | DNS 필터 판단 경로(질의→53 가로채기→허용→차단→상위→응답) |
| vpn | `vpn-live` | WireGuard 핸드셰이크(148 B/92 B) + 실제 터널 상태 |
| qos | `qos-live` | 1초마다 갱신되는 HTB 클래스 막대(rate/ceil/측정값) |
| app-id | `app-live` | 차단/허용 비교 |
| threat-intel | `c2-live` | SNI 경보 → 그 PC와 서버 사이 차단 |
| segmentation | `quarantine-live` | 침해된 DMZ 서버 격리 |
| change-mgmt | `apply-status`, `rollback-live` | 엔진 적용 순서, 자동 롤백 카운트다운 |

모든 변경형 버튼은 `withTempConfig` 안에서 실행되어 후보 설정과 엔진 상태(Suricata, 격리 목록, road 클라이언트, 확인 대기)를 되돌립니다.

## 실제 검증 / 부분 검증 / VMware 검증 필요

| 구분 | 항목 |
|---|---|
| ✅ 실제 검증 완료 | IDS 탐지(AF_PACKET), 능동 대응 격리·해제, C2 DNS/SNI 탐지와 목적지 차단, DNS 필터(카테고리, 리다이렉트, 허용 목록, 통계), 앱 제어(block/monitor), WireGuard road warrior(userspace), HTB 셰이핑 측정, commit-confirmed 자동 롤백·연장·확인, 보고서 HTML/CSV, 샌드박스 엔진 스위치 자동 복원 |
| ⚠️ 부분 검증 | 인라인 IPS: NFQUEUE 미지원 커널이라 "대체 동작"만 검증. WireGuard: 커널 모듈 대신 wireguard-go. QoS 기준 처리량은 veth라 실제 NIC보다 훨씬 높음 |
| 🖥️ VMware 검증 필요 | NFQUEUE 인라인 차단(첫 패킷 차단, fail-open `bypass`), 커널 WireGuard, 실제 NIC(ens33/34/35)에서의 HTB 정확도 |

## 알려진 주의점 (phase2)
- ⚠️ DNS 필터 통계의 `by_category`가 허용 목록 추가 **후**에 조회하면 이전 차단 기록을 `custom`으로 표시합니다(백엔드 이슈, `docs/dev-notes/edu.md` §6 참고). 실습 검증은 `/api/dns/test`의 `expected.category`로 하므로 영향 없음.
- ⚠️ 측정값(처리량, 패킷 수)은 실행 환경마다 다릅니다. 검증 문구는 "상한 근처(±)" 같은 조건으로 판정합니다.

## 스크린샷 (phase2)
- `edu-v2-lab-ids-detect-en-dark.png`: IDS 실습, 실제 요청의 검사 파이프라인 추적과 SID 9000001 경보
- `edu-v2-lab-qos-htb-ko-light.png`: QoS 실습, 다운로드 중 HTB 클래스 막대(9.66 Mbit/s, ceil 10)
- `edu-v2-live-active-response-ko-light.png`: IDS/IPS 수업, 능동 대응 한 바퀴(측정값)와 격리 표
- `edu-v2-live-wireguard-en-dark.png`: VPN 수업, 핸드셰이크 추적과 실제 터널 상태
- `edu-v2-live-rollback-ko-dark.png`: 변경 관리 수업, 자동 롤백 카운트다운 중 끊긴 서비스
- `edu-v2-sandbox-engines-en-light.png`: 샌드박스 보안 엔진 스위치
