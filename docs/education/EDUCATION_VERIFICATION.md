# 교육 콘텐츠와 기능 검증 보고서

> v0.8.0 · [터미널 실험](CLASSROOM.md) · [19단원 근거표](UNIT_EVIDENCE.md) · [이번 검증](../../VERIFICATION.md#v080)

> 대상: 방화벽 교육 과정(`#/academy`, 19단원)과 새 실습 하나, 고친 레슨과 실습. 날짜 2026-12-31.
> 이 문서는 **이번 버전에서 확인한 것만** 적습니다. 예전 버전의 결과는 [VERIFICATION.md](../../VERIFICATION.md)에 있습니다.
> 상태 표시: PASS, FAIL, NOT TESTED, N/A, BLOCKED

## 1. 한눈에

| 검사 | 상태 | 결과 |
|---|---|---|
| 저장한 예제를 다시 돌려 뜻을 견주기 | PASS | 예제 118개, 명령 533개. 다른 것 0 |
| 자동 시험 (서버, 커널, 콘텐츠, 화면, 실습) | PASS | 1,072 통과, 실패 0, 건너뜀 1(우분투의 dnsmasq에 nftset 기능이 없음). 실습 31개를 모두 실제 Lab에서 돌림. 진짜 우분투 22.04와 24.04에서도 통과([실행 기록](https://github.com/hacknyang-back/Firewall-Administration-Center-FAC/actions/runs/52954475218)) |
| 실습 31개를 화면에서 끝까지 | PASS | 엔진 실습 9개와 새 실습 포함 |
| 터미널과 화면의 값 견주기 | PASS | 카운터, 세션과 NAT, 경로, 인터페이스, 규칙 전체가 같음 |
| 정책 채점 (구성 120개, 패킷 4,800개) | PASS | 샌 것 0, 잘못 막은 것 0, 거절된 구성 0 |
| 공격 채점 (공격 24, 정상 18, 거짓 출발지 14) | PASS | 놓침 0, 거짓 경보 0, 잘못 막음 0 |
| 규칙 깨 보기 4분 | PASS | 깨진 것 없음 |
| 바뀐 곳의 보안 점검 (`/security-review`, AI) | PASS | 새 약점 0. 명령 주입, Lab과 호스트의 경계, 로그인과 CSRF, 화면의 글 처리, CSP, 관리자 구성과 확인 창, 공개되면 안 되는 자료 |
| 화면 480번 (단원 19개와 목차 × 디자인 4 × 밝게·어둡게 × 너비 3) | PASS | 넘침 0. 낮은 명암은 고침 |
| 실제 호스트, 재부팅, 실제 LAN | NOT TESTED | [나중에 확인할 것](../TO_VERIFY.md) |

## 2. 결과를 얻은 방법

단원의 명령과 결과는 손으로 적지 않았습니다. 명령 하나가 격리된 네트워크 네임스페이스에서 예제를 돌려 [`evidence/NN.json`](../../frontend/js/edu/content/academy/evidence/)에 저장하고, 화면은 그 파일만 읽습니다.

```bash
FAC_RUN=tests/academy/evidence.py tests/agent/run_rootless.sh build 05   # 새로 얻어 저장
FAC_RUN=tests/academy/evidence.py tests/agent/run_rootless.sh check      # 다시 돌려 견줌
```

- 예제마다 번호, 단원, 명령, 결과, 종료 코드, 도구와 커널 버전, 날짜를 저장합니다.
- 카운터의 수, 포트 번호, 시각은 돌릴 때마다 다르므로 견주지 않습니다. **지나갔는지, 어느 규칙이 정했는지, 순서가 무엇인지**를 견줍니다.
- 실패해야 맞는 예제는 "예상한 실패"로 저장합니다. 성공해 버리면 확인이 실패합니다.
- 화면은 저장한 실제 결과, 지금 Lab에서 얻은 결과, 교육용 예시, 실행하지 않음을 **글자로** 나눠 적습니다.

환경: Ubuntu 22.04.5, 커널 6.8.0-149, nftables 1.0.2, iptables 1.8.7, Suricata 6.0.4. sudo 없이 `tests/agent/run_rootless.sh`로 만든 격리된 공간입니다. 이 컴퓨터의 방화벽은 읽지도 바꾸지도 않았습니다.

### 단원별 예제와 명령

| 단원 | 예제 | 명령 | 정상 | 예상한 실패 | 문제의 답 |
|---|---|---|---|---|---|
| 01 | 4 | 23 | 1 | 1 | 2 |
| 02 | 2 | 14 | 1 | 1 | 0 |
| 03 | 7 | 26 | 5 | 2 | 0 |
| 04 | 7 | 23 | 2 | 3 | 2 |
| 05 | 12 | 82 | 9 | 3 | 0 |
| 06 | 10 | 44 | 2 | 3 | 5 |
| 07 | 8 | 49 | 5 | 1 | 2 |
| 08 | 6 | 21 | 2 | 2 | 2 |
| 09 | 7 | 41 | 4 | 3 | 0 |
| 10 | 6 | 19 | 1 | 3 | 2 |
| 11 | 7 | 23 | 4 | 2 | 1 |
| 12 | 6 | 20 | 2 | 3 | 1 |
| 13 | 7 | 21 | 4 | 1 | 2 |
| 14 | 3 | 8 | 1 | 1 | 1 |
| 15 | 8 | 31 | 2 | 2 | 4 |
| 16 | 5 | 16 | 0 | 4 | 1 |
| 17 | 4 | 34 | 2 | 2 | 0 |
| 18 | 5 | 18 | 2 | 3 | 0 |
| 19 | 4 | 20 | 2 | 2 | 0 |
| **모두** | **118** | **533** | **51** | **42** | **25** |

실제로 돌린 명령의 원문과 출력은 위 JSON 파일과 각 단원의 "직접 해 보기"에 있습니다. 쓴 명령: `nft`, `iptables-nft`, `iptables-legacy`, `iptables-translate`, `ip`, `ss`, `conntrack`, `tcpdump`, `curl`, `ping`, `dig`, `suricata`, `wg`, `tc`, `sysctl`과 FAC의 컴파일러, 적용기, 시뮬레이터.

## 3. 실제 엔진에서 확인한 것 (대표)

| 단원 | 물은 것 | 실제 결과 |
|---|---|---|
| 03 | `iptables`로 넣은 규칙을 `nft`가 보나 | iptables-nft로 넣은 것은 같은 규칙으로 보임. iptables-legacy로 넣은 것은 보이지 않지만 실제로 막음 |
| 05 | 들어온 패킷은 어디를 지나나 | 방화벽 자신에게 온 것은 prerouting → input, 지나가는 것은 prerouting → forward → postrouting. output은 오르지 않음 |
| 05 | 한 표의 accept로 끝나는가 | 아니다. 뒤 순서의 다른 표에서 drop하면 막힌다. 앞 표의 accept 카운터는 올라가 있다 |
| 06 | FAC의 forward에서 무엇이 먼저인가 | 앱 → DNS → 차단 목록 → established → 이상한 패킷 → 정책 → 기본 차단 |
| 07 | 정책을 막음으로 바꾸면 열린 연결은 | 이어진다. 새 연결만 막힌다 |
| 08 | 정책이 보는 목적지 주소는 | DNAT 뒤, SNAT 앞의 주소 |
| 09 | IPv4만 막으면 | 같은 서버에 IPv6로는 접속된다. ICMPv6를 모두 막으면 새 주소를 찾지 못해 접속이 멈춘다 |
| 10 | 탐지만, 능동 대응, 인라인의 차이 | 탐지만은 지나감. 능동 대응은 첫 요청이 지나간 뒤 막음. 인라인은 첫 요청부터 막음 |
| 13 | 10 Mbit/s로 정하면 | 3,651 → 9.6 → 9,284 Mbit/s. 지연은 pfifo 800.7 ms, fq_codel 2.9 ms |
| 15 | 게이트웨이가 틀리면 | 접속은 실패하고 방화벽의 어느 카운터도 오르지 않는다 |
| 19 | 모범 설계의 여덟 접속 | 네 개 지나가고 네 개 막힘. 예상과 같음 |

속도와 지연은 이 가상 머신에서 잰 값이고 다른 장비에서는 다릅니다.

## 4. 터미널과 화면이 같은가

같은 순간의 커널을 보통 명령으로 읽은 값과 화면이 받는 값을 견줍니다. 시험: [`test_cli_and_screen_agree.py`](../../tests/backend/test_cli_and_screen_agree.py).

| 볼 것 | 명령 | 화면 | 견준 것 | 결과 |
|---|---|---|---|---|
| 규칙이 맞은 횟수 | `nft list table inet fac` | 정책, NAT | 정책, NAT, 기본 차단의 패킷 수 | 같음 |
| 연결과 NAT | `conntrack -L` | 세션 | 바꾸기 전과 뒤의 주소와 포트 전부 | 같음 |
| 경로 | `ip route` | 라우팅 | 목적지와 나가는 카드 | 같음 |
| 카드와 주소 | `ip addr` | 인터페이스 | 이름과 주소 | 같음 |
| 규칙 전체 | `nft list table inet fac` | 룰셋 | 카운터와 번호를 뺀 글 전체 | 같음 |

시뮬레이터와 실제 패킷은 15단원의 여덟 경우와 `tests/truth/grade.py`로 견줍니다. 시뮬레이터가 **모르는 것**도 화면에 적었습니다. FAC 밖의 다른 표, 열린 연결의 상태, 방화벽까지 오지 않은 패킷입니다.

## 5. 새 실습: 표 두 개

"accept한 패킷은 끝까지 지나갈까?" (`#/easy/two-tables`). Practice Lab의 방화벽 네임스페이스에 미리 정해 둔 표 하나를 넣고 뺍니다.

| 확인한 것 | 결과 |
|---|---|
| 학생이 글이나 명령을 넣을 수 있나 | 없음. 정해 둔 값만 고름. 다른 값은 서버가 거절 |
| 대상이 호스트이면 | 서버가 거절 |
| FAC의 표를 건드리나 | 아니오. 앞뒤의 `table inet fac`가 같음 |
| 끝나거나, 실패하거나, 다시 시작하면 | 표가 지워짐 |
| 화면에서 처음부터 끝까지 | 통과 |

시험: [`test_other_table.py`](../../tests/backend/test_other_table.py), [`test_edu_labs.py`](../../tests/e2e/test_edu_labs.py).

## 6. 화면

| 확인한 것 | 결과 |
|---|---|
| 디자인 4 × 밝게·어둡게 × 1440, 820, 390px | 가로 넘침 0, 잘린 표 0 |
| 단원의 길이 (1440×900, 접은 것은 접은 채) | 가장 긴 것이 3.5화면 (05, 19단원 영어) |
| 색만으로 뜻을 나누지 않기 | 모든 상태에 글자가 있음 |
| 키보드, 움직임 줄이기, 크게 보기 | 화면 시험으로 확인 |
| 크게 보기가 적용 확인 안내를 가리는가 | 아니오. 남은 시간과 단추가 그대로 보임 |
| 한국어와 영어 | 빠진 글 0. 표와 단추의 수가 같음 |
| Safari, Firefox, 실제 휴대폰 | NOT TESTED |

## 7. 무엇이 틀렸고 어떻게 고쳤나

이 과정을 만들면서 **이미 공개한 교재에서 틀린 설명을 찾았습니다.** 코드와 커널을 교재와 견줘 찾았고, 숨기지 않고 적습니다.

### "forward의 첫 규칙은 established 허용"이 아니었다

네 곳(레슨, 퀴즈 해설, 용어집, 실습)에 그렇게 적혀 있었습니다. 기본 구성을 컴파일해 보니 차단 목록 규칙 8개가 먼저이고 established 허용은 9번째였습니다. 앱 제어나 DNS 필터를 켜면 그 앞에 더 들어갑니다.

**왜 중요한가.** 첫 규칙이라면 차단 목록에 오른 주소도 이미 열린 연결은 계속 쓸 수 있어야 합니다. 실제로는 끊깁니다.

**다시 틀리지 않게.** 교재가 말하는 순서와 컴파일된 규칙의 순서를 견주는 시험을 더했습니다(`tests/test_content.py`). 컴파일러의 순서가 바뀌면 교재의 시험이 실패합니다.

### 그 밖에 고친 설명

| 무엇 | 전에 적혀 있던 것 | 고친 뒤 |
|---|---|---|
| established의 시간제한 | "기본 5일" | 커널 문서의 기본값과, 이 환경에서 읽은 값을 나눠 적음 |
| TCP 연결의 단계 | SYN-ACK에서 이미 ESTABLISHED, ASSURED | `ct state`는 SYN-ACK부터 established, TCP 상태는 그때 SYN_RECV. 마지막 ACK 뒤에 ESTABLISHED와 ASSURED |
| ASSURED | 양방향 패킷을 본 연결 | TCP는 연결 수립이 끝난 것. 표가 가득 차도 먼저 지우지 않음 |
| conntrack의 TIME_WAIT | PC의 TIME_WAIT와 같은 것 | 방화벽이 따로 적는 기록 |
| "먼저 맞은 정책이 최종" | 방화벽 전체에서 | 정책 안에서만. 앱, DNS, 차단 목록은 그 전에, 인라인 IPS는 그 뒤에 검사 |
| 가려진 정책 | "절대 맞을 수 없음" | 앞 정책과 겹치는 만큼만 가려짐 |
| 경로 고르기 | "표를 위에서부터" | 맞는 경로 가운데 프리픽스가 가장 긴 것 |
| 앱 구분 | DPI로 확신을 높임 | FAC의 앱 규칙은 DPI를 쓰지 않음. 주소, 포트, DNS 이름, SNI와 Host로 판단 |
| IPS로 보내는 길 | accept 대신 바로 `queue` | 허용한 연결에 표시를 하고 따로 있는 `ips` 체인이 보냄 |
| IPS 모드의 `alert` 규칙 | 경보와 함께 막음 | 알리기만 함. 막을 SID를 따로 정해야 첫 패킷부터 막음 |
| 자동 차단의 까닭 | 심각도 1이라서 | 규칙에 차단 표시가 있고 실제 연결이 확인돼서. 심각도 기준은 기본으로 꺼져 있음 |
| 차단 목록의 자리 | "forward 맨 위" | established와 정책보다 앞. 앱과 DNS 규칙을 켜면 그것이 더 앞 |
| 확인 | 시간 안에 누르면 됨 | 커널의 규칙이 구성과 다르면 확인이 거절됨 |
| 큐 방식 | fq_codel이 없으면 pfifo | fq_codel → sfq → pfifo |
| 캡처에서 나가지 않은 패킷 | 방화벽이 버린 것 | 버렸거나, 방화벽 자신에게 온 것이거나, 경로가 없는 것 |
| 로그의 줄 수 | 반복 횟수로 셈 | 로그는 초당 개수가 제한됨. 횟수는 카운터로 봄 |
| 존 나누기 | "침해가 퍼지지 않음" | 허용한 흐름과 같은 존 안은 그대로 열려 있음 |
| WireGuard 핸드셰이크 | 데이터가 있을 때만 | FAC가 만든 설정은 25초마다 확인 패킷을 보냄 |

비유 약 130곳도 뜻 그대로의 말로 바꿨습니다. 비유가 틀린 이해를 만드는 곳이 있었기 때문입니다.

### 새로 쓴 단원에서도 틀린 것이 나왔다

완성한 뒤 처음 보는 검토자 둘(AI)에게 글과 코드를 따로 맡겼습니다. 틀린 문장 6개, 부정확한 문장 21개, 틀린 결과를 보일 수 있는 결함 2개와 작은 것 7개를 찾았고 모두 고쳤습니다. 예를 들면:

- 10단원: "확인되지 않으면 두 주소 사이만 끊는다"고 적었지만, 양방향 연결 기록이 없으면 아무것도 막지 않습니다.
- 17단원: `iptables -S`로 모든 표를 본다고 적었지만, filter 표만 보이고 옛 저장소의 규칙은 보이지 않습니다.
- 15단원: "다시 보내기"를 한 경우에서 누르고 곧바로 다른 경우에서 누르면, 두 번째가 첫 번째의 임시 정책으로 판정해 틀린 예상을 "맞았습니다"라고 했습니다. 이제 한 번에 하나씩 보냅니다.
- 표 두 개 실습을 중간에 떠나면 남은 표가 다른 단원의 결과를 막힘으로 바꿨습니다. 이제 다른 곳에서 보내기 전에 지웁니다.

### 만들면서 찾은 제품과 시험의 결함

| 무엇 | 어떻게 찾았나 | 고친 것 |
|---|---|---|
| 실습망의 서버가 느린 내려받기를 0.4초에 끊음 | 13단원에서 10 Mbit/s로 줄인 내려받기가 끝나지 않음 | 큰 파일의 제한 시간을 30초로 |
| 초록·빨강 글자의 명암이 밝은 화면에서 낮음 | 모든 디자인을 자동으로 잼 | 글자용 색으로 바꿈 |
| 콘텐츠 시험 11개가 조용히 건너뛰어짐 | 건너뛴 까닭을 확인 | node의 위치를 먼저 찾아 둠 |
| 두 임시 설정이 겹치면 틀린 결과가 나옴 | 처음 보는 검토자가 두 경우를 이어서 눌러 봄 | 한 번에 하나씩 하게 함. 시험 추가 |
| 예제 판정이 화면에 없는 줄까지 보고 "맞음"이라고 함 | 16단원의 예제가 틀린 까닭으로 맞음 | 화면에 보이는 줄만으로 판정 |

## 8. 공식 자료

2026-12-31에 페이지를 열어 확인했습니다. 단원마다 맨 아래에 그 단원이 쓴 자료의 링크가 있습니다.

| 분야 | 자료 |
|---|---|
| Netfilter, nftables, iptables | [netfilter.org](https://www.netfilter.org/), [nft(8)](https://www.netfilter.org/projects/nftables/manpage.html), [xtables-nft(8)](https://man7.org/linux/man-pages/man8/xtables-nft.8.html), [xtables-translate(8)](https://man7.org/linux/man-pages/man8/xtables-translate.8.html) |
| 연결 추적 | [커널 문서: nf_conntrack](https://docs.kernel.org/networking/nf_conntrack-sysctl.html) |
| 방화벽의 종류와 정책 | [NIST SP 800-41r1](https://csrc.nist.gov/pubs/sp/800/41/r1/final), [NIST 용어집](https://csrc.nist.gov/glossary), [SP 800-128](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-128.pdf) |
| IPv6 | [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200.html), [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html), [RFC 4890](https://www.rfc-editor.org/rfc/rfc4890.html), [RFC 8201](https://www.rfc-editor.org/rfc/rfc8201.html) |
| IDS, IPS | [Suricata 문서](https://docs.suricata.io/) |
| DNS, TLS | [RFC 9499](https://www.rfc-editor.org/rfc/rfc9499.html), [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066.html), [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html), [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html) |
| VPN | [WireGuard](https://www.wireguard.com/), [NIST SP 800-77r1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-77r1.pdf) |
| QoS | [tc(8)](https://man7.org/linux/man-pages/man8/tc.8.html), [tc-htb(8)](https://man7.org/linux/man-pages/man8/tc-htb.8.html), [tc-fq_codel(8)](https://man7.org/linux/man-pages/man8/tc-fq_codel.8.html) |
| UFW, Docker, Kubernetes, AWS | [Ubuntu Server 문서](https://ubuntu.com/server/docs/how-to/security/firewalls/), [Docker 문서](https://docs.docker.com/engine/network/packet-filtering-firewalls/), [Kubernetes 문서](https://kubernetes.io/docs/concepts/services-networking/network-policies/), [AWS VPC 문서](https://docs.aws.amazon.com/vpc/latest/userguide/infrastructure-security.html) |

자동 확인을 거절해 사람이 브라우저로 볼 것이 둘 있습니다: Red Hat 문서와 미국 국방부의 IPv6 안내서.

일반적인 Linux 지식으로 적고 여기서 재지 않은 문장이 둘 있습니다: SYN을 다시 보내는 전체 시간(약 2분)과, 앱 차단의 ICMP 오류를 받은 프로그램의 반응.

## 9. 돌리지 않은 것 (NOT TESTED)

| 단원 | 무엇 | 까닭 | 화면에는 |
|---|---|---|---|
| 02, 17 | `ufw status` | 격리된 곳에서 설정을 읽지 못함. 이 컴퓨터의 UFW는 보지 않기로 함 | 실행하지 않음 |
| 03, 15 | 커널 로그의 줄 | 격리된 곳에서는 커널 로그를 읽을 수 없음 | "없음"과 까닭. Lab에서 다시 보내면 읽히는 만큼 보임 |
| 09 | Router Advertisement와 SLAAC | 그 역할의 프로그램을 넣지 않음 | 공식 문서로 설명 |
| 12 | wireguard-go | 이 커널에 WireGuard가 있어 커널 것으로 잼 | 적어 둠 |
| 14 | VLAN | 실습망에 없음 | 설계 문제로만 |
| 17 | Docker, Kubernetes, AWS | 이 컴퓨터의 Docker를 건드리지 않고, 클러스터와 계정이 없음 | 공식 문서. 같은 모양의 규칙을 손으로 써서 원리만 확인 |
| 18 | 이중화(HA) | FAC에 없는 기능 | 개념만 |
| 전체 | 실제 호스트 적용, 재부팅, 실제 LAN과 NIC, 휴대폰 VPN, ET Open의 정확도, `dnsmasq --nftset`, 실제 AI 제공자 | 가상 머신, 사람, 계정이 필요 | [나중에 확인할 것](../TO_VERIFY.md) |

## 10. 기술적 한계

- Practice Lab에는 존이 셋이고 IPv4만 있습니다. IPv6는 따로 만든 격리된 공간의 저장한 결과로만 봅니다.
- 15단원의 6번(열린 연결)과 8번(틀린 게이트웨이)은 저장한 결과로만 봅니다. 연결을 붙잡거나 PC의 경로를 바꾸는 기능을 제품에 넣지 않았습니다.
- 443번을 쓰는 예제의 서버는 보통 HTTP로 답합니다. 포트로 허용하고 막는 것을 보이는 데 쓰며, 암호화는 11단원의 `tls-sni` 실습에서 봅니다.
- 10단원의 "공격"은 규칙이 찾는 글자가 든 요청일 뿐이고 실제 취약점을 쓰지 않습니다.
- 정책 설계와 종합 프로젝트는 자동으로 채점하지 않습니다.
- 예제는 Ubuntu 22.04의 도구로 저장했습니다. 다른 버전에서는 출력의 모양이 조금 다를 수 있습니다.
- 예제의 확인은 종료 코드와 정해 둔 사실을 견줍니다. 출력의 글 전체를 견주지는 않습니다.
- 예상한 답과 완료 표시는 그 브라우저에만 저장됩니다. 디자인·분류·예상 표의 고른 값은 화면을 떠나면 사라집니다.
