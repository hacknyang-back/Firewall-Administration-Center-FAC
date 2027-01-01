# 단원별 근거와 3분 발표

FAC의 **방화벽 교육 과정**에서 같은 번호를 연다. 예제 번호를 누르면 해당 단원의 원본 측정 기록으로 간다. `steps`의 at(실행 위치)·cmd·out·rc와 `facts`를 대조한다. 모든 예제에는 **자기 준비 단계**가 있다. 표의 명령은 해당 예제의 환경을 전제로 한다. 일반 셸이나 호스트에서 재현하지 않는다.

검증용 소스 환경에서는 `FAC_RUN=tests/academy/evidence.py tests/agent/run_rootless.sh check 07`처럼 마지막 번호를 바꿔 실행한다. 별도 망은 시험마다 폐기된다. 전용 터미널에서는 [장면](CLASSROOM.md)의 reset과 정상 재측정을 사용한다. 기존 실습은 각 실습의 설정 되돌리기까지 수행한다. 옵션 엔진을 실행하지 못했을 때는 저장 결과임을 첫 문장에 밝힌다.

| 단원과 목적 | 선수 | 독립 명령과 출력에서 찾을 값 | 흔한 오답과 다음 확인 | 복구 후 3분 설명의 핵심 |
|---|---|---|---|---|
| [01-01](../../frontend/js/edu/content/academy/evidence/01.json) 경계 | 없음 | PC `curl -m 2 http://203.0.113.50:22/`에 응답 | 23만 막아도 나머지는 열린다. 01-02의 기본 동작 확인 | 예제 종료 후 80과 22가 다르게 취급된 이유 |
| [02-01](../../frontend/js/edu/content/academy/evidence/02.json) 상태 | 01 | `nft list chain ip a through`와 외부 시작 요청의 성공 | 출발 포트로 응답을 판별하면 새 요청도 통과한다. 02-02의 상태 확인 | 양쪽 요청 종료 후 방향과 연결의 차이 |
| [03-02](../../frontend/js/edu/content/academy/evidence/03.json) 도구 | 01 | `iptables -S FORWARD`와 `nft list ruleset`의 같은 22번 규칙 | 두 출력이 두 번의 차단을 뜻하지 않는다. 백엔드 확인 | 별도 망 폐기 후 도구가 가리킨 표 |
| [04-02](../../frontend/js/edu/content/academy/evidence/04.json) 경로 | 없음 | `ip route get 203.0.113.70`의 ens34와 .50의 ens33 | 기본 경로만 읽으면 긴 접두사를 놓친다. 이웃도 확인 | 장면 1, route 복원 전후의 다음 홉 |
| [05-05~07](../../frontend/js/edu/content/academy/evidence/05.json) 훅 | 03, 04 | 저장한 `nft monitor trace`에서 through·inp·out 비교 | INPUT 규칙은 전달을 결정하지 않는다. DNAT 뒤 목적지 확인 | 예제 종료 후 세 경로에서 달라진 지점 |
| [06-01](../../frontend/js/edu/content/academy/evidence/06.json) 정책 | 05 | `nft list chain inet fac forward`에서 첫 허용과 뒤 차단 | 좁은 규칙이 자동 우선하지 않는다. 06-02와 순서 대조 | 장면 2, 초기화 후 새 연결의 첫 일치 |
| [07-01](../../frontend/js/edu/content/academy/evidence/07.json) 상태 추적 | 04, 06 | `conntrack -L -p tcp --dport 80`의 두 튜플 | REPLY 필드만으로 실제 수신을 입증할 수 없다. HTTP 번호 확인 | 장면 2, close 후 다시 열며 두 출발 포트 비교 |
| [08-02](../../frontend/js/edu/content/academy/evidence/08.json) NAT | 05, 06 | `conntrack -L -p tcp --orig-dst 203.0.113.1 --dport 80`과 DMZ 8080 | 주소 변환은 접근 권한을 주지 않는다. 정책 30 확인 | 장면 3, 초기화 후 양 끝의 주소와 포트 |
| [09-07](../../frontend/js/edu/content/academy/evidence/09.json) IPv6 | 04, 05 | `nft list table inet fac`의 ip 조건과 icmpv6 규칙 | inet이어도 IPv4 조건에는 IPv6가 안 맞는다. 09-05의 이웃 확인 | 별도 망 폐기 후 IPv6 기본 동작과 NDP |
| [10-01](../../frontend/js/edu/content/academy/evidence/10.json) 탐지 | 06, 07 | 저장 EVE의 `jq '.alert.action'`과 응답, allowed | 탐지만으로 실제 차단이 되지 않는다. [송신자와 주체](SOC.md) 구별 | 옵션 실습 복원 후 재요청과 경보의 한계 |
| [11-01](../../frontend/js/edu/content/academy/evidence/11.json) 이름 | 04, 06 | `dig ads.tracker.example @192.168.10.1`의 NXDOMAIN | DNS 실패는 IP 경로를 결정하지 않는다. 주소 접속과 대조 | 실습 복원 후 정상 이름의 응답과 필터 범위 |
| [12-02](../../frontend/js/edu/content/academy/evidence/12.json) 터널 | 04, 06 | `wg show wg0`의 handshake와 내부 80 실패 | 키 교환이 내부 정책을 열지 않는다. 22와 경로 확인 | Lab 클라이언트 종료 후 터널과 접근 권한 구별 |
| [13-01](../../frontend/js/edu/content/academy/evidence/13.json) 속도 | 04 | `tc -s qdisc show dev ens34` 전송량과 세 번의 다운로드 | 제한값은 보장 속도가 아니다. 단위와 병목 확인 | 제한 복원 후 동일 조건과 편차 |
| [14-02](../../frontend/js/edu/content/academy/evidence/14.json) 존 분리 | 06, 08 | DMZ `nc -vz -w 2 192.168.10.10 22` 성공 | 존 이름만으로 격리되지 않는다. 14-01의 반대 방향 대조 | 장면 3, 복원 후 허용할 최소 방향 |
| [15-08](../../frontend/js/edu/content/academy/evidence/15.json) 가설 검증 | 05~08 | PC `ip neigh`의 미해결 이웃과 증분 없음 | 시간 초과에 여러 원인이 있다. 경로 하나만 고쳐 재현 | 장면 4, 15-06과 다른 실패 지점 |
| [16-02](../../frontend/js/edu/content/academy/evidence/16.json) 진단 | 04~08, 15 | `ip route get 203.0.113.60`과 도착 0 | 로그가 빠져도 차단될 수 있다. 도착·정책·리스너를 나눔 | 장면 1, 정상 요청을 다시 받아 배제한 원인 |
| [17-01](../../frontend/js/edu/content/academy/evidence/17.json) 공개 포트 | 05, 07, 08 | 격리 예제 `nft list ruleset`의 INPUT 증분 0과 응답 | 공개 포트가 로컬 수신처럼 보인다. 17-02의 전달 규칙 확인 | 격리 예제 종료 후 실제 클러스터에서 미확인인 것 |
| [18-01](../../frontend/js/edu/content/academy/evidence/18.json) 복구 | 06, 15 | `nft list chain inet fac forward`에서 5 소멸, 응답 복귀 | 롤백 문구만으로 통신을 알 수 없다. 전용 실험은 4 소멸 확인 | 장면 5, 네 갈래에서 복원된 것과 남은 후보 |
| [19-01](../../frontend/js/edu/content/academy/evidence/19.json) 증명 | 기본 04~08, 14~16 | `nft list chain inet fac forward`와 표 F의 여덟 결과 | 허용만 확인하면 과허용이 숨는다. 관리자와 직원의 SSH 대조 | 장면 5, 원래 정책·통신 확인 후 남은 위험 |

발표는 예상과 근거 45초, 반례와 독립 관측 75초, 복구·미확인·추가 확인 60초다. [단원별 수업안](INSTRUCTOR_GUIDE.md)과 [기존 레슨·실습 연결표](CONTENT_MAPPING.md)를 함께 쓴다.
