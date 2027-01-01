# 선택 활동 · 경보 한 건을 두 기록에서 읽기

외부 서비스 없이 [합성 EVE](../../tests/academy/fixtures/fac-lab.eve.jsonl)와 [합성 방화벽 기록](../../tests/academy/fixtures/fac-lab.nft.log)을 읽는다. 실제 이용자 로그를 넣지 않는다. 다음은 한 사건으로 묶어 **조사할 후보**다.

| 시각 KST | 관측한 사실 | 다음 질문 |
|---|---|---|
| 09:30:00 | EVE의 송신자는 LAN .10이다. SID 900001은 DMZ .10을 source로 지목했다. action은 allowed다. | 규칙이 지목한 주체와 패킷 송신자가 왜 다른가? |
| 09:30:05 | 반대 방향의 Lab 기록 P90:D가 있다. DMZ → LAN TCP 22, 정책 90의 동작과 같다. | 실제 차단의 근거는 어느 행인가? 경보 때문에 이 규칙이 생겼다는 증거가 있는가? |
| 각각 120초 뒤 | 시험 DB에 두 행을 저장했다. 같은 설치본 키로 재반입하면 각 1건 중복이다. | 발생 순서와 수집 순서가 항상 같은가? |

FAC의 `parse_event`는 src와 source_ip를 구별한다. SOC의 파일 반입은 송신자와 목적지, SID, action을 남긴다. SOC의 src만 보고 경보 주체를 단정하지 않는다. P90 기록이 빠지면 해당 조치는 미확인이다. 경보·조치가 같은 연결인지 또는 인과관계가 있는지는 두 행만으로 알 수 없다. 같은 초의 동일한 방화벽 원문은 중복과 반복을 구별하기 어렵다.

[기존 계약 §2](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/HEAD/docs/CONNECTOR_CONTRACT.md)과 [파일 처리 코드](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/HEAD/soc/products.py)의 eve와 nft를 사용했다. 확인한 파일 개체는 각각 `f119c1c83d3b`, `55b812f3b260`이다. 네트워크 없는 bwrap에서 해당 모듈의 preview·save·receipt에 메모리 SQLite 시험 표와 설정 쓰기 대역을 제공했다. 신규 2행, 재반입 중복 2행, 해석 오류 0건이다. 실제 SOC 수집기·로그인·Wazuh·자동 대응·운영 DB는 실행하지 않았다. FAC 쪽은 `tests/backend/test_lesson.py`에서 합성 두 행과 기본 정책을 대조한다.
