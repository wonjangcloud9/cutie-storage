# stripe-v1 분산 구성과 장애 시험

실험 환경에서 외부 etcd의 Raft 합의로 버킷 목록, 버킷별 카탈로그와 파트 목록을 공유한다. 본문은 [네트워크 조각 저장 프로세스](stripe-network.md)가 담당한다. 기본 설치에는 etcd가 포함되지 않는다. 별도 설치가 곤란한 환경에서는 [로컬 구성](stripe.md)을 선택한다.

## 준비와 초기화

1. 독립적인 장애 영역에 etcd 멤버 3대를 준비한다. 클라이언트와 멤버 간 통신에는 각각 전용 인증서와 CA를 사용한다. 서버 인증서에는 해당 IP를 SAN으로 넣는다. 게이트웨이만 클라이언트 포트에 접근하게 한다. [etcd JSON API](https://etcd.io/docs/v3.6/dev-guide/api_grpc_gateway/)를 사용하며 HTTP는 루프백 시험에만 허용한다. 이 클라이언트는 etcd 사용자 토큰을 발급받지 않는다. 인증서 CN 기반 RBAC에 의존하지 않는다. 전용 클러스터와 전용 클라이언트 CA를 사용한다. 네임스페이스는 접근 제어 경계가 아니다.
2. 역할 0, 1, 2의 조각 저장 프로세스를 서로 다른 장비에 띄운다. 조각 통신은 HMAC으로 인증한다. 전용망에서 접근을 제한하고 필요하면 별도 암호화 터널을 사용한다. 한 페이지에 대해 서로 다른 역할 둘이 기록을 확인해야 게시할 수 있다. 하나를 잃은 상태에서는 추가 손상에 대비할 여유가 없다.
3. 각 게이트웨이에 별도 빈 디렉터리와 [HTTPS 프로필](stripe.md#초기화)을 준비한다. 본문 키, 노드 키, 사용자와 권한, 엔드포인트 순서와 네임스페이스를 일치시킨다. 서버 인증서는 클라이언트가 사용하는 서비스 주소에 맞춘다. 관리자 키는 서비스 관리자로 주입한다.

```sh
export CUTIE_ENGINE=stripe-v1 CUTIE_DATA=/srv/cutie/gateway
export CUTIE_SECURITY_FILE=/run/cutie/stripe.json CUTIE_BIND=10.42.0.31:9000
unset CUTIE_VOLUMES
export CUTIE_ETCD_ENDPOINTS='["https://10.42.0.21:2379","https://10.42.0.22:2379","https://10.42.0.23:2379"]'
export CUTIE_ETCD_NAMESPACE=documents
export CUTIE_ETCD_CA=/run/cutie/etcd-ca.pem
export CUTIE_ETCD_CERT=/run/cutie/etcd-client.pem
export CUTIE_ETCD_KEY=/run/cutie/etcd-client.key
export CUTIE_NODE_KEY_FILE=/run/cutie/nodes.key
export CUTIE_STRIPE_NODES='["10.42.0.10:9400","10.42.0.11:9400","10.42.0.12:9400"]'
cutie-storage --init-stripes
export CUTIE_STRIPE_REPAIR_SECONDS=300
cutie-storage
```

두 번째 게이트웨이부터는 바인드 주소와 로컬 디렉터리를 해당 장비에 맞추고 초기화 명령 자리에 `cutie-storage --join-stripes`를 넣는다. 주기적 전체 검사와 복구는 한 곳에서 켠다. 재시작 시 초기화나 가입을 반복하지 않는다. etcd 주소는 3~7개의 고유한 IP 또는 DNS 이름과 포트를 지정하며 네임스페이스는 영문자, 숫자, 밑줄, 하이픈 1~64자다.

## 장애 전환과 순차 재시작

```sh
export CUTIE_ROUTER_CA=/run/cutie/gateway-ca.pem
export CUTIE_ROUTER_BIND=10.42.0.30:443
export CUTIE_GATEWAYS='["10.42.0.31:9000","10.42.0.32:9000","10.42.0.33:9000"]'
cutie-storage --stripe-router
```

선택형 TCP 라우터는 새 연결에서 앞 게이트웨이에 접속할 수 없으면 다음 주소로 연결한다. CUTIE_ROUTER_CA를 지정하면 각 후보에 별도 HTTPS 연결로 /_health를 요청한다. 인증서의 IP SAN을 검증하고 1초 안에 HTTP 200을 받으면 클라이언트 연결을 전달한다. 매번 TLS 연결 비용이 추가된다. 이 설정을 생략하면 TCP 접속만 확인한다. TLS는 게이트웨이가 종료한다. 기존 연결과 요청은 재생하지 않는다. 쓰기 결과가 불명확하면 버전 ID, HEAD와 체크섬을 확인한다. 라우터 하나에 장애가 생기거나 게이트웨이가 헬스체크에만 응답하고 저장 작업을 처리할 수 없으면 자동 전환을 보장하지 않는다. 운영 전 별도 이중화된 로드 밸런서와 인증된 읽기·쓰기 점검을 준비한다. 게이트웨이가 보는 접속 주소는 라우터 주소다.

배포할 게이트웨이를 트래픽에서 제외하고 기존 요청이 끝나면 한 대씩 재시작한다. 동일 버전의 재시작부터 시험한다. 기본 설정에서는 [STS 세션](stripe-identity.md)과 카운터가 프로세스에 종속된다. 세션 고정과 자격 증명 재발급을 준비한다. 모든 게이트웨이에 같은 보안 프로필과 `CUTIE_STRIPE_STS=1`을 적용하면 STS 세션을 공유할 수 있다. 게이트웨이별 로그를 모으고 [이벤트 중복](stripe-events.md)을 처리한다. 모든 구성 변경을 무중단으로 반영하지는 못한다.

## 합의와 확장

[etcd 트랜잭션](https://etcd.io/docs/v3.6/learning/api_guarantees/)에서 읽은 리비전과 저장소 세대를 확인하고 일치할 때에만 새 카탈로그를 게시한다. 경합 시 OperationAborted가 발생할 수 있다. 과반수를 잃으면 정상적인 메타데이터 접근이 중단된다. 서로 다른 버킷을 포괄하는 단일 트랜잭션은 제공하지 않는다. 큰 레코드는 384 KiB 단위로 나누고 체크섬을 확인한다. 객체 목록이 128 KiB를 넘으면 키 순서에 따라 최대 64 KiB의 불변 레코드로 나누고, 변경된 레코드와 버킷의 루트만 새로 쓴다. 같은 버킷에 대한 게시는 루트에서 차례로 처리된다.

서비스를 멈추지 않고 노드를 추가할 수 있다. 먼저 백업하고 모든 게이트웨이를 이 기능이 있는 버전으로 올린다. 새 노드 프로세스를 시작한 뒤, 모든 게이트웨이에 다음 목록을 더해 한 대씩 재시작한다. 그다음 같은 설정으로 확장 명령을 한 번 실행한다. 실행 중인 게이트웨이가 쓰는 디렉터리는 잠겨 있으므로 `CUTIE_DATA`에는 빈 디렉터리를 지정한다.

```sh
export CUTIE_NEXT_STRIPE_NODES='[["10.42.0.10:9400","10.42.0.13:9400"],"10.42.0.11:9400","10.42.0.12:9400"]'
CUTIE_DATA="$(mktemp -d)" cutie-storage --expand-stripes
```

각 역할에 최대 네 주소를 기존 순서 뒤에 추가한다. 새 노드가 하나라도 응답하지 않으면 명령은 아무것도 바꾸지 않고 끝난다. 새 목록을 모르는 게이트웨이가 있으면 최대 240초(`CUTIE_EXPAND_WAIT_SECONDS`) 기다린다. 이 버전보다 오래된 게이트웨이는 감지하지 못하며, 확장한 뒤에는 요청을 거절한다. 실행 중인 게이트웨이는 재시작 없이 새 노드를 쓰기 시작한다. 그 뒤 다음 목록을 `CUTIE_STRIPE_NODES`로 옮기고 차례로 재시작한다. 기존 데이터는 `CUTIE_STRIPE_REPAIR_SECONDS`를 설정한 프로세스가 옮긴다. 첫 검사에서 새 위치로 복사하고, 다음 검사에서 원래 노드에 남은 복사본을 지운다. 그동안에도 읽고 쓸 수 있다. 노드 제거와 용량 기반 자동 확장은 지원하지 않는다.

**공간 회수와 복구에 주의한다.** 네트워크에 남은 이전 조각, 폐기된 파트 목록과 분할 레코드는 자동 회수되지 않는다. 용량과 파일 수, etcd 할당량, 지연을 감시한다. etcd 이력 압축만으로 참조가 끊긴 키는 사라지지 않는다. 원격에서 `--gc-stripes`를 실행하지 않는다. 쓰기와 백그라운드 작업을 정지한 상태에서 etcd 스냅샷, 노드 데이터와 게이트웨이 표식을 같은 시점에 보관하고 키와 보안 프로필을 별도로 백업한다. 격리된 복원 시험 전에는 원본을 폐기하지 않는다.

## 재현

소스 체크아웃, 테스트용 Python 환경, OpenSSL과 etcd 실행 파일이 필요하다. 임시 경로에만 시험용 클러스터를 만든다. 파일명이 겹치면 결과를 덮어쓰지 않는다.

```sh
cargo build --release --locked
export ETCD_BIN=/opt/etcd/etcd
.venv/bin/python tests/stripe_acceptance.py --output local.json
.venv/bin/python tests/stripe_cluster.py --matrix distributed.json --segments --seconds 300
CUTIE_STRIPE_SOAK_SECONDS=120 .venv/bin/python tests/stripe_network.py
```

[클러스터 시험](../tests/stripe_cluster.py)은 etcd 3개, 조각 서버 3개와 추가·교체 노드, 게이트웨이 3개와 라우터를 한 호스트에서 실행한다. 리더 종료, 과반수 상실, 교체, 경합과 구성 변경을 확인한다. 장시간 측정은 전용 임시 볼륨과 감시를 갖춘 뒤 초 단위를 최대 86400으로 지정한다. 16개 키를 순환하며 32 KiB 본문을 다른 게이트웨이에서 읽어 SHA-256을 대조한다. 시험 종료 시 임시 클러스터가 삭제된다. 장비 정전, 네트워크 분할, 복수 랙 장애와 고객사 장기 부하를 별도로 검증해야 한다.
