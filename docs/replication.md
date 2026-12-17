# 버전 이력을 다른 서버로 복사하기

[replicate_versions.py](../tools/replicate_versions.py)는 두 Cutie Storage 서버 사이에서 한 버킷의 지정된 접두사에 속하는 객체 버전과 삭제 마커를 오래된 순서로 복사한다. 원본의 변경을 멈출 수 있는 백업 작업이나 전환 리허설에 사용한다. 기본 실행은 한 번 점검하고 종료한다. 새 버전만 추가하는 원본은 반복해서 대조할 수 있다. 복사 중 수신 서비스에서 부분 이력이 보일 수 있으므로 검증을 마칠 때까지 사용자 트래픽을 연결하지 않는다.

## 적용 범위

- 원본은 버전 관리 Enabled, 수신 버킷은 Object Lock Enabled이며 기본 보존 규칙이 없어야 한다. 양쪽에 HTTPS와 `CUTIE_SEAL_BODIES=1`이 필요하다. 리전은 `us-east-1`이다. 원본과 수신 서버의 관리자, TLS와 DB 키, 저장 매체를 분리한다. 도구는 같은 호스트와 포트 조합을 거부하지만 DNS 별칭과 물리 장비까지 확인할 수 없다.
- 원본 접두사와 같은 키를 사용한다. 접두사를 빈 문자열로 주면 버킷 전체가 대상이다. 신규 작업에서는 수신 범위가 비어 있어야 한다. 다른 프로그램, 수명주기 작업, 충돌하는 복사 작업이 이 범위에 쓸 수 없도록 한다. 기본 모드에서는 양쪽의 쓰기·태그·보존 설정 변경을 중지한다. 디렉터리 잠금은 같은 로컬 작업 디렉터리에서만 유효하다.
- 한 범위에 본문과 삭제 마커를 합해 기본 1,024개다. 계획, 실행, 검증과 복원에 같은 `--history-limit 2048`을 지정하면 최대 2,048개까지 허용한다. 회차당 쓰기는 최대 1,024개이며 이력 파일은 16 MiB 이내여야 한다. 기본 본문 한도는 32 MiB다. 수신 서버의 `CUTIE_PUT_MIB`를 늘렸다면 실제 한도 이내로 `--put-mib 64`까지 지정할 수 있다. 계획과 실행에 같은 값을 쓴다. 서버 설정을 자동으로 조회하지 않는다. 기본 모드에서는 본문 한 개를 메모리로 읽고 단일 PUT으로 쓴다. 이보다 큰 버전은 아래 멀티파트 옵션을 따로 켜야 한다.
- 본문, 사용자 메타데이터, Content-Type, Content-Disposition, Content-Encoding, Content-Language, Cache-Control, Expires, 태그, 법적 보류, 유효한 GOVERNANCE·COMPLIANCE 기한을 대조한다. 새 기한은 초 미만을 올림한다. 버전 ID, ETag, 최종 수정 시각, 파트 경계, 원본의 체크섬 알고리즘은 달라질 수 있다. SHA-256으로 실제 본문을 비교한다.
- null 버전, 주석이 있는 버전, 이미 만료된 원본 기한의 신규 등록은 중단한다. 버킷 정책, 알림, 계정, 진행 중인 업로드와 전역 상태는 전달하지 않는다. 전체 서비스 복구에는 [암호화 스냅샷](standby.md)을 유지한다. S3 복제 설정은 아래의 단일 규칙에 한정한다. 서버 자체의 실시간 전달과 자동 승격은 지원하지 않는다.

## 준비

[오프라인 설치](offline.md)로 Boto3를 준비한다. 양쪽 서버에 [전용 역할](security.md#복사-전용-권한)을 등록한다. 일반 운영 계정이나 관리자 키를 복사 프로세스에 전달하지 않는다.

| 구분 | 역할 | 환경 변수 |
| --- | --- | --- |
| 원본 | replica_reader | AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, 임시 키는 AWS_SESSION_TOKEN 추가 |
| 수신 | replica_writer | CUTIE_REPLICA_ACCESS_KEY_ID, CUTIE_REPLICA_SECRET_ACCESS_KEY, 임시 키는 CUTIE_REPLICA_SESSION_TOKEN 추가 |
| 복구 시험 | 수신 쪽 replica_reader | 수신 환경 변수의 값을 별도 읽기 키로 교체 |

Bash에서 작업별로 전용 디렉터리를 한 번만 만든다. 키 이름과 버전 ID를 포함한 이력 파일이 평문으로 기록되므로 암호화된 로컬 볼륨에 두고 해당 계정만 접근하게 한다. 서비스 재시작 후에도 유지할 경로를 선택한다.

```bash
umask 077
mkdir -m 700 /secure/replay-a
tool=(.venv/bin/python tools/replicate_versions.py)
source_args=(--endpoint https://primary.example.org:9000 --bucket archive --ca /secure/primary.pem)
target_args=(--replica-endpoint https://standby.example.org:9000 --replica-bucket archive-copy
             --replica-ca /secure/standby.pem --prefix backup/ --state-dir /secure/replay-a)
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" --plan
```

## S3 복제 규칙으로 전송 제어하기

S3 관리자가 원본 버킷에서 규칙을 관리하고, 별도 호스트의 작업자가 해당 규칙을 확인한 뒤 복사한다. 서버는 규칙만으로 다른 서버에 접속하지 않는다. 원본의 버전 관리를 먼저 켜고 수신 버킷은 위의 조건에 맞춰 미리 만든다. 예를 들어 다음 내용을 `route.json`으로 저장한다.

```json
{
  "Role": "arn:aws:iam::123456789012:role/Copy",
  "Rules": [{
    "ID": "backup",
    "Status": "Enabled",
    "Filter": {"Prefix": "backup/"},
    "Priority": 1,
    "DeleteMarkerReplication": {"Status": "Enabled"},
    "Destination": {"Bucket": "arn:aws:s3:::archive-copy"}
  }]
}
```

관리자 전용 셸에서 실행한다. PUT은 기존 구성을 통째로 교체한다. 교체 요청이 유효하지 않으면 기존 규칙이 유지된다.

```bash
admin=(aws --endpoint-url https://primary.example.org:9000 --ca-bundle /secure/primary.pem --region us-east-1 s3api)
"${admin[@]}" put-bucket-replication --bucket archive --replication-configuration file://route.json
"${admin[@]}" get-bucket-replication --bucket archive
```

작업자 셸에서는 위 준비 단계의 배열과 별도 계정을 사용한다. 첫 계획부터 새 전용 이력 디렉터리로 시작한다. 원본에 접속하는 계획·실행·추적·검증·지연 점검에는 매번 같은 옵션이 필요하다.

```bash
source_args+=(--replication-role arn:aws:iam::123456789012:role/Copy)
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" --plan
```

- 규칙은 하나다. V1은 위 예시의 Filter, Priority, DeleteMarkerReplication 세 필드를 모두 빼고 Rule 바로 아래에 `"Prefix": "backup/"`을 넣는다. V2는 음수가 아닌 우선순위와 마커 복사 활성화가 필요하다. 명시적 빈 접두사는 버킷 전체다. 태그 조건, 대상 암호화 옵션, 지표, RTC, 다중 목적지는 지원하지 않는다.
- Role은 12자리 계정 번호와 경로 없는 역할 이름을 가진 ARN으로 로컬에서 대조한다. AWS 자격 증명을 발급하지 않는다. URL, CA, 계정, 대상 버킷과 접두사는 운영자가 고정한다. 원본의 역할, 대상 버킷 ARN, 접두사 중 하나라도 다르면 복사하지 않는다. 서명된 원본 보고서의 검증 호스트에도 `--sites` JSON에 같은 `"replication_role": "arn:aws:iam::123456789012:role/Copy"`를 추가한다.
- 최초 실행은 기존 이력도 복사한다. 변경된 규칙은 기존 계획 승인을 무효화한다. 같은 역할과 범위에서 재개하려면 다시 계획하고 승인한다. 이력 파일에서 역할 고정을 제거하거나 기존 수동 작업의 이력에 역할을 추가할 수 없다.
- 중지하려면 관리자가 Status를 Disabled로 바꿔 다시 PUT하거나 `"${admin[@]}" delete-bucket-replication --bucket archive`를 실행한다. 작업자는 시작 시점, 수신 측 쓰기 직전과 최종 확인 시점에 원본 규칙을 다시 읽는다. 이미 전송한 요청은 완료될 수 있다. 기존 사본과 파트는 남는다. 즉시 차단이 필요하면 작업자도 중지하고 수신 권한을 회수한다.
- `--replica-only`와 승인된 미완료 전송 정리는 원본 없이 실행하므로 역할 옵션을 빼야 한다. 이 옵션 없이 처음부터 별도로 구성한 수동 복사는 S3 규칙으로 제어되지 않는다. 수신 권한이 있는 계정과 작업자 호스트를 독립적으로 보호한다.

## 새 버전과 삭제 마커 따라가기

원본에 **새 버전과 삭제 마커만 추가**할 수 있는 접두사에서 사용한다. 기존 버전의 물리 삭제, 태그 변경, 보류 해제와 보존 기한 변경을 차단한다. 수신 범위는 이 작업만 쓴다. 이 조건을 강제할 수 없거나 매번 계획과 용량 승인이 필요하다면 아래의 단발 작업을 사용한다. 반복 모드는 승인 해시를 받지 않으며 새 항목에 대한 **지속적인 쓰기 허가**가 필요하다.

위의 Bash 배열을 사용한다. 처음에만 별도 암호화 볼륨에 비공개 디렉터리를 만든다.

```bash
mkdir -m 700 /secure/points-a
watch_args=(--follow-seconds 60 --points-dir /secure/points-a --limit 100)
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" "${watch_args[@]}" --passes 2
```

- 처음에 즉시 실행하고 매번 검사가 끝난 뒤 지정한 초만큼 기다린다(1~86,400). `--passes`를 빼면 중단할 때까지 계속된다. 대기 중에도 작업과 복구 기록 디렉터리를 모두 잠근다. 시간 간격은 복구 목표 시간이나 데이터 손실 상한을 보장하지 않는다. 매번 전체 이력과 본문을 읽으며 최종 확정 때 양쪽을 다시 읽는다. 대역폭과 임시 공간을 먼저 측정한다.
- 표준 출력은 회차당 JSON 한 줄이다. `iteration`, `started_at`, `observed_at`, `retries`, 새로 확정한 `advanced`, 누적 `verified`, 마지막 대조에서 남은 `remaining`을 기록한다. 전송 중 추가된 항목은 다음 회차에서 처리한다. 남은 작업이 있으면 `checkpoint_sha256`은 null이다. 유한 실행에서 마지막 회차가 미완료면 종료 코드 3, 완료면 0이다. 오류로 중단되면 앞선 성공 줄로 현재 상태를 판단하지 않는다.
- 연결 단절, 시간 초과, HTTP 502·504, SlowDown과 RequestTimeout은 1·2·4초 뒤 각각 작업 기록과 두 서버부터 다시 대조한다. 접근 거부, 용량 부족, 모호한 순서, 이력 손상 시 중단한다. 복사 도중 응답이 끊겼다면 기록을 삭제하거나 수신 버전을 임의로 정리하지 않는다.
- 성공 시 `/secure/points-a/<checkpoint_sha256>/versions.json`에 해당 이력을 저장한다. 같은 해시는 재검사해 재사용한다. 자동 삭제하지 않으므로 보존 기간과 용량을 관리한다. 해시는 별도 신뢰 경로로 보관하고 재시작할 때 `--resume-from "$pin"`으로 지정한다. 지정한 기록이 사라졌거나 현재 작업 기록 앞부분과 일치하지 않으면 중단한다. 지정하지 않으면 이전 기록으로의 되돌림을 독립적으로 탐지할 수 없다.
- 이 파일에는 본문이 없다. 마지막 검사 이후에도 새 쓰기가 들어올 수 있다. 전환 전에는 원본 쓰기를 차단하고 반복 작업을 종료한 뒤 같은 옵션으로 `--passes 1`을 실행해 남은 수가 0인지 확인한다. 양쪽을 멈춘 상태에서 수신 데이터의 암호화 스냅샷과 해당 기록, 해시, 복구 키를 구분해 보관한다. 복원 후 아래의 `--replica-only` 명령에서 `--state-dir "/secure/points-a/$pin"`과 `--checkpoint-sha256 "$pin"`을 사용한다. 오래된 기록으로 최신 수신 데이터를 되돌릴 수 없다.

### 지연 경보와 복원본 대조

각 줄의 `started_at`은 최종 시도에서 대조를 시작한 시각이다. `attempt_started_at`은 재시도 대기까지 포함한 회차의 시작이다. `pending_bytes`는 아직 확정하지 않은 버전 전체의 바이트 합이며 전송할 파트의 잔여량과 다르다. `pending_markers`와 `oldest_pending_at`은 마지막 목록에서 계산한다. 호스트 간 시계를 동기화한다.

보호된 수집기에서 마지막으로 받은 JSON 한 줄을 별도 파일에 원자적으로 교체하고 작업 프로세스와 독립적으로 검사한다. 작업이 종료되거나 출력이 멈춰도 감시를 계속한다. 다음 예시는 대조 시작 후 300초 이내이고 가장 오래된 미확정 항목의 현재 나이가 120초 이내인지 확인한다.

```bash
.venv/bin/python tools/replica_health.py --max-age-seconds 300 --max-lag-seconds 120 < /secure/last.json
```

지연 한도를 생략하면 미확정 항목이 하나라도 있을 때 실패한다. 한도 이내면 0, 초과하면 3, 미래 시각이나 잘못된 입력은 1이다. 모든 비정상 종료를 경보로 다룬다. 지연 허용 시 성공하더라도 전환을 승인할 수 없다.

복원 훈련 시에는 원본 쓰기를 차단하고 보관한 최종 회차 한 줄과 방금 실행한 `--replica-only`의 단일 JSON을 대조한다. 아래 예시는 검사 시작에서 훈련 확인까지 1시간을 허용한다. 별도로 보관한 해시와 양쪽 기록 해시, 이력 수, 마커 수, 시간 순서를 모두 확인한다.

```bash
.venv/bin/python tools/replica_health.py --max-age-seconds 3600 \
  --checkpoint-sha256 "$pin" --replica-report /secure/restored.json < /secure/final.json
```

위의 기본 명령은 입력 파일의 출처와 서명을 확인하지 않는다. 보호된 실행 환경에서 직접 수집한 결과만 사용한다. 과거 출력의 재사용, 실제 쓰기 차단 여부와 전환 후 읽기 가능 여부는 별도로 점검한다.

### 분리된 호스트에서 서명 확인하기

감시 호스트가 매 검사마다 임의의 32바이트 값을 정하고 신뢰하는 작업자에게 전달한다. 작업자는 해당 값과 실제 대조 결과, 작업 종류, 접속 주소·버킷·접두사 조합의 해시를 Ed25519로 함께 서명한다. 감시 호스트에는 S3 자격 증명이 필요 없다. 원격 명령 실행과 보고서 운반은 운영자가 관리하는 경로를 사용한다.

Python 3.11 이상과 Ed25519를 지원하는 OpenSSL 3 이상을 준비한다. 도구 디렉터리를 한 세트로 갱신한다. 예시의 `openssl` 경로는 각 호스트에서 신뢰하는 절대 경로로 바꾼다. 작업별로 별도 비공개 디렉터리와 키를 준비한다. 이미 사용 중인 키를 덮어쓰지 않는다.

```bash
# 작업 호스트에서 최초 한 번만 수행
umask 077
mkdir -m 700 /secure/relay-proof || exit 1
/usr/bin/openssl genpkey -algorithm ED25519 -out /secure/relay-proof/sign.pem || exit 1
/usr/bin/openssl pkey -in /secure/relay-proof/sign.pem -pubout -outform DER |
  python3 -c 'import sys; k=sys.stdin.buffer.read(); assert len(k)==44 and k[:12].hex()=="302a300506032b6570032100"; print(k[12:].hex())'
```

64자리 공개 키를 독립적으로 확인하고 감시 호스트에 고정한다. 보고서에서 받은 키나 실행 파일 경로는 사용하지 않는다. 복사 작업, 읽기 전용 점검, 복원 검사는 각각 다른 키를 사용한다. 감시 호스트에서 `/secure/seen`을 0700으로 한 번만 만들고 `/secure/sites.json`에는 아래처럼 실제 명령 인수와 문자열 단위로 일치하는 값을 등록한다.

```json
{
  "endpoint": "https://primary.example.org:9000",
  "bucket": "archive",
  "replica_endpoint": "https://standby.example.org:9000",
  "replica_bucket": "archive-copy",
  "prefix": "backup/"
}
```

**읽기 전용 점검**　감시 호스트가 `nonce=$(/usr/bin/openssl rand -hex 32)`로 새 값을 생성한다. 아래 예시에서 작업 호스트는 양쪽 모두 읽기 전용 계정을 쓴다. 기존 작업 기록과 위의 Bash 배열을 사용하고 필요하면 멀티파트와 이력 한도도 동일하게 지정한다. 반복 작업이 디렉터리 잠금을 보유한 동안에는 동시에 실행할 수 없다.

```bash
# 작업 호스트
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" --check-backlog \
  --openssl /usr/bin/openssl --report-key /secure/relay-proof/sign.pem \
  --report-challenge "$nonce" > backlog.json

# 감시 호스트
.venv/bin/python tools/replica_health.py --max-age-seconds 300 \
  --openssl /usr/bin/openssl --backlog-public "$monitor_public" \
  --report-challenge "$nonce" --challenge-dir /secure/seen \
  --sites /secure/sites.json < backlog.json
```

작업 명령의 종료 코드 3도 유효한 미확정 보고서이므로 감시 호스트로 전달한다. 오류 1이나 출력 중단은 별도 경보다. 감시 명령은 기본적으로 미확정 항목을 허용하지 않는다. 미확정 항목의 허용 지연을 설정하려면 `--max-lag-seconds`를 추가한다. 종료 코드 0과 3은 모두 검증된 값으로 처리하고 재사용을 차단한다. 1은 잘못된 증거나 검증 실패다.

**복원 훈련**　새 난수를 한 쌍의 검사에만 사용한다. 원본 쓰기를 차단하고 `--follow-seconds 60 --passes 1 --points-dir /secure/points-a`에 위의 서명 인수 세 개를 추가한다. 종료 코드 0인 최종 보고서의 `payload.report.checkpoint_sha256`을 독립적인 기록과 대조한다. 수신 스냅샷을 복원한 후 `--replica-only`에도 동일한 난수와 복원 호스트의 별도 개인 키로 서명 인수를 추가한다. 감시 호스트에서만 아래 명령을 실행한다. 대상 설정과 수신 검사 결과에는 링크나 파이프를 사용하지 않고 각각 16 KiB 이하의 일반 파일을 사용한다. `drill-sites.json`은 앞의 다섯 필드와 복원 서버 주소인 `restore_endpoint` 한 필드를 포함한다.

```bash
.venv/bin/python tools/replica_health.py --max-age-seconds 3600 \
  --openssl /usr/bin/openssl --follow-public "$follow_public" --replica-public "$restore_public" \
  --report-challenge "$nonce" --challenge-dir /secure/seen --sites /secure/drill-sites.json \
  --checkpoint-sha256 "$pin" --replica-report restored.json < final.json
```

서명은 단일 회차에서만 지원한다. 동일 난수를 중간 점검과 최종 대조에 재사용하지 않는다. `--challenge-dir`은 신뢰하는 로컬 파일시스템에서 동일한 검증 주체가 계속 사용한다. 수신 성공과 경보마다 파일이 하나 생긴다. 검사 유효 기간과 시계 오차를 고려해 용량을 관리한다. 검증 중단 후에는 새 난수로 다시 대조한다. 원장을 과거 상태로 복원하거나 감시 호스트 여러 대가 서로 다른 원장을 쓰면 중복 수락을 막지 못한다. 이 검사는 자동 승격 권한을 부여하지 않는다.

### 이전 복구 시점과 지연 한도 확인

두 사이트와 이력 파일이 함께 과거 상태로 돌아가면 현재 목록끼리만 대조해서는 누락을 찾기 어렵다. 이전에 확인한 복구 시점의 디렉터리와 해시를 별도 경로에 보관한다. 감시자가 그 해시를 `anchor`로 지정한다. 예시는 원본과 수신에 각각 읽기 전용 계정을 사용하는 점검이다. 같은 디렉터리에서 추적 작업이 실행 중이면 잠금이 거부되므로 회차 사이에 실행하거나 일관된 별도 이력 사본으로 점검한다.

```bash
# 읽기 전용 점검 호스트
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" --check-backlog \
  --points-dir /secure/points-a --resume-from "$anchor" \
  --openssl /usr/bin/openssl --report-key /secure/relay-proof/sign.pem \
  --report-challenge "$nonce" > backlog.json

# 감시 호스트
python3 -S tools/replica_health.py --backlog-public "$monitor_public" \
  --require-anchor "$anchor" --report-challenge "$nonce" \
  --challenge-dir /secure/seen --sites /secure/sites.json --openssl /usr/bin/openssl \
  --max-age-seconds 300 --max-lag-seconds 120 --max-pending-bytes 33554432 \
  --max-pending-rows 8 --max-pending-markers 0 \
  --prometheus site_a --textfile-dir /secure/textfiles < backlog.json
```

이력의 시작 부분이 고정한 시점의 모든 행과 일치해야 한다. 이후 새 행은 허용한다. 점검자가 확인한 과거 해시는 `anchor_sha256`이며 현재 복구 시점의 해시와 다를 수 있다. 서명 검증 시 `--require-anchor`를 지정하면 과거 해시가 없거나 다를 때 거부한다. 점검 호스트와 감시 호스트 모두 최신 도구가 필요하다.

- `--max-age-seconds`는 스캔 시작부터 검증까지, `--max-lag-seconds`는 아직 확정되지 않은 가장 오래된 버전부터 검증까지의 한도다. 허용 지연을 생략하면 한 건도 허용하지 않는다.
- 위 예시에서는 미확정 본문 총 32 MiB와 마커 포함 8건까지 허용하고 삭제 마커는 즉시 경보를 낸다. 이미 전송한 파트가 있어도 미확정 본문 전체 크기로 센다. 세 수량 한도는 각각 생략할 수 있고 초과 시 종료 코드 3을 반환한다. 한도 안의 지연을 허용한 결과는 복구 완료 증거로 쓸 수 없다.
- 기본 출력은 JSON이다. `--prometheus site_a`만 추가하면 텍스트를 표준 출력으로 보낸다. 경로 이름은 소문자로 시작하는 1~48자의 영문 소문자·숫자·밑줄·하이픈 조합이다. 이름에 업무 식별자를 넣지 않는다. 서명이 확인된 결과만 지표로 내보낸다.

### Prometheus로 점검 중단 감지

검증 계정이 소유한 전용 로컬 디렉터리를 미리 만든다. 수집기가 별도 계정이면 디렉터리 그룹과 새 파일의 그룹이 수집기와 일치하도록 하고 디렉터리 모드는 0750으로 둔다. 수집기에는 상위 경로 탐색 권한과 해당 파일 읽기 권한만 준다. node_exporter의 `--collector.textfile.directory`를 이 경로로 지정한다.

`--textfile-dir`을 쓰면 검증기는 성공 또는 경보 결과를 `cutie_replication_site_a.prom`에 0640으로 원자 교체한다. 같은 이름에 검사 주체를 섞지 않는다. 이전 시작 시각과 같거나 더 오래된 스캔, 링크, 다른 형식의 파일, 잠금 경합은 거부한다. 검증 실패나 출력 실패는 종료 코드로 별도 경보를 낸다. 난수가 이미 소비됐을 수 있으므로 새 난수로 다시 점검한다.

[경보 예시](replication-alerts.yml)는 매분 점검하는 한 경로에서 지표 누락, 5분 이상 갱신되지 않은 스캔(300초 초과), 한도 초과, 기준 해시 검사 누락과 120초 초과 지연을 구분한다. 파일이 그대로 남아도 시간 차이는 계속 늘어난다. 실제 job, instance, route와 한도에 맞춰 규칙과 [시험 입력](replication-alerts.test.yml)을 함께 바꾼다. 감시 서버 자체의 중단은 별도 경로로 탐지해야 한다.

### 읽기 전용 검사와 복원 결과를 함께 대조하기

쓰기를 차단한 상태에서 감시 호스트가 한 번의 훈련에 새 난수를 발급한다. 다음 순서로 세 호스트가 각각 다른 키로 같은 난수에 서명한다.

1. 작업자가 마지막 추적을 완료하고 복구 시점 해시 `pin`을 별도 신뢰 경로에 기록한다.
2. 읽기 전용 점검자가 위의 `--check-backlog`로 이전 시점부터 현재까지 대조한다. 이 단계에서 개별 보고서 검증으로 난수를 소비하지 않는다.
3. 복원 담당자가 수신 사본을 복원하고 위의 `--replica-only`로 검사한다. 감시자는 세 결과를 한 번에 확인한다.

```bash
python3 -S tools/replica_health.py --max-age-seconds 3600 \
  --openssl /usr/bin/openssl --follow-public "$follow_public" \
  --observer-public "$monitor_public" --observer-report backlog.json --require-anchor "$anchor" \
  --replica-public "$restore_public" --replica-report restored.json --checkpoint-sha256 "$pin" \
  --report-challenge "$nonce" --challenge-dir /secure/seen --sites /secure/drill-sites.json < final.json
```

세 스캔이 시간순이고 미확정 행이 없으며 현재 복구 시점, 이력 해시, 버전 수와 마커 수가 같아야 한다. 규칙을 고정한 경우 작업자와 읽기 전용 점검자가 본 규칙 해시도 일치해야 한다. 사이트 시계를 동기화한다. 작업자 없이 이미 보관한 시점을 검사할 때는 위 명령에서 `--follow-public`과 `--observer-report`를 빼고 `--observer-public`을 `--backlog-public`으로 바꿔 `backlog.json`을 표준 입력에 넣는다. 이 경로도 두 서명과 독립적으로 보관한 현재 해시가 필요하다.

### 감시 호스트에 복구 이력 별도 보관

작업 호스트의 이력 파일을 잃어도 독립적으로 확인한 복구 시점을 찾도록 감시 호스트에 전용 보관 디렉터리를 둔다. 이 디렉터리에는 키 이름, 버전 ID, 주소와 해시가 평문으로 들어간다. 접근을 제한한 암호화 볼륨이 필요하다. **객체 본문은 포함되지 않는다.** 같은 시점의 수신 서버 사본과 복구 키를 별도로 보관한다.

1. 쓰기를 멈춘 상태에서 작업자의 첫 복구 시점과 수신 사본을 확인한다. 최초 해시를 보고서와 별도의 신뢰 경로로 감시자에게 전달해 `anchor`로 고정한다. 감시자는 전용 디렉터리 `/secure/archive-a`를 0700으로 한 번만 만든다.
2. 매회 새 난수로 [작업자의 최종 추적과 읽기 전용 점검](#읽기-전용-검사와-복원-결과를-함께-대조하기)을 순서대로 실행한다. 점검자는 `--points-dir`과 `--resume-from "$anchor"`로 현재 이력의 시작 부분을 확인한다. 작업자의 새 복구 시점 디렉터리에서 `versions.json`만 별도 안전한 경로로 전달한다. 감시자 소유의 일반 파일로 권한을 0600으로 둔다.
3. 감시 호스트에서 아래와 같이 서명과 이력을 함께 확인한다. 최초 등록에서만 `--initialize-archive`를 사용한다. 최초 등록은 전달된 시점과 신뢰한 해시가 같아야 한다.

```bash
archive=/secure/archive-a
initial=(--initialize-archive)  # 최초 등록 후에는 initial=()
python3 -S tools/replica_health.py --max-age-seconds 600 \
  --openssl /usr/bin/openssl --follow-public "$follow_public" \
  --observer-public "$monitor_public" --observer-report backlog.json \
  --report-challenge "$nonce" --challenge-dir /secure/seen --sites /secure/sites.json \
  --archive-dir "$archive" --archive-point /secure/incoming/versions.json \
  --archive-max-points 256 --archive-reserve-mib 1024 \
  --require-anchor "$anchor" "${initial[@]}" < final.json
```

종료 코드 0이면 결과의 `archived_checkpoint_sha256`을 별도 관리 영역에 기록하고 다음 점검의 `anchor`로 사용한다. 이전 값으로 다시 요청하면 실패한다. 새 이력이 없으면 같은 해시를 다시 확인할 수 있다. 실패나 응답 유실 후에는 보관한 해시와 후보 해시를 아래 읽기 전용 검사로 대조한다. 검증된 마지막 해시를 잃어버린 채 로컬 `HEAD` 값만 믿고 재등록하지 않는다. 점검을 다시 할 때는 난수도 새로 발급한다.

- 새 시점은 이전 이력의 모든 행을 순서대로 포함해야 한다. 완성한 `<해시>/versions.json`을 동기화하고 다시 읽은 뒤 `HEAD`를 교체한다. 중단 시 이전 또는 새 시점을 확인하고, 기존 이력은 자동 삭제하지 않는다.
- 각 시점은 최대 16 MiB의 전체 이력 파일이다. `--archive-max-points`는 새 시점 추가 시 기존 시점과 중단된 임시 디렉터리를 센다. `--archive-reserve-mib`는 쓰기 직전의 예상 여유 공간을 검사한다. 두 옵션은 선택 사항이다. 디스크를 예약하지 않으므로 저장 공간과 inode도 감시한다.
- 서명 검증, 지표 발행, 보관은 같은 난수를 중복 소비할 수 없다. 지표 발행은 별도 검사로 실행한다. 복구 시점 공개는 쓰기 승격이나 수신 서버의 가용성을 보장하지 않는다.

### 복원할 시점만 꺼내기

감시자는 외부에 보관한 최신 해시 `tip`과 대상 시점의 해시 `selected`를 사용한다. 현재 시점을 검사할 때는 `--historical-sha256`을 생략한다. 내보내기 전 검사는 `--export-dir`과 `--reserve-mib`를 빼고 실행한다. `--sites`에는 복원 주소를 추가하지 않은 원본·수신 설정을 쓴다.

```bash
mkdir -m 700 /secure/export-a
python3 -S tools/replica_archive.py --archive-dir /secure/archive-a \
  --sites /secure/sites.json --checkpoint-sha256 "$tip" \
  --historical-sha256 "$selected" --export-dir /secure/export-a --reserve-mib 128
```

이 명령은 S3 계정 없이 현재 해시와 대상 이력을 검증한다. 과거 시점은 현재 이력 앞부분과 완전히 일치해야 한다. `later_rows`는 선택 시점 뒤의 행 수다. 새 전용 디렉터리에 선택된 시점 하나만 내보낸다. 기존 시점 폴더에 versions.json 외의 파일이나 링크가 있으면 거부한다. 프로세스 강제 종료로 임시 폴더가 남으면 새 전용 경로에서 재시도한다. 복원 호스트에는 `/secure/export-a/$selected`와 같은 시점의 수신 사본을 전달한다. 별도로 받은 해시와 함께 [원본 없는 복구 확인](#원본-없이-복구-확인)에 사용한다. 파일 검사만으로 본문 무결성이나 버전 보존을 판단하지 않는다.

### 승인한 시점에서 재처리

작업자가 보관한 마지막 복구 시점 또는 검증된 내보내기 사본을 사용한다. 계획과 실행에 같은 두 옵션을 넣는다.

```bash
base=(--points-dir /secure/points-a --resume-from "$anchor")
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" "${base[@]}" --plan
# 계획, 변경 범위와 수신 용량을 검토한 뒤 승인한 plan_sha256 사용
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" "${base[@]}" --plan-sha256 "$approved"
```

기준 시점이 달라지거나 옵션을 누락하면 해당 승인은 효력이 없다. 멀티파트의 수신 용량 승인도 다시 받아야 한다. 다른 쓰기가 발생하거나 중단 후 이력이 변경됐으면 다시 계획한다. 기준 시점 없이 시작한 기존 수동 복사와 추적 명령은 그대로 동작하므로 승인만 허용하려면 작업자 실행 권한과 수신 계정도 제한한다.

### 임시 키 교체

환경 변수 대신 `--session-dir /secure/relay-sessions`를 선택할 수 있다. 양쪽 키 ID, 비밀 키, 세션 토큰 환경 변수를 모두 제거한다. 별도 발급 프로세스에서 [세션 도구](../tools/session_credentials.py)의 credential_process JSON을 각각 `source.json`과 `replica.json`으로 제공한다. 디렉터리는 실행 계정 소유 0700, 파일은 같은 소유자 0600으로 두고 링크 없이 같은 디렉터리의 임시 파일에서 원자적으로 교체한다. 상위 경로도 보호한다. 작업 기록 또는 복구 기록 디렉터리를 겸용할 수 없다.

각 회차와 재시도 전에 양쪽 파일을 다시 연다. 자동 발급과 회차 도중의 갱신은 수행하지 않는다. 전체 대조에 걸리는 시간보다 넉넉하게 갱신하고 진행 중인 멀티파트의 소유 계정을 유지한다. 회차 중 만료되면 새 세션과 기존 기록으로 재시작한다.

## 계획 승인과 재개

1. `--plan`은 현재 이력과 본문을 읽고 기존 기록 수, 남은 버전 수, 삭제 마커 수, 보류 수, 본문 바이트 합계와 `plan_sha256`을 출력한다. 수신 버전이나 작업 파일을 만들지 않는다. 실제 쓰기 권한, 보존 한도, 디스크 공간을 보장하지 않는다. 마커를 적용하면 수신 버킷의 현재 본문이 목록에서 사라진다.
2. 양쪽의 범위, 예상 마커 수, 보존 기한, 디스크 여유와 계획 해시를 독립적으로 검토한다. 아래 명령은 승인받은 해시를 사용한다. `--plan-sha256`을 생략하면 현재 상태를 다시 계산하고 바로 적용한다.
3. 모든 버전을 한 번에 처리하기 어려우면 계획과 실행 양쪽에 같은 `--limit 20`을 지정한다. 한도는 이번에 처리할 버전 수에만 적용한다. 전체 이력을 읽어 비교하는 비용은 그대로다. 다음 실행은 새 계획을 사용한다.

```bash
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" --plan-sha256 "$APPROVED_PLAN"
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" --verify-only
```

버전마다 쓰기 의도를 `versions.json`에 기록하고 동기화한 후 수신 요청을 보낸다. 수신 데이터를 읽어 대조한 뒤 원본과 수신 버전 ID의 대응을 확정한다. 응답 유실 후 동일한 작업 디렉터리로 재개하면 미확정 항목에 한해 추가 버전 한 개를 대조한다. 일치하면 다시 쓰지 않는다. 동일한 내용이나 마커를 다른 작성자가 추가한 경우와 구별할 수 없으므로 전용 버킷의 단일 작성자를 유지한다.

| 종료 코드 | 운영 조치 |
| --- | --- |
| 0 | 계획 조회, 지정 범위 완료 또는 검증 성공이다. 최종 `--verify-only` 결과의 `checkpoint_sha256`과 이력 파일 사본을 서로 다른 보호 경로에 보관한다. |
| 3 | 아직 처리할 항목이 남았다. 같은 디렉터리로 재개한다. 부분 결과를 승격에 사용하지 않는다. |
| 1 | 서버 감사 기록과 이력 파일을 대조한다. 통신 오류라면 같은 조건으로 계획을 다시 조회한다. 불일치하면 원본과 수신 버전을 보존하고 별도 빈 버킷으로 재구축 여부를 결정한다. |

원본 버전의 영구 삭제를 수신 서버에 전파하지 않는다. 이미 대조한 버전이 없어지거나 태그·보류·기한이 바뀌면 중지한다. 새 버전이나 마커가 추가된 경우에만 증분 복사가 가능하다. 이력 파일을 임의로 지우거나 수정하지 않는다. 로컬 체크섬은 우발적 손상 검사용이며 자체적으로 롤백을 방지하지 않는다.

### 수신 디스크와 미완료 파트 사전 점검

계획을 만든 호스트와 수신 서버가 분리된 경우 다음 순서로 진행한다. 아래 예시는 단일 PUT 32 MiB, 멀티파트 512 MiB 설정이다. 수신 서버에서 실제 운영 중인 값과 보안 프로필을 사용한다. 실행 파일과 도구는 같은 버전으로 준비한다.

1. 복사 호스트에서 계획을 별도 보호 경로에 저장한다. 이력 디렉터리 안에 계획을 쓰면 새 작업으로 시작할 수 없다. 계획에는 버킷, 순서별 크기, 마커 위치, 미완료 업로드 ID의 해시가 포함된다. 키 이름, ID 원문, 본문과 자격 증명은 포함하지 않는다.

```bash
umask 077
job=("${tool[@]}" "${source_args[@]}" "${target_args[@]}" --multipart-mib 512 --limit 20)
"${job[@]}" --plan > /secure/replay-plan.json
```

2. 계획 파일만 승인된 경로로 수신 서버에 전달한다. 다음 명령은 수신 DB를 읽기 전용으로 열고 같은 버킷의 모든 미완료 업로드와 파트를 집계한다. 전체 보안 프로필에서 복사 정책과 DB 키 설정을 사용한다. 키만 든 복구용 프로필로는 실행할 수 없다. 서버 리스너나 외부 S3 연결은 필요 없다.

```bash
CUTIE_DATA=/srv/cutie CUTIE_SECURITY_FILE=/secure/profile.json \
CUTIE_RESERVE_MIB=1024 CUTIE_PUT_MIB=32 CUTIE_MULTIPART_MIB=512 \
./cutie-storage --check-replay archive-copy < /secure/replay-plan.json
```

3. 종료 코드 0과 `sufficient=true`를 확인한다. 원본 계획의 `plan_sha256`과 수신 보고서의 같은 필드를 대조한다. 승인한 계획 해시와 보고서의 `capacity_sha256`을 복사 호스트에서 함께 지정한다. 실패 시 해시를 생략하고 진행하지 않는다.

```bash
"${job[@]}" --plan-sha256 "$APPROVED_PLAN" --capacity-sha256 "$CHECKED_CAPACITY"
```

| 출력 | 해석 |
| --- | --- |
| `staged` | 현재 버킷의 미완료 업로드 수, 파트 수와 논리 본문 바이트다. 다른 사용자와 접두사도 포함한다. 파일 시스템의 실제 할당량과 다를 수 있다. |
| `peak_uploads`, `peak_part_bytes` | 순차 복사 중 예상하는 최대 동시 업로드 수와 파트 본문량이다. 재개 중인 ID가 일치하면 그 자리와 바이트를 중복 계산하지 않는다. |
| `batch` | `--limit`으로 선택한 버전과 마커 중 아직 써야 할 분량이다. `--part-limit`으로 멈추더라도 완료까지 계산한다. 응답을 잃은 파트는 다시 쓸 수 있도록 예산에 포함한다. 완료한 버전을 재확인만 할 때는 새 쓰기로 계산하지 않는다. |
| `within_limits`, `staging_sufficient` | 단일 PUT과 멀티파트의 서버 한도, 프로필의 [미완료 업로드 한도](security.md#복사-계정의-미완료-업로드-한도)를 점검한다. |
| `estimated_required_bytes`, `shortfall_bytes` | 현재 본문과 이력, 새 파트를 합산한다. DB와 WAL 양쪽에 각각 25% 여유를 더하고 쓰기당 4 MiB, 최대 임시 파일, 미반영 DB 증가분과 운영 예비 공간을 포함한다. 파트 중단이나 기존 페이지 재사용으로 공간이 반환된다고 가정하지 않는다. |

이 해시는 계획과 용량 입력을 대조하는 값이다. 발급자 서명, 유효기간, 공간 예약 기능은 없다. 운영자가 신뢰하는 경로로 보고서를 관리한다. 다른 작업이 공간을 사용하거나 정책이 바뀌면 다시 점검한다. 두 해시를 사용하지 않는 기존 실행 방법도 계속 지원한다. 이 명령은 개별 역할의 실제 권한, 기한 상한과 네트워크 지연까지 검증하지 않는다.

## 큰 버전을 중간부터 이어 보내기

수신 보안 프로필 최상위에 `"replica_multipart": true`를 추가하고 서버를 재시작한다. 수신 서버의 `CUTIE_MULTIPART_MIB`(기본 512, 최대 768) 이하로 `--multipart-mib`를 정한다. 단일 PUT 한도보다 큰 버전만 8 MiB 파트로 나눈다. 원본과 수신 서버의 임시 키를 갱신할 때는 같은 사용자 이름을 유지한다.

큰 암호화 버전은 모든 파트가 전송된 뒤에도 조립과 저장에 시간이 걸린다. `--multipart-mib`를 지정하면 수신 클라이언트의 읽기 제한을 30초에서 120초로 늘린다. 연결 제한은 5초이며 SDK는 요청을 자동 재시도하지 않는다. 응답 시간이 초과돼도 수신 서버에서 완료했을 수 있다. 즉시 취소하거나 새 ID를 만들지 말고 기존 기록으로 계획을 다시 확인한다. 도구 업그레이드 시 같은 묶음의 `evidence_vault.py`도 함께 교체한다.

```bash
batch=("${tool[@]}" "${source_args[@]}" "${target_args[@]}" --multipart-mib 512 --part-limit 16)
"${batch[@]}" --plan
# 계획을 검토해 APPROVED_PLAN에 이번 plan_sha256을 지정한다.
"${batch[@]}" --plan-sha256 "$APPROVED_PLAN"
```

- `multipart_parts`는 미완료 버전 전체의 파트 수이고 `saved_parts`는 진행 중인 업로드에서 확인한 파트 수다. `--part-limit`은 이번 실행이 새로 전송하는 파트 수를 제한한다. 종료 코드 3이면 새 계획을 확인한다. 승인 해시는 크기와 횟수 설정을 포함한다. 기존 도구의 완료 기록은 읽을 수 있지만 계획은 다시 발급한다. 새 기록에 구버전 도구를 사용하지 않는다.
- 작업 전 전체 버전을 읽어 SHA-256을 계산한다. 각 구간을 VersionId와 If-Match로 고정하고 206 응답의 범위와 해시를 검사한다. 로컬 기록에 저장한 순번·ETag·SHA-256과 서버 파트 목록을 비교한다. 응답만 잃은 마지막 파트는 다시 보낸다. 완료 직전 원본을 다시 읽고 수신 최신 버전을 확인한다. 완료 후 본문 전체와 합성 SHA-256을 모두 확인한다. 재개해도 전체 검증에 필요한 읽기 비용은 든다.
- 전송 도중 오류가 나면 같은 옵션으로 계획을 조회한다. 생성 응답을 잃어 기록에 업로드 ID가 없다면 같은 사용자의 동일 키 업로드가 있는 동안 새로 시작하지 않는다. 관리자가 감사 기록과 업로드 목록에서 소유자와 ID를 확인한 뒤 해당 미완료 업로드만 중단한다. 도구는 미확인 ID를 인수하거나 삭제하지 않는다.

### 기록에 있는 미완료 업로드 취소

파트가 바뀌었거나 전송을 폐기할 때에만 쓴다. 다른 쓰기를 중지하고 수신 서버 계정과 작업 디렉터리를 확인한다. 원본 자격 증명은 필요 없다.

```bash
"${tool[@]}" "${target_args[@]}" --abort-plan
# 파트 수와 대상을 검토해 APPROVED_ABORT에 abort_sha256을 지정한다.
"${tool[@]}" "${target_args[@]}" --abort-sha256 "$APPROVED_ABORT"
```

승인은 로컬 기록과 서버 파트 목록에 묶인다. 확정된 수신 이력이 바뀌면 취소할 수 없다. 완료 응답이 유실된 경우 정상 재개로 대조한다. 취소 응답 유실 시 `missing`과 기존 승인을 확인한 뒤 같은 승인으로 재실행한다. 취소는 진행 중인 한 업로드만 정리한다. 기존 버전과 마커는 보존하며, 새 복사와 검증을 마치기 전까지 복구용 완료 기록으로 쓸 수 없다.

## 원본 없이 복구 확인

원본을 격리하고 원본 자격 증명을 제거한다. 수신 변수에 읽기 전용 키를 사용한다. 복구 서버의 주소와 CA가 달라졌으면 `target_args`에서 두 값을 바꾼다. 승인된 파일을 0600으로 복원한 디렉터리와 동일한 버킷·접두사를 지정한다.

```bash
"${tool[@]}" "${target_args[@]}" --replica-only --checkpoint-sha256 "$APPROVED_CHECKPOINT"
```

이 검사는 완료한 시점의 모든 수신 버전과 마커, 각 본문과 보존 조건을 확인한다. 이후 원본의 변경은 알 수 없다. 실제 복구 시점과 시간은 서비스의 복원 시험으로 측정한다. 원본 쓰기 차단과 [승격 절차](standby.md)는 별도로 수행한다.

## 복사가 얼마나 밀렸는지 확인하기

처음 복사를 시작한 뒤 기존 이력 디렉터리와 두 서버의 읽기 권한으로 확인한다. 양쪽 모두 전용 `replica_reader`를 사용할 수 있다. 이 점검은 미완료 업로드의 파트 목록을 열람하지 않는다. 파트 자체는 실제 전송 계정으로 계획을 갱신할 때 대조한다. 미완료 버전을 보낼 때와 같은 크기 옵션을 지정한다. 실행 도중 다른 작업이 이력이나 버킷을 바꾸지 않도록 한다.

```bash
"${tool[@]}" "${source_args[@]}" "${target_args[@]}" --multipart-mib 512 --check-backlog
```

| 종료 코드 | 해석과 조치 |
| --- | --- |
| 0 | 기존 이력의 모든 버전과 마커가 일치하고 확정되지 않은 항목이 없다. 결과의 `checkpoint_sha256`을 독립 보관한 뒤 복원 시험을 진행한다. |
| 3 | 추가 복사나 응답 유실 후 재확인이 필요하다. `remaining`, `pending_markers`, `pending_bytes`와 가장 오래된 미확정 항목의 시각을 확인한다. 이 상태에서는 복구용 체크포인트 해시를 발급하지 않는다. |
| 1 | 이력이 없거나 대조가 불가능하다. 권한과 데이터 변경, 기한, 크기 옵션, 저장된 이력을 확인한다. 값이 0인 정상 보고서로 처리하지 않는다. |

이 명령은 버전과 마커를 다시 조회하고 본문, 태그, 보류와 기한을 검증한다. 버전 순서나 기존 보호 조건이 바뀌면 오류를 반환한다. 본문을 모두 읽으므로 짧은 주기로 반복하기 전에 I/O 비용을 측정한다. 수신 서버가 쓰기를 마쳤더라도 응답을 잃어 이력에 확정하지 못한 버전은 재개 전까지 미확정으로 센다. 파트를 일부 전송한 경우에도 `pending_bytes`에는 그 버전의 전체 크기가 포함된다. 실제 추가 전송량과 수신 공간은 용량 보고서에서 따로 확인한다.

`started_at`과 `observed_at`은 점검 호스트의 UTC 시각이다. `oldest_pending_at`은 원본의 LastModified이며 `oldest_pending_seconds`는 관측 시각까지의 경과 초다. 미확정 항목이 없거나 미래 시각 등 시계 이상을 감지하면 경과 초를 null로 둔다. 서버 간 시계 차이와 쓰기 중지 시각은 별도로 확인한다. 이 값은 복구 시점 목표 달성이나 장애 중 무손실을 보장하지 않는다.

`source_history_sha256`은 점검한 원본의 전체 이력, `confirmed_history_sha256`은 이미 확정한 범위를 나타낸다. 두 값은 원본 주소와 버킷, 접두사, 키별 버전 순서, 본문과 보호 조건의 해시를 포함한다. `--replica-only`는 검증된 이력 기록에서 동일한 확정 범위 해시를 다시 계산한다. 원본을 끈 상태에서는 이후의 추가 쓰기를 알 수 없다. 신뢰 경로로 보관한 체크포인트 해시를 계속 사용한다.
