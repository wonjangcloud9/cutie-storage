# 온프레미스 보안 프로필

보안 프로필은 선택 사항이다. 프로필을 설정하면 인증서, DB 키, 사용자 설정을 읽을 수 없거나 DB 키가 맞지 않을 때 기동을 거부한다. 설정을 생략한 새 인스턴스는 기존 개발용 HTTP 모드로 시작한다. 운영 환경에서는 서비스 설정과 키 파일을 관리자만 변경할 수 있도록 보호한다.

## 새 설치

1. 저장소 밖에 접근이 제한된 설정 디렉터리를 준비하고 [프로필 예시](profile.example.json)를 `profile.json`으로 복사한다. 서버가 읽을 수 있도록 경로를 조정한다. 운영용 인증서 체인과 해당 개인 키를 PEM으로 준비한다. SDK가 사용하는 호스트 이름이나 IP가 인증서 SAN에 있어야 한다.
2. 빈 설정 디렉터리에만 아래 명령으로 새 키를 생성한다. 기존 DB의 키를 덮어쓰면 복구할 수 없다. 키를 데이터와 분리해 백업하고 복구 담당자를 정한다.

```sh
umask 077
set -C
openssl rand 32 > database.key
openssl rand -hex 32 > writer.secret
openssl rand -hex 32 > reader.secret
```

3. 기존 관리자 환경 변수 `CUTIE_ACCESS_KEY`, `CUTIE_SECRET_KEY`를 준비한다. 바이너리 실행 예시는 다음과 같다.

```sh
export CUTIE_SECURITY_FILE=/run/cutie/profile.json
export CUTIE_DATA=/srv/cutie-encrypted
./cutie-storage
```

Compose에서는 호스트의 설정 디렉터리를 `CUTIE_CONFIG_DIR`로 지정한다. 컨테이너 UID 10001이 설정과 키 파일을 읽을 수 있어야 한다. 기본 Compose와 동일한 볼륨을 사용하므로 기존 평문 데이터가 있다면 먼저 전환한다.

```sh
export CUTIE_CONFIG_DIR=/srv/cutie-config
docker compose -f compose.yaml -f compose.secure.yaml up -d
```

HTTPS로 기동했는지 확인하고 신뢰하는 CA로 검증한다. 기본 Compose는 호스트 루프백에만 포트를 연다. 콘솔은 관리망에서만 접근시키고 관리자 인증을 사용한다. 예시의 archive 버킷은 관리자가 먼저 만든다.

```sh
curl --cacert /path/to/ca.pem https://127.0.0.1:9000/_health
.venv/bin/python tools/pending_uploads.py archive --idle-days 7 --ca /path/to/ca.pem
```

## 버킷 소유자 확인

프로필 최상위에 `"bucket_owner_id": "012345678901"`처럼 이 인스턴스의 모든 버킷에 공통으로 적용할 12자리 숫자 문자열을 지정할 수 있다. 앞자리 0도 비교한다. 운영자가 관리하는 논리 ID이며 AWS 계정 조회나 버킷별 소유자 등록 기능은 없다. 별도 설치마다 구별되는 ID를 지정하고 복원 시 원래 설정도 함께 확인한다.

- 이전 버전은 SDK의 ExpectedBucketOwner를 무시했다. 업그레이드할 때 이 값을 보내는 클라이언트의 설정과 대조하고 새 바이너리와 프로필을 함께 적용한다. 이전 바이너리로 돌아갈 때는 이전 프로필이 필요하다.
- 요청의 x-amz-expected-bucket-owner 헤더가 설정과 일치하면 기존 권한 검사를 계속한다. 불일치하거나 서버의 ID가 미설정이면 관리자도 403을 받는다. 개발용 HTTP에서는 ID를 설정할 수 없다.
- 헤더가 없는 요청에는 기존 정책을 적용한다. 소유자 검사는 선택 사항이며 사용자 인증과 역할 제한은 계속 필요하다. 예시 ID를 운영 환경에서 그대로 사용하지 않는다.

## 로컬 STS 임시 키

`GetSessionToken`을 쓰려면 HTTPS 프로필에서 필요한 사용자 항목에만 `"session_tokens": true`를 추가하고 재기동한다. 기본은 꺼짐이다. 관리자, 개발용 HTTP, 읽기 전용 복구 인스턴스에는 발급하지 않는다. 최초 발급에는 해당 사용자의 장기 키가 필요하다. 발급한 키의 역할과 버킷 범위는 발급에 쓴 키와 동일하다. 같은 이름으로 교체한 키가 기존 멀티파트 업로드를 이어받을 수 있으므로 서로 다른 주체에 같은 이름을 쓰지 않는다.

- S3와 같은 HTTPS 주소의 루트에서 STS용 SigV4로 서명한 AWS Query POST만 받는다. 버전은 `2011-06-15`이고 폼 본문은 4096바이트까지다. `GetSessionToken`의 기본값은 12시간, 요청 범위는 900~129600초다. 발급 키의 만료 시각을 넘길 수 없다. 임시 키를 사용한 재발급은 거부한다.
- `GetCallerIdentity`에는 위 12자리 소유자 ID가 필요하다. UserId는 프로필 이름, ARN은 같은 이름으로 만든 로컬 사용자 표기다. 이름은 영숫자와 `_+=,.@-`로 64자까지다. AWS 계정과 연결되지 않는다. MFA, 역할 연결, SSO는 미지원이다. 웹 자격 증명은 OIDC 신뢰 설정으로 교환한다. STS 엔드포인트는 AWS Query 오류 형식으로 권한 거부와 입력 오류를 구분하지만 AWS의 세부 오류 분류 전체를 재현하지 않는다.
- 발급 키별 64개, 프로세스 전체 4096개까지 활성화한다. 한도 초과 시 503을 반환한다. 만료된 항목은 다음 발급 또는 해당 키 조회 때 제거한다. 기본 엔진은 세션을 암호화 DB에 저장한다. 재시작 뒤에도 만료까지 유효하다. 토큰 원문은 저장하지 않고 SHA-256만 남긴다. 저장에 실패하면 키를 발급하지 않는다. 스냅숏과 백업에도 포함되어 복원 사본에서도 만료 전 세션이 유효하다. stripe-v1은 메모리에만 두므로 재시작하면 모두 무효가 된다. 긴급 회수 시 발급 키나 역할을 프로필에서 없애고 재기동한다. 복원한 세션도 사용할 때마다 현재 프로필로 다시 검사한다. 장기 키 교체만으로 이미 배포한 서명 URL이 유지된다고 가정하지 않는다.
- 감사 응답의 `result.issued_access_key_sha256`과 이후 요청의 `request.access_key_sha256`을 연결한다. `result.expires_at_unix`는 초 단위다. 프록시에도 서명 URL의 쿼리, 토큰 헤더, STS 응답 본문을 기록하지 않는다.
- 업그레이드 시 기존 장기 키에 남아 있는 `AWS_SESSION_TOKEN`을 제거한다. 정적 키에 토큰을 섞거나 S3 요청을 STS 서비스명으로 서명하면 거부한다. 데이터 형식은 바뀌지 않는다. 이전 바이너리로 돌아갈 때는 새 프로필 필드를 제거한다.

### 발급 전용 키와 AssumeRole

애플리케이션이 STS로 발급받은 임시 키만 S3에 사용하도록 구성할 수 있다. 예시는 TLS 프로필에 병합할 항목이다. 예시 값으로 실제 사용자 목록을 덮어쓰지 않는다. 역할에 연결할 버킷을 미리 생성하고 발급용 비밀은 별도로 준비한다.

```json
{
  "bucket_owner_id": "123456789012",
  "users": [{
    "name": "reports-service",
    "access_key": "report-issuer",
    "secret_file": "/run/cutie/reports.secret",
    "role": "issuer",
    "buckets": []
  }],
  "assume_roles": [{
    "name": "Reports",
    "trusted_access_keys": ["report-issuer"],
    "role": "reader",
    "buckets": ["archive"],
    "external_id": "customer-42",
    "max_session_seconds": 3600
  }]
}
```

- 발급자는 비어 있는 버킷 목록과 `issuer` 역할을 사용한다. 직접 S3 작업과 `GetSessionToken`은 거부한다. 일반 사용자 및 관리자 키는 역할의 신뢰 목록에 넣을 수 없다. 발급자가 신뢰받는 역할이 없거나 계정 ID가 없으면 기동을 거부한다.
- 역할마다 기존 다섯 권한 중 하나와 버킷 목록을 지정한다. 신뢰 대상은 정확한 키 ID로 지정하며 와일드카드를 쓰지 않는다. ExternalId를 설정한 경우 동일한 값을 요청해야 한다. 외부 ID는 고객 구분용이며 비밀 키를 대신하지 않는다. 발급자가 접근 가능한 모든 역할은 해당 장기 키를 가진 프로세스가 요청할 수 있다.
- RoleArn은 로컬 계정의 `arn:aws:iam::123456789012:role/Reports` 형식이다. 역할·발급자 이름은 영숫자 및 `_+=,.@-`로 1~64자, RoleSessionName은 2~64자다. 경로, 역할 연결, 세션 정책과 태그는 지원하지 않는다. 지원하지 않는 제한 조건을 보내면 발급을 거부한다.
- 기본 발급 시간과 기본 상한은 3600초다. 상한은 3600~43200초로 설정할 수 있고 900초 이상 상한 이하로 요청한다. 발급자의 만료 시각이 더 이르면 세션도 그때 만료된다. 열려 있는 세션 한도는 같은 발급 키가 맡은 모든 역할에 합산한다.
- `GetCallerIdentity`는 역할 ID와 세션 이름을 조합한 UserId 및 로컬 역할 ARN을 돌려준다. 요청자가 고르는 세션 이름은 소유권 판단에 쓰지 않는다. 감사 주체와 멀티파트 소유자는 `assumed-role/계정/역할/발급자이름`이다. 발급 키를 교체할 때 같은 논리 이름으로 등록하고 신뢰 목록도 교체한다. 다른 주체에 같은 이름을 재사용하지 않는다. 감사 이벤트의 `role_arn_sha256`, `role_session_sha256`, 발급된 키 지문으로 요청을 추적한다.
- **업그레이드 주의**. `assumed-role/`로 시작하는 기존 사용자 이름은 이제 기동 시 거부된다. 해당 이름으로 시작한 업로드는 기존 서버에서 먼저 완료하거나 취소한 뒤 사용자 이름을 변경한다. 역할 구성을 제거하고 되돌리는 경우 진행 중인 역할 소유 업로드도 별도로 정리한다.

AWS CLI와 boto3의 기본 역할 공급자는 전용 설정 파일에서 다음과 같이 사용한다. `local-source`에는 로컬 발급자 키만 둔다. STS와 S3 주소를 각각 지정하고 외부 송신이 차단된 환경에서 점검한다.

```ini
[profile reports]
region = us-east-1
source_profile = local-source
role_arn = arn:aws:iam::123456789012:role/Reports
role_session_name = monthly-reports
external_id = customer-42
s3 =
    preferred_transfer_client = classic
```

```sh
AWS_ENDPOINT_URL_STS=https://storage.example.org:9000 \
AWS_ENDPOINT_URL_S3=https://storage.example.org:9000 \
AWS_CA_BUNDLE=/etc/cutie/ca.pem AWS_EC2_METADATA_DISABLED=true \
aws --profile reports s3api head-object --bucket archive --key receipt
```

서버 재시작 시 CLI의 캐시나 SDK가 보관한 기존 임시 키도 사용할 수 없다. 전용 프로필의 발급 결과가 새로 만들어졌는지 확인한다. 아래 외부 프로세스 공급자 방식에서는 `--access-key`와 `--secret-file`에 발급자 정보를 지정하고 `--role-arn`, `--role-session-name`, 필요시 `--external-id-file`을 추가한다. 외부 ID 파일에도 비밀 파일과 같은 권한 검사를 적용한다.

### AWS CLI 프로필

Unix 호스트의 전용 계정에서 [반입 절차](offline.md)로 botocore를 설치한다. 다음은 예시 프로필의 reader에 발급 권한을 준 경우다. 클라이언트에 해당 사용자의 비밀 파일과 CA 인증서를 준비한다. 서버 개인 키나 DB 키는 복사하지 않는다. 비밀 파일은 실행 계정 소유의 일반 파일로 두고 권한을 0600으로 제한한다. 설정과 실행 파일도 다른 사용자가 변경하지 못하게 한다.

```ini
[profile archive-reader]
region = us-east-1
credential_process = /opt/cutie/.venv/bin/python /opt/cutie/tools/session_credentials.py --endpoint https://storage.example.org:9000 --ca-file /etc/cutie/ca.pem --access-key backup-reader --secret-file /etc/cutie/reader.secret --duration 3600
```

```sh
aws --profile archive-reader --endpoint-url https://storage.example.org:9000 --ca-bundle /etc/cutie/ca.pem s3api head-object --bucket archive --key receipt
```

상위 SDK에서 `AWS_PROFILE` 또는 `AWS_DEFAULT_PROFILE`로 프로필을 선택해도 됩니다. 발급 도구는 자식 프로세스에서만 두 변수를 지워 빈 설정에서 같은 프로필을 다시 찾는 오류를 방지합니다. 프로필을 직접 지정한 경우에도 발급용 비밀 파일, 인증서와 로컬 STS 주소는 도구 인자로 전달하세요. 이전 반입본에서 환경 변수로 프로필을 선택하면 발급이 실패할 수 있으므로 도구도 함께 교체하세요.

프로필에 다른 인증 공급자를 섞지 않는다. 도구는 터미널 출력을 거부하며 표준 출력에 SDK 전용 자격 증명 JSON을 보낸다. 로그로 저장하지 않는다. 도구에 영구 캐시가 없어서 독립 CLI 호출마다 새 세션이 생길 수 있다. 반복 요청에는 같은 SDK 세션을 재사용하고 재시작 후에는 자격 증명 공급자를 새로 만든다. 이 도구를 실행하는 계정도 발급용 비밀을 읽을 수 있다. 장기 키에 접근하면 안 되는 작업에는 별도 신뢰 프로세스에서 발급한 임시 자격 증명만 전달한다.

## 권한과 보호 정책

| 주체 | 허용 범위 |
| --- | --- |
| 관리자 | 콘솔과 전체 S3 작업. 보호 버킷 제한은 동일하게 적용 |
| replica_reader | 지정 버킷의 복제 규칙, 버전 관리와 잠금 설정 조회, 버전 목록, 본문·태그·보류·기한 조회와 주석 목록 확인 |
| replica_writer | 복제 규칙 조회를 제외한 replica_reader 범위와 Object Lock 버킷의 조건부 본문 등록 및 삭제 마커 추가. [기한 제한](#복사-전용-권한) 필요 |
| evidence_publisher | 지정 버킷의 Object Lock 설정 조회, 해시 키 하나의 버전 목록, 고정 버전의 본문·법적 보류 조회, 새 기록의 조건부 PUT 허용. 기한 지정과 고정 버전 기한 조회는 [별도 설정](#전환-기록의-보존-기한-제한) 필요 |
| evidence_reader | 지정 버킷의 `cutie-evidence/v1/<소문자 SHA256>.json`에서 명시한 버전의 GetObject, GetObjectLegalHold, GetObjectRetention만 허용. 현재 버전 자동 선택, null 버전, 목록, 변경과 삭제는 거부 |
| event_consumer | 지정 버킷에서 서버가 발행한 현재 알림만 ListObjectsV2, GET, HEAD로 조회하고 정확한 ETag를 지정해 단건 삭제. [수신 도구](bucket-controls.md#객체-알림) 사용 시 별도 키를 발급한다. |
| reader | 지정 버킷의 HeadBucket, GetBucketLocation, GetBucketVersioning, ListObjects, ListObjectsV2, 현재 객체의 HeadObject, GetObject, GetObjectAttributes, GetObjectTagging, GetObjectAnnotation, ListObjectAnnotations |
| writer | reader 권한과 PutObject, 현재 객체의 PutObjectTagging·DeleteObjectTagging과 PutObjectAnnotation·DeleteObjectAnnotation, 허용 버킷 사이의 CopyObject와 UploadPartCopy, 멀티파트 생성·업로드·조회·완료·취소 |
| backup | writer 권한과 지정 버킷의 현재 객체 단건 삭제. 버전 ID 지정, GOVERNANCE 우회와 일괄 삭제는 거부 |
| object_manager | backup 권한과 현재 객체 일괄 삭제. 버킷 관리, 버전 ID 지정과 GOVERNANCE 우회는 거부 |

[주석](versions.md#객체-주석)은 부모 객체에 적용된 GetObject 또는 GetObjectVersion 거부 정책을 따른다. 쓰기와 삭제에는 PutObject 거부 정책도 적용한다. 전용 IAM 권한은 지원하지 않는다. writer도 다른 사람이 작성한 현재 객체의 주석을 교체·삭제할 수 있다. 보호 버킷과 법적 보존 또는 보존 기간이 유효한 버전에서는 주석 직접 변경을 차단한다. 단건 주석 요청의 감사 필드 `annotation_query_sha256`은 URL 쿼리 전체의 해시다. 서명과 인자 순서에 따라 달라지므로 고정 식별자로 사용할 수 없다.

주석은 객체와 같은 DB에 저장된다. SQLCipher 설정이 없으면 평문이다. `--check-all`과 `--check-bodies`는 주석의 부모 연결과 체크섬도 검사한다. 검사 바이트 합계에는 주석 본문을 포함하지 않는다.

**backup과 object_manager는 지정 버킷의 다른 사용자가 작성한 현재 객체도 삭제할 수 있다.** 백업 도구나 분석 작업마다 전용 버킷과 별도 키를 사용한다. 버전 관리가 없으면 삭제 시 데이터가 사라진다. 보호 버킷에서는 잠금 파일 삭제도 거부되므로 [restic 시험](adoption.md#restic-백업과-복원)은 별도 버킷을 사용한다. 기존 reader와 writer의 권한은 늘어나지 않도록 삭제 작업을 분리했다.

[버킷별 거부 정책](bucket-controls.md)은 관리자와 사용자 모두에게 적용한다. 감사 로그는 버킷 설정 본문의 SHA256을 configuration_body_sha256으로 기록한다.

[일괄 삭제](versions.md#조건부-삭제와-일괄-삭제)는 관리자와 object_manager가 호출할 수 있다. object_manager 요청에 VersionId가 한 건이라도 있거나 우회 헤더를 지정하면 전체를 거부한다. 보호 버킷은 요청 전체가 거부된다. 허용 버킷에서도 각 버전의 법적 보존과 보존 기간을 검사한다. GOVERNANCE 우회 요청은 목록의 모든 항목에 적용되므로 별도 승인을 받은 항목끼리만 묶는다.

[객체 태그](versions.md#객체-태그)에 VersionId를 명시하려면 관리자 권한이 필요하다. 보호 버킷과 법적 보존 또는 보존 기간이 유효한 버전에서는 관리자도 기존 태그를 변경하거나 제거할 수 없다. 태그는 허용된 버킷의 다른 사용자도 읽을 수 있으므로 비밀이나 개인정보를 넣지 않는다. 감사 요청은 태그 XML과 업로드 태그 헤더에 각각 `tagging_body_sha256`, `tagging_header_sha256`을 기록한다. 추측 가능한 값은 해시로도 식별될 수 있다.

reader와 writer는 전체 버킷 나열, 버킷 관리와 객체 삭제 권한이 없다. writer, backup과 object_manager는 같은 버킷에서도 본인이 시작한 미완료 업로드만 조회·수정·완료·취소할 수 있다. 다른 사용자의 ID를 지정하면 NoSuchUpload를 반환한다. 완료한 객체는 기존 버킷 권한을 따른다. 관리자는 전체 세션을 관리할 수 있다. 업그레이드 전에 생성해 소유자 정보가 없는 업로드는 관리자만 처리할 수 있다.

SigV4 인증에서 서명하지 않은 `x-amz-copy-source`를 거부한다. 일반 PUT과 멀티파트 PUT의 사전 서명 URL을 대상으로 [회귀 시험](../tests/attachments.py)을 실행한다. 서명되지 않은 확장 헤더의 예외 목록을 비워 두고 SigV2를 끈다. PutObject와 UploadPart의 SDK 체크섬 선언이 CRC32·CRC32C·CRC64NVME·SHA256 헤더 또는 트레일러와 불일치하면 BadDigest로 거부한다.

CompleteMultipartUpload는 파트별 ETag만 전달한 경우에도 저장된 CRC32·CRC32C·CRC64NVME·SHA256을 다시 계산해 비교한다. 파트를 256 KiB 단위로 읽어 조립하며, 세션에서 요구한 체크섬이 없거나 저장값과 실제 본문이 다르면 BadDigest로 거부한다. 완료 요청에 적은 값이 저장값과 다르면 먼저 InvalidPart로 거부할 수 있다. [손상 시험](../tests/part_integrity.py)에서 이전 버전과 업로드 세션이 유지됐다. 오류가 반복되면 원본과 저장 매체를 확인하고 해당 파트를 원본에서 다시 업로드한다. 새 ETag와 체크섬으로 완료 요청을 갱신한다. 이미 완료된 객체는 별도 검사한다.

CopyObject와 UploadPartCopy는 요청에 서명한 키가 원본 버킷을 읽고 대상 버킷에 쓸 수 있어야 한다. 같은 사용자명으로 등록한 다른 키의 권한을 합치지 않는다. UploadPartCopy는 대상의 UploadId와 버킷, 키, 업로드 소유권까지 확인한다. 다른 writer의 작업은 NoSuchUpload로 응답한다. 원본 VersionId 지정과 명시적인 보존 헤더는 관리자 전용이다. ExpectedSourceBucketOwner와 ExpectedBucketOwner를 보내면 각각 설정된 소유자 ID와 비교한다. [복사한 버전의 보존 정책](versions.md#서버에서-객체-복사)은 대상에서 정한다.

**프로필의 name은 멀티파트 소유자 식별자다.** 같은 이름을 쓰는 키는 업로드를 공유하므로 다른 사용자에게 이름을 재사용하지 않는다. 여러 계정이 공유하는 버킷에서 기존 객체까지 격리하려면 버킷을 분리한다. 키 교체 시 별도 access_key와 새 secret_file을 같은 사용자 이름으로 등록하고 재기동한다. 클라이언트 전환 후 구 키를 제거하고 다시 기동한다. 관리자 키 교체도 재기동이 필요하다.

`protected_buckets`에 등록한 버킷은 관리자도 객체나 버킷을 삭제할 수 없다. PutObject, CopyObject, CompleteMultipartUpload에는 `If-None-Match: *`가 필요하다. 누락 시 403, 기존 키와 충돌하면 412다. 조건은 저장 트랜잭션에서 검사한다. 기존 객체에도 즉시 적용되며 미완료 파트 취소는 허용한다. 설정 변경이나 호스트 파일 삭제까지 막을 수 없다. [버전별 보존과 법적 보존](versions.md)은 버킷마다 별도로 설정한다. 별도 권한으로 관리하는 오프라인 백업을 유지한다.

이전 버전에서 Object Lock을 요청해 생성한 버킷도 보존 기능이 활성화되지 않았다. 해당 버킷과 백업을 점검한다. 기존 버킷은 버전 관리와 잠금 설정을 조회한 뒤 필요한 정책을 설정한다. CreateBucket에서 ACL 또는 개별 권한 부여를 요청하면 501로 거부한다. 명시적인 private ACL도 포함한다. 일반 버킷은 이 옵션들을 생략하고 프로필로 권한을 설정한다.

### 관리 API로 사용자 발급

보안 프로필을 쓰는 서버는 재시작 없이 reader, writer, object_manager 사용자를 발급한다. 관리자 자격 증명으로 `/_cutie/admin/users/<이름>`에 PUT한다. 응답의 `secret_key`는 이때 한 번만 보여준다.

```sh
curl -u "$CUTIE_ACCESS_KEY:$CUTIE_SECRET_KEY" --cacert ca.pem -X PUT -H 'Content-Type: application/json' \
  -d '{"role": "writer", "buckets": ["media"]}' https://127.0.0.1:9000/_cutie/admin/users/alice
curl -u "$CUTIE_ACCESS_KEY:$CUTIE_SECRET_KEY" --cacert ca.pem -X DELETE https://127.0.0.1:9000/_cutie/admin/users/alice
```

- 사용자는 암호화 DB에 저장되고 백업, 스냅숏, 읽기 전용 대기 서버로 함께 옮겨진다. 삭제하면 그 키는 곧바로 거부된다.
- 프로필의 사용자 이름과 키, 보호 버킷, 인벤토리 대상 버킷은 쓸 수 없다. 발급 전용 키, 임시 키, 증거·복제·알림 역할은 프로필에서만 설정한다.
- GET `/_cutie/admin/users`는 비밀 키 없이 목록을 반환한다. 감사 기록에는 이름, 역할, 버킷과 액세스 키의 SHA256만 남긴다.
- 개발 모드에서는 409로 거부한다. 키를 교체하려면 새 사용자를 발급하고 옛 사용자를 삭제한다.

## 브라우저 첨부파일과 CORS

보안 프로필에서 관리자만 버킷 CORS 설정을 쓰고 조회하고 삭제할 수 있다. 기본값은 규칙 없음이다. 아래 예제는 관리자용 boto3 클라이언트로 실행한다. PutBucketCors는 규칙 전체를 교체하므로 기존 설정을 먼저 조회하고 보관한다.

```python
s3.put_bucket_cors(Bucket="reports", CORSConfiguration={"CORSRules": [{
    "AllowedOrigins": ["https://app.example.org"],
    "AllowedMethods": ["GET", "HEAD", "PUT"],
    "AllowedHeaders": ["content-type", "x-amz-checksum-sha256"],
    "ExposeHeaders": ["ETag", "x-amz-version-id"],
    "MaxAgeSeconds": 60,
}]})
```

1. 브라우저의 실제 출처를 스킴과 포트까지 지정한다. 경로나 끝 슬래시는 넣지 않는다. 요청 헤더는 앱이 사용하는 항목만 허용한다. 브라우저에 장기 키를 저장하지 않는다.
2. 백엔드가 사용자와 대상 키의 권한을 확인한 뒤 서명 URL을 발급한다. 브라우저에서는 서명에 포함된 헤더와 값을 그대로 보낸다. 보호 버킷은 서명할 때 `IfNoneMatch="*"`를 넣고 AllowedHeaders에 `if-none-match`도 추가한다.
3. OPTIONS는 인증 없이 출처, 메서드, 요청 헤더 전체가 일치하는 첫 규칙을 선택한다. 일치하지 않으면 403이다. 실제 S3 요청은 기존 서명·버킷 권한·보존 검사를 거친다. CORS는 브라우저에서 응답을 읽는 범위를 제한한다. 허용 목록에서 출처를 제거해도 서명 URL 자체는 만료 전까지 유효하다.

설정 XML은 최대 64 KiB, 규칙은 1~100개다. GET, HEAD, PUT, POST, DELETE를 지원한다. 출처는 HTTP·HTTPS의 정확한 출처, `https://*.example.org` 형태의 하위 도메인 또는 `*`를 지원한다. 전체 와일드카드에는 자격 증명 허용 헤더를 붙이지 않는다. 불투명 출처 `null`과 임의 위치의 출처 와일드카드는 지원하지 않는다. AllowedHeaders는 대소문자를 구분하지 않고 항목당 별표 하나를 허용한다. 사전 요청의 헤더 이름은 최대 128개다. ExposeHeaders에는 구체적인 헤더 이름을 쓴다.

설정은 버킷과 같은 DB에 저장한다. 버킷을 삭제하고 같은 이름으로 다시 만들어도 이전 규칙은 남지 않는다. 보안 프로필에서 PutBucketCors의 XML은 감사 이벤트에 SHA256으로만 기록한다. 콘솔과 상태 확인 포트에는 버킷 규칙을 적용하지 않는다. 프록시에서는 Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Vary를 보존하고 별도의 일괄 허용 헤더를 추가하지 않는다.

## 알림 접근과 복구

알림 본문은 원본 키 이름, 버전 ID와 크기를 포함할 수 있다. URL 인코딩은 기밀성을 제공하지 않는다. 대상 버킷의 일반 reader와 writer도 본문을 읽을 수 있으므로 업무별로 전용 버킷과 event_consumer 키를 사용한다. 버킷 단위로 수신 범위가 결정된다. 수신자가 다른 원본의 알림을 볼 수 없도록 대상을 분리한다. 보안 프로필에서 설정 요청의 XML은 감사 로그의 `configuration_body_sha256`으로 확인한다.

서버가 생성한 알림과 현재 객체의 연결은 같은 DB에 저장한다. 같은 이름의 일반 객체로 교체하면 수신 권한이 사라진다. 수신자가 버전 ID로 접근하거나 일괄 삭제, 보존 우회, ETag 생략 또는 와일드카드로 삭제하는 요청은 거부한다. 보호 버킷에서는 확인 삭제도 거부한다. 기존 접근 로그나 알림의 목적지에 Object Lock을 켜려면 먼저 전송 설정을 해제해야 한다.

새 버전은 기동할 때 알림 경로, 현재 메시지 연결, 순번을 위한 테이블을 추가한다. 업그레이드 전에 정지 백업을 보관하고 변경 후 첫 복제는 전체 스냅샷을 사용한다. 구형 서버는 알림을 생성하지 않으며 새 역할을 읽지 못한다. 구형 바이너리로 되돌릴 때는 이전 설정과 백업을 함께 복원한다. `--check-all`로 복구 사본의 경로, 순번, 연결된 객체 형식과 SHA256을 점검한다. 이미 삭제됐거나 유실된 알림의 전체 목록은 복원할 수 없다. 과거 세대로 전환하면 처리했던 메시지가 다시 보일 수 있어 수신 기록을 별도 보존한다.

## 복구 파일의 버전별 키

[지정 버전 내보내기](sealed-versions.md)는 운영 바이너리의 오프라인 기능이다. 원본 DB 키를 주지 않고도 별도 마스터 키와 암호화된 파일로 해당 버전을 복구할 수 있다. 파일마다 다른 키를 파생하고 새 마스터 키로 교체할 때 파일 ID도 다시 발급한다. 키 교체 명령은 이전과 같은 마스터 키를 거부한다. 동일한 마스터 키로 내보낸 파일은 같은 권한 범위에 속한다. 수신자별로 별도 키를 사용한다.

평문 추출 경로와 호스트 감사 기록은 별도로 보호한다. 파일의 보존 속성은 복구 시점 대조용이다. 원본의 버전과 Object Lock은 유지된다. 아래 시험 전용 파일 형식과 운영용 복구 파일은 서로 호환되지 않는다.

## 외부 본문 키 분리 실험

[복구 시험](adoption.md#외부-본문-저장-실험)의 새 파일은 SQLCipher 카탈로그 키와 다른 파일별 키를 사용한다. HKDF-SHA256 입력은 소문자 16진수 SQLCipher 키 표기의 ASCII 바이트, salt는 OS 난수 24바이트를 소문자 16진수로 표시한 48바이트, info는 `cutie-storage/external-body/v2/sqlcipher-256`이다. 32바이트 출력을 SQLCipher 원시 키로 사용한다. 암호화된 카탈로그가 파일 식별자와 키 형식을 지정한다. 카탈로그 키가 노출되면 해당 세대의 본문 키도 재구성할 수 있으므로 카탈로그와 상위 키를 분리해 보관해야 한다.

기존 48자리 파일 식별자만 이전 키 방식으로 읽는다. `v2-` 식별자는 인증 실패 시 이전 키로 재시도하지 않는다. 새 키로 복원할 때는 대상 세대에 모든 참조를 새 방식으로 기록하고 검증한다. 구형 실험 바이너리는 새 형식을 읽지 못한다. 되돌릴 때는 보존한 원본 세대와 원본 키를 사용한다. 운영 서버의 SQLCipher DB 형식과 SSE 요청 처리는 바뀌지 않는다.

[범위 검증 시험](../src/recovery/external/ranges.rs)에서 각 청크의 SHA256 입력에는 형식 식별자, 파일 ID, 버전 순번, 전체 길이와 해시, 청크 순번과 시작 위치, 본문이 들어간다. SQLCipher 카탈로그의 참조와 인덱스는 함께 커밋한다. 선택한 청크의 데이터나 순번을 바꾸면 해당 범위 검증에 실패한다. 선택하지 않은 청크의 손상은 부분 읽기로 발견할 수 없다. 전체 대조와 키 교체는 모든 청크를 검사한다.

## 서명 URL의 업로드 조건

서버는 SigV4 검증 후 URL 쿼리로 전달된 다음 필드를 처리한다. URL을 받은 클라이언트는 SDK가 별도로 서명한 실제 헤더도 그대로 보낸다. 프록시에서 쿼리를 제거하거나 재인코딩하지 않는다.

| 요청 | 지원하는 쿼리 필드 |
| --- | --- |
| PutObject, CreateMultipartUpload | `x-amz-meta-*`, `x-amz-tagging`, Object Lock 모드·종료 시각·법적 보존, `STANDARD`, `bucket-owner-full-control` |
| PutObject, UploadPart | CRC32, CRC32C, CRC64NVME, SHA256 체크섬 값과 `x-amz-sdk-checksum-algorithm` |
| CreateMultipartUpload | 지원하는 `x-amz-checksum-algorithm`과 `x-amz-checksum-type` 조합 |
| GetObject, HeadObject | `x-amz-checksum-mode=ENABLED` |

`x-amz-expected-bucket-owner`는 설정한 소유자와 같아야 한다. 태그는 권한 정책과 저장 트랜잭션에서 기존 헤더와 동일하게 평가한다. 보존 설정에는 관리자 권한과 Object Lock 버킷이 필요하다. 같은 옵션을 쿼리에 두 번 쓰거나 실제 헤더와 중복하면 거부한다. 복사 원본은 서명된 헤더로만 지정한다. SSE-KMS를 비롯해 지원하지 않는 저장 옵션을 쿼리로 보내도 성공하지 않는다.

[JavaScript 예제와 시험](../tests/js/sdk.test.mjs)처럼 업로드할 실제 바이트의 SHA256을 Base64로 계산해 `ChecksumSHA256`에 넣고 URL을 발급한다. 빈 본문으로 계산한 체크섬을 다른 본문에 재사용하면 400이 발생한다. SDK가 태그나 메타데이터를 URL로 옮길 수 있으므로 민감한 값은 넣지 않는다. URL 전체를 프록시나 애플리케이션 로그에 남기지 않는다.

**업그레이드 주의**　이전 버전은 쿼리의 저장 조건을 무시하고 성공할 수 있었다. 기존 파일의 헤더·태그·보존은 자동 보정되지 않는다. 업무 시스템의 발급 기록과 실제 객체 버전별 상태를 대조한다. 이전 URL은 만료 후 새로 발급하고, 보존 조건을 검증하는 동안 삭제 권한을 제한한다.

## 암호화와 감사

기본 SQLCipher 프로필은 DB 전체를 암호화한다. AES256 요청을 쓰려면 [본문별 암호화](#완료-객체와-버전의-암호화)를 별도로 켠다. 지원하지 않는 암호화 헤더는 불완전한 조합도 거부한다. 개발용 HTTP에는 실제 키를 보내지 않는다.

- TLS 1.3 전용이다. `hybrid_only: false`는 [X25519MLKEM768](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/static.X25519MLKEM768.html)을 우선하고 일반 키 교환도 허용한다. true는 하이브리드 방식만 허용한다. 해당 그룹을 지원하지 않는 SDK는 연결에 실패한다. 인증서 서명과 저장 암호의 양자내성을 보장하지 않는다.
- 인증서 교체에 재시작이 필요 없다. 서버는 `certificate`와 `private_key` 파일을 60초마다 확인한다. 바뀌었으면 다시 읽어 새 연결부터 쓴다. 열린 연결은 기존 인증서를 유지한다. 읽을 수 없거나 키가 맞지 않으면 기존 인증서를 유지하고 표준 오류에 한 번 기록한다. 간격은 `CUTIE_TLS_RELOAD_SECONDS`로 0~86400초 사이에서 정하고, 0이면 끈다. 두 파일은 각각 새 파일을 쓴 뒤 이름 바꾸기로 교체한다.
- [SQLCipher](https://www.zetetic.net/sqlcipher/design/)의 AES-256-CBC와 페이지 HMAC으로 DB와 WAL의 데이터 페이지를 보호한다. 키는 32바이트 바이너리이며 실행 중 프로세스 메모리에 존재한다. 파일 크기, 공유 메모리 인덱스, 로그 및 호스트 접근은 OS 수준에서 별도 보호한다.
- DeleteObjects는 원본 XML의 SHA256을 `request.delete_body_sha256`에 기록한다. 커밋 후 응답 이벤트의 `result.delete_count`와 `result.delete_errors`는 요청 항목 수와 실패 수다. 같은 이벤트의 `result.delete_checksum`은 검증한 SDK 체크섬 알고리즘이다. Content-MD5만 보냈으면 MD5로 표시한다. HTTP 200에서도 실패 수를 확인한다. 개별 키와 결과는 감사 로그에 남지 않으므로 항목별 추적이 필요하면 호출 측에서 요청과 응답을 별도 보관한다.
- **감사 로그 전환** · 기존 DeleteObjects 응답의 집계 필드는 `request`에서 `result`로 이동했다. 수집기에서 집계 필드 경로를 갱신한다. 이전 버전의 성공한 일괄 삭제는 요청과 응답의 `request` 내용이 달라 저널 대조에서 불일치로 표시될 수 있다. 과거 기록은 변경하지 말고 원본 저널과 서버 로그의 동일 ID를 대조한다. 다른 불일치까지 정상으로 간주하지 않는다.
- S3 및 콘솔 응답 시각, 피어, HTTP 상태를 표준 오류에 JSON으로 기록한다. S3 권한 검사에 도달하면 사용자명, 작업, 버킷, 객체 키 SHA256과 접근 키 ID의 SHA256을 포함한다. CopyObject와 UploadPartCopy는 해석 가능한 버킷 형식의 원본에 대해 source_bucket과 source_key_sha256도 기록한다. 키 교체 기간에 같은 사용자의 구 키와 신 키를 지문으로 구분할 수 있다. 비밀 키는 기록하지 않는다. 인증 실패 시 일부 필드는 없다. 응답 생성 이후의 다운로드 중단, TLS 연결 실패와 상태 확인은 기록 범위 밖이다. 다른 오류 메시지도 같은 스트림에 출력된다. 로그 수집기에서 JSON을 선별해 별도 접근 통제와 보존 정책을 적용한다.

### 실제 SDK 연결의 키 교환 확인

보안 프로필의 감사 이벤트에서 `tls_group`을 확인한다. 서버가 TLS 연결에서 협상한 키 교환 그룹을 `s3_authenticated`, `s3`, `console` 이벤트의 최상위 필드에 기록한다. 그룹 이름을 얻지 못하면 값은 null이다. 기존 로그에는 필드가 없다. 감사 수집기에서 허용 필드를 제한했다면 업그레이드 전에 새 필드를 추가한다.

1. 일반 허용 모드에서 실제 애플리케이션으로 업로드와 다운로드를 실행한다. 요청별 `id`, `request.operation`, `status`와 `tls_group`을 함께 확인한다. 병렬 전송은 파트마다 다른 연결을 사용할 수 있다.
2. `X25519MLKEM768`은 해당 연결의 하이브리드 키 교환을 나타낸다. `X25519` 단독, 필드 누락, null은 하이브리드 사용 근거로 삼지 않는다. TLS 종료 프록시가 있으면 서버 로그는 프록시와 서버 사이의 연결만 보여준다.
3. 전용 모드로 바꾸기 전에 각 런타임에서 검증한다. Python은 `python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'`으로 애플리케이션이 사용하는 라이브러리를 확인한다. `openssl` 명령의 버전과 다를 수 있다. 연결 실패 시 인증서 신뢰와 그룹 지원을 먼저 확인한다.
4. 수신 확인 저널을 `--reconcile`로 검사할 때 동일 요청의 처리 전 기록과 응답에서 그룹이 달라지면 `mismatched_requests`에 포함된다. 양쪽 모두 필드가 없는 구버전 로그는 기존처럼 대조한다.

### 감사 저널에서 하이브리드 사용 확인

`--reconcile` 결과의 `tls_groups`는 저널의 S3와 콘솔 **응답 기록 수**다. 연결 하나에서 여러 요청을 처리하면 각각 집계한다. 거부된 요청과 중복 응답도 포함한다. 처리 전 이벤트와 수집 시작 이벤트는 세지 않는다. X25519MLKEM768, X25519, secp256r1, secp384r1을 각각 집계하고 필드 누락과 null은 `missing`, 나머지는 `other`로 표시한다. `matched_successes`는 인증된 요청과 응답이 일치한 S3 작업 중 HTTP 2xx를 반환한 건수다.

전용 모드 인수 시험에서는 수집을 중지한 뒤 외부에 보관한 마지막 검증값을 사용한다.

```sh
python3 tools/audit_log.py /archive/receipts.log --key-file /secure/audit.key \
  --anchor "$TRUSTED_TIP" --reconcile --require-hybrid \
  --server-log /separate/server.log
```

- 미완료 업로드 정리와 인벤토리 배달은 네트워크 연결 없이 실행된다. 감사 도구는 원격 주소와 TLS 그룹이 모두 명시적으로 null이고 작업자와 작업 이름이 일치해야 내부 작업으로 인정한다. `lifecycle`의 `LifecycleAbortMultipartUpload`는 `lifecycle_responses`, `inventory`의 `InventoryDelivery`는 `inventory_responses`로 센다. 둘 모두 요청·응답 대조 대상이며 하이브리드 TLS 성공 건수에서 제외된다. 이 내부 작업에 네트워크 접속 정보가 기록되면 대조에 실패한다.
- `--require-hybrid`는 저널의 모든 네트워크 응답이 X25519MLKEM768이고 인증된 S3 성공이 한 건 이상이며 대조 오류가 없어야 통과한다. 종료 코드 0과 `hybrid_passed: true`를 함께 확인한다. 단일 파일은 중간 검증값을 거부한다. [교체 저널](#교체된-감사-저널을-함께-대조하기)도 신뢰한 목록으로 같은 옵션을 사용할 수 있다.
- 중복 응답 검사를 위해 임시 인덱스에 응답 ID와 해시를 저장한다. `--server-log`를 생략하면 저널에 도착하지 않은 응답은 비교할 수 없다. 누락을 확인하려면 같은 기간의 별도 서버 기록을 대조한다.
- 이 결과는 검사한 구간에 기록된 요청에만 해당한다. 핸드셰이크 실패, 접속하지 않은 클라이언트, 프록시 앞단은 별도 검증한다. 전용 모드 설정 자체나 인증서 서명 방식도 별도로 확인한다.

### Python 병렬 TLS 연결

2026-12-17 macOS ARM64에서 Python 3.14.9, OpenSSL 3.5.9, boto3 1.45.0, urllib3 2.8.1로 시험했다. 하나의 클라이언트를 스레드 8개가 공유해 재시도 없이 GET을 반복하면 간헐적으로 TLS 연결이 실패했다. 서버 진단 빌드에서 9,600회 중 2건이 S3 요청 전에 실패했다. 추가 추적에서 ClientHello의 ALPN 프로토콜 이름 길이와 남은 바이트 수가 맞지 않았다. [CPython #141012](https://github.com/python/cpython/issues/141012)에 보고된 공유 SSLContext 동시 변경과 증상이 유사하다. 원인 확정과 공유 모드 호환 검증은 남아 있다.

병렬 처리는 작업자마다 별도의 boto3 Session과 S3 클라이언트를 미리 생성하고 인증서 검증을 유지한다. 이 구성에서는 같은 요청 수와 동시성으로 릴리스 빌드 9,600회가 성공했다. `CUTIE_REQUIRE_HYBRID_PYTHON=1 .venv/bin/python tests/tls_parallel.py`는 임시 서버에서 8개 세션으로 800회 읽고 재시도 횟수, 본문과 감사 로그의 X25519MLKEM768 및 HTTP 200을 확인한다. TLS 연결 중 실패한 요청은 S3 감사 로그에 없으므로 클라이언트 실패 수도 함께 확인한다.

### Go SDK 검증 범위

Go 1.26.12와 AWS SDK for Go v2의 S3 모듈 v1.119.1을 사용했다. [Go 시험](../tests/go/main.go)은 임시 CA와 시험 키로 `config.LoadDefaultConfig` 및 `s3.NewFromConfig`를 사용하고 경로 방식으로 접속한다. TLS 그룹은 SDK 런타임에서 선택하며 전용 모드 서버의 실제 응답 로그를 확인한다.

- 32 MiB 단일 PUT의 기본 CRC32를 직접 계산한 값과 비교했다. 잘못된 CRC32를 보낸 덮어쓰기는 BadDigest로 거부되고 원본이 유지됐다. 초기 시험에서 `s3.New`에 체크섬 정책을 생략한 옵션을 직접 전달했을 때는 기본 CRC32가 반환되지 않았다. 클라이언트 초기화 경로를 함께 확인한다.
- SHA256 멀티파트 완료에 잘못된 ETag를 전달해 412를 확인했다. 기존 ETag와 파트 2개를 확인하고 올바른 ETag로 재시도했다. SDK가 멀티파트 응답의 자동 체크섬 검증을 건너뛰어 시험 코드에서 파트별 SHA256, 합성값, 완성본 전체 및 끝 3바이트를 대조했다.
- Go 전송 관리자 v0.6.8에서 길이와 탐색 기능을 노출하지 않는 32 MiB + 3바이트 입력을 기본 설정으로 올렸다. 8 MiB 네 개와 3바이트 한 개의 CRC32 합성값을 직접 계산해 대조했다. 전송 관리자의 기본 GetObject로 다섯 파트를 내려받아 전체 본문을 확인했다. 고객사 프록시는 미검증이다.
- d2e17ed에서 완료한 17 MiB + 17바이트 객체의 이전 버전을 암호화 사본에서 읽었다. 기본 GetObject는 501로 실패했고 [GetObjectRanges](versions.md#업그레이드-전-파트-점검)로 전환하면 206 응답 세 건을 합친 SHA256이 원본과 일치했다. 같은 버전의 DownloadObject도 기본 501에서 빈 임시 파일을 유지했고 Range로 받으면 SHA256이 일치했다.
- 파트 경계가 있는 SQLCipher 사본에서 첫 두 파트의 크기를 5 MiB + 17바이트와 9 MiB로 정하고 순서를 바꿔 두 번 시험했다. 끝 파트는 3 MiB다. Go 전송 관리자 v0.6.8의 DownloadObject는 기본 파트 방식과 Range 방식 모두 이전 버전의 파일 길이와 SHA256이 일치했다.
- 같은 S3 모듈에서 전송 관리자만 v0.3.15로 바꾼 격리 시험에서는 기본 DownloadObject가 두 경우 모두 성공을 반환했지만 파일 SHA256이 달랐다. Range는 두 경우 모두 일치했다. 이 조합은 [고정 간격 점검](versions.md#업그레이드-전-파트-점검)을 적용하고 SDK 갱신 전까지 기본 파트 다운로드를 피한다. 다른 구형 SDK 조합은 미검증이다.
- [덮어쓰기 시험](../tests/go/overwrite.go)에서 Go 전송 관리자 v0.6.8의 DownloadObject가 두 번째 파트 또는 Range를 요청하기 직전에 같은 길이의 새 버전을 완료했다. 첫 ETag를 If-Match에 보낸 두 경우 모두 412로 중단됐다. VersionID를 고정한 두 경우 모두 원본 전체와 일치했고 현재 객체에는 교체한 본문이 남았다. 임시 파일에 첫 구간이 남을 수 있으므로 실패한 파일은 폐기한다. 조건 없는 개별 GET을 조립하는 클라이언트의 일관성은 보장하지 않는다.

### Java SDK 검증 범위

Temurin 25.0.5.1과 AWS SDK for Java 2.61.1의 동기 `S3Client`로 경로 방식 엔드포인트를 사용했다. [격리 시험](../tests/java/Hybrid.java)에서 임시 CA를 신뢰하도록 구성하고 SDK의 기본 체크섬 및 TLS 그룹 선택을 유지했다. 전용 모드에서 잘못된 CRC32 덮어쓰기가 BadDigest로 거부된 뒤 기존 ETag와 본문을 확인했다. 32 MiB와 3바이트 두 파트의 SHA256, 완성본의 합성 체크섬, 전체 본문과 끝 3바이트 범위 읽기를 대조했다.

[비동기 시험](../tests/java/AsyncHybrid.java)은 같은 SDK의 Java 기반 `S3AsyncClient`에서 `multipartEnabled(true)`를 사용한다. 관리자가 미리 버전 관리를 켜고 한 버킷에만 접근할 수 있는 writer로 전송했다.

- 길이를 지정하지 않은 입력 32 MiB + 3바이트가 8 MiB 네 개와 3바이트 한 개로 전송됐다. 기본 합성 CRC32를 직접 계산해 PUT과 HEAD 응답에 대조했다.
- 오래된 ETag로 덮어쓰면 완료 요청이 412로 거부됐다. 원본 ETag와 전체 본문이 유지됐고 같은 키에 별도로 시작한 업로드도 남았다. 비동기 오류 반환과 자동 취소 완료 사이에 시차가 있었다. 시험은 최대 10초간 목록을 재확인하며 이 시간은 SDK의 보장값이 아니다.
- 올바른 If-Match와 명시적 SHA256으로 길이가 알려진 교체본을 전송했다. 합성 SHA256과 전체 본문을 대조하고 writer의 단일 삭제와 두 버전을 대상으로 한 일괄 삭제가 모두 403으로 거부됨을 확인했다. 정상 종료한 SQLCipher 사본을 별도 경로에서 기동해 boto3로 두 버전의 전체 SHA256과 Java에서 전송 전에 기록한 값을 비교했다.

JDK 배포판과 업데이트에 따라 지원 그룹이 다를 수 있다. 실제 애플리케이션의 JDK와 인증서 경로에서 `tls_group`을 확인한다. CRT 전송 관리자, 프록시 경유와 구형 JDK 조합은 미검증이다.

### Go와 Java의 일괄 삭제

[Go](../tests/go/batch.go)와 [Java 동기 클라이언트](../tests/java/Hybrid.java)에서 같은 절차로 DeleteObjects를 호출했다. [공통 복원 시험](../tests/batch_hybrid.py)은 두 서버를 각각 격리하고 X25519MLKEM768과 서버가 실제로 검증한 체크섬을 감사 로그에서 대조한다.

| 요청 | Go | Java | 확인한 결과 |
| --- | --- | --- | --- |
| 기본값으로 3건 삭제 | CRC32 | CRC32 | 법적 보존 버전과 오래된 ETag는 각각 AccessDenied와 PreconditionFailed, 현재 ETag는 삭제 마커 생성 |
| Quiet으로 마커 제거와 보존 버전 삭제 요청 | CRC32C | CRC32C | 마커가 제거되고 응답에는 거부된 보존 버전만 표시 |
| 임시 데이터의 VersionId 지정 | CRC64NVME | SHA256 | 지정한 버전만 영구 삭제 |
| 보호 버킷 삭제 요청 | 403 | 403 | 관리자 요청 전체 거부 |

각 시험 후 서버를 종료하고 SQLCipher 사본을 복원했다. boto3로 마커가 없고 보존 버전의 ID·본문·법적 보존 상태와 보호 버킷의 본문이 그대로인지 확인했다. Java의 CRC64NVME와 Go의 SHA256 일괄 삭제는 미검증이다.

### Node.js에서 하이브리드 TLS 점검

애플리케이션 호스트에서 실제 서비스 주소와 신뢰할 CA 인증서 파일을 사용한다. [점검 도구](../tools/check_tls.mjs)는 Node.js 내장 모듈로 TLS 1.3 연결과 인증서 체인 및 호스트 이름을 검사한다. S3 키나 HTTP 요청 없이 실행할 수 있다.

```sh
node tools/check_tls.mjs https://storage.example:9000 ./ca.pem
node tools/check_tls.mjs https://storage.example:9000 ./ca.pem --hybrid
node tools/check_tls.mjs https://storage.example:9000 ./ca.pem --classical
```

| 요청 | 일반 허용 모드 | 하이브리드 전용 모드 |
| --- | --- | --- |
| 기본 그룹 | 성공 | 하이브리드 그룹을 제공하는 런타임에서 성공 |
| --hybrid (X25519MLKEM768만) | 지원 런타임에서 성공 | 지원 런타임에서 성공 |
| --classical (X25519만) | 성공 | 핸드셰이크 거부 |

- 성공은 종료 코드 0과 JSON의 `ok: true`로 확인한다. `requested`는 클라이언트 설정이다. `auto` 성공만으로 협상 그룹을 확정할 수 없다. 강제 그룹 선택과 실제 SDK 전송을 함께 확인한다.
- 실패 시 종료 코드 1과 `error`를 확인한다. CA 오류, 이름 불일치, 시간 초과(8초), 런타임 그룹 설정 오류는 서버의 일반 키 교환 차단을 입증하지 않는다. 전용 모드에서는 같은 경로로 하이브리드 성공과 X25519 거부를 함께 확인한다.
- TLS 종료 프록시가 있으면 이 결과는 프록시까지의 연결에 해당한다. 백엔드 구간도 별도로 확인한다. [OpenSSL 운영 참고](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)에 따라 큰 ClientHello를 처리하지 못하는 방화벽 구간도 점검한다.

### 별도 감사 수집기 사용

기본 동작은 표준 오류에 JSON을 출력하는 것이다. Unix 호스트에서 보안 프로필에 다음 필드를 추가하면 별도 수집기로도 전송한다.

```json
{"audit_socket":"/run/cutie-audit/events.sock"}
```

- 수집기를 먼저 실행하고 전용 경로에 Unix 데이터그램 소켓을 바인딩한다. 각 데이터그램에 UTF-8 JSON 한 건이 들어간다. 소켓 교체 권한은 수집기 관리자에게만 주고 서비스 계정에 전송 권한을 부여한다. 컨테이너에서는 수집기 소켓이 있는 디렉터리가 해당 경로에 보여야 한다.
- 기동 시 `audit_start`를 전송할 수 없으면 서버가 시작되지 않는다. 서명 인증 후 권한 검사 단계에서 `s3_authenticated`를 전송하지 못하면 읽기와 쓰기 모두 503으로 거부한다. 처리 전 기록이므로 이 이벤트만으로 작업 성공을 판단하지 않는다. 수집기 재기동 후 같은 경로에 다시 전송한다.
- 같은 프로세스에서 `id`로 요청과 `s3` 응답을 연결한다. 콘솔과 인증 전에 거부된 요청에는 응답 이벤트만 남을 수 있다. 응답 전송 실패는 표준 오류에 경고를 남긴다. 이미 커밋한 쓰기를 취소하지 않는다.
- 소켓 전송 성공은 수집기가 영구 저장했다는 보장이 없다. 저장소와 분리된 보존 정책, 수집기 큐와 디스크 감시, 누락 경보를 별도로 운영한다. 수집기 중단 시 S3 가용성에 영향을 주므로 전환 전에 장애 리허설을 진행한다.

### HTTP 감사 수집기

`CUTIE_AUDIT_WEBHOOK`을 지정하면 응답 감사 기록(`s3`, `console`)을 HTTP 수집기에도 보낸다. 표준 오류 출력과 별개로 동작하며, 최대 256건씩 줄 단위 JSON(`application/x-ndjson`)으로 POST한다.

```sh
CUTIE_AUDIT_WEBHOOK=https://audit.example.internal/ingest \
CUTIE_AUDIT_WEBHOOK_TOKEN_FILE=/run/secrets/audit-token cutie-storage
```

- 보안 프로필이 없으면 서버가 시작되지 않는다. TLS 서버만 요청을 감사하기 때문이다.
- 수집기가 느리거나 실패해도 요청을 늦추거나 거부하지 않는다. 실패한 묶음은 최대 30초 간격으로 재시도한다. 대기열 16,384건이 차면 버리고 `cutie_audit_webhook_dropped_total`에 센다. 기록을 남기지 못한 요청을 거부해야 하면 수신 확인을 켠 `audit_socket`을 쓴다.
- 원격 수집기에는 HTTPS를 쓴다. `CUTIE_AUDIT_WEBHOOK_CA_FILE`로 CA를, `CUTIE_AUDIT_WEBHOOK_TOKEN_FILE`로 Bearer 토큰을 지정한다. 루프백이 아닌 곳에 평문 HTTP를 쓰려면 `CUTIE_AUDIT_WEBHOOK_INSECURE_HTTP=1`이 필요하다.
- 기록에는 버킷 이름과 객체 키가 들어간다. 수집기 접근 권한을 저장소 관리자 수준으로 제한한다. [시험](../tests/audit_webhook.py)은 503 장애 중 쓴 기록 20건이 복구 후 도착하는지, 요청이 느려지지 않는지 확인한다.

## 멀티파트 완료 지연과 재시도

32 MiB 이상 완료 시 WAL의 FULL 동기화 커밋이 끝나면 응답 처리를 시작한다. `result.checkpoint_deferred`가 참이면 같은 쓰기 잠금을 유지한 채 PASSIVE 체크포인트를 수행한다. 다음 쓰기는 이 작업을 기다릴 수 있다. 체크포인트 결과는 별도 표준 오류의 `multipart WAL checkpoint` 행에서 확인한다. 읽기가 오래 지속되면 checkpointed가 frames보다 작을 수 있다. WAL 증가와 디스크 여유를 함께 감시한다. 비정상 종료 후 DB 파일만 옮기거나 WAL을 삭제하면 커밋된 데이터를 잃을 수 있다. 모든 프로세스를 중지하고 WAL을 포함한 디렉터리 사본에서 복구한다.

보안 프로필의 CompleteMultipartUpload 성공 응답 감사 이벤트에서 `result.multipart_ms`를 확인한다. 값은 단조 시계로 측정하고 밀리초 미만을 버린다. `total`은 저장 요청을 쓰기 작업으로 넘긴 시점부터 DB 커밋이 돌아올 때까지의 시간이다. 네트워크 전송, 요청 파싱, 인증과 감사 수집기 대기는 포함하지 않는다. 각 단계에서 반올림 없이 버린 시간이 있으므로 합계가 조금 다를 수 있다.

| 필드 | 구간 |
| --- | --- |
| queue | 작업 스케줄링과 쓰기 잠금 대기 |
| validation | 트랜잭션 시작, 소유권·쓰기 조건·파트 목록 확인과 합성 ETag 계산 |
| allocation | 현재 객체를 위한 공간 확보 |
| assembly | 파트 읽기, 해시 대조와 본문 조립 |
| index | 체크섬과 파트 경계 기록 |
| history | 버전, 보존 정책과 태그 기록 |
| cleanup | 완료한 업로드 세션과 임시 파트 정리 |
| commit | SQLite 커밋 호출 |

클라이언트 시간 초과 후에도 서버의 쓰기가 끝날 수 있다. 응답 이벤트나 UploadId가 없다는 사실만으로 결과를 판단할 수 없다. 업로드 시작 시 요청별 고유 식별자를 사용자 메타데이터에 넣고, 예상 길이와 독립적으로 계산한 원본 SHA256을 기록해 둔다.

1. HeadObject로 식별자와 길이를 확인한다. 다른 쓰기가 경합했다면 관리자가 ListObjectVersions로 후보 버전을 찾고 VersionId별로 검사한다.
2. 해당 버전을 읽어 원본 SHA256과 보존 상태를 대조한다. 합성 체크섬과 원본 전체의 SHA256은 계산 방식이 다르다.
3. 결과가 보이지 않으면 일정 시간 다시 조회한다. 기존 요청이 끝나기 전에 새 업로드를 시작하면 버전이 중복될 수 있다. ListParts와 원래 쓰기 조건을 함께 확인하고 완료 여부를 판별하지 못하면 원본과 이력을 보존한 채 조사한다.

## 보관 세대와 감사 경계

`--serve-snapshot SHA256`은 외부에서 보관한 해시와 보관 표시, DB 본문을 검사하고 TLS와 기존 역할을 적용한다. 쓰기용 연결을 만들지 않으며 내부 수명주기 정리와 버킷 로그 기록을 실행하지 않는다. 관리자를 포함한 변경 요청은 거부한다. 이전 세대에 있던 데이터가 현재는 삭제됐을 수 있으므로 별도 자격증명과 격리된 주소를 쓴다. 인증된 요청의 외부 감사 기록은 계속 남기며 `snapshot_sha256`으로 세대를 구별한다.

[버킷 접근 로그](bucket-controls.md#버킷-접근-로그)는 일반 서버에서만 선택적으로 활성화한다. S3 요청 단위의 비동기 기록이므로 누락이 발생할 수 있다. 외부 감사 저널과 별도 매체 보관을 유지한다.

## 암호화 DB의 실행 중 백업

[세대별 전송과 전환 절차](standby.md)를 따른다. `--snapshot`은 원본의 WAL 읽기 시점을 고정하고 새 키로 전체 사본을 만들 수 있다. 수신 측에서는 인증된 목록과 본문을 검사한다. `--restore-snapshot`은 외부에서 보관한 해시와 대조한 후 새 경로에만 복원한다. Unix에서는 실행 중인 동일 데이터 디렉터리의 중복 기동을 거부한다. 복구본을 기동하기 전에 별도 호스트의 기존 쓰기를 반드시 차단한다.

## 복구 작업의 최소 권한

로컬 점검과 사본 생성은 파일 권한과 DB 키로 수행한다. 복구용 프로세스에는 S3 관리자 키, TLS 개인 키, 사용자 비밀 파일이나 지표 토큰을 제공할 필요가 없다. 암호화 DB의 모든 데이터에 접근할 수 있는 권한이므로 신뢰하는 복구 계정에만 허용한다. 백업 디렉터리와 프로필, 키 파일의 소유자 및 권한을 함께 확인한다.

`CUTIE_SECURITY_FILE`과 원본 프로필 인자에 기존 서버 프로필 또는 다음 형태의 키 전용 JSON을 사용한다. 경로는 복구 프로세스의 파일시스템 기준이다.

```json
{"db_key_file":"/secure/recovery.key"}
```

- 키 파일은 32바이트다. 키 제공자를 사용하면 `db_key_file`을 빼고 `db_key_command`에 절대 경로로 시작하는 인자 배열을 지정한다. 선택 항목 `db_key_timeout_seconds`의 범위는 1~120초다. 프로필은 실행할 프로그램을 지정할 수 있으므로 수신한 백업에서 가져오지 않는다.
- 점검 명령 `--check-all`, `--check-bodies`, `--check-parts`, `--check-versioning`, `--check-write`, `--verify-copy`, `--verify-part-rotation`과 사본 명령 `--snapshot`, `--restore-snapshot`, `--encrypt-copy`, `--encrypt-legacy-copy`, `--rotate-key`, `--rotate-part-keys`, `--repack-copy`에서 지원한다. [복구용 디스크 사전 점검](standby.md#복구용-디스크-사전-점검)은 키 없이 실행한다.
- 일반 서버와 `--serve-snapshot`은 키 전용 프로필을 거부한다. 운영 전환 전에 전체 서비스 설정과 인증서, 접근 권한, 감사 수집기를 별도로 검사한다. 이전 바이너리를 다시 사용하려면 이전 전체 프로필과 해당 명령에 필요한 자격증명을 준비한다. 키 전용 프로필 자체는 DB 형식을 바꾸지 않는다. [파트 암호화](#미완료-파트-암호화와-키-교체)를 활성화하면 DB 형식이 바뀐다.

## 복원 사본의 본문 검사

서버를 시작하기 전에 **격리한 복원 사본**에서 실행한다. 암호화 사본의 `--check-all`에는 복구용 프로필과 DB 키 또는 키 제공 명령만 필요하다. 이 검사는 S3 관리자 환경 변수, TLS 인증서와 개인 키의 유효성을 확인하지 않는다. 실제 서비스 기동에는 기존 관리자 환경 변수와 전체 TLS 프로필도 준비한다. 평문 사본이면 `CUTIE_SECURITY_FILE`을 해제한다.

```sh
CUTIE_DATA=/srv/restore-test CUTIE_SECURITY_FILE=/etc/cutie/restore.json \
  ./cutie-storage --check-all
CUTIE_DATA=/srv/restore-test CUTIE_SECURITY_FILE=/etc/cutie/restore.json \
  ./cutie-storage --check-bodies archive
```

첫 명령은 하나의 스냅샷에서 SQLite 무결성과 외래 키를 확인하고 모든 버킷을 검사한다. `buckets`와 `pending_uploads`를 백업 시 기록한 수와 비교한다. 빈 DB도 무결성 검사를 통과할 수 있다. `verified_bytes`는 현재 본문, 보관 본문과 미완료 파트에서 대조에 성공한 바이트 합계다. `failed_buckets`가 0보다 크면 종료 코드가 0이 아니다. DB를 읽지 못하면 집계 없이 중단될 수 있다. 두 번째 명령으로 버킷 하나의 상세 집계를 확인한다.

- 종료 코드 0과 JSON의 `verified: true`를 함께 확인한다. 키 이름은 출력하지 않는다. `live`는 현재 객체, `history`는 최신 버전을 포함한 모든 보관 본문을 집계한다. 삭제 마커는 제외한다. 두 집계에 최신 본문이 중복될 수 있다. 각각의 `bodies`와 `verified_bytes`를 백업 당시의 별도 기록과 비교한다. 빈 버킷도 검사를 통과할 수 있다.
- DB를 읽기 전용으로 열고 하나의 스냅샷에서 256 KiB씩 읽어 이 서버의 ETag와 저장된 CRC32·CRC32C·CRC64NVME·SHA256을 다시 계산한다. 멀티파트는 저장한 경계에 따라 개별 파트의 CRC32·CRC32C·CRC64NVME·SHA256을 대조한 뒤 COMPOSITE는 파트 해시를 합성하고 FULL_OBJECT는 전체 본문에서 계산한다. 합성 체크섬에 필요한 파트 체크섬이 빠져도 실패한다. 전체 스캔 동안 쓰기가 계속되면 WAL이 늘어날 수 있다.
- `mismatched`는 본문과 저장값의 불일치, `missing_layout`은 파트 경계 누락이다. 후자는 이전 형식에서도 발생한다. `projection_errors`는 버전 관리 버킷의 최신 이력과 현재 행 사이의 누락, 길이, ETag, 체크섬 또는 메타데이터 불일치 건수다. 읽기 실패나 잘못된 경계는 JSON 없이 종료될 수 있다. 실패하면 전환을 보류하고 원본과 다른 백업을 보존한다. 이 명령은 복구나 삭제를 수행하지 않는다.
- `pending.uploads`는 해당 버킷의 미완료 세션 수, `pending.parts`는 저장된 파트 수다. 파트가 없는 세션도 유효하다. `pending.verified_bytes`는 ETag와 저장된 체크섬이 일치한 파트의 바이트 합계다. CRC32, CRC32C, CRC64NVME 또는 SHA256을 요구한 세션에서 해당 값이 누락되거나 저장값이 다르면 `pending.mismatched`가 증가하고 검사에 실패한다. 복원 전후의 ListMultipartUploads·ListParts 결과를 별도 기록과 비교한다. 아직 업로드하지 않은 파트와 사라진 파트는 저장된 정보만으로 구분할 수 없다.
- 이 검사는 DB 내부의 일관성을 확인한다. 본문과 검증값이 함께 교체되거나 객체와 이력이 함께 사라지면 탐지하지 못할 수 있다. 미완료 업로드의 소유권, 태그, 법적 보존과 권한은 별도 확인한다. 독립된 백업 목록 및 SHA256과 대조하고 복원 사본에서 S3 조회와 보존 동작을 확인한다.

## 원본과 복원 사본 대조

서버를 정지하고 같은 백업 시점의 신뢰할 수 있는 원본과 복원 사본을 준비한다. 새 바이너리를 기동하면 스키마 변경이나 예약된 정리가 실행될 수 있으므로 먼저 대조한다. 원본 DB가 평문이면 마지막 프로필 인자를 생략한다. 대상 DB가 평문이면 환경에서 `CUTIE_SECURITY_FILE`을 해제한다.

```sh
CUTIE_DATA=/srv/restore-test CUTIE_SECURITY_FILE=/etc/cutie/restore.json \
  ./cutie-storage --verify-copy /backup/cutie.db /secure/old-profile.json
```

- 종료 코드 0과 `Logical copy verified`를 함께 확인한다. 두 파일을 각각 읽기 전용으로 열고 DB 무결성, 외래 키, 테이블·인덱스·트리거 정의, 시퀀스와 기본 키 순서의 모든 일반 테이블 행을 대조한다. 암호화에 따라 달라지는 파일 바이트와 내부 rowid는 비교하지 않는다. Unix에서는 같은 파일의 하드 링크끼리 비교할 수 없다.
- [이력 재배치](versions.md#대형-버전의-메모리와-기존-db-전환) 후에는 원본의 이전 이력 정의와 대상의 새 정의 사이에 정해진 본문 열 위치 차이만 허용한다. 열 이름별로 값과 본문을 비교한다. 일반 암호화 복사 및 스냅샷 생성은 같은 스키마를 요구한다.
- 객체·버전·미완료 파트의 본문은 양쪽에서 256 KiB씩 읽어 비교한다. 버킷 설정, 권한 정책, 법적 보존, 태그, 삭제 마커와 업로드 소유권도 포함한다. 키 제공자를 사용하면 양쪽 프로필에서 각각 호출한다. 읽기 전용 연결도 SQLite WAL 조정 파일을 생성할 수 있다. 필요한 경우 격리한 작업용 사본에서 실행한다.
- 두 DB를 모두 순회하는 동안 서비스 쓰기를 재개하지 않는다. 점검은 서버 프로필, 외부 감사 저널, 키 복구 자료, 독립 매체의 상태를 보증하지 않는다. 원본이 이미 손상됐다면 사본도 동일할 수 있으므로 `--check-all`과 별도로 보관한 해시도 확인한다. 버전이 다르거나 사용자 정의 테이블이 추가된 DB는 비교가 실패할 수 있다.

## 콜드 백업, 전환과 DB 키 교체

쓰기를 중단하고 정상 종료한 뒤 데이터 디렉터리 전체를 복사한다. 복원은 새 디렉터리에서 원래 키로 수행한다. 평문 SQLite CLI로 암호화 DB를 다룰 수 없다. 원본과 백업은 새 인스턴스의 객체 본문, 메타데이터, 체크섬, 미완료 파트 대조가 끝날 때까지 보존한다. 평문 원본과 백업은 검증 후 조직의 보안 폐기 절차를 따른다.

아래 두 명령은 각각 별도 작업이다. `CUTIE_DATA`는 매번 새 빈 디렉터리, `CUTIE_SECURITY_FILE`은 대상 키가 있는 새 프로필로 설정한다. 새 파일을 위한 여유 공간과 하드 링크를 지원하는 로컬 파일시스템이 필요하다.

```sh
# 평문에서 암호화 사본 생성
./cutie-storage --encrypt-copy /backup/plain/cutie.db

# 암호화 DB를 새 키로 복사
./cutie-storage --rotate-key /backup/encrypted/cutie.db /secure/old-profile.json
```

키 교체 시에는 먼저 `--check-recovery encrypt /backup/encrypted/cutie.db`로 대상 공간을 확인한다. `--rotate-key`는 원본과 대상의 키 공급자를 각각 호출해 실제 DB 키가 같은 경우 거부한다. Unix에서는 원본과 대상 디렉터리를 모두 잠근다. 원본과 사본의 논리 대조 후 새 키로 사본을 다시 열어 현재 객체, 이전 버전, 진행 중인 파트의 본문과 보존 조건을 검사한다. 파트 배치를 모르는 구형 사본 등 전체 검증에 실패하는 경우 전환을 중단한다. `--encrypt-copy`도 이제 발행 전에 같은 본문 검사를 수행하지만 두 키가 다른지 확인하지 않는다. 실제 키 교체에는 `--rotate-key`를 사용한다.

### 이전 버전의 멀티파트 변환

기존 `--encrypt-copy`가 성공하던 원본이라도 파트 경계가 없거나 체크섬이 맞지 않으면 이제 실패한다. 먼저 정지한 원본의 작업용 사본에서 `--check-all`과 버킷별 `--check-parts BUCKET`을 실행한다. 원본과 보관 중인 해시를 보존한다.

오래된 DB에 파트 배치 테이블 세 개가 모두 없고 경계를 알 수 없는 멀티파트 객체가 있을 때만 별도 격리 디렉터리에서 `--encrypt-legacy-copy SOURCE_DB [SOURCE_PROFILE]`을 사용할 수 있다. 이 명령은 원본과 변환본이 논리적으로 일치하는지 확인하고 검사 가능한 단일 객체와 미완료 파트를 검증한다. 경계가 없는 멀티파트의 본문은 검증하지 못한다. 표준 오류의 미검증 행 수에는 같은 버전의 현재 행과 이력 행이 각각 포함될 수 있다. 테이블 일부만 사라진 DB에는 사용할 수 없다. 테이블을 삭제해서 검사를 우회하지 않는다.

구형 변환의 종료 코드 0은 복구 인수 완료를 의미하지 않는다. 미검증 객체는 격리한 환경에서 버전별로 전체 GET을 실행하고 별도 보관한 SHA256과 대조한다. 원래의 보존 기간, 법적 보존과 식별자가 필요한 경우 사본만으로 원본을 대체하지 않는다. 파트 경계가 복원되기 전까지 해당 DB의 전체 검사와 엄격한 키 교체는 계속 실패한다.

성공하면 표준 출력에 두 줄의 JSON이 나온다. 첫 줄의 `verified`가 참이고 마지막 줄에 `snapshot_sha256`과 `bytes`가 있으며 종료 코드가 0인지 모두 확인한다. 해시는 서비스 재기동 전 암호화 파일 기준이다. 별도 저장한 해시로 [복원 시험](standby.md)을 하고, 이전 키와 백업은 보존 기간과 사고 대응 절차에 따라 분리 관리한다. 키 교체는 이미 유출된 사본을 회수하지 않는다.

기동, 읽기 전용 사본 개방, 복사 대조와 전체 점검에서 버킷·객체·이력·미완료 업로드의 태그 형식과 연결을 검사한다. 완료 파트의 업로드 ID가 진행 중인 ID와 겹치거나 이력의 버킷과 다르면 거부한다. 태그가 모두 삭제된 경우나 다른 유효한 값으로 교체된 경우에는 신뢰할 수 있는 백업과 대조해야 한다. 기동 검사는 저장된 태그와 파트 참조 수에 따라 시간이 늘어난다. 손상된 원본에 직접 SQL을 실행해 통과시키지 않는다.

암호화 변환과 DB 키 교체는 최종 이름을 만들기 전에 [원본과 사본 대조](#원본과-복원-사본-대조)를 자동 실행한다. Unix에서 대상 파일을 소유자만 읽고 쓸 수 있도록 생성한다. 기존 대상은 덮어쓰지 않는다. 검증한 파일을 동기화한 뒤 최종 이름을 하드 링크로 만든다. Unix에서는 최종 이름 생성 후와 임시 이름 삭제 후에 대상 디렉터리를 각각 동기화한다. 디렉터리 동기화를 지원하지 않는 Unix 파일시스템에서는 오류로 종료할 수 있다.

종료 코드 0과 `Encrypted copy verified`가 모두 확인되기 전에는 전환하지 않는다. 실패 시 `cutie.encrypting`만 있거나 `cutie.db`와 함께 있거나 최종 이름만 남을 수도 있다. 임시 이름이 남으면 서버가 기동을 거부한다. 남은 파일을 임의로 삭제하거나 이름을 바꾸지 않는다. 대상 디렉터리를 격리하고 원본을 보존한 채 디스크 오류와 여유 공간을 확인한 후 새 경로에 다시 복사한다. [본문 검사](#복원-사본의-본문-검사)와 S3 복원 시험을 마치고 전환한다. 이전 백업에는 이전 키가 필요하다.

## 외부 키 관리

`db_key_file` 대신 `db_key_command`를 설정할 수 있다. 절대 경로 실행 파일과 인자를 배열로 지정한다. 기동 시 셸 없이 실행해 표준 출력에서 정확히 32바이트를 받는다. 0이 아닌 종료 코드나 잘못된 길이는 기동 실패다. 명령은 서비스 계정 권한으로 실행되므로 설정과 실행 파일을 신뢰할 수 있는 관리자가 관리한다. PIN과 비밀 키를 인자에 넣지 않는다. 서버는 키 32바이트와 파일 끝을 확인하고 제공자가 정상 종료하기까지 기본 30초를 기다린다. 프로필의 `db_key_timeout_seconds`에 1~120 사이의 정수를 지정할 수 있다. 33번째 바이트가 도착하거나 제한 시간이 지나면 직접 실행한 제공자 프로세스를 종료하고 기동을 중단한다. 제공자에서 별도 프로세스를 분리하지 말고 자체 네트워크 제한 시간도 설정한다. 키 파일 방식은 일반 파일만 허용한다.

- AWS KMS는 [Decrypt](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html) 권한과 botocore가 있는 호스트에서 아래 예시를 사용한다. 동일 대칭 KMS 키와 `cutie-store=site-a` 컨텍스트로 미리 래핑한 32바이트 키의 암호문을 바이너리로 준비한다. 컨텍스트에는 비밀을 넣지 않는다. KMS에 접근 가능한 네트워크가 필요하다.
- HSM은 제조사가 지원하는 OpenSSL 3 PKCS#11 제공자와 RSA-OAEP SHA256 래핑 키를 준비한다. 아래는 제공자 이름이 pkcs11인 환경의 예시다. PIN 전달과 인증은 제공자에 구성한다. 서버는 복호화한 DB 키를 메모리에서 사용한다. 고객 장비에서 기동과 장애 복구를 별도로 검증한다.
- 기본 Docker 이미지에는 Python이나 HSM 제공자가 없다. 해당 실행 환경을 갖춘 바이너리 설치 또는 별도 이미지가 필요하다. 외부 연결이 없는 환경은 로컬 키 파일이나 현장 HSM을 사용한다.

```json
{"db_key_command":["/opt/cutie/.venv/bin/python","/opt/cutie/tools/kms_key.py","ap-northeast-2","alias/cutie","/run/cutie/wrapped.bin","site-a"]}
```

```json
{"db_key_command":["/usr/bin/openssl","pkeyutl","-provider","default","-provider","pkcs11","-decrypt","-inkey","pkcs11:object=cutie;type=private","-in","/run/cutie/wrapped.bin","-pkeyopt","rsa_padding_mode:oaep","-pkeyopt","rsa_oaep_md:sha256","-pkeyopt","rsa_mgf1_md:sha256"]}
```

### PKCS#11 AES-GCM 연동

[PKCS#11 도구](../tools/pkcs11_key.py)는 토큰에 있는 AES 키로 DB 키를 감싼다. 별도 Python 환경에 `python-pkcs11==0.10.1`과 장비 드라이버가 필요하다. 현장 반입 시 대상 플랫폼에서 의존성을 포함해 미리 내려받는다. 기본 서버와 Compose 이미지에는 포함되지 않는다.

1. HSM에서 AES-GCM 암복호화 권한이 있는 전용 256비트 키를 생성한다. 키를 추출할 수 없도록 설정하고 토큰 안에서 레이블을 고유하게 지정한다. HSM 백업 및 복구 절차도 확인한다.
2. 접근이 제한된 디렉터리에서 다음 예시로 기존 32바이트 DB 키를 감싼다. 매번 무작위 12바이트 nonce를 만들고 컨텍스트를 인증한다. 기존 출력 파일은 덮어쓰지 않는다. PIN은 권한을 제한한 별도 파일로 전달한다.

```sh
umask 077
/opt/cutie/.venv/bin/python /opt/cutie/tools/pkcs11_key.py \
  --module /opt/vendor/libpkcs11.so --token storage --label wrapping \
  --pin-file /run/secrets/hsm-pin --context site-a \
  --seal /secure/database.key /run/cutie/database.wrapped
```

3. 프로필에서 db_key_file을 제거하고 아래 항목을 추가한다. 서버는 기동할 때만 이 명령을 실행한다. 복호화 결과를 터미널, 로그 또는 파일로 출력하지 않는다.

```json
{"db_key_command":["/opt/cutie/.venv/bin/python","/opt/cutie/tools/pkcs11_key.py","--module","/opt/vendor/libpkcs11.so","--token","storage","--label","wrapping","--pin-file","/run/secrets/hsm-pin","--context","site-a","/run/cutie/database.wrapped"]}
```

4. 원본과 분리한 백업 사본에서 재기동과 객체 복원을 확인한다. 키를 감싼 파일과 컨텍스트, HSM의 해당 키가 모두 필요하다. 소프트웨어 토큰으로 검증했으며 물리 장비의 지원 메커니즘과 장애 시 동작은 장비별 확인이 필요하다.

#### 같은 토큰에서 보호 키 교체

운영 서버와 별도인 관리 환경에서 기존 키의 복호화 권한과 새 키의 암복호화 권한을 준비한다. 같은 토큰 안에 독립적으로 생성한 두 번째 AES 키가 필요하다. 레이블은 서로 달라야 하며 각각 한 키만 가리켜야 한다.

```sh
/opt/cutie/.venv/bin/python /opt/cutie/tools/pkcs11_key.py \
  --module /opt/vendor/libpkcs11.so --token storage --label wrapping \
  --pin-file /run/secrets/hsm-pin --context site-a \
  /run/cutie/database.wrapped --rewrap wrapping-next /run/cutie/database.next
```

- `--rewrap`은 기존 암호문을 인증하고 동일한 DB 키를 새 보호 키로 감싼다. DB 키는 관리 프로세스 메모리에 평문으로 존재한다. 평문 파일이나 표준 출력으로 내보내지 않는다. 서로 다른 레이블과 객체 핸들만으로 키 재료의 독립성을 입증할 수 없다. DB 키가 노출됐다면 새 DB 키와 `--rotate-key`를 사용한다.
- **업그레이드 시 주의**. `--seal`과 `--rewrap` 모두 새 암호문을 만들 때 대상 키의 TOKEN과 SENSITIVE가 참이고 EXTRACTABLE이 거짓이며 VALUE_LEN이 32바이트인지 검사한다. 속성을 읽을 수 없거나 생성한 암호문을 다시 복호화해 원본과 대조할 수 없으면 실패한다. 기존 60바이트 암호문의 기동용 읽기 형식은 유지한다.
- 출력은 하드 링크를 지원하는 로컬 파일시스템의 접근 제한 디렉터리에 둔다. 검증한 암호문을 비공개 임시 파일에 기록하고 동기화한 뒤 새 이름에 연결한다. 원본과 기존 대상 파일은 교체하지 않는다.
- 새 프로필에서 `--label`을 `wrapping-next`로, 입력을 `/run/cutie/database.next`로 함께 바꾼다. 기동 명령에는 관리 옵션을 넣지 않는다. 컨텍스트를 유지하고 [복원 인수 절차](#재포장-후-복원-인수)를 따른다. 이전 백업이 의존하는 토큰 키와 암호문, 프로필도 보관한다.
- [AWS CloudHSM의 IV 처리](https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html)처럼 장비가 초기화 벡터를 직접 생성하는 경우가 있다. 이 도구는 애플리케이션이 전달한 12바이트 IV를 사용하는 SoftHSM에서 시험했다. 실제 장비에서 동작 여부와 장애 시 복원은 별도 검증이 필요하다.

### AWS KMS 키 발급과 교체

[운영 도구](../tools/kms_key.py)의 관리 명령은 서버 밖에서 별도 권한으로 실행한다. 대칭 KMS 키와 하드 링크가 가능한 비공개 디렉터리를 준비한다. 예시의 별칭은 작업 중 변경하지 말고 운영 환경에서는 키 ARN으로 고정하는 것을 권장한다.

```sh
# 새 DB에 사용할 암호화된 32바이트 키 발급
python tools/kms_key.py ap-northeast-2 alias/cutie /secure/db.v1 site-a --generate

# 기존 DB 키를 새 KMS 키로 다시 보호
python tools/kms_key.py ap-northeast-2 alias/cutie /secure/db.v1 site-a \
  --rewrap alias/cutie-next /secure/db.v2 --require-key-change
```

- 발급에는 [kms:GenerateDataKeyWithoutPlaintext](https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKeyWithoutPlaintext.html), 교체에는 [기존 키의 kms:ReEncryptFrom과 새 키의 kms:ReEncryptTo](https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html)가 필요하다. 서버 기동 역할에는 해당 DB 키를 복호화할 권한만 부여한다.
- `--require-key-change`는 재포장 응답의 SourceKeyId와 KeyId에서 키 ARN을 확인한다. 어느 한쪽이라도 누락되거나 지원하는 형식이 아니면 새 파일을 만들지 않는다. 두 별칭이 같은 키를 가리키거나 [다중 리전 복제 키](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html)처럼 리전만 바뀌고 키 ID가 같아도 거부한다. 기존 명령과의 호환을 위해 이 옵션을 생략하면 같은 키로 재포장할 수 있다.
- 발급·재포장·복호화에 키 ARN을 직접 지정하면 해당 응답 ARN이 정확히 일치해야 한다. 별칭은 나중에 대상을 바꿀 수 있다. 교체 기록에 양쪽 키 ARN, 컨텍스트와 암호문 파일의 SHA256을 남긴다. 키 ID 비교만으로 키 재료의 독립성이나 복구 가능성을 판단할 수 없다.
- 두 관리 명령은 암호문만 받아 새 파일에 저장한다. 기존 파일은 덮어쓰지 않는다. 서버의 db_key_command에는 관리 옵션을 넣지 않는다. 기동 시 서버가 평문 DB 키를 메모리에서 사용한다.
- 교체 후에는 db_key_command의 키 식별자와 암호문 경로를 함께 바꾼 별도 프로필로 백업 복원과 읽기를 검증한다. 컨텍스트는 유지한다. 실패하면 이전 프로필과 파일로 복구한다. 이전 백업 복원에 필요한 키와 암호문을 보관한다.
- DB 키 자체가 노출됐다면 새 키를 발급하고 위의 `--rotate-key`로 DB를 다시 암호화한다. --rewrap은 같은 DB 키를 계속 사용한다.

### 재포장 후 복원 인수

1. 정상 종료한 백업을 별도 디렉터리에 복원한다. 새 키에만 복호화 권한이 있는 시험 역할과 새 프로필로 사본을 시작한다. 실제 운영 키를 비활성화하지 않는다.
2. 현재 본문과 보존 중인 과거 버전의 내용, 법적 보존 상태, 미완료 업로드의 파트와 체크섬을 대조한다. 삭제 거부나 업로드 완료는 전용 시험 객체로만 검증한다.
3. 이전 키와 암호문을 사용하는 기존 프로필로 독립된 백업에서도 복원을 확인한다. 실패하면 전환을 보류하고 두 프로필과 원본 백업을 보존한다. 이전 키를 폐기하기 전에 해당 키가 필요한 모든 백업의 보존 기한과 복원 의존성을 확인한다.

[기본 회귀 시험](../tests/kms_recovery.py)은 로컬 KMS 응답을 모의하고 실제 서버의 키 전달, SQLCipher 사본과 S3 읽기를 검증한다. 실제 KMS 권한, 네트워크 장애와 물리 HSM 복구는 현장 인수 범위다.

## 감사 기록 보관과 검증

[Unix 수집기](../tools/audit_log.py)는 Python 표준 라이브러리만 사용한다. 별도 계정으로 실행하고 저널, 인증 키 및 소켓의 상위 디렉터리 쓰기 권한을 수집기에만 부여한다. 서비스에는 소켓 디렉터리 탐색과 소켓 전송 권한만 제공한다. 소켓은 0660으로 생성되므로 두 계정이 공유하는 전용 그룹을 사용한다. 인증 키와 저널은 해당 그룹에게도 공개하지 않는다.

```sh
# 최초 설치 시에만 전용 인증 키 생성
umask 077
set -C
openssl rand 32 > /secure/audit.key

# 수집기를 서버보다 먼저 시작
python3 tools/audit_log.py /archive/events.log --key-file /secure/audit.key \
  --socket /run/cutie-audit/events.sock
```

각 줄은 앞선 기록의 인증값과 순번, 원본 JSON을 HMAC-SHA256으로 연결한다. 파일 동기화 후 표준 출력에 순번과 인증값을 내보낸다. 첫 줄 ready 다음의 검증값을 다른 관리 계정의 별도 저장소에 계속 보관한다. 표준 출력이 막히면 수집도 중단될 수 있다. 운영 중에는 수집기 디스크, 출력 지연과 서버 표준 오류를 감시한다.

수집기를 중지하거나 읽기 전용 사본을 준비한다. 다른 저장소에 보관한 최신 검증값을 TRUSTED_TIP에 넣고 확인한다. 재시작할 때도 동일한 --anchor 인자와 --socket을 함께 지정한다.

```sh
python3 tools/audit_log.py /archive/events.log --key-file /secure/audit.key \
  --anchor "$TRUSTED_TIP"
```

- 검증 실패 시 원본을 격리하고 서비스 표준 오류 및 이전 사본을 대조한다. 재시작 시 전체 저널을 읽는다. 비정상 종료 후 소켓이 남으면 수집기가 중지된 것을 확인하고 해당 소켓만 정리한다.
- 마지막 외부 검증값 이후의 끝부분 유실은 탐지하지 못할 수 있다. 수집 이전의 유실, 소켓에 쓸 수 있는 프로세스의 허위 기록, 인증 키 유출도 별도 통제가 필요하다. 변경 불가 매체나 원격 수신 확인이 필요한 경우 별도 보관 서비스를 사용한다.
- 저널은 평문이며 기본 설정에서는 단일 파일에 계속 추가한다. 보관 기간과 접근 권한, 저장소 암호화, 별도 백업을 운영자가 설정한다. 파일 교체 전 전송을 중지하고 마지막 검증값 및 검증용 키를 분리 보관한다.

### 크기 기준 감사 저널 순환

`--ack` 모드에서 `--rotate-mib`를 지정하면 다음 레코드가 한도를 초과하기 전에 새 파일을 연다. 1~1048576 MiB를 지정한다. 실행마다 별도의 새 절대 경로 접두사를 사용한다. 파일은 `.00000001`부터 시작하며 기존 파일을 삭제하거나 덮어쓰지 않는다. 새 파일 생성이나 동기화에 실패하면 수집기가 중지되고 해당 기록에는 수신 확인을 보내지 않는다. 디스크 잔량과 수집기 종료를 감시한다.

```sh
umask 077
python3 tools/audit_log.py /archive/run-001 --key-file /secure/audit.key \
  --socket /run/cutie-audit/events.sock --ack --rotate-mib 128
```

- 표준 출력을 소비하는 별도 관리 계정에서 첫 줄 `ready`부터 마지막 줄바꿈까지 원문을 보존한다. 이후 각 줄은 journal 경로와 checkpoint가 담긴 JSON이다. 파일마다 순번과 HMAC 연결을 새로 시작하므로 실행 순서와 각 파일의 마지막 검증값을 외부에 보관한다. 별도로 보관한 출력의 SHA-256을 신뢰 경로로 확보한다. 출력 저장이 중단되면 마지막으로 확보한 검증값 이후의 유실을 놓칠 수 있다.
- 수집기를 중지한 후 동일 접두사와 키 경로로 목록을 생성한다. 외부 출력 사본은 소유자 전용 파일로 준비한다. 출력 해시와 목록 해시는 서로 다르다. 아래 두 번째 명령의 MANIFEST_SHA256은 첫 명령이 반환한 manifest_sha256을 별도 보관한 값이다.

```sh
python3 tools/audit_log.py /archive/run-001 --key-file /secure/audit.key \
  --rotation-log /evidence/run-001.log --rotation-sha256 "$ROTATION_SHA256" \
  --create-manifest /archive/run-001.json
python3 tools/audit_log.py --manifest /archive/run-001.json \
  --manifest-sha256 "$MANIFEST_SHA256" --reconcile --server-log /evidence/server.log
```

파일 누락, 순서 오류, 잘린 출력과 검증값 불일치는 조사한다. 빈 파일에는 수신 확인이 없다. 비정상 종료 후 남은 파일을 보존하고 새 접두사로 시작한다. `--anchor`를 사용한 기존 파일 재개는 단일 파일 모드에만 적용한다. 실행 경계나 키 교체에 걸친 요청은 [여러 저널의 목록](#교체된-감사-저널을-함께-대조하기)으로 합쳐 검증한다. 순환은 전체 보관 용량을 제한하지 않는다. 장기 보관 매체 이전과 삭제 승인은 별도 절차로 관리한다.

### 감사 수신 확인과 누락 대조

수집기가 파일을 동기화한 뒤에만 인증된 S3 요청을 처리하려면 보안 프로필에 두 값을 함께 넣는다. 기존 데이터그램 모드는 제한 시간을 생략하면 유지된다.

```json
{"audit_socket":"/run/cutie-audit/receipts.sock","audit_ack_timeout_ms":1000}
```

1. 앞 절처럼 전용 계정과 키를 준비한다. 새 저널은 아래 명령으로 수집기를 먼저 실행한다. 기존 저널을 재개할 때는 외부 검증값을 담은 `--anchor "$TRUSTED_TIP"`도 추가한다.
2. 새 소켓 경로와 제한 시간을 적용한 서버를 기동한다. 확인 모드는 Unix 스트림을 이용하므로 데이터그램 수집기와 같은 소켓을 공유할 수 없다. 수집기와 서버를 함께 업그레이드한다.
3. 요청과 응답 각각에 1~5000 ms의 제한 시간이 적용된다. 환경의 디스크 동기화 지연과 동시 요청 수를 고려한다. 서버 기동 시 확인 실패는 기동 중단, 서명 인증 직후 확인 실패는 작업 실행 전 HTTP 503이 된다. 응답 이벤트 확인이 실패하면 서버 표준 오류에 경고와 요청 ID가 남는다. 이미 반영한 쓰기는 유지된다.

```sh
python3 tools/audit_log.py /archive/receipts.log --key-file /secure/audit.key \
  --socket /run/cutie-audit/receipts.sock --ack
```

한 연결에 UTF-8 JSON 한 건을 쓰고 송신 방향을 닫는다. 수집기는 저널에 기록하고 fsync한 후 원문 SHA-256의 32바이트를 돌려준다. 이 값은 해당 이벤트와의 일치만 확인한다. 소켓 디렉터리와 수집기를 신뢰할 수 있도록 보호한다. 원격 복제 완료나 저장 장치 자체의 내구성은 별도로 검증한다.

확인 모드 수집기는 동시에 최대 16개 연결에서 이벤트를 읽는다. 한 연결에서 1초 안에 전송을 마치지 못하거나 64 KiB를 초과하면 확인값을 보내지 않고 연결을 닫는다. 수신 중인 연결이 가득 차면 신규 연결도 거부한다. 잘못된 JSON은 기록하지 않고 경고를 남긴다. 정상 이벤트는 수신을 마친 순서대로 하나씩 저널에 기록하고 동기화한다. 디스크 동기화나 검증값 출력이 지연되면 다른 요청까지 영향을 받을 수 있다.

수집기 중단 중에는 처리 전 기록과 응답이 모두 저널에 없을 수 있다. 재시작할 때 중단 직전 검증값과 같은 소켓 경로를 사용하고 서버 표준 오류의 전송 실패 ID 및 HTTP 503을 별도로 대조한다. 서버를 다시 시작하지 않아도 다음 요청부터 연결을 재시도한다.

쓰기를 멈추고 처리 중인 요청을 마친 뒤 수집기를 정지하거나 일관된 사본을 준비한다. 아래 검사는 저널 인증과 검증값 확인 후 요청 ID로 처리 전 이벤트와 응답을 대조한다.

```sh
python3 tools/audit_log.py /archive/receipts.log --key-file /secure/audit.key \
  --anchor "$TRUSTED_TIP" --reconcile
```

정상 쌍은 matched, 응답 누락은 missing_responses, 처리 전 기록 누락은 missing_requests에 집계한다. 응답 대기 중 같은 요청 ID가 반복되면 duplicate_requests, 두 기록의 요청 정보가 다르면 mismatched_requests에 포함한다. 이상이 있으면 0이 아닌 코드로 종료한다. 콘솔과 인증 이전 거부는 대조 대상에서 제외한다. 양쪽이 모두 누락되면 이 검사만으로 탐지할 수 없다. 로그 파일 경계에서 끊긴 요청도 누락으로 표시될 수 있으므로 서버 표준 오류 및 인접 파일과 함께 확인한다.

### 교체된 감사 저널을 함께 대조하기

요청을 기록한 뒤 수집기를 교체하면 응답이 다음 저널에 기록될 수 있다. 같은 서버에서 각각 새로 시작한 수신 확인 저널을 오래된 순서대로 검사한다. 수집을 중지한 원본이나 변경되지 않는 사본을 사용한다. 실행 중인 파일을 복사한 뒤 잘라내거나 하나의 HMAC 체인을 임의로 나누면 안 된다.

1. 교체 때마다 마지막으로 동기화한 순번과 인증값을 외부 기록과 대조한다. 저널마다 사용한 32바이트 키를 분리 보관한다.
2. 외부에 보관한 각 파일의 마지막 검증값(`순번:64자리인증값`)을 `DAY1_TIP`, `DAY2_TIP`에 넣는다. 저널과 키는 소유자만 접근 가능한 일반 파일로 준비하고 절대 경로를 사용한다. 보관 담당자만 쓸 수 있는 디렉터리에서 새로운 파일명으로 목록을 생성한다.

```sh
python3 tools/audit_log.py --create-manifest /archive/manifest.json \
  --segment /archive/day1.log /keys/day1.key "$DAY1_TIP" \
  --segment /archive/day2.log /keys/day2.key "$DAY2_TIP"
```

각 `--segment`의 전체 HMAC 체인과 마지막 검증값을 확인한다. 생성되는 1 MiB 이하의 UTF-8 JSON 배열에 저널 경로(`journal`), 키 경로(`key_file`), 외부 검증값(`checkpoint`)을 입력 순서대로 기록한다. 키 내용은 저장하지 않는다. 운영체제의 명령줄 길이 제한도 적용된다.

도구는 같은 디렉터리의 임시 파일을 동기화하고 하드 링크로 완성된 목록을 만든 뒤 디렉터리를 동기화한다. 기존 파일과 심볼릭 링크는 덮어쓰지 않는다. 하드 링크와 디렉터리 동기화를 지원하는 파일시스템에서 실행한다. 성공 출력과 종료 코드 0을 모두 확인하기 전에 중단되면 아래 복구 절차를 따른다.

3. 생성 결과의 파일 수(`journals`), 기록 수(`records`), 파일 순서를 교체 기록과 대조한다. 누락된 파일과 순서 오류는 입력만으로 판별할 수 없다. 출력의 `manifest_sha256`을 독립된 신뢰 경로로 보관한다. 나중에 검사할 때 그 값을 `TRUSTED_SHA256`에 넣는다. 검사 직전에 검사 대상에서 다시 계산해 넣으면 목록 교체를 탐지할 수 없다. 요청과 응답의 일치 여부는 아래 대조 단계에서 확인한다.

```sh
python3 tools/audit_log.py --reconcile --manifest /archive/manifest.json \
  --manifest-sha256 "$TRUSTED_SHA256" \
  --server-log /separate/server.log.1 --server-log /separate/server.log
```

- 목록 전체의 해시를 먼저 확인하고 각 파일의 HMAC과 최종 검증값을 검사한다. 중복된 최종 검증값과 끝까지 일치하지 않는 과거 검증값은 거부한다. 키 교체 전후에 하나의 임시 인덱스를 사용하며 `--work-dir`과 `--max-index-mib`를 지원한다.
- 결과에 목록 해시, 파일 수(journals), 기록 수(records), 중복 응답 수(duplicate_responses)가 포함된다. 종료 코드와 결과를 함께 확인한다. 처리 전 기록이나 응답 누락, 중복, 불일치는 실패다. `--server-log`를 생략하면 외부 응답과 비교하지 않는다.
- 외부에서 확정한 목록이 신뢰 기준이다. 최초 목록 작성 때부터 빠진 파일이나 수집 이전에 사라진 이벤트는 목록 해시만으로 찾을 수 없다. 크기 기준 순환을 사용해도 파일 간 서명 연결과 원격 보관은 제공하지 않는다.

### 감사 목록 생성 중단 후 복구

프로세스가 중단되면 완성된 목록이 남아 있어도 검증 결과가 출력되지 않을 수 있다. 다른 생성 작업이 끝났는지 확인한다. 저장장치 오류가 보고됐다면 원인과 파일시스템 상태를 먼저 확인하고 필요한 경우 별도 정상 볼륨에서 백업으로 복구한다.

처음 생성할 때의 **외부 검증값, 경로, 순서**를 그대로 사용해 재시도한다. 복구하려는 목록에서 검증값을 복사하지 않는다.

```sh
python3 tools/audit_log.py --create-manifest /archive/manifest.json --resume \
  --segment /archive/day1.log /keys/day1.key "$DAY1_TIP" \
  --segment /archive/day2.log /keys/day2.key "$DAY2_TIP"
```

- 도구가 원본 저널과 키로 전체 체인을 다시 검증한다. 출력 파일이 없으면 새로 생성하고 `reused_existing`은 false다. 기존 파일은 검증한 입력으로 만든 목록과 바이트 단위로 일치할 때만 파일과 디렉터리를 다시 동기화한다. 이때 `reused_existing`은 true다.
- 권한이 과도한 파일, 심볼릭 링크, 내용 불일치 또는 동기화 오류가 있으면 실패한다. 실패한 파일을 그대로 보존하고 교체 기록과 대조한다. 성공한 경우에도 파일 수와 순서를 독립적으로 확인하고 목록 해시를 별도 보관한 뒤 `--reconcile`을 실행한다.
- 재시도는 이전 강제 종료로 남은 `.cutie-manifest-*` 임시 파일을 자동 정리하지 않는다. 강제 종료 시 최종 목록과 같은 파일을 가리키는 하드 링크가 남을 수 있으므로 임시 파일을 편집하거나 내용을 비우지 않는다. 재시도가 전원 장애 후의 물리적 내구성을 입증하지는 않는다.

### 서버 표준 오류와 저널 대조

수집기 중단 중에는 요청과 응답이 모두 저널에서 빠져도 저널 내부의 쌍 검사만으로는 발견할 수 없다. 같은 서버의 같은 구간에 대한 원본 표준 오류 파일을 별도로 보관하고 대조한다. 수집기를 멈춘 뒤 검증용 사본을 준비한다.

```sh
python3 tools/audit_log.py /archive/receipts.log --key-file /secure/audit.key \
  --anchor "$TRUSTED_TIP" --reconcile \
  --server-log /separate/server.log.1 --server-log /separate/server.log
```

- 파일이 여러 개면 --server-log를 반복한다. 순서는 자유롭다. 심볼릭 링크나 압축 파일 대신 일반 파일을 지정한다. 한 줄에 JSON 한 건인 UTF-8 원본을 사용한다. 서비스 진단용 일반 텍스트는 건너뛴다. 시간이나 컨테이너 이름이 접두어로 붙은 로그는 먼저 원래 형식으로 복원한다.
- 저널 HMAC과 지정한 외부 검증값을 확인한 뒤 서버 기록을 읽는다. S3와 콘솔의 응답 전체를 JSON 키 순서와 공백을 정규화해 비교한다. 인증 전 거부된 요청도 응답이 기록되면 포함한다. 임시 SQLite 인덱스에는 요청 ID와 응답 해시가 들어간다. 별도 작업 공간의 여유를 확인한다.
- 결과의 responses에는 일치 건수 identical, 저널 누락 missing_from_journal, 서버 누락 missing_from_server, 내용 차이 different, 각 입력의 중복 duplicate_server 및 duplicate_journal이 표시된다. 누락 및 내용 차이의 요청 ID는 sample_ids에 최대 10건만 표시한다. 응답 데이터나 자격 증명은 출력하지 않는다.
- 불일치, 중복 또는 입력 오류 시 종료 코드가 0이 아니다. 두 파일의 수집 기간, 교체 경계 및 원본 보존 상태를 확인한다. 서버 표준 오류 자체는 인증되지 않으며 두 자료에서 동시에 사라진 응답은 탐지할 수 없다. 요청 처리 성공 여부는 버전 ID와 실제 객체 상태도 함께 대조한다.

### 대용량 감사 로그 대조

`--reconcile`은 아직 응답이 없는 요청을 포함해 대조에 필요한 ID와 SHA-256 해시를 임시 SQLite 인덱스에 저장한다. 운영 DB와 분리된 작업 디렉터리를 지정하면 저장소 볼륨 사용을 줄일 수 있다. 해당 디렉터리는 접근을 제한하고 미리 준비한다.

```sh
python3 tools/audit_log.py /archive/receipts.log --key-file /secure/audit.key \
  --anchor "$TRUSTED_TIP" --reconcile --server-log /separate/server.log \
  --work-dir /scratch/audit --max-index-mib 256
```

- `--work-dir`을 생략하면 SQLite가 임시 저장 위치를 선택한다. 지정하면 실행마다 비공개 하위 디렉터리를 생성한다. 정상 종료와 처리된 오류에서는 정리된다. 강제 종료 뒤에는 진행 중인 검사가 없는지 확인하고 남은 작업 디렉터리를 점검한다.
- `--max-index-mib`는 선택 사항이다. 1~1048576 사이의 정수로 SQLite 인덱스 크기를 제한한다. 페이지 캐시 목표는 2 MiB다. 프로세스 전체 메모리 사용량과 파일시스템 오버헤드는 별도로 고려한다. 제한을 생략하면 도구가 추가 상한을 적용하지 않는다.
- 출력의 `index_bytes`는 검사 종료 시 인덱스의 논리 페이지 수와 페이지 크기의 곱이다. 여유 공간이나 크기 제한이 부족하면 결과 JSON 없이 실패한다. 원본 저널과 외부 검증값을 유지한 채 작업 공간이나 상한을 조정해 처음부터 재실행한다. 실패한 검사를 누락 0건으로 처리하지 않는다.

## TLS 연결 실패 진단

`CUTIE_TLS_DIAGNOSTICS=1`을 설정한 TLS 프로세스는 정상 종료 시 진행 중인 연결이 끝나면 표준 오류에 `TLS handshake failures`로 시작하는 합계를 한 번 출력한다. 기본값은 꺼짐이다. 강제 종료나 종료 대기 시간 초과 시 합계가 남지 않을 수 있다.

| 항목 | 뜻 |
| --- | --- |
| version | 공통 프로토콜 버전을 선택하지 못했거나 필수 버전 확장이 없음 |
| groups | 공통 키 교환 그룹 또는 필수 키 교환 확장이 없음 |
| cipher | 공통 암호 제품군 없음 |
| peer_certificate_alert | 상대가 인증서 관련 경고를 전송함 |
| timeout | 10초 안에 TLS 연결이 성립하지 않음 |
| other | 나머지 오류와 조기 연결 종료 |

HTTP 요청 이전의 집계다. S3 감사 기록과 별도로 다루며 원격 주소, 서버 이름, 인증서, 원본 오류 문자열을 이 합계에 넣지 않는다. 상대가 보낸 경고만으로 인증서 결함을 확정할 수 없다. TCP 연결 수와 SDK 요청 수는 재시도 등으로 다를 수 있다. 버전 오류가 발생하면 클라이언트의 TLS 1.3 지원과 전송 방식을 확인한다. 그룹 오류는 클라이언트의 X25519MLKEM768 지원과 서버 프로필을 대조한다. [격리 시험](../tests/tls_diagnostics.py)이 버전 불일치, 키 교환 불일치, 인증서 경고 및 기본 비활성화를 확인한다.

## 보존 정보 검사

서버 시작, 본문 및 전체 검사, 암호화 사본 생성 과정에서 버킷의 잠금·버전 설정, 기본 보존 기간, 버전과 진행 중 업로드의 보존 모드·기한 쌍, 법적 보존 플래그와 삭제 마커의 일관성을 검사한다. 기한이 이미 지난 정상 기록은 허용한다. 시작 시 메타데이터 검사 비용은 버전 수에 따라 달라진다. 대규모 이력의 기동 시간은 미측정이다.

검사 실패 시 원본을 보존하고 신뢰할 수 있는 이전 백업과 감사 기록을 대조한다. 보존 필드를 수동으로 초기화하지 않는다. [손상 시험](../tests/lock_integrity.py)처럼 본문이 온전하고 SQLite 무결성 검사가 통과해도 논리적 모순이 있을 수 있다. 정상 형태로 보존 설정을 통째로 제거한 경우 독립된 기준 사본 없이는 판별할 수 없다. 복구한 두 데이터 디렉터리 사이에서 쓰기를 전환할 때는 [쓰기 권한 이전 절차](standby.md#단일-호스트의-쓰기-권한-이전)를 참고한다.

## 보존 설정 변경

기존 보존 상태와 동일한 요청에도 권한과 체크섬, 요청 형식 및 기한 검사를 적용한다. 값이 같으면 DB의 이력 행을 다시 쓰지 않는다. 256 KiB를 넘는 버전의 보존 기한이나 법적 보존을 실제로 변경할 때는 쓰기 트랜잭션에서 읽기 전용 WAL 스냅샷을 연다. 두 연결에서 해당 본문 전체를 256 KiB씩 대조한 후 같은 본문을 새 보존 정보와 함께 기록한다. 입력 불일치나 쓰기 실패 시 트랜잭션을 취소한다. 이 변경에도 본문 크기에 비례하는 읽기 시간과 WAL 공간이 필요하다. 쓰기 대기 시간을 고려해 대량 변경 전에 대표 객체로 시험한다.

PutObjectLegalHold, PutObjectRetention, PutObjectLockConfiguration, PutBucketVersioning은 서명한 원본 XML을 64 KiB까지 보관해 요청마다 무결성을 검사한다. SDK 체크섬 또는 Content-MD5가 필요하다. 둘 다 보내면 둘 다 검사한다. 체크섬 누락, 불일치, 이름이 틀린 요소와 중복 요소를 거부한다. 직접 HTTP를 구성하는 클라이언트는 업그레이드 전에 확인한다. 감사 기록에는 설정 본문의 SHA256을 남긴다.

- 보안 프로필을 사용하면 관리자만 GET·HEAD 응답에서 보존 정보를 받는다. 이름이 있는 사용자에게는 해당 헤더를 생략한다. 기존에 사용자 키로 보존 상태를 확인한 운영 절차는 변경이 필요하다.
- 버킷의 명시적 거부 정책에 `s3:GetObjectRetention` 또는 `s3:GetObjectLegalHold`를 추가하면 관리자에게도 해당 헤더를 생략하고 전용 조회는 403으로 거부한다.
- `s3:PutObjectRetention`과 `s3:PutObjectLegalHold`는 직접 변경과 PUT·복사·멀티파트 시작의 명시적 설정을 통제한다. 완료 시에도 저장된 기한과 활성 법적 보존에 현재 정책을 다시 적용한다. 기본 보존 규칙은 계속 적용된다.
- `s3:BypassGovernanceRetention` 거부는 우회 플래그를 보낸 기한 변경, 단건과 일괄 삭제에 적용한다. 일괄 삭제는 각 항목의 Errors를 확인한다. 관리자는 버킷 정책을 교체할 수 있으므로 법적 보존 의무에는 독립된 보존 매체와 COMPLIANCE 모드를 검토한다.

[회귀 시험](../tests/lock_policy.py)은 잘못된 MD5로 보존을 해제하려는 요청, 파트 전송 후 정책 변경, 재기동 뒤 거부와 정책 해제 뒤 완료를 검사한다.

## 버킷 하위 도메인

`CUTIE_S3_DOMAIN=s3.cutie.test`를 서버 환경에 추가하면 `https://s3.cutie.test/archive/file`과 `https://archive.s3.cutie.test/file`이 같은 객체를 가리킨다. 실제 설치의 소문자 DNS 이름을 지정한다. 스킴·포트·별표는 설정값에 포함하지 않는다. 클라이언트 URL에는 실제 포트를 쓸 수 있다.

1. 기본 이름과 하위 도메인을 같은 서버로 연결한다. 인증서 SAN에 기본 이름과 `*.s3.cutie.test`를 포함한다. 이름에 점이 여러 개인 버킷은 와일드카드 한 장으로 검증할 수 없으므로 기본 이름의 경로 방식이나 별도 SAN을 사용한다.
2. 프록시가 원래 Host와 포트, 경로, 쿼리, 서명 헤더를 보존하도록 설정한다. 원래 Host를 SigV4 검증에 사용하며 X-Forwarded-Host는 버킷 선택에 사용하지 않는다. 임의 CNAME, IP 주소 Host와 절대 URI 요청은 이 모드에서 400으로 거부한다.
3. S3 포트의 콘솔과 헬스체크는 기본 이름에서만 사용한다. 하위 도메인에서는 `_health`, `_cutie/`도 객체 키다. IP로 검사하는 장비는 별도 `CUTIE_HEALTH_BIND`를 사용한다. 도메인 환경 변수를 생략하면 기존 경로 방식을 유지한다.

[격리 시험](../tests/virtual_host.py)은 로컬 DNS 대역과 임시 인증서로 SDK의 실제 Host 서명, CORS, 교차 버킷 권한과 서명 URL을 확인한다. 현장 DNS·프록시와 인증서 갱신은 별도 인수 항목이다.

## 대용량 쓰기와 요청 지표

`CUTIE_MULTIPART_MIB`는 서버 단위의 [멀티파트 제한](adoption.md#멀티파트-용량-설정)이다. 부분 업로드의 소유권과 보존 정책은 그대로 적용한다. 용량 제한은 사용자별 할당량을 제공하지 않는다. 활성 세션 수와 데이터 디렉터리의 가용 공간을 별도로 감시한다.

[요청 지표](bucket-controls.md#요청-지표)는 관리자 콘솔 경로에서만 읽는다. 지표에는 버킷 이름과 설정 ID가 포함되므로 ID에 고객명이나 자격 증명을 넣지 않는다. 접두사와 객체 키는 응답의 레이블에 넣지 않는다. 감사 저널이 필요한 환경에서는 별도로 보존한다. 지표는 재기동 시 초기화되며 작업자나 개별 객체를 식별할 수 없다.

`--check-all`은 버킷의 지표 설정에서 중복 ID와 잘못된 필터를 거부한다. 기동이 거부되면 원본을 보존하고 마지막으로 검증한 백업에서 복구한다. 이전 버전에서는 이 설정을 처리하지 못한다. 이번 변경은 기존 설정 테이블을 사용하며 새 본문 형식이나 DB 스키마를 요구하지 않는다.

### 지표 수집 전용 토큰

보안 프로필의 선택 항목 `metrics_token_file`에 전용 파일 경로를 지정한다. 예를 들어 컨테이너 안에서 읽을 수 있는 경로가 `/run/cutie/metrics.token`이라면 프로필에 `"metrics_token_file": "/run/cutie/metrics.token"`을 추가한다. 기존 파일이 없는 비공개 설정 디렉터리에서 생성한다.

```sh
(umask 077 && set -C && openssl rand -hex 32 > metrics.token)
```

- 관리자·S3 사용자·DB·감사 키와 다른 난수를 사용한다. 파일은 64자리 16진수와 선택적인 마지막 LF 또는 CRLF만 허용한다. 대소문자를 구분한다. 경로가 지정됐는데 읽을 수 없거나 형식이 잘못되면 기동에 실패한다. 토큰은 기동 때 읽는다. 재기동 후 새 토큰으로 수집을 확인하고 아래 교체 기간 종료 시 이전 토큰의 401을 확인한다.
- Bearer 토큰은 TLS 기본 호스트의 `GET /_cutie/metrics`에만 쓴다. 모든 버킷 이름과 필터 ID를 볼 수 있다. 버킷별 가시성 분리는 미지원이다. 관리자 콘솔과 S3 호출 권한은 부여하지 않는다. 관리자 Basic 인증도 계속 허용한다. 이전 실행 파일은 새 프로필 필드를 거부하므로 되돌릴 때 해당 항목을 제거한 이전 프로필을 사용한다.
- 감사 로그에서는 콘솔 응답의 `result.operation`이 `ScrapeMetrics`이며 `result.actor`는 `monitor`, `admin`, `unauthenticated` 중 하나다. 수집기는 토큰 파일만 읽고 서버의 프로필, DB 키, TLS 개인 키에는 접근할 수 없도록 분리한다. [인수 시험](../tests/metrics_security.py)은 토큰 교체, 접근 거부, 실제 인벤토리 배달과 감사 저널 대조를 다룬다.

### 사용자 키와 지표 토큰의 만료 예약

보안 프로필의 각 `users` 항목에 선택적으로 `expires_at_unix`를 지정한다. 값은 UTC 기준 Unix 초 단위 정수(1~253402300799)다. 생략 시 만료되지 않는다. 명시적 null과 밀리초 단위의 현재 시각은 거부한다. 관리자의 환경 변수 키에는 적용되지 않는다.

1. 같은 사용자의 새 접근 키와 별도 비밀 파일을 준비한다. 멀티파트를 이어받으려면 기존 name을 유지하고 역할과 버킷을 대조한다. 옛 키에만 종료 시각을 지정한다.
2. 서버를 재기동하고 클라이언트를 교체한다. 만료 시각부터 새 요청은 서명 URL과 GetPart를 포함해 403이다. 진행 중인 전송은 계속될 수 있다. 감사 기록의 `access_key_sha256`으로 교체 여부를 대조한다.
3. 지표 수집기도 교체한다면 다음 필드를 프로필 최상위에 병합한다. 아래 숫자는 형식 예시다. 실제 교체 시각을 초 단위로 계산한다.

```json
{
  "metrics_token_file": "/run/cutie/next.token",
  "previous_metrics_token": {
    "token_file": "/run/cutie/old.token",
    "expires_at_unix": 1800000000
  }
}
```

이전 토큰은 반드시 만료 시각이 있어야 한다. 새 토큰의 선택 항목 `metrics_token_expires_at_unix`는 그보다 늦어야 한다. 같은 토큰을 두 번 지정하면 기동하지 않는다. 만료 시점에는 재기동이 필요 없다. 사용을 중단한 키와 이전 토큰 항목은 다음 프로필 배포 때 제거하고 비밀 파일을 폐기한다.

[교체 시험](../tests/credential_expiry.py)은 단일 프로세스에서 두 키와 두 토큰을 사용하고 만료 뒤 업로드를 재개한다. 실행 중에는 시스템 시각과 기동 시 계산한 단조 시계 기한 중 먼저 도달하는 쪽을 적용한다. 만료를 관측한 키는 해당 프로세스에서 재활성화되지 않는다. 재기동 후에는 시스템 시각에 의존하므로 폐쇄망 시각을 검증하고 롤백 프로필에서 이전 키를 제거한다. 이전 실행 파일은 새 필드를 거부한다.

## 큰 단일 PUT

- [용량 설정](adoption.md#단일-put-용량과-rclone-복구)은 시작할 때 읽는다. 32 MiB를 초과하는 PutObject·UploadPart·UploadPartCopy는 프로세스당 합쳐서 기본 한 건이다. [병렬 수신](adoption.md#대형-업로드-병렬-수신) 시 `CUTIE_LARGE_WRITES`를 2~4로 지정한다. 이 경우 Unix에서 양수인 `CUTIE_RESERVE_MIB`가 필요하다. 복사는 원본 범위를 계산한 뒤 읽기 전에 슬롯을 확보한다. 슬롯은 본문 수신 전부터 쓰기 작업 종료까지 유지한다. 슬롯이 모두 사용 중이면 503 SlowDown을 반환한다. 재시도는 지수 백오프와 임의 지연을 적용하고 응답이 끊긴 경우에는 먼저 버전과 체크섬을 조회한다.
- 길이를 알 수 없는 입력은 최대 32 MiB다. 이 크기까지는 메모리에 수신한다. 이를 초과하는 PUT과 네트워크 파트는 정책과 버킷 또는 업로드 소유권을 확인한 후 데이터 디렉터리에 임시 파일을 만든다. Unix에서는 0600으로 배타 생성하고 쓰기 전에 이름을 지운다. 열린 파일의 공간은 마지막 핸들이 닫혀야 반환된다. 비정상 종료 시 파일 생성과 이름 제거 사이에는 내용 없는 파일이 남을 수 있다. Windows의 닫을 때 삭제 동작은 실측하지 않았다.
- 요청별로 메모리에서 생성한 256비트 키와 AES-GCM을 사용한다. 256 KiB 단위로 오프셋을 nonce에 넣고 예상 전체 길이를 추가 인증 데이터에 넣는다. 각 구간에 인증 태그 16바이트를 추가한다. 체크섬과 선언 길이를 검증한 뒤 쓰기 트랜잭션 안에서 각 구간을 인증하고 DB에 기록한다. 인증 실패 시 트랜잭션 전체를 취소한다. 네트워크 수신 중에는 DB 쓰기 잠금을 유지하지 않는다. 중단한 한 요청의 임시 파일은 재사용할 수 없다. 성공한 멀티파트의 이전 파트는 재개할 수 있다.
- 임시 파일 암호화는 평문 모드의 최종 DB를 보호하지 않는다. 운영에서는 SQLCipher 프로필과 TLS를 사용하고 스왑, 코어 덤프와 데이터 디렉터리 접근을 제한한다. 버킷별 AES256 설정은 [본문별 암호화](#버킷의-기본-암호화와-쓰기-정책)를 켠 경우에만 쓸 수 있다. DB·WAL·임시 파일이 같은 볼륨을 사용하므로 공간을 함께 계획한다. 메모리 기반 파일시스템은 프로세스 RSS 외에도 임시 파일만큼 메모리를 소비할 수 있다.
- `--check-write`의 `scratch_bytes`는 단일 네트워크 PUT의 예상 임시 파일 크기다. 32 MiB 이하면 0이다. `estimated_required_bytes`에 이 값이 포함된다. 복사나 멀티파트 완료에는 이 임시 파일이 필요 없다. 대형 수신 전 임시 공간이 부족하면 503을 반환한다. 여유 공간 설정이 양수면 게시 비용까지 먼저 검사하고, 수신 후 쓰기 직전에 임시 파일을 이미 반영한 가용량으로 다시 검사한다. 실제 공간을 따로 예약하지 않는다.
- [회귀 시험](../tests/large_put.py)은 지연 전송 중 추가 대형 요청 거부와 소형 읽기·쓰기, 한도 초과, 잘못된 다이제스트, 조건 실패, PUT, 파트 교체 및 CopyObject 도중 강제 종료와 재시작, 보존 중인 버전의 삭제 거부를 검사한다.

## SDK 간 보존 검증

[Go](../tests/go/retention.go)와 [Java](../tests/java/Hybrid.java)는 각각 별도의 하이브리드 TLS 서버에서 기본 COMPLIANCE 하루를 적용하고 생성된 버전의 보존을 이틀로 연장한다. 우회 헤더로 한 시간 단축을 시도해 403과 기존 만료 시각 유지를 확인한다. 법적 보존 적용 후 버전 삭제도 거부한다. [boto3 복원 검사](../tests/batch_hybrid.py)가 종료한 암호화 DB의 사본에서 본문·보존 기한·법적 보존·버전 수를 대조한다. 이 검증은 스토리지 호스트의 관리자 권한으로 파일을 교체하는 경우까지 막지 못한다.

## 버킷이 지정된 사용자의 역할 검사

[역할별 시험](../tests/scope_denials.py)은 버킷 이름이 해당 사용자의 허용 목록에 있는 상태에서 역할상 금지된 작업을 요청한다. S3 관리자 키로는 같은 작업에 대해 없는 버킷이나 업로드를 요청한다. 두 키의 오류 상태와 작업별 감사 기록, 원래 본문·주석·버전·진행 중 파트의 보존을 대조한다. 버킷을 새로 만드는 요청과 전체 버킷 나열은 별도의 범위 밖 시험에 포함한다.

| 역할 | Python 거부 확인 | JavaScript·Go·Java 각각 거부 확인 |
| --- | ---: | ---: |
| reader | 105 | 101 |
| writer | 92 | 88 |
| backup | 91 | 87 |
| object_manager | 90 | 86 |
| replica_reader | 108 | 104 |
| replica_writer | 108 | 104 |
| evidence_reader | 117 | 113 |
| evidence_publisher | 116 | 112 |
| event_consumer | 113 | 109 |

[확장 검사](../CONTRIBUTING.md#임시-자격-증명-확장-검사)에서는 이 표의 직접 호출 3,652건과 미할당 버킷 등 범위 밖 요청 464건을 장기 키, GetSessionToken 키, AssumeRole 키로 각각 대조했다. 관리자 비교 요청은 장기 키만 사용한다. 임시 키 발급 시 감사 응답에 기록한 지문으로 실제 403 응답을 대조하고 발급용 키로 잘못 거부된 요청이 없음을 확인한다.

[발급 한도 시험](../tests/session_limits.py)은 한 사용자와 서버 전체에 각각 한 자리만 남긴 뒤 8개 요청을 동시에 시작한다. 각 경쟁에서 1개만 성공했다. 추가 발급도 거부했고 최초·마지막 발급 키는 모두 기존 본문을 읽었다. 장기 운영 중의 자원 사용량은 별도 측정이 필요하다.

세 가지 인증 방식의 합계는 직접 호출 거부 12,348건이다. JavaScript·Go·Java에서 [구형 작업 변환](compatibility.md)을 거친 360건(4개 작업 × 10개 범위 × 3개 SDK × 3가지 인증)을 더하면 12,708건이다. 관리자 비교 요청은 이 합계에서 제외했다. 이 표는 SDK 요청 수다. Python의 이전 수명주기·알림 API 네 개는 같은 서버 작업에 대응하더라도 각각 한 번으로 센다. 전환 기록용 두 역할은 허용된 버킷에서도 일반 객체와 범위가 지정되지 않은 요청을 거부했다. 허용된 해시 키와 버전 ID의 성공은 [보관 시험](adoption.md#보관-전용-계정과-조건부-쓰기)에서 별도로 확인했다. 리소스별 조건이 있는 GetPart, 특정 알림의 수신·삭제, 같은 버킷의 다른 사용자 업로드에는 개별 시험을 사용한다. 네 SDK의 모든 허용 동작과 정책 조합을 증명하지 않는다.

## 전송 키와 DB 키의 복구 검증

[전송 키 교체](standby.md#전송-인증-키의-계획-교체)는 세대별 HMAC을 바꾼다. KMS·HSM 재래핑은 같은 DB 키를 보호하는 상위 키를 바꾼다. DB 키 자체를 교체할 때는 별도 암호화 사본과 새 전체 세대가 필요하다.

[공통 보관소 시험](../tests/provider_archive.py)은 기존 공급자 설정으로 암호화 사본을 만들고 인증된 전송으로 수신한다. [루프백 KMS](../tests/kms_local.py)와 [SoftHSM](../tests/softhsm.py)에서 과거 키 봉투를 사용할 수 없게 한 뒤 새 봉투로 최신 세대와 [이전 세대](standby.md#이전-세대-격리-복원)를 각각 복원했다. 두 DB의 해시와 이전 시점의 법적 보존을 대조했다. KMS 모의 서버 중지와 HSM 봉투 변조 시에는 공급자 오류가 발생하고 복원 DB가 공개되지 않았다. 실제 클라우드 권한·물리 장비·장애 전환은 별도 인수 대상이다.

## 쓰기 전 여유 공간 점검

Unix에서 서버를 시작할 때 `CUTIE_RESERVE_MIB=1024`처럼 설정한다. Compose에도 전달된다. 기본값 0은 새 검사를 끈다. 음수, 소수와 바이트 환산 범위 초과는 기동 시 거부한다. 운영 환경의 WAL 증가량과 복구 작업의 공간을 측정한 뒤 정수 MiB를 결정한다.

- 쓰기 잠금 안에서 단일 PUT, 서버 복사, 멀티파트 생성·파트 전송·파트 복사·완료, 버전 관리 최초 활성화와 인벤토리 보고서 발행을 확인한다. 인증과 권한 확인을 거친 요청의 예상 공간이 부족하면 HTTP 503 `ServiceUnavailable`로 거부한다. 기존 버전 활성화 검사는 옵션을 끈 경우에도 유지한다.
- 저장할 본문 크기에 현재본과 이력본 수를 곱한다. 완료 전 파트는 한 벌만 계산한다. 여기에 페이지 비용 25%를 올림해 더하고 DB와 WAL 두 벌, 고정 4 MiB, 아직 DB 파일에 반영되지 않은 증가분과 설정한 여유 공간을 합한다. 기존 페이지 재사용은 가정하지 않는다. 전송을 다 받은 뒤 거절할 수도 있다.
- 읽기, 업로드 취소, 삭제, 보존 변경, 접근 로그와 알림 등은 이 검사로 차단하지 않는다. 이 작업도 디스크를 쓸 수 있다. 상태 확인 경로의 200은 프로세스 생존만 뜻한다. 파일시스템 할당량, 다른 프로세스의 쓰기, 별도 감사 볼륨과 실제 WAL 고갈은 따로 감시한다.
- 관리자 콘솔에서 가용량과 설정값을 확인한다. 활성화한 경우 인증된 `/_cutie/metrics`의 `cutie_data_available_bytes`는 볼륨 가용량이며 측정 실패 시 NaN이다. `cutie_write_reserve_bytes`는 설정량, `cutie_write_reserve_rejections_total`은 기동 이후 검사에서 거절한 횟수다. 이력 전환과 인벤토리 발행 거절도 포함한다.
- 대형 요청은 본문 수신 전에 예상 비용을 등록한다. 예약에는 암호화 임시 파일과 여유 공간 검사 대상인 DB·WAL 증가분이 포함된다. 파트 복사는 임시 파일 비용이 없다. 수신 도중 다른 요청의 예상 비용과 중복해 계산한 실제 사용량이 있으면 보수적으로 거부할 수 있다. 쓰기 직전에는 자신의 예약을 빼고 실제 여유 공간에서 다시 검사한다. 예약은 디스크 공간을 물리적으로 선점하지 않는다.
- `cutie_large_write_limit`와 `cutie_large_writes_active`는 슬롯 한도와 사용 건수다. `cutie_large_write_budget_bytes`는 현재 예약 합계이며 공통 여유 공간을 제외한다. 슬롯 한도 초과는 `cutie_large_write_throttled_total`로 집계한다. 이때는 503 `SlowDown`을 받는다. 여유 공간 부족에 따른 503 `ServiceUnavailable`과 구별한다. 두 값은 재시작하면 초기화된다.

다음 명령은 기존 버킷에 256 MiB 객체를 기록할 때의 공간을 읽기 전용으로 추정한다. 예시의 프로필과 데이터 경로를 실제 설치 경로로 바꾼다. 서버와 같은 여유 공간 설정 및 DB 키가 필요하다. S3 관리자 키는 필요 없다.

```sh
CUTIE_DATA=/data CUTIE_SECURITY_FILE=/secure/profile.json CUTIE_RESERVE_MIB=1024 \
  ./cutie-storage --check-write archive 268435456
```

`sufficient`가 거짓이면 0 이외의 종료 코드와 `shortfall_bytes`를 반환한다. 객체별 크기 한도, 권한과 업로드 전체의 누적량은 별도다. 503이 반복되면 쓰기 재시도 빈도를 줄이고 여유 공간을 확보한다. DB와 WAL을 직접 지우지 않는다. 기존 파트 번호와 ETag를 대조하고 취소 여부를 확인한 후 재개한다. [대기 서버의 복원 공간](standby.md#대기-서버-공간-계획)도 별도로 확인한다.

## 버킷 태그 정책의 복구

[버킷 태그 조건](bucket-controls.md#버킷-태그로-객체-접근-제한)을 사용하기 전에 현재 정책, 태그, 암호화 DB와 키 공급자 설정을 복구 가능한 상태로 보관한다. 버킷 태그를 변경할 수 있는 관리자는 객체 접근 범위를 바꿀 수 있다. S3 Control 쓰기에는 계정 번호에 맞는 호스트와 서명된 계정 헤더가 필요하다. 읽기 전용 대기 사본에서 변경을 거부한다. 감사 로그에는 설정 본문과 삭제 키 쿼리의 SHA-256을 기록한다. 값의 후보가 적으면 해시로도 내용을 추정할 수 있으므로 감사 로그 접근을 제한한다.

ABAC를 켜면 기존 bucket_settings 테이블에 버킷 태그 집합의 SHA-256을 기록한다. 태그 변경과 해시 갱신은 함께 커밋된다. 객체 요청은 해당 작업이 읽은 DB 상태에서 조건을 평가한다. 진행 중인 다운로드는 취소되지 않는다. 멀티파트 완료 시 조건을 다시 검사한다. 이미 저장된 버전의 보존 설정과 법적 보존은 그대로 적용된다.

기존 DB에서 설정이 없으면 Disabled로 시작한다. 활성화 후 이전 바이너리로 같은 DB를 열지 않는다. 이전 버전은 새 정책 조건과 변경 제한을 이해하지 못한다. 되돌릴 때는 일관된 이전 백업과 그 시점의 키를 별도 경로에서 복원하고 이후 쓰기를 대조한다.

서버는 정책 파싱 실패, 정책이 요구하는 활성 상태 누락, 활성 상태의 태그 해시 불일치가 있으면 기동을 중단한다. 중지한 사본에서 `--check-all`과 버킷별 `--check-bodies`로 범위를 확인하고, 정상 백업을 격리 복원한 후 정책과 태그 및 실제 거부 응답을 대조한다. 불일치 상태에서는 암호화 사본 공개도 거부한다. 이 검사는 일관성 검사다. DB 전체에 쓰기 가능한 운영자가 정책과 해시를 함께 교체하거나 삭제하는 상황까지 탐지하지 못한다.

## 조건부 변경과 복구 권한 분리

[조건부 쓰기·삭제 정책](bucket-controls.md#조건부-쓰기와-삭제-요구)은 SDK가 보낸 대상 조건을 실제 저장 시점에 검사한다. ETag는 버전 ID와 다르므로 같은 내용으로 재생성된 객체를 항상 구분할 수는 없다. 보존할 데이터에는 버전 관리와 Object Lock을 함께 적용한다. 정책을 바꿀 수 있는 관리자의 작업과 외부 복구 계정은 분리한다.

[암호화 구간 발급](sealed-versions.md#암호화된-구간만-전달하기)과 [분할 운송](sealed-versions.md#여러-운송-파일로-나눠-복구하기)은 서로 다른 권한을 전달한다. 한 구간만 제공할 때는 그 구간 전용 마스터 키를 사용한다. 분할 운송용 마스터 키로는 같은 키 아래의 모든 구간을 복호화할 수 있다. 원본과 동일한 키로 구간을 발급하거나 결합하는 작업은 거부한다. 파일의 암호화와 출처 정보는 수신자 호스트의 삭제 방지, 관리자 감사 또는 업무 승인을 대신하지 않는다. 복구한 평문과 재개용 임시 파일을 모두 접근 통제된 암호화 볼륨에 둔다.

복구용 마스터 키에는 로컬 파일 또는 키 공급자 명령을 사용할 수 있다. 구간 파일은 전체 버전과 별도의 HKDF 용도 문자열을 사용한다. 파일의 이름, 암호문 해시, 인수한 매니페스트 해시와 키 보관 위치를 별도 기록한다. 구간 파일 설정으로 운영 DB의 암호화 모드가 바뀌지 않는다.

## 버전 묶음의 접근 범위와 검증

[버킷 본문 대조](sealed-versions.md#버킷의-모든-본문-버전-대조)는 버전 관리 버킷의 삭제 마커 아래에 남은 과거 본문까지 읽는다. 서비스의 읽기 전용 사용자에게 사본 키나 묶음 키를 제공하지 않는다. 버킷 단위 발행과 대조는 사본 키와 전달 키가 같으면 거부한다. 기존 수동 선택 명령에서는 운영자가 별도 키를 준비해야 한다. 키 교체 후 새 매니페스트를 독립적으로 보관하고 원본 사본에 다시 대조한다. 이전 파일과 키는 자동 폐기되지 않는다.

[묶음 키 교체 검증](sealed-versions.md#묶음-키-교체-검증)에는 이전 키와 새 키에 모두 접근할 수 있는 격리된 작업 환경을 사용한다. `--verify-version-set-rotation`은 두 묶음에서 동일한 레코드를 동일한 순서로 읽는지 검사한다. 외부 키로 같은 마스터 키를 다시 감싼 경우는 거부한다. 검증 전에 이전 키를 폐기하면 비교할 수 없다. 1,000건을 초과하면 페이지 파일까지 보관하고 복구 호스트의 도구를 먼저 갱신한다.

`--recover-from-set`은 입력 묶음 전체를 검증한 뒤 지정한 한 버전을 평문으로 기록한다. 묶음 키 자체에 한 건만 읽는 제한은 없다. 별도 사본과 해시가 없으면 누군가 정상적으로 발행한 부분 목록을 수신자가 완전한 버킷 이력으로 오인할 수 있다. 발행자가 확인한 본문 수와 해시를 신뢰할 수 있는 경로로 전달하고 수신 기록과 대조한다.

## 미완료 파트 암호화와 키 교체

SQLCipher를 사용하는 서버에서 미완료 멀티파트 업로드에 파트별 인증 암호화를 추가할 수 있다. 기본값은 기존 DB 형식을 유지한다. **활성화는 영구적인 형식 변경이다.** 적용 전 별도 백업을 보존하고 복구를 시험한다. 기존 스냅샷과 구형 바이너리를 보관한다. 업그레이드 이후의 새 쓰기는 이전 사본에 들어 있지 않다.

### 적용 범위

- UploadPart와 UploadPartCopy로 기록한 파트마다 32바이트 난수 키를 새로 만든다. 같은 번호에 같은 데이터를 다시 전송해도 키를 재사용하지 않는다. AES-256-GCM으로 256 KiB씩 암호화하며 12바이트 nonce는 해당 키 안에서 프레임 번호로 구분한다. 16바이트 인증 태그는 본문과 분리한다. 빈 파트에도 태그 한 개를 기록한다.
- 버킷과 키, 업로드 ID, 파트 번호, 길이, ETag, 체크섬, 사용자 메타데이터, 업로드 소유자, 태그와 보존 설정을 인증 데이터에 포함한다. GetPart는 범위 요청도 먼저 파트 전체를 확인한다. 완료 시 복호화와 기존 체크섬 검사를 통과한 데이터만 조립한다. 키, 태그와 본문 변경을 한 트랜잭션에서 처리한다.
- 키와 태그는 같은 SQLCipher DB에 저장한다. DB 키가 있는 사람은 파트 키에도 접근할 수 있다. KMS와 HSM은 DB 키 보호에 사용한다. 이 기능은 DB 키 유출 이후의 기밀성이나 관리자가 과거 사본 전체를 되돌리는 공격에 대한 방어를 제공하지 않는다.
- 완료·취소 시 미완료 파트와 키 행을 삭제한다. WAL, 이전 스냅샷, 백업 매체의 물리 삭제를 보장하지 않는다. 파트 암호화만 켜면 완성 객체와 이전 버전은 기존 SQLCipher 보호를 사용하며 SSE 요청은 거부한다.
- 파트를 쓴 뒤 커밋 전에 같은 DB 트랜잭션 안에서 한 번 더 읽고 암호화한다. 본문 크기는 유지되지만 WAL, CPU와 쓰기 시간이 증가할 수 있다. 운영 장치의 여유 공간과 처리량을 별도로 측정한다.

### 신규 서버나 미완료 파트가 없는 서버

TLS와 DB 키를 설정한 서버 프로필로 시작한다. Compose를 사용하면 보안 오버라이드의 cutie 서비스 환경에 `CUTIE_SEAL_PARTS: "1"`을 추가한다.

```sh
CUTIE_DATA=/srv/cutie CUTIE_SECURITY_FILE=/secure/profile.json \
  CUTIE_SEAL_PARTS=1 ./cutie-storage
```

평문 DB 또는 이미 저장된 미암호화 파트가 있으면 활성화를 거부한다. 기존 업로드를 중단하지 않고 전환하려면 아래 사본 전환을 사용한다. 활성화 후 환경변수를 생략해도 보호가 유지된다. `0`은 허용하지 않는다. 이전 커밋 `75fc8fe`의 서버가 변환된 DB를 열지 못하도록 시작 시점과 파트 쓰기에 트리거를 추가했다. 트리거를 삭제하지 않는다. 형식 변경 뒤에는 새 전체 스냅샷부터 증분 체인을 시작한다.

### 미완료 파트가 있는 서버와 정기 교체

1. 쓰기를 멈추고 원본 서버를 종료한다. 원본과 대상에 [DB 키 전용 프로필](#복구-작업의-최소-권한)을 준비한다. 키 공급자의 이름만 바꾸면 실제 DB 키는 같을 수 있다. 두 키가 같으면 교체를 거부한다.
2. 보호된 로컬 볼륨에 새 경로를 지정한다. 아래 예시는 작업 후 남길 공간을 1 GiB로 설정한다. 사본과 롤백 저널을 함께 고려해 repack 추정치를 사용한다. 원본은 현재 지원하는 SQLCipher DB여야 한다.

```sh
export CUTIE_DATA=/restore/next
export CUTIE_SECURITY_FILE=/secure/new-db.json
export CUTIE_RECOVERY_RESERVE_MIB=1024
src=/backup/stopped/cutie.db
./cutie-storage --check-recovery repack "$src"
./cutie-storage --rotate-part-keys "$src" /secure/old-db.json
./cutie-storage --verify-part-rotation "$src" /secure/old-db.json
./cutie-storage --check-all
```

3. 원본과 내보낸 사본을 대조한 뒤 사본의 각 파트에 새 키를 발급한다. 전환 중인 파트가 기존 형식이면 최초 암호화하고, 이미 암호화되어 있으면 인증 후 교체한다. 발행 전 파트별 키 변경, 복호화한 전체 바이트, 나머지 테이블 데이터와 보존 상태를 재검증한다. 출력 영수증의 SHA256을 독립적으로 보관한다. 중단된 `cutie.encrypting` 파일을 서비스에 연결하지 않는다.
4. `--check-all`에서 `verified=true`와 `sealed_parts_v1`을 확인한다. 이 필드는 암호화가 활성화된 DB의 미완료 파트 수다. 값이 0이면 활성화 상태에서 미완료 파트가 없는 경우다. 이 빌드에서 필드가 빠졌다면 기존 형식이다.
5. 두 DB 모두 정지한 상태에서 `--verify-part-rotation`으로 다시 대조한다. 파트 수가 0개라면 실제 파트의 교체 여부를 검증할 표본이 없다. 서비스 기동 후에는 정책과 업로드 상태가 달라질 수 있다. 전환 전에 별도 시험 사본에서 GetPart와 완료·보존을 검증한다.

`--rotate-key`는 기존 파트 키를 유지하면서 바깥 DB 키를 교체한다. 미완료 파트 키까지 교체하려면 `--rotate-part-keys`를 사용한다. 일반 `--verify-copy`는 내부 암호문과 키가 바뀐 사본을 동일한 복제본으로 판단하지 않는다. [검증 결과와 남은 범위](adoption.md#미완료-파트의-키-수명)를 참고한다.

## 완료 객체와 버전의 암호화

SQLCipher 프로필을 준비한 뒤 새 저장소의 첫 기동에 `CUTIE_SEAL_BODIES=1`을 지정한다. 보안 Compose 파일도 이 변수를 전달한다. 별도로 `CUTIE_SEAL_PARTS`를 설정할 필요가 없다. 평문 서버, 기존 본문·이력·진행 중 업로드가 있는 구형 DB의 즉석 변환, 1 이외의 설정값은 거부한다. 활성화 상태는 DB에 남으며 환경 변수를 지워도 유지된다.

- 모든 버킷에서 새 본문은 자동으로 암호화한다. PutObject, CopyObject, CreateMultipartUpload에서 서명한 `x-amz-server-side-encryption: AES256`도 받는다. GET·HEAD에는 이 요청 헤더를 보내지 않는다. 관리자는 GetBucketEncryption으로 AES256을 확인할 수 있다. 이전 모드에서는 이 조회와 AES256 요청에 501을 반환한다. 새 PUT의 SSE-KMS 설정과 이중 암호화는 지원하지 않는다. SSE-C는 아래 고객 제공 키 절을 본다. 기존 객체에는 [관리자 키 변경](compatibility.md#객체-키-변경)을 별도로 적용할 수 있다.
- 현재 본문, 각 보존 버전, 미완료 파트마다 별도의 난수 키로 AES-256-GCM을 적용한다. 256 KiB 단위로 인증하며 빈 본문에도 인증 태그가 있다. 본문에 버킷, 키, 길이, ETag, 수정 시각, MIME과 메타데이터를 묶고 이력에는 버전 ID와 보존 상태도 묶는다. 보존 변경은 이전 본문을 인증하고 새 키로 다시 쓰므로 큰 버전은 쓰기 시간과 WAL 여유를 확인한다.
- 키와 인증 태그는 같은 SQLCipher DB의 별도 테이블에 보관한다. 별도 공급자 키로 보호하지 않은 객체는 DB 키와 파일을 함께 탈취하면 본문도 읽을 수 있다. 키 공급자 명령은 DB 키를 공급한다. 객체 키별 HSM 격리나 외부 KMS 호출은 없다. 행 삭제 후에도 WAL, 기존 세대와 백업 매체에 사본이 남을 수 있다.

### 기존 SQLCipher DB 변환 및 재교체

쓰기를 멈추고 원본과 이전 키로 복원할 수 있는 백업을 확보한다. 다른 DB 키를 사용하는 새 프로필과 비어 있는 전용 경로를 준비한다. 원본과 출력의 디스크 여유를 점검한다. 다음 작업은 원본 서버가 정지한 상태에서 실행한다.

```sh
export CUTIE_DATA=/srv/cutie-new
export CUTIE_SECURITY_FILE=/secure/new.json
./cutie-storage --rotate-body-keys /srv/cutie-old/cutie.db /secure/old.json
./cutie-storage --verify-body-rotation /srv/cutie-old/cutie.db /secure/old.json
./cutie-storage --check-all
```

검증 명령은 원본과 논리 내용을 대조하고 키 교체를 검사한다. 전체 검사에서 `verified`와 `sealed_live_v1`, `sealed_history_v1`, `sealed_parts_v1` 건수를 확인한다. 삭제 마커는 암호화 본문 수에서 제외한다. 보존 버전 읽기와 진행 중 업로드 재개를 격리 사본에서 시험하고 새 전체 스냅샷을 만든 뒤 증분 전송을 시작한다.

기존 `--rotate-key`는 DB 키만, `--rotate-part-keys`는 DB와 미완료 파트 키만 바꾼다. 전체 교체에는 위 명령을 다시 사용한다. 이전 바이너리로 새 DB를 열 수 없다. 전환 후 쓰기를 받기 전에 문제가 생기면 원본과 이전 키로 복귀한다. 이후에는 신규 쓰기 유실 위험이 있으므로 먼저 양쪽 세대를 보존하고 차이를 대조한다.

## 버킷의 기본 암호화와 쓰기 정책

[본문별 암호화](#완료-객체와-버전의-암호화)가 활성화된 SQLCipher 저장소에서 관리자가 버킷마다 AES256 규칙을 설정할 수 있다. 기존 모드에서는 세 API 모두 501을 반환한다. 관리자도 읽기 전용 대기 서버에서는 설정을 바꿀 수 없다.

| 동작 | 결과 |
| --- | --- |
| GetBucketEncryption | AES256과 SSE-C 차단 여부(SSE-C 또는 NONE)를 반환한다. 명시적으로 설정한 버킷에는 `BucketKeyEnabled: false`도 표시한다. |
| PutBucketEncryption | 단일 AES256 규칙을 적용한다. 이후 PUT·복사·멀티파트에서 새로 저장하는 현재 본문과 이력, 업로드 파트를 커밋 전에 다시 열고 모든 프레임을 인증한다. 실패하면 해당 트랜잭션을 취소한다. |
| DeleteBucketEncryption | 명시적 규칙과 위 추가 검사를 해제한다. 기본 AES256은 유지하고 SSE-C는 다시 차단한다. 이미 저장한 버전, 파트, 키와 버킷 정책은 바뀌지 않는다. |

추가 검사는 쓰기 트랜잭션 안에서 암호문과 인증 태그의 연결을 검사한다. 디스크에 기록한 뒤 전원을 끊고 다시 읽는 검사는 별도로 해야 한다. `BucketKeyEnabled`는 KMS 기능이므로 true는 허용하지 않는다. `BlockedEncryptionTypes`를 생략하거나 `{"EncryptionType":["SSE-C"]}`로 지정하면 SSE-C 쓰기를 403으로 막는다. 새 버킷의 기본값도 차단이다. `{"EncryptionType":["NONE"]}`이면 SSE-C 쓰기를 받는다. KMS 키 지정과 다른 알고리즘은 501로 거부한다. 다시 차단해도 이미 저장한 SSE-C 객체는 키로 읽을 수 있다.

다음 예시는 검증용 버킷에만 적용한다. 신뢰할 CA 인증서와 관리자 프로필을 사용한다. 암호화 설정의 요청 본문 해시는 감사 로그의 `configuration_body_sha256`에 남는다.

```sh
aws --endpoint-url "$ENDPOINT" s3api put-bucket-encryption --bucket "$BUCKET" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
aws --endpoint-url "$ENDPOINT" s3api get-bucket-encryption --bucket "$BUCKET"
```

### 암호화 요청을 의무화하기 전

기본값으로 자동 암호화하면 기존 클라이언트는 별도 헤더를 보낼 필요가 없다. 규정상 요청에 알고리즘까지 명시해야 한다면 먼저 모든 쓰기 클라이언트를 변경한다. 예를 들어 AWS CLI의 `aws s3 cp`에는 `--sse AES256`을 추가한다. 기존 파일을 재암호화할 필요는 없다.

정지한 사본과 해당 DB 키 전용 프로필로 다음 검사를 실행한다. 이 명령은 버킷 본문과 버전, 미완료 파트를 읽어 검사하며 객체 이름이나 업로드 ID를 출력하지 않는다. 검사 시간은 전체 본문 크기에 따라 달라진다.

```sh
export CUTIE_DATA=/srv/cutie-check
export CUTIE_SECURITY_FILE=/secure/check.json
./cutie-storage --check-encryption "$BUCKET"
./cutie-storage --check-encryption "$BUCKET" --require-explicit-uploads
```

- `verified`는 사본의 검증 결과다. `verified_bytes`에는 현재 본문과 보존 이력의 바이트가 각각 포함된다. `authenticated_readback`은 쓰기 시 추가 검사를 적용하는지 나타낸다. `--check-all`은 명시적 규칙을 둔 버킷이 있으면 `explicit_aes256_buckets`에 그 수를 표시한다.
- `uploads_without_explicit_aes256`은 시작할 때 AES256을 명시했다는 기록이 없는 업로드 수다. 파트가 없는 세션과 이전 바이너리에서 시작한 세션도 포함한다. 두 번째 명령은 한 건이라도 있으면 실패한다. 버킷 전체를 검사하므로 정책의 대상 접두사보다 넓을 수 있다. 기존 업로드를 소유자가 완료하거나 재시작하도록 조율하고, 전환 직전 신규 쓰기를 멈춘 상태에서 최신 사본을 다시 확인한다.
- 다음은 `finance/inbox/`에만 적용하는 Deny 문이다. PutBucketPolicy는 문서 전체를 교체하므로 기존 문서의 Statement 목록에 병합한다. 요청에 헤더를 추가할 수 없는 로그·알림·인벤토리의 내부 전달 경로는 제외한다.

```json
{
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:PutObject",
  "Resource": "arn:aws:s3:::finance/inbox/*",
  "Condition": {
    "StringNotEquals": {"s3:x-amz-server-side-encryption": "AES256"}
  }
}
```

이 조건 키는 `s3:PutObject` 작업에 한해 StringEquals·StringNotEquals의 단일 AES256 값과 Null의 단일 문자열 true·false를 처리한다. 일반 PUT과 대상 복사는 서명된 요청 값을 검사한다. 멀티파트는 시작 시 명시 여부를 서버가 발행하는 업로드 ID에 기록한다. 이후 소유권과 ID를 대조한 뒤 파트 쓰기·복사와 완료에서 최신 정책을 다시 평가한다. 클라이언트는 ID 자체를 해석하거나 변경하면 안 된다. 정책으로 거부된 요청은 기존 파트를 삭제하지 않는다.

56bf502에서 만든 암호화 DB를 그대로 읽을 수 있다. 이전 바이너리는 새 조건 키를 해석하지 못해 해당 정책이 있는 DB의 시작을 거부할 수 있으며, 버킷별 추가 인증을 수행하지 않는다. 다운그레이드 전에는 두 세대와 키를 보존하고 새 쓰기의 유실 가능성을 확인한다.


### 고객 제공 키(SSE-C)

클라이언트가 요청마다 256비트 키를 보내는 방식이다. 서버는 그 키로 객체별 본문 키를 한 번 더 감싼다. 고객 키와 그 MD5는 저장하지 않는다. 키를 잃으면 객체를 읽을 수 없다. 버킷에서 먼저 SSE-C를 허용한다.

```python
key = os.urandom(32)
s3.put_bucket_encryption(Bucket="vault", ServerSideEncryptionConfiguration={"Rules": [{
    "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
    "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]}}]})
s3.put_object(Bucket="vault", Key="report", Body=b"...", SSECustomerAlgorithm="AES256", SSECustomerKey=key)
s3.get_object(Bucket="vault", Key="report", SSECustomerAlgorithm="AES256", SSECustomerKey=key)
```

| 요청 | 결과 |
| --- | --- |
| 키 없이 GET·HEAD | 400 InvalidRequest |
| 다른 키로 GET·HEAD | 403 AccessDenied |
| 일반 객체에 키를 보냄 | 400 InvalidRequest |
| 키 없이 덮어쓰기·삭제 | 허용 |

- 본문별 암호화(`CUTIE_SEAL_BODIES=1`)를 켠 기본 엔진에서 PutObject, GetObject, HeadObject만 지원한다. 버전 관리·디렉터리 모드 버킷, 멀티파트, 복사 원본, 이름 변경은 거부한다. SSE-C 객체가 있는 버킷은 버전 관리를 켤 수 없다. stripe-v1은 버전 관리 버킷에서도 지원하며, 복사와 멀티파트는 MinIO 호환 모드에서 지원한다.
- 스크럽은 키가 없어 SSE-C 본문을 건너뛴다. 오프라인 본문 키 교체(`--rotate-body-keys`)와 아카이브 비교 도구도 SSE-C 객체가 있으면 실패한다. 스냅숏과 백업은 암호문 그대로 복사한다. [시험](../tests/sse_c.py)은 3 MiB 범위 읽기, 잘못된 키, 재시작과 로그에 키가 남지 않는지 확인한다.

## 쓰기 승격의 신뢰 경계

[수동 전환 절차](standby.md#외부-승인을-요구하는-수동-전환)에서 `writer_guard.promotion`을 지정한 후보는 서비스 포트를 열기 전에 복원한 DB를 확인하고 외부 승인을 요청한다. 로컬 잠금과 쓰기 세대가 먼저 일치해야 한다. 하드 링크, 심볼릭 링크, WAL·SHM·저널이 남은 DB, 고정한 SHA-256 불일치, 복호화와 전체 무결성 검증 실패를 거부한다. 서명 확인 후 DB 해시와 보조 파일을 다시 확인한다. 검사 중 경로, 프로필과 실행 파일을 임의 변경할 수 없도록 OS 권한을 제한한다.

- 명령은 절대 경로의 인자 배열로 실행한다. 서버 환경 변수는 전달하지 않고 PATH를 `/usr/bin:/bin`으로 지정한다. 프로필과 인자에 비밀 값을 넣지 않는다. 전체 명령 제한 시간은 1~300초다. 원격 보관소 전체를 검사하는 시간도 포함한다. 이 시간 안에 검사가 불가능하면 전환이 중단된다.
- 표준 입력은 공백 없는 JSON 한 줄과 LF다. 키 순서는 `nonce`, `previous_writer`, `protocol`, `snapshot_generation`, `snapshot_sha256`, `stream`, `writer`, `writer_generation`이다. 프로토콜은 `cutie-promotion-v1`이고 매 기동마다 새 32바이트 난수를 소문자 16진수로 표현한다. 세대는 양의 정수이며 서버 이름과 스트림은 영문 대소문자·숫자·점·밑줄·하이픈 1~64자다.
- 응답은 입력 전체에 대한 Ed25519 서명 원본 64바이트, EOF와 종료 코드 0이 필요하다. 공개 키는 별도 경로에서 받은 32바이트의 소문자 16진수다. Ed25519는 기존 서명 방식이며 TLS의 하이브리드 키 교환과 별개다.
- 승인 서버는 전용 원장에 매번 새 파일을 만들고 이전 파일의 SHA-256을 포함한다. 최초 항목은 관리자가 신뢰하는 초기 상태다. 이후 Ed25519 서명은 요청 내용을 인증한다. 파일 연결과 끝부분 삭제는 **외부에 보관한 마지막 해시**로 대조한다. 최신 파일 자체에서 기준값을 다시 읽어 사용하면 삭제 탐지가 불가능하다. 서명은 차단 장치의 동작이나 최종 쓰기 반영을 직접 증명하지 않는다.
- 승인 서버의 전송 키, 서명 키, 외부 차단 장치와 독립 기록은 서로 다른 권한으로 관리한다. 키 파일 방식의 예제는 암호가 없는 전용 Ed25519 개인 키와 소유자 전용 파일 권한을 요구한다. 손상·유실·서명 키 유출 시 재초기화하지 말고 양쪽 쓰기를 동결한다. 승인 키 교체와 실제 장비 통합은 별도 검증이 필요하다.

기존 프로필의 동작과 DB 형식은 그대로다. 설정을 생략하면 외부 승인을 요구하지 않는다. 명시한 null은 거부한다. fec8c65에서는 이 필드가 있는 프로필을 읽을 수 없다. 이전 프로필로 재기동하면 차단을 우회할 수 있으므로 배포 권한과 자동 복구 설정도 함께 통제한다.

## 승인 원장의 이중 기록

승인 도구는 원장과 별도의 보조 원장을 동시에 잠그고 전체 서명, 체인과 외부에 고정한 직전 해시를 비교한다. 하나라도 열 수 없거나 일치하지 않으면 차단 확인과 서명 발급을 중단한다. 파일을 새로 만든 뒤 파일과 디렉터리를 각각 동기화하고 양쪽 기록을 다시 읽어 대조하기 전에는 서명을 전달하지 않는다. 저장 오류가 나도 먼저 쓴 기록을 자동 삭제하지 않는다.

`status`는 단일 원장 구조를 살펴보는 용도다. 외부에 보관한 검증 기준을 `status` 출력으로 대체하지 않는다. [서명 대조와 새 경로 복구](standby.md#승인-원장-이전과-불일치-복구)에 별도 권한을 부여한다. 두 원장 경로를 같은 호스트에 연결하므로 호스트 전체가 손상되는 경우를 대비해 독립된 변경 불가 기록이 여전히 필요하다.

## 스트림 본문과 서명

두 줄로 전달되는 Content-Encoding 중 한 값이 aws-chunked이고 다른 값이 단일 코딩인 스트리밍 PUT은 수신 순서대로 쉼표로 연결하고 SigV4를 검증한다. 서명 검증 전에 정렬하거나 전송 코딩을 제거하지 않는다. 체크섬이나 청크 서명이 적용된 스트림으로 디코딩된 경우에만 저장할 헤더에서 전송 코딩을 제거한다.

트레일러 없는 HMAC 서명 방식에서는 각 청크의 서명 검증과 별도로 프레임 경계와 서명된 마지막 0바이트 청크를 확인한다. 디코딩 길이만 일치해도 마지막 청크가 없으면 커밋하지 않는다. 전송 포장 여유는 8 KiB당 서명 프레임 96바이트, 일반 트레일러 방식 8바이트를 기준으로 계산한다. 설정한 본문 크기 상한은 그대로 적용한다.

## 길이 미상 요청의 수신 제한

HTTPS의 헤더 방식 SigV4로 요청한 PutObject와 UploadPart에 한해 HTTP chunked 입력을 제한적으로 수신한다. 길이를 알면 ContentLength를 지정한다. 길이를 모르거나 큰 파일은 SDK의 멀티파트 전송 기능을 권장한다.

- 본문 인증 전에 메모리로 수신할 수 있어 프로세스당 두 요청, 수신 시간 30초, 요청당 본문 32 MiB로 제한한다. 체크섬 프레임에는 별도 공간을 허용한다. 디코딩과 저장에 드는 메모리는 추가된다. CUTIE_PUT_MIB와 CUTIE_PART_MIB를 높여도 이 경로의 상한은 유지된다.
- UNSIGNED-PAYLOAD에서는 HTTP 본문의 실제 크기를 사용한다. TLS 외에 송신 측의 무결성 확인이 필요하면 체크섬을 제공한다. STREAMING-UNSIGNED-PAYLOAD-TRAILER에서는 전송 프레임의 길이를 합산하고 원본 프레임을 다시 디코딩해 체크섬을 검증한다. 데이터 프레임은 최대 65,536개다.
- x-amz-decoded-content-length가 요청과 서명 목록 양쪽에 없을 때만 서버가 계산한 값에 한해 서명 예외를 적용한다. 요청자가 보낸 헤더, 복사 요청, 청크별 HMAC 서명, 서명 URL에는 이 예외를 적용하지 않는다. AWS의 서명 스트리밍 규칙과 구분되는 로컬 확장이다.
- 슬롯이 차면 503 SlowDown을 반환한다. 수신 단계에서 거절한 요청은 인증 전이므로 감사 기록에 확인된 사용자가 없다. [격리 시험](../tests/unknown_length.py)에서 느린 두 업로드가 진행되는 동안 헬스체크와 HEAD가 응답했다. 잘못된 키, 서명에서 누락되거나 전송 중 제거된 길이, 복사 헤더 추가, 손상된 체크섬, 잘린 프레임과 초과 데이터를 거부했다. 읽기 계정의 객체 및 파트 쓰기 거부는 감사 기록에서도 확인했다.

## 전송 미완료 시 승인 제한

[전송 재개](standby.md#끊긴-전송-재개)를 사용하면 수신 계정이 암호화된 중간 파일과 매니페스트를 보관한다. 아카이브의 배타 잠금 안에서 같은 전송 키와 스트림, 세대, 부모 해시, 저장 길이, 앞부분 해시와 토큰 인증을 검사한다. 전송 키는 DB 키와 분리한다. 토큰은 전송 내용을 암호화하지 않으며 작업 정보와 진행 위치가 드러날 수 있다. 신뢰하는 운영자만 인증된 경로로 전달한다.

- 수신 측은 다른 파일에 연결된 중간 DB, 변경된 앞부분과 진행 길이가 다른 토큰을 거부한다. 토큰에는 만료 시간이 없다. 중간 상태가 그대로라면 같은 재시도를 사용할 수 있다.
- 전송 중단 후에도 이전에 검증한 복원 지점은 별도 경로로 복원할 수 있다. `.incoming-resume`이 남은 상태에서 [외부 승인 도구](../tools/promotion_authority.py)는 승인 서명을 발급하지 않는다. 전송 키 교체 역시 수신 완료 후 진행한다. 이 제한은 실행 중인 원본의 쓰기를 차단하거나 이미 발급된 권한을 철회하지 않는다.
- 전체 읽기, 전송 종료, 바이트 대조와 DB 검사를 마쳐야 세대를 공개한다. 진행 중인 사본은 일반 DB로 기동하지 않는다. 이전 승인 도구에는 이 보호가 없으므로 수신기와 승인 도구를 함께 교체한다.

[수신 영수증](standby.md#수신-영수증과-세대-차이)은 전송 키를 공유하는 양쪽이 생성할 수 있다. 독립된 제삼자 증명이나 쓰기 승인으로 사용하지 않는다. 이 검사는 수신 목록과 DB의 SHA256을 대조한다. 복구 키의 현재 사용 가능 여부와 실제 복원은 별도 시험한다.

## 복원 기록과 승인 조건

[복원 시험](standby.md#복원-시점과-시험-경과-시간-점검)에서 생성한 두 JSON 파일은 전송 키로 HMAC 인증한다. 스트림, 세대, 사본 해시와 길이를 대조하고 복원 기록은 생성 기록 원문 전체의 SHA256에 연결한다. 공백이나 줄바꿈도 바꾸지 않는다. 소유자 전용 파일을 사용하고 외부에 고정한 세대와 해시, 검사자가 새로 만든 난수로 수신 영수증을 확인한다.

- 사본의 기준 시각은 원본에서 새 읽기를 시작하기 직전에 기록한다. 수신 시간과 파일 수정 시각으로 갱신하지 않는다. 시계 역행으로 기록의 선후 관계가 뒤집히면 거부한다. 호스트 시계와 전송 키를 통제하는 관리자가 기록을 조작하는 경우까지 탐지하지는 못한다.
- [승인 조건](standby.md#복원-시험을-승인-조건으로-사용하기)은 선택 사항이다. 승인 서버에서 신뢰하는 실행 파일과 인자를 고정한다. 차단 확인 전과 원장 기록 직전에 시간 한도와 파일을 검사한다. 서명이 전달되지 않았더라도 원본 장치가 차단된 상태일 수 있다.
- 원본·복구 프로필, 전송 키, 원장 서명 키를 분리한다. 생성·복원 하위 프로세스에는 S3 관리자 키를 전달하지 않는다. 시험 사본에는 실제 데이터가 포함되므로 원본과 동일하게 접근과 보존을 관리한다. 로그 수집기에는 키와 기록 원문 대신 상태와 시간 지표만 제공한다.

### 사본 간 변경 보고서의 신뢰 범위

[사본 비교](standby.md#복구-시점-이후의-변경-확인)는 전송 키와 복구 프로필을 가진 원본 측 운영자용이다. 관리자 자격증명은 필요 없다. 두 사본과 표식 파일을 신뢰된 전용 디렉터리에 보관하고 검사 중 교체하지 않는다. 가능하면 읽기 전용으로 마운트한다. 생성 기록은 전송 키 기반 MAC으로 인증한다. 같은 키를 가진 관리자는 기록을 다시 만들 수 있으며 복제한 DB는 원본과 식별자가 같다. 수신 기록과 실제 차단을 별도로 확인한다.

저수준 명령 `--snapshot-gap BASE_DB BASE_SHA256 NEW_SHA256`은 `CUTIE_DATA`의 새 사본을 기준 사본과 비교한다. 성공 시 차이 유무와 무관하게 종료 0으로 JSON을 반환한다. 운영 경보는 세대와 스트림까지 검사하고 차이가 있으면 종료 3을 반환하는 `recovery_drill.py gap`에 연결한다. 결과에는 키 이름이나 본문이 없지만 변경량과 암호문 해시는 민감할 수 있다. 결과의 외부 공개를 제한한다. 이 보고서로 승인을 자동 발급하지 않는다.

### 계획 전환의 원본 대조와 권한 분리

[계획 전환 절차](standby.md#계획-전환-전-마지막-쓰기-확인)에서 작업별로 필요한 권한을 분리한다.

| 명령 | 필요한 접근 | 결과 |
| --- | --- | --- |
| `plan-source` | 원본 파일 크기와 임시 파일시스템 가용 공간 조회 | 공간 추정만 수행한다. DB 키나 전송 키를 사용하지 않는다. |
| `verify-source` | 실제 원본 디렉터리 잠금과 읽기, 별도 임시 공간, 원본·복구 DB 키, 전송 키, 수신 이력과 복원 기록 읽기 | 사전 점검만 수행한다. 승인 서명 키, 원장과 장비 차단 권한은 주지 않는다. |
| `authorize --require-drill … --require-stopped-source …` | 위 접근과 함께 두 원장, 승인 서명 키, 외부 차단 확인 | 검증을 반복하고 조건이 맞을 때만 해당 요청에 서명 응답을 전달한다. |

- 계획 전환 조건은 기본값으로 켜지지 않는다. 승인 서버가 신뢰하는 절대 경로와 인자를 강제한다. 복사한 다른 데이터 디렉터리나 별도 호스트의 예전 마운트를 지정하면 실제 원본의 마지막 쓰기를 확인할 수 없다. 원본, 복구 키와 서명 키를 후보 서버에 전달하지 않는다. 두 DB 키를 승인 서버에서 사용할 수 없다면 [별도 검사 호스트](standby.md#원본-검사와-쓰기-승인-분리)를 구성한다.
- 원본과 임시 공간은 실행 계정 전용으로 준비한다. 새 임시 디렉터리에서 암호화 DB를 대조하고 정상적인 명령 종료 시 제거한다. 강제 종료 후 남은 `planned-*` 디렉터리는 백업과 같은 수준으로 보호한다. 활성 작업 여부와 보존 규칙을 확인한 뒤 정리한다.
- 원본 디렉터리의 로컬 배타 잠금은 이를 따르는 프로세스에만 유효하다. DB의 장치·아이노드·크기·수정 시각·상태 변경 시각과 부속 파일을 다시 확인한다. 읽기 전용 사본 생성 후 0바이트 WAL과 비어 있지 않은 공유 메모리 파일이 함께 남을 수 있다. 이 조합은 각 파일이 단일 링크 일반 파일이고 검사 중 그대로일 때만 허용한다. 내용이 있는 WAL, 단독 부속 파일, 롤백 저널, 진행 중인 변환과 사본 표식은 거부한다.
- 기존 사고 복구 명령도 외부 차단 확인 뒤 수신 이력과 두 원장을 다시 읽는다. 승인 중 아카이브가 바뀌거나 원장 디렉터리가 교체되면 서명 응답을 내보내지 않는다. 원장 일부가 이미 기록된 장애에서는 기존과 같이 양쪽 원장을 대조한다. 권한 있는 관리자가 동시에 경로나 기록을 바꾸는 환경, 파일 잠금이 공유되지 않는 호스트와 실제 분산 합의는 이 검증으로 보호할 수 없다.

### 별도 검사 키 사용

[분리 구성](standby.md#원본-검사와-쓰기-승인-분리)에서는 원본 검사 호스트의 `attest-source` 명령만 원본·복구 DB 키와 검사 전용 Ed25519 개인 키를 사용한다. 승인 서버의 `authorize --require-source-proof`에는 검사 공개 키만 고정한다. 두 호스트에서 전송 키를 보호하고 외부에 보존한 번호와 해시를 각각 확인한다. 후보가 검사·승인 명령의 인자나 입력 파일을 바꿀 수 없어야 한다.

- 검사 호스트는 고정한 스트림, 세대와 해시에 맞는 검사 요청만 받아들인다. 승인 서버는 이전 서버의 지속적인 차단을 확인한 뒤 매번 새 난수로 해당 후보 요청과 검사 결과를 연결한다. 두 서명은 서로 다른 메시지 형식과 키를 사용한다.
- 서명 검증과 별도로 통신 상대를 인증한다. 원격 실행 파일은 요청·응답을 그대로 중계해야 하며 원본 검사 개인 키에 접근할 수 없어야 한다. 검사 호스트나 검사 키가 침해되면 이 검사를 신뢰할 수 없다.
- [검사 서명 사후 대조](standby.md#검사-서명-보관과-사후-대조)를 사용하면 검사 전용 키로 서명된 요청을 원장에 연결할 수 있다. 이 방식에서는 로컬 원본 잠금을 승인 완료 시점까지 유지할 수 없다. 검사 후에도 장치 수준의 차단이 유효해야 한다. 차단 장치가 없거나 상태를 신뢰할 수 없으면 쓰기를 열지 않는다. 전환에 실패해도 자동으로 차단을 해제하지 않는다.

### 계획 전환 기록 보존

[검사 기록 일괄 감사](standby.md#검사-기록-일괄-감사와-복구)에는 두 공개 키와 별도 경로에서 확인한 원장 헤드를 사용한다. 두 원장과 검사 파일, 목록 해시를 동일한 관리자 한 명이 모두 덮어쓸 수 없도록 권한을 분리한다. 검사 파일의 복사본에 자동 보존 기한이나 삭제 차단이 설정되지는 않는다. 보존 기간은 별도 매체에서 적용한다. 미연결 기록과 재시도 기록도 조사 전까지 보존한다. 검사 키가 바뀌면 교체 전 원장과 검사 파일을 이전 공개 키로 검증할 수 있게 구간별로 보관한다. [검사 키 교체](standby.md#검사-키-교체) 시 사본 번호별 공개 키 목록을 별도 매체에서 관리한다. 과거 검사 키는 이전 사본에만 사용한다. 교체 기준보다 오래된 사본으로 새 전환을 시도할 때는 이전 키가 계속 유효하므로 운영자가 허용할 최소 사본 번호와 해시를 따로 고정한다.

검사 키 교체는 유출된 키의 과거 서명을 소급해서 판별하지 못한다. 키 유출이 의심되면 전환을 중지하고 사고 이전에 따로 고정한 원장 헤드와 파일 목록을 확인한다. 검사 키와 승인 키, DB 암호화 키는 수명과 복구 방법이 다르다. 이 옵션은 승인 키를 교체하거나 이미 저장된 데이터를 다시 암호화하지 않는다.

### 전환 기록 보관 계정

[보관 절차](standby.md#전환-기록을-별도-s3에-보관하고-복구하기)에서 등록과 복구에 서로 다른 계정을 사용한다. `evidence_reader`는 버킷을 포함한 경로와 버전 ID를 알고 있어야 한다. 등록 시에는 `evidence_publisher`를 사용한다. 이 역할은 해시를 아는 기록의 버전 ID와 본문도 읽을 수 있다. 조직별로 버킷을 분리하고 일반 사용자에게 부여하지 않는다. 서버는 이 역할의 새 PUT에 대해 경로와 본문 해시를 대조한다. 복구 도구는 서명과 독립적으로 고정한 해시를 다시 검사한다. 전환 서명 자료를 열람할 수 있는 사용자에게만 발급한다. 기존 reader 역할은 과거 버전 접근이 계속 차단된다. 이전 서버는 새 역할이 포함된 설정을 읽지 못하므로 서버를 먼저 업그레이드한다.

### 보관 버킷 등록 한도

보류된 기록을 계속 추가할 수 있는 계정에 발급하는 권한을 제한한다. 다음 항목을 서버 보안 프로필 최상위에 추가하고 재시작한다. 예시는 버킷마다 최대 10,000개 버전과 본문 합계 1 GiB를 허용한다.

```json
{
  "evidence_limits": {
    "max_versions": 10000,
    "max_bytes": 1073741824,
    "puts_per_minute": 12
  }
}
```

- `max_versions`와 `max_bytes`는 필수 양의 정수다. 선택 항목 `puts_per_minute`는 1~4,294,967,295의 정수로 설정한다. `evidence_limits` 전체를 생략하면 별도 등록 한도가 없다. 구버전 서버는 이 설정을 해석하지 못하므로 업그레이드 후 설정한다. DB 형식은 그대로다.
- 같은 한도를 각 버킷에 독립적으로 적용한다. 현재·과거 버전과 다른 사용자가 쓴 버전도 합산한다. 삭제 마커는 버전 한 개와 본문 0바이트로 센다. 미완료 파트, 키 이름, 메타데이터, 인덱스, 현재 객체의 별도 사본과 WAL은 본문 합계에서 제외한다.
- `evidence_publisher`의 새 PUT만 제한한다. 같은 버킷에 쓰는 등록 계정은 한도를 공유한다. 관리자 등 다른 역할의 쓰기는 막지 않는다. 조직마다 독립된 Object Lock 버킷을 할당하고 일반 쓰기 권한을 분리한다.
- 쓰기 트랜잭션에서 해당 버킷의 이력을 집계한다. 한도와 정확히 같아지는 등록은 허용한다. 초과 시 HTTP 400 `InvalidRequest`를 반환하고 인증된 지표의 `cutie_evidence_limit_rejections_total`을 올린다. 이 값은 프로세스 재시작 시 초기화된다. 한도를 낮춰도 이력과 법적 보류는 바뀌지 않는다.
- 이력 수에 따라 집계 시간이 늘어난다. 용량 집계 전에 본문 수신과 검증이 이뤄진다. [등록 빈도 제한](#보관-계정의-등록-빈도)을 함께 설정할 수 있다. 실제 디스크 보호에는 [쓰기 여유 공간](#쓰기-전-여유-공간-점검)도 설정한다. [사전 점검과 복구](standby.md#보관-한도-점검과-복구)를 참고한다.

### 보관 계정의 등록 빈도

예시의 `puts_per_minute: 12`는 각 `evidence_publisher`에 시작 시 12회분을 제공한다. 쓰기 한 번에 한 회분을 쓰고 5초마다 한 회분씩 연속적으로 충전하며 최대 12회분까지 쌓인다. 따라서 처음 12건을 연속으로 처리한 뒤 5초가 지나면 한 건을 더 받을 수 있다. 이 항목을 생략하면 기존처럼 빈도를 제한하지 않는다. 실제 업무에서 동시에 등록하는 기록 수와 재시도 패턴을 보고 값을 조정한다.

- 등록 계정 이름별로 모든 할당 버킷과 장기 키, GetSessionToken 임시 키가 한도를 공유한다. AssumeRole은 계정 번호·역할·발급자 이름의 조합을 기준으로 적용한다. 세션 이름을 바꾸거나 다시 발급해도 충전되지 않는다. 다른 역할과 발급자는 별도 예산을 사용한다.
- 접근 권한과 등록 요청 형식을 통과한 PUT을 저장소가 본문을 처리하기 전에 센다. 이후 해시 불일치, 기존 키 충돌, 버킷 용량 부족, 연결 중단으로 실패해도 차감분을 돌려주지 않는다. 잘못된 권한으로 먼저 거절한 요청은 차감하지 않는다.
- 잔여 횟수가 부족하면 HTTP 503 `SlowDown`을 반환한다. 같은 기록의 버전 조회와 보류 검증은 계속 허용한다. [재시도 절차](standby.md#보관-요청이-지연될-때)를 따른다.
- `cutie_evidence_rate_rejections_total`은 빈도 제한으로 거부한 PUT 시도 수다. 버킷 용량 초과 횟수인 `cutie_evidence_limit_rejections_total`과 따로 감시한다. SDK의 자동 재시도도 개별 시도다. 어느 사용자와 버킷에서 발생했는지는 감사 로그의 작업·상태·주체·키 지문으로 확인한다.
- 빈도 제한과 지표는 프로세스 메모리에 있으며 재시작하면 초기화된다. 저장된 버전 수와 바이트는 복원한 이력에서 집계한다. 여러 프로세스 사이의 전역 할당량, 읽기·STS 요청 및 TLS 연결 자체의 제한은 제공하지 않는다. 네트워크 진입점에도 별도의 보호가 필요하다.

이전 서버는 새 설정을 읽지 못한다. 서버 업그레이드 후 적용한다. 변경 전 프로필로 되돌릴 때는 등록 계정의 빈도 제한이 해제됨을 확인한다. DB, 백업과 감사 기록 형식에는 변화가 없다.

### 전환 기록 복사 권한

2026-12-17 변경으로 기존 `evidence_reader` 계정은 지정 버킷의 해시 경로와 실제 버전 ID를 함께 제시한 경우 보존 기간도 조회할 수 있다. 업그레이드 전에 이 계정의 담당자가 해당 정보를 열람해도 되는지 확인한다. 현재 버전 자동 선택, 다른 경로, null 버전과 보존 기간 변경은 계속 거부한다. 버킷 정책이 조회를 막거나 이전 서버가 요청을 거부하면 [두 번째 서버로의 복사](standby.md#고정한-전환-기록-한-건을-두-번째-서버로-복사하기)는 진행되지 않는다. 원본 서버를 먼저 업그레이드한다. 등록 계정에는 보존 기간 조회 권한을 추가하지 않았다.

### 전환 기록의 보존 기한 제한

`evidence_limits`에 `"max_retention_days": 14`를 추가하면 이 서버의 모든 `evidence_publisher`가 허용된 버킷 내 증거 경로의 고정 버전에 대해 보존 조건을 조회하고 새 기록에 GOVERNANCE 또는 COMPLIANCE를 지정할 수 있다. 1~65,535 사이의 정수만 허용한다. 설정을 생략하면 두 권한 모두 없다. 이전 실행 파일은 새 필드를 거부하므로 서버를 먼저 교체한다. DB 형식은 동일하다.

- 보존 기한의 상한은 서버 승인 시각부터 지정 일수 × 24시간이다. 기한이 있는 PUT에는 모드와 UTC 기한을 각각 한 번씩 넣고 기존 필수 헤더와 함께 서명한다. 버킷 정책의 명시적 거부는 유지된다. 별도의 PutObjectRetention 권한이나 보류 해제 권한은 부여하지 않는다.
- 이 설정은 **최소 보존 기간을 강제하지 않는다**. 기한 없는 등록에는 기존처럼 법적 보류가 필요하고 버킷의 기본 보존 규칙이 적용된다. 기본 규칙이 있으면 등록 계정의 명시적 기한은 항상 거부한다. 기본 규칙 자체나 관리자의 기한은 이 상한의 적용 대상이 아니다.
- COMPLIANCE를 지정하면 잘못 등록한 데이터도 장기간 용량을 점유할 수 있다. 등록 키, 기한, 버전 수, 바이트 수, 등록 빈도를 함께 제한한다. `--check-evidence`는 설정된 상한을 표시하며 특정 기한의 승인 여부까지 예측하지 않는다. [사본 점검](standby.md#전환-기록의-보존-기한과-정기-점검)은 양쪽 모두 별도의 읽기 계정으로 실행한다.

### 복사 전용 권한

[복제 규칙](replication.md#s3-복제-규칙으로-전송-제어하기)을 등록·교체·삭제하려면 관리자 권한이 필요하다. 기존 `replica_reader`도 지정된 버킷의 대상 ARN과 접두사를 조회할 수 있게 된다. 업그레이드 전에 권한을 점검한다. 규칙은 작업자의 전송 조건이다. S3 키에 허용된 버킷 자체의 읽기 범위를 접두사로 제한하지 않는다. 서로 신뢰하지 않는 작업은 버킷과 키를 분리한다.

[버전 이력 복사 도구](replication.md)에 서버마다 서로 다른 자격 증명을 발급한다. 두 역할 모두 지정 버킷의 과거 본문과 보존 정보를 볼 수 있다. `--prefix`는 작업 범위이며 서버의 권한 경계는 버킷이다. 이 역할을 다른 조직의 자료가 있는 공용 버킷에 할당하지 않는다.

원본 서버의 `users` 배열에 추가할 예시다. 수신 서버에서는 별도 계정명·키·비밀 파일을 선택하고 역할을 `replica_writer`, 버킷을 실제 대상 이름으로 바꾼다. 복구 시험에는 수신 서버에도 별도의 `replica_reader`를 둔다.

```json
{
  "name": "archive-reader",
  "access_key": "archive-reader",
  "secret_file": "/secure/archive-reader",
  "role": "replica_reader",
  "buckets": ["archive"],
  "session_tokens": true
}
```

- 수신 키로는 암호화된 본문과 새 마커를 만들 수 있다. 현재 본문이 있으면 강한 ETag에 대한 If-Match가 필요하다. 없으면 PUT은 If-None-Match 별표를 요구하고, DELETE는 트랜잭션 안에서 본문이 없음을 확인한다. 지정 버전의 물리 삭제, 일괄 삭제, 보류 해제, 기한 갱신과 버킷 관리는 금지한다. 새 마커로 기존 자료를 가리거나 공간을 소진할 위험은 남는다.
- 변경 요청에는 SigV4 Authorization 헤더를 사용한다. PUT에는 SHA-256 체크섬과 AES256이 필요하다. x-amz 계열과 쓰기 조건 헤더는 각 한 번만 서명해 보낸다. 사전 서명 URL을 사용한 변경은 허용하지 않는다.
- 기한이 있는 버전을 보낼 때만 수신 서버 보안 프로필 최상위에 `"replica_max_retention_days": 14`처럼 상한을 설정한다. 생략하면 이 역할의 명시적 기한 지정을 거부한다. 1~65,535의 정수이며 서버 시각부터 하루 24시간 기준이다. 버킷의 기본 기한을 덮어쓸 수 없다. 이 옵션은 `evidence_limits`와 독립적이다. COMPLIANCE 등록이 실제로 필요한 키에만 허용하도록 서버와 자격 증명을 분리한다.
- 이전 실행 파일은 새 역할과 설정을 읽지 못한다. 서버부터 업그레이드하고 권한을 적용한다. 데이터 형식은 변경하지 않았다. 별도 점검 후 구버전으로 돌아갈 때에는 새 필드와 역할, 이를 참조하는 임시 키 발급 규칙을 제외한 이전 프로필을 사용한다.

### 수신 서버의 멀티파트 권한

`replica_multipart`는 보안 프로필 최상위의 불리언이며 기본값은 false다. true이면 해당 서버의 모든 `replica_writer`가 할당된 버킷에서 멀티파트 생성, 자신의 업로드와 파트 조회, 파트 전송, 조건부 완료, 중단을 사용할 수 있다. 전용 계정과 버킷을 사용한다. 파트 복사와 다른 사용자의 미완료 업로드 접근은 허용하지 않는다. 사용자 이름을 재사용하기 전에 남은 업로드를 점검한다.

생성에는 명시적인 AES256과 SHA256, 파트에는 SHA-256, 완료에는 합성 SHA-256과 현재 본문에 맞는 강한 If-Match 또는 If-None-Match 별표가 필요하다. 생성과 완료 시점에 잠금 버킷, 본문 암호화와 명시 기한 상한을 각각 확인한다. 합성값과 전체 파일 해시는 서로 다르다. 미완료 파트도 저장 공간을 사용하므로 [중단 절차](replication.md#기록에-있는-미완료-업로드-취소)를 적용한다. 이전 서버로 돌아갈 때 이 필드를 제거한다. DB 형식 변경은 없다.

기본 설정의 SDK 권한 표와 별개로 [Boto3 멀티파트 시험](../tests/replica_multipart.py)에서 옵션을 활성화했다. AWS CLI 2.44.1의 s3api로도 임시 키를 사용해 두 파트의 조건부 완료, 무조건 완료 거부, 목록과 중단을 확인했다. JavaScript·Go·Java는 [임시 키 시험](../tests/evidence_capacity.py)에서 생성, 두 종류의 목록, 파트 전송, 조건부 완료, 중단을 실행하고 수신 서버의 감사 기록과 대조했다. 전체 복사와 장애 복구 도구는 Boto3로 시험했다.

### 복사 계정의 미완료 업로드 한도

수신 서버의 보안 프로필 최상위에서 `replica_multipart`와 함께 다음과 같이 설정할 수 있다. 예시는 버킷당 업로드 2개와 파트 본문 합계 1 GiB를 허용한다.

```json
{
  "replica_multipart": true,
  "replica_staging_limits": {
    "max_uploads": 2,
    "max_bytes": 1073741824
  }
}
```

- 두 한도 모두 양의 정수여야 한다. 설정을 생략하면 기존과 같이 이 추가 제한을 적용하지 않는다. 0, null, 누락된 하위 필드나 알 수 없는 필드는 서버 시작 시 거부한다.
- 이 제한은 `replica_writer`의 새 업로드 생성과 파트 등록에 적용한다. 사용자, STS 임시 키, 접두사에 관계없이 **버킷 전체**의 기존 업로드를 센다. 다른 역할과 관리자도 사용량에 포함되지만 이 설정으로 그들의 쓰기를 제한하지 않는다. 수신 버킷을 전용으로 사용하는 이유다.
- 생성과 파트 교체 시 쓰기 트랜잭션 안에서 한도를 확인한다. 교체하는 파트의 기존 길이는 논리 사용량에서만 뺀다. 한도 초과 시 HTTP 503을 반환하고 원래 파트를 유지한다. 설정을 줄여도 기존 파트를 삭제하지 않는다. 남은 업로드의 완료나 승인된 중단은 기존 권한과 조건을 따른다.
- `CUTIE_RESERVE_MIB`가 양수이면 복사 파트를 쓸 때 그 파트와 지금까지 받은 전체 파트의 조립, 현재 버전과 이력 저장에 필요한 공간까지 점검한다. 아직 보내지 않은 파트의 공간을 선점하지 않는다. 완료 시점에도 여유 공간을 다시 확인한다. 이 값은 실제 디스크 할당량, 암호화 메타데이터, 다른 프로세스의 쓰기까지 강제하는 기능이 아니다.
- 503이 발생하면 무한 재시도하지 않는다. [수신 점검](replication.md#수신-디스크와-미완료-파트-사전-점검)과 감사 기록으로 미완료 수, 파트 합계, 볼륨 여유, 다른 작업의 점유를 구분한다. 취소 전에 작업 소유자와 이력 상태를 확인한다. DB 파일 크기가 즉시 줄어든다고 가정하지 않는다.

DB 형식은 그대로다. 이전 실행 파일은 새 필드를 거부한다. 롤백 전에 복사 작업을 중지하고 `replica_staging_limits`를 제외한 이전 프로필로 돌아간다. 이때 추가 한도와 복사 파트 조립 공간 점검이 해제된다. `--check-replay`는 현재 버전의 실행 파일, 도구와 계획을 함께 사용한다.

## 버전 복사 작업의 권한과 키 교체

[반복 복사](replication.md#새-버전과-삭제-마커-따라가기)는 각 회차에 새 객체와 삭제 마커를 쓸 수 있다. 매번 사전 승인이 필요하면 단발 계획과 용량 승인 방식을 유지한다. 원본에 `replica_reader`, 수신에 `replica_writer`를 각각 두고 다른 계정의 수신 쓰기와 자동 만료를 차단한다. 멀티파트를 사용하면 수신 계정의 파트 권한과 공간 제한도 설정한다. 같은 호스트의 디렉터리 잠금으로 다른 호스트에서 실행되는 작업을 막을 수 없다.

발급기와 복사 프로세스를 분리한다. `--session-dir`은 매 회차와 재시도 시점에 새 임시 자격 증명을 읽는다. 장기 키를 작업 기록에 넣지 않는다. 계정 소유권과 권한은 서버가 매 요청 확인한다. 양쪽 세션을 각각 교체할 때 같은 계정을 유지하고, 발급 지연이나 인증 실패로 복사가 중지되면 감시 시스템에서 알리도록 한다.

작업 기록과 복구 기록은 평문 메타데이터다. 로컬 관리자는 기록과 해시를 함께 바꿀 수 있다. 암호화된 전용 경로를 사용하고 마지막 확인 해시를 다른 관리 주체가 보관한다. 재시작 시 이 해시로 `--resume-from`을 지정한다. 해시만으로 삭제된 본문을 복구하거나 최신성을 증명할 수 없다. 별도 매체의 암호화 백업과 복원 시험을 유지한다.

## 복사 보고서를 별도 호스트에서 검증하기

[서명된 복사 보고서](replication.md#분리된-호스트에서-서명-확인하기)를 쓸 때는 검사 호스트의 키와 승인 호스트의 키를 분리한다. 복사 작업자, 읽기 전용 점검자, 복원 검증자의 Ed25519 키를 각 작업 전용으로 발급한다. 승격 승인, TLS, S3 인증 또는 DB 암호화 키를 재사용하지 않는다. 키 파일과 상위 경로를 실행 계정만 변경할 수 있게 보호한다. 감시자는 공개 키, 대상 주소·버킷·접두사와 복원 해시를 독립적으로 확인한다. 키 교체 후에는 새 공개 키로 고정하고 검사마다 새 난수를 발급한다.

- 서명 검증에는 작업 종류에 맞는 공개 키와 `--sites`를 지정한다. 서명 검증에 실패하면 서명을 제거하거나 기본 입력 모드로 재시도하지 않는다. 결과의 `signatures_verified`가 참인지 확인한다.
- 검증된 응답마다 감시 호스트의 전용 디렉터리에 난수 이름으로 파일을 배타 생성하고 디렉터리까지 동기화한다. 같은 원장에 대한 동시 요청 중 하나만 수락한다. 공간이 부족하거나 기록이 불가능하면 중단한다. 부하와 보존 기간에 맞게 파일 수와 남은 inode를 감시한다.
- 서명으로 작업자의 신원과 보고서 변조 여부를 확인할 수 있다. 공격자가 작업자의 개인 키나 실행 호스트를 장악한 경우 허위 검사를 차단할 수 없다. 보고서의 해시는 주소와 접두사 원문을 포함하지 않지만 추측 가능한 값의 기밀성을 보장하지 않는다. 별도 경로로 암호화해 전달하고 수집 중단 자체도 경보로 처리한다.
- 서명 시점에 키 사용이 불가능하면 이미 실행한 복사까지 취소되지 않는다. 작업 기록을 대조하고 새 난수로 다시 검사한다. 가동 중인 원본을 격리하고 승격을 승인하는 절차는 그대로 유지한다.

### 복사 작업자와 독립된 읽기 전용 검증

- 복사 이력과 두 사이트가 모두 과거로 돌아간 경우를 대비해 이전 시점의 디렉터리와 신뢰할 해시를 별도로 보관한다. [이전 시점 대조](replication.md#이전-복구-시점과-지연-한도-확인)는 그 시점보다 짧거나 앞부분이 달라진 이력을 거부한다. 마지막으로 외부에 기록한 시점 이후의 손실까지 보장하지 않는다.
- [세 보고서 대조](replication.md#읽기-전용-검사와-복원-결과를-함께-대조하기)는 서로 다른 Ed25519 공개 키, 한 번만 사용할 난수와 순차적인 스캔을 요구한다. 확인한 역할과 버킷은 로컬 설정에 고정한다. 키가 서로 달라도 동일 관리자가 세 개인 키에 모두 접근할 수 있으면 독립성이 약해진다.
- [지표 디렉터리](replication.md#prometheus로-점검-중단-감지)는 키·난수 원장·복구 이력과 분리한다. 수집기는 검증 결과만 읽는다. 공개되는 경로별 건수, 바이트 수, 시간도 운영 정보다. 수집 대상을 제한하고 다른 계정의 파일 교체를 막는다. 서명된 입력을 검증한 뒤 생성한 지표 파일에는 별도 서명이 없다. 승격 승인에는 원본 보고서와 신뢰 경로의 해시를 사용한다.

### 독립 복구 이력의 신뢰 경계

[복구 이력 보관](replication.md#감시-호스트에-복구-이력-별도-보관)은 추적 작업자와 읽기 전용 점검자의 서로 다른 서명, 같은 난수, 이전에 신뢰한 시점이 모두 필요하다. 점검자가 등록된 규칙과 두 서버의 현재 상태를 확인하고 감시자가 이전 파일과 새 파일의 범위, 행 순서, 개수, 마커, 원본 이력 해시와 파일 내용을 대조한다. 과거 이력의 몸체나 대상 버전이 바뀌면 갱신하지 않는다.

- 감시자는 별도 OS 계정과 0700 전용 디렉터리를 사용한다. 이력 파일 권한은 0600이다. 키 이름과 버전 ID가 들어 있으므로 암호화 볼륨과 인증된 반입 경로를 사용한다. 평문 파일은 운영 로그에 출력하지 않는다.
- `HEAD`는 원자적으로 교체하는 현재 해시 파일이다. 과거 시점을 덮어쓰지 않는다. 로컬 계정 자체를 장악하거나 볼륨 전체를 되돌린 경우를 탐지하려면 최신 해시를 별도 신뢰 영역에도 보관한다. 이 디렉터리에 S3 Object Lock이 적용되지는 않는다.
- 난수 소진 후 디스크 부족이나 파일 불일치로 게시가 실패할 수 있다. 종료 코드 1이나 출력 유실 시 외부 해시를 기준으로 [사본 검사](replication.md#복원할-시점만-꺼내기)를 수행한다. 새 시점의 쓰기 성공 여부를 확인하기 전에 이전 디렉터리를 지우거나 새로 초기화하지 않는다.
- 자동 정리 기능은 없다. 보관 한도에 도달하면 추가가 중단된다. `.stage-*`와 `.head-*`는 장애 잔여물일 수 있다. 복구 가능 여부와 보존 규정을 확인할 때까지 현재 시점과 이전 시점을 유지한다. 외부 사본 보관과 복원 훈련은 별도로 수행한다.
