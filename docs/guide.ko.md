# Cutie Storage 운영 가이드

Cutie Storage는 온프레미스(On-premises) 환경에서 자체 서버에 설치해 사용하는 단일 노드 객체 저장소입니다.
Rust 실행 파일 하나에 S3 API와 두 가지 저장 엔진이 들어 있습니다. 기본 엔진은 SQLite와 조회 콘솔을 사용합니다. 실행 중 외부 서비스나 인터넷 연결이 필요 없습니다.

**[실험용 stripe-v1](stripe.md)** 은 SQLite 없이 실행됩니다. 로컬 볼륨 3개를 사용하거나 [외부 etcd와 네트워크 저장 노드](stripe-cluster.md)로 구성합니다. 두 구성에서 Python SDK의 S3 작업 119종을 시험했습니다. [버전 관리·Object Lock](stripe-features.md)과 [OIDC·STS](stripe-identity.md)의 지원 범위를 확인하세요. 원격 조각 자동 회수와 물리 장비의 장기 장애 검증이 남아 있습니다. 기존 데이터는 자동 변환되지 않습니다. 아래의 별도 표시 없는 설정과 수치는 기본 엔진 기준입니다.

**0.1.0 개발 프리뷰** · 한 운영 주체가 관리하는 소규모 파일에 맞췄습니다.
단일 PUT은 [기본 32 MiB, 설정 시 최대 768 MiB](adoption.md#단일-put-용량과-rclone-복구), 멀티파트 업로드는 [기본 512 MiB, 설정 시 최대 768 MiB](adoption.md#멀티파트-용량-설정)이며, 기본 모드에서는 관리자 키 한 쌍을 사용합니다.
[시나리오별 도입 점검표](adoption.md)에서 검증된 범위와 남은 제약을 확인할 수 있습니다. 운영 환경에 도입하기 전에 사용하는 SDK와의 호환성, 예상 부하, 백업 복구 절차와 보안 요구사항을 확인하세요.

[보안 문제 비공개 신고](https://github.com/wonjangcloud9/cutie-storage/blob/main/SECURITY.md) · [기여 가이드](https://github.com/wonjangcloud9/cutie-storage/blob/main/CONTRIBUTING.md) · [Linux 검사 결과](https://github.com/wonjangcloud9/cutie-storage/actions/workflows/sdk.yml)

## 기업용 보안 설정

SQLCipher 서버에서는 [완료 객체·버전·미완료 파트별 암호화](security.md#완료-객체와-버전의-암호화)를 선택할 수 있습니다. 이때 [버킷별 AES256 설정·조회·초기화와 쓰기 정책](security.md#버킷의-기본-암호화와-쓰기-정책)을 사용할 수 있습니다. 초기화한 뒤에도 암호화는 유지됩니다. 기존 DB는 먼저 백업한 뒤 별도 경로로 변환하고 복구를 시험하세요.

백업에서 문서 몇 건만 복구하려면 [버전별 암호화 내보내기](sealed-versions.md)를 사용하세요. 운영 서버를 시작하지 않고 보존된 버전을 선택해 별도 키로 전달할 수 있습니다. [일부 구간만 암호화해 전달](sealed-versions.md#암호화된-구간만-전달하기)하거나 중단한 복구를 이어갈 수 있습니다. 버킷 전체의 본문 이력은 최대 10,000건까지 [스냅샷과 대조](sealed-versions.md#버킷의-모든-본문-버전-대조)할 수 있습니다. 이전 키를 폐기하기 전에 [키 교체 결과](sealed-versions.md#묶음-키-교체-검증)를 확인하세요. 파일 자체의 삭제 방지는 보관 시스템에서 설정해야 합니다.

백업 작업자에게 [DB 키 전용 프로필](security.md#복구-작업의-최소-권한)을 제공하면 S3 관리자 키와 TLS 개인 키를 분리할 수 있습니다. 백업, 복원과 키 교체 전에 [복구용 공간 점검](standby.md#복구용-디스크-사전-점검)을 실행하세요. Unix에서는 `CUTIE_RECOVERY_RESERVE_MIB`로 복구 작업에 남겨 둘 공간을 지정합니다. [복원 시험](standby.md#복원-시점과-시험-경과-시간-점검)으로 사본이 얼마나 오래됐는지와 실제 복원 소요 시간을 확인하고 Prometheus로 감시할 수 있습니다.

[계획 전환](standby.md#계획-전환-전-마지막-쓰기-확인)에서는 기존 서버를 멈춘 뒤 수신한 마지막 사본과 원본 DB를 대조할 수 있습니다. [별도 검사 호스트](standby.md#원본-검사와-쓰기-승인-분리)를 사용하면 원본 DB 키를 승인 서버에 복사할 필요가 없습니다. 두 방식 모두 운영자가 이전 서버의 쓰기를 계속 차단해야 합니다. 전환이 중단되면 [검사 기록 일괄 감사](standby.md#검사-기록-일괄-감사와-복구)로 승인 원장에 연결되지 않은 요청을 찾고 별도 보관할 수 있습니다. [검사 키를 교체한 뒤](standby.md#검사-키-교체)에도 사본별로 당시의 서명을 검증할 수 있습니다. [전환 기록 보관과 복구](standby.md#전환-기록을-별도-s3에-보관하고-복구하기)에서는 관리자 키 없이 전용 계정으로 별도 S3 버킷에 기록을 보관하고 읽기 전용 계정으로 특정 버전을 복구합니다.

[서명한 전환 기록을 두 번째 서버에 복사](standby.md#고정한-전환-기록-한-건을-두-번째-서버로-복사하기)하고 원본 서버가 꺼진 상태에서 복구를 시험할 수 있습니다. 보존 기한이 있는 기록도 복사할 수 있습니다. [사본 점검](standby.md#전환-기록의-보존-기한과-정기-점검)으로 원본과 사본의 서명, 본문, 법적 보류와 만료 예정일을 확인하세요. 별도 버킷에 보관한다면 [버킷 용량](security.md#보관-버킷-등록-한도)과 [계정별 등록 빈도](security.md#보관-계정의-등록-빈도)를 설정하고 [새 기록을 넣을 공간](standby.md#보관-한도-점검과-복구)을 확인하세요.

[S3 복제 규칙](replication.md#s3-복제-규칙으로-전송-제어하기)으로 단일 접두사 복사를 제어할 수 있습니다. 관리자가 규칙을 등록한 뒤 별도 작업자에 역할과 대상을 지정해야 전송됩니다. [서명된 점검 결과](replication.md#prometheus로-점검-중단-감지)로 복제 지연과 감시 중단을 확인할 수 있습니다. [복구 이력 별도 보관](replication.md#감시-호스트에-복구-이력-별도-보관)을 사용하면 작업 서버를 잃어도 감시 호스트에서 필요한 시점의 이력을 꺼낼 수 있습니다. 객체 본문과 복구 키는 따로 백업해야 합니다.

[버전 이력 복사](replication.md)로 쓰기를 중지한 접두사의 본문과 삭제 마커를 다른 서버에 순서대로 옮길 수 있습니다. 전송이 끊기면 기존 기록을 대조한 뒤 재개하고 원본을 끈 상태에서도 사본을 검증할 수 있습니다. 새 버전과 삭제 마커만 추가하는 원본은 주기적으로 따라갈 수 있습니다. [서명한 복사·복원 보고서](replication.md#분리된-호스트에서-서명-확인하기)는 S3 키가 없는 별도 호스트에서도 검증할 수 있습니다. 한 범위의 이력은 기본 1,024개, 최대 2,048개이며 단일 전송 본문은 기본 32 MiB입니다. 수신 서버에서 멀티파트 복사를 허용하면 큰 파일도 8 MiB 단위로 나눠 이어 보낼 수 있습니다. [수신 용량 점검](replication.md#수신-디스크와-미완료-파트-사전-점검)으로 미완료 파트와 보존 이력을 포함해 필요한 디스크 공간을 미리 확인할 수 있습니다.

대용량 쓰기 전에는 [디스크 여유 공간](security.md#쓰기-전-여유-공간-점검)을 확인하세요. Unix에서 `CUTIE_RESERVE_MIB`를 설정하면 버전 이력과 WAL 증가분을 고려해 공간이 부족한 업로드를 거부합니다. 기본값은 0입니다. 32 MiB 초과 요청은 기본 한 건씩 받습니다. [대형 업로드 병렬 수신](adoption.md#대형-업로드-병렬-수신)을 사용하려면 여유 공간을 양수로 설정하고 `CUTIE_LARGE_WRITES`를 2~4로 지정하세요.

[보안 프로필과 데이터 전환](security.md)을 먼저 확인하세요. `CUTIE_SECURITY_FILE`을 지정하면 TLS 1.3, SQLCipher 저장 암호화, 사용자별 버킷 권한, JSON 감사 로그를 함께 사용합니다. 보호 버킷, 하이브리드 키 교환 강제 여부, 외부 키 제공자의 제한 시간과 Unix 감사 수집기 연결을 프로필에서 정합니다. 기존 평문 DB는 별도 경로에 암호화 사본을 만들어 전환합니다. [감사 수신 확인](security.md#감사-수신-확인과-누락-대조)을 켜면 수집기에서 처리 전 이벤트의 저장을 확인하지 못한 S3 요청을 503으로 거부합니다.

보안 프로필에서 사용자별로 [로컬 STS 임시 키](security.md#로컬-sts-임시-키)를 켤 수 있습니다. SDK 또는 AWS CLI의 `credential_process`로 발급하며 서버가 재시작되면 다시 발급해야 합니다. 장기 키로 직접 S3에 접근하지 않도록 [AssumeRole 전용 발급자](security.md#발급-전용-키와-assumerole)를 구성할 수도 있습니다. MFA와 외부 IAM 연동은 지원하지 않습니다.

[버전 관리와 삭제 복구](versions.md)를 선택할 수 있습니다. Object Lock을 켜고 기본 보존 기간이나 법적 보존을 지정하세요. 버전 관리 활성화 후에는 구버전으로 되돌릴 수 없습니다. 전환 전 백업하고 Unix에서는 [콘솔이나 `./cutie-storage --check-versioning 버킷명`](versions.md#전환-공간-점검)으로 여유 공간을 확인하세요.

기본값은 경로 방식입니다. SDK가 버킷을 호스트 이름에 붙이면 [도메인과 인증서 설정](security.md#버킷-하위-도메인)을 확인하세요.

SDK에서 `ExpectedBucketOwner`를 보내는 경우 업그레이드 전에 [소유자 ID 설정](security.md#버킷-소유자-확인)을 확인하세요. ID가 없거나 일치하지 않으면 403으로 거부합니다.

**아래 기본 실행 예제는 로컬 개발용이며 HTTP와 평문 DB를 사용합니다.** 보안 모드에서는 URL을 HTTPS로 바꾸고 SDK에 신뢰할 CA를 지정하세요.

## 시작하기

배포 압축을 풀고 터미널에서 해당 폴더로 이동합니다. 최초 한 번만 `./init.sh`를 실행하세요.
OpenSSL로 무작위 비밀 키를 생성하고 접근 권한이 제한된 `.env`에 기록합니다. 기존 파일은 덮어쓰지 않습니다.

```sh
./init.sh
set -a
. ./.env
set +a
./cutie-storage
```

소스에서 시작할 경우 Rust 1.96 이상과 C 컴파일러로 `cargo build --locked --release`를 실행하고 마지막 줄을 `./target/release/cutie-storage`로 바꾸세요. 초기 빌드는 인터넷이 필요할 수 있습니다.

- S3 엔드포인트는 `http://127.0.0.1:9000`입니다. 경로 방식과 SigV4를 사용하세요.
- [콘솔](http://127.0.0.1:9000/_cutie/)에 .env의 접근 키와 비밀 키로 로그인하면 현재 객체와 [과거 버전 용량·보존 만료 현황](versions.md#보존-용량-확인), 미완료 업로드와 최근 객체 50개를 볼 수 있습니다. 수정은 SDK로 합니다.
- `curl -fsS http://127.0.0.1:9000/_health`는 프로세스 응답만 확인합니다.
- 데이터는 기본적으로 현재 디렉터리의 `data/cutie.db`에 저장됩니다. 서비스 등록 시 `CUTIE_DATA`에 전용 로컬 디스크의 절대 경로를 지정하세요. 동일 디렉터리에 여러 서버를 띄우지 마세요.

## Python 예제

다른 터미널에서 같은 폴더의 환경 변수를 불러오고 boto3가 설치된 Python으로 실행하세요.

```sh
set -a
. ./.env
set +a
python3 - <<'PY'
import os, boto3
from botocore.config import Config

s3 = boto3.client(
    "s3", endpoint_url="http://127.0.0.1:9000", region_name="us-east-1",
    aws_access_key_id=os.environ["CUTIE_ACCESS_KEY"],
    aws_secret_access_key=os.environ["CUTIE_SECRET_KEY"],
    config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
)
bucket = "cutie-demo"
if bucket not in [b["Name"] for b in s3.list_buckets()["Buckets"]]:
    s3.create_bucket(Bucket=bucket)
obj = dict(Bucket=bucket, Key="reports/hello.txt")
s3.put_object(**obj, Body=b"Hello, Cutie!", ContentType="text/plain")
print(s3.get_object(**obj)["Body"].read().decode())
PY
```

## Docker Compose

소스 폴더에서 `.env`를 준비한 뒤 실행합니다. 바이너리와 동시에 같은 포트를 사용할 수 없습니다.

```sh
docker compose build
docker compose up -d
curl -fsS http://127.0.0.1:9000/_health
```

폐쇄망 반입 시 Git 저장소에서 `./tools/offline_bundle.sh`를 실행하세요. 현재 HEAD 커밋을 빌드하고 커밋과 CPU를 패키지에 기록합니다. 이미지, Compose 설정, 체크섬과 복구 테스트를 함께 묶습니다. [폐쇄망 반입과 복구 리허설](offline.md)에서 현장 검증 절차를 확인하세요.

데이터는 `cutie-data` 볼륨에 남습니다. Compose 프로젝트 이름을 고정하고 볼륨을 삭제하는 `down -v`는 피하세요.

## 호환 범위

기본 엔진의 [SDK 작업별 시험](s3.md)은 botocore 1.45.0의 119개 작업을 기준으로 합니다. Python은 119개를 직접 호출합니다. JavaScript·Java·Go는 각 115개를 직접 호출하고 이전 수명주기·알림 작업 4개는 테스트용 어댑터로 확인합니다. [적용 조건과 제한](compatibility.md)을 확인하세요.

[DuckDB와 PyIceberg 시험](adoption.md#duckdb와-pyiceberg) · [restic 백업과 복원 시험](adoption.md#restic-백업과-복원) · [SDK 작업별 검증 목록](s3.md) · [기업 도입 우선순위와 근거](roadmap.md)

| 구분 | 지원 범위 |
| --- | --- |
| 버킷 | CreateBucket, HeadBucket, GetBucketLocation, Get/PutBucketDefaultStorageClass(STANDARD), ListBuckets, DeleteBucket |
| [분석과 문서 조회](bucket-controls.md#버킷-분석과-비공개-인덱스) | 일별 객체 수·용량과 연령별 CSV, 비공개 인덱스 설정 및 서명된 문서 조회 |
| [로컬 기능](compatibility.md) | 메타데이터 테이블, 논리 아카이브와 복원, 디렉터리 세션과 이름 변경, CSV 조회, 토렌트 메타데이터, 기존 객체 키 변경, 변환 응답 |
| [버킷 관리](bucket-controls.md) | [요청 지표](bucket-controls.md#요청-지표), [일별·주별 CSV 인벤토리](bucket-controls.md#객체-인벤토리), [로컬 객체 생성·삭제 알림](bucket-controls.md#객체-알림), [접근 로그](bucket-controls.md#버킷-접근-로그), [버킷 태그 기반 접근 제한](bucket-controls.md#버킷-태그로-객체-접근-제한), 소유자 전용 ACL 조회, 공개 차단 설정, 소유권 강제, [객체 태그 조건과 작업별 거부 정책](bucket-controls.md#객체-태그로-읽기-제한), 미완료 업로드 정리 |
| 브라우저 | PutBucketCors, GetBucketCors, DeleteBucketCors, OPTIONS 사전 요청 |
| [객체 주석](versions.md#객체-주석) | PutObjectAnnotation, GetObjectAnnotation, ListObjectAnnotations, DeleteObjectAnnotation, CopyObject의 COPY·EXCLUDE |
| 버전 | GetBucketVersioning, PutBucketVersioning(Enabled), ListObjectVersions, 버전별 조회와 삭제 |
| 보존 | Get/PutObjectLockConfiguration, Get/PutObjectRetention, Get/PutObjectLegalHold |
| 객체 | PutObject, GetObject, HeadObject, GetObjectAttributes, CopyObject, DeleteObject, DeleteObjects, 단일 Range 읽기 |
| 멀티파트 | CreateMultipartUpload, UploadPart, UploadPartCopy, [GetPart](versions.md#getpart), ListParts, ListMultipartUploads, CompleteMultipartUpload, AbortMultipartUpload |
| 목록 | ListObjects(V1)와 marker, ListObjectsV2, prefix, delimiter, start-after, 연속 토큰, 페이지당 최대 1,000개 |
| 속성 | [Content-Type, Cache-Control, Content-Disposition, Content-Encoding, Content-Language, Expires](adoption.md#첨부파일-헤더와-서명된-스트림), 사용자 메타데이터, MD5 기반 ETag, 업로드 시 Content-MD5 및 CRC32·CRC32C·CRC64NVME·SHA256 헤더 검증 |
| 인증 | 서명 요청 및 사전 서명 GET 검증, 콘솔은 HTTP Basic |

GetObject와 HeadObject에서 저장해 둔 ETag를 `If-None-Match`로 보내면 내용이 그대로일 때 304를 받습니다. boto3와 JavaScript SDK에서는 예외의 HTTP 상태를 확인해 캐시를 재사용하세요. 분할 다운로드 중에는 각 Range 요청에 같은 `If-Match`를 지정하세요. 412가 오면 기존 조각을 버리고 새 ETag로 다시 시작하세요.

`If-Modified-Since`와 `If-Unmodified-Since`는 초 단위로 비교합니다. 같은 초에 내용이 바뀔 수 있으면 ETag를 사용하세요. ETag 조건은 단일 값 또는 `*`를 지원합니다.

PutObject, CopyObject, CompleteMultipartUpload에서 `If-None-Match: *`로 최초 생성만 허용하거나 `If-Match`에 기존 ETag를 지정해 갱신할 수 있습니다. 충돌 시 412, If-Match 대상이 없으면 404를 반환합니다. 조건을 생략한 쓰기는 최신 값을 교체합니다. 버전 관리를 켠 버킷은 이전 값도 보관합니다.

기존 클라이언트가 `--acl bucket-owner-full-control`을 지정해도 단일 업로드, 서버 복사, 멀티파트 생성을 사용할 수 있습니다. 객체 소유권은 설치의 단일 소유자에게 유지됩니다. 공개 ACL과 개별 권한 부여는 거부합니다.

첨부파일을 부서나 문서 종류로 구분하려면 [버전별 객체 태그](versions.md#객체-태그)를 사용하세요. 객체당 최대 10개를 저장할 수 있습니다. 법적 보존이나 보존 기간을 적용할 때는 업로드 시점에 태그를 지정하세요.

브라우저가 다른 출처의 앱에서 첨부파일을 직접 전송한다면 [버킷 CORS 설정](security.md#브라우저-첨부파일과-cors)에 앱 출처를 등록하세요. 기본값은 교차 출처 응답을 허용하지 않습니다. 백엔드에서 짧은 유효 기간의 서명 URL을 발급하고 브라우저에 저장소 비밀 키를 전달하지 마세요. 기존 서명 URL을 사용한다면 [체크섬과 보존 조건의 업그레이드 주의사항](security.md#서명-url의-업로드-조건)을 확인하세요.

[버킷 정책으로 조건부 쓰기와 삭제를 요구](bucket-controls.md#조건부-쓰기와-삭제-요구)할 수 있습니다. 관리자는 DeleteObject의 `IfMatch` 또는 DeleteObjects의 항목별 `ETag`로 삭제 조건을 지정할 수 있습니다. [일괄 삭제](versions.md#조건부-삭제와-일괄-삭제)는 한 번에 최대 1,000건까지 처리하며 HTTP 200에서도 `Errors`를 확인해야 합니다. [Go와 Java SDK 검증 결과](security.md#go와-java의-일괄-삭제)에서 기본 체크섬과 보존 대상 처리 방식을 확인하세요.

CopyObject로 같은 서버의 다른 키에 복사하거나 과거 버전을 복구할 수 있습니다. 조회 후 원본이 바뀐 경우 복사를 중단하려면 `CopySourceIfMatch`에 조회한 ETag를 지정하고, 대상에 처음 쓸 때는 `IfNoneMatch="*"`를 함께 사용하세요. [권한, 보존 정책과 복사 예제](versions.md#서버에서-객체-복사)를 참고하세요. boto3의 `copy`가 큰 객체를 분할할 때 사용하는 UploadPartCopy도 지원합니다. 복사 파트는 기본 32 MiB이며 서버의 `CUTIE_COPY_PART_MIB`로 최대 768 MiB까지 조정할 수 있습니다. 합계는 기본 512 MiB입니다.

[감사 로그의 TLS 그룹](security.md#실제-sdk-연결의-키-교환-확인)으로 실제 SDK가 하이브리드 키 교환을 사용했는지 확인할 수 있습니다.

Boto3의 HTTPS PutObject와 UploadPart에서 각각 [768 MiB까지 확인했습니다](adoption.md#대형-요청의-수신과-복원). 32 MiB를 초과하는 업로드에는 데이터 볼륨의 [암호화 임시 공간](security.md#큰-단일-put)이 필요합니다. `Content-Encoding: aws-chunked`와 `x-amz-trailer`를 사용하는 PUT의 인코딩된 본문은 기본 32 MiB + 64 KiB입니다. 전송 한도는 단일 PUT과 파트 설정 중 큰 값에 프레임 여유분을 더합니다. 여유분은 64 KiB와 8 KiB당 8바이트에 1 KiB를 더한 값 중 큰 값입니다. 디코딩 후에는 각 한도를 따로 적용합니다. 작은 청크를 많이 사용하면 이 한도에 먼저 도달할 수 있습니다.

AWS SDK for Go v2의 S3 모듈 v1.119.1에서 32 MiB PUT과 조건부 멀티파트 완료를 확인했습니다. [초기화 방식과 합성 체크섬 검증 범위](security.md#go-sdk-검증-범위)를 참고하세요.

AWS SDK for Java 2.61.1에서 동기 PUT과 비동기 멀티파트 전송을 확인했습니다. 하이브리드 TLS 전용 서버에 연결한 `S3AsyncClient`에서 `multipartEnabled(true)`를 켜면 길이를 모르는 입력도 분할 전송할 수 있습니다. [검증 범위와 실행 환경](security.md#java-sdk-검증-범위)을 참고하세요.

길이를 지정한 JavaScript SDK의 단일 PutObject 스트림에서 aws-chunked CRC32, CRC32C, CRC64NVME, SHA256 트레일러를 검증합니다. 체크섬 없이 단일 PUT을 보내면 서버가 CRC64NVME를 계산합니다. 체크섬은 객체와 같은 트랜잭션에서 저장하며 ChecksumMode=ENABLED를 요청한 전체 GET과 HEAD에서 반환합니다. 범위 요청과 기존 체크섬이 없는 데이터에는 전체 객체 체크섬을 붙이지 않습니다.

길이를 명시하고 각 청크에 SigV4 서명을 붙이는 PutObject와 UploadPart도 지원합니다. gzip 등 실제 본문 인코딩은 보존합니다. 새 헤더를 저장한 뒤 이전 서버로 돌아가려면 먼저 [DB 호환성](versions.md#응답-헤더와-이전-버전-호환성)을 확인하세요.

길이를 알 수 없는 단일 PutObject 스트림, 다른 트레일러 알고리즘, 버전 관리 중지, MFA Delete, PUT 시 SSE-KMS 지정, 멀티파트·복사의 SSE-C, 전체 IAM 정책 문법, S3 실시간 복제는 지원하지 않습니다. 모든 선택 인자를 검증하지는 않으므로 표에 없는 옵션에 의존하지 마세요.
버전 관리가 꺼져 있으면 같은 키에 쓴 내용과 메타데이터가 이전 값을 대체합니다. 삭제한 본문은 백업에서 복구해야 합니다. 버전 관리가 켜진 버킷에서는 버전 ID 없이 삭제하면 삭제 마커가 생깁니다. [버전 목록](versions.md#보존-이력과-체크섬-조회)에서 남아 있는 과거 버전을 확인하세요.

## 멀티파트 업로드

완료 요청이 시간 초과돼도 객체가 저장될 수 있습니다. 새 업로드를 시작하기 전에 [식별자와 버전별 본문으로 결과를 확인](security.md#멀티파트-완료-지연과-재시도)하세요. 보안 프로필에서는 성공 응답의 감사 로그에 단계별 처리 시간이 기록됩니다.

위 Python 예제에서 만든 클라이언트와 버킷을 사용합니다. boto3는 설정한 임계값을 넘긴 파일을 자동으로 분할하고 전송을 마치면 객체를 완성합니다.

```python
from boto3.s3.transfer import TransferConfig

mib = 1024 * 1024
config = TransferConfig(multipart_threshold=8*mib, multipart_chunksize=8*mib, max_concurrency=4)
s3.upload_file("archive.zip", bucket, "backup/archive.zip", Config=config)
```

Node.js 22에서 `@aws-sdk/client-s3`와 `@aws-sdk/lib-storage` 3.1190.0으로 자동 분할을 검증했습니다. 위 예제에서 만든 버킷과 환경 변수를 사용합니다. 파일을 읽는 동안 원본을 변경하지 마세요.

```js
import { createReadStream } from "node:fs";
import { S3 } from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";

const client = new S3({
  endpoint: "http://127.0.0.1:9000", region: "us-east-1", forcePathStyle: true,
  credentials: {
    accessKeyId: process.env.CUTIE_ACCESS_KEY,
    secretAccessKey: process.env.CUTIE_SECRET_KEY,
  },
});
const upload = new Upload({
  client, queueSize: 2, partSize: 5 * 1024 * 1024,
  params: { Bucket: "cutie-demo", Key: "backup/archive.zip", Body: createReadStream("archive.zip") },
});
console.log((await upload.done()).ETag);
```

기본 설정에서는 SDK가 실패한 멀티파트 업로드를 중단하려고 시도합니다. 수동 복구를 위해 `leavePartsOnError: true`를 선택하면 실패 시 `upload.uploadId`를 기록하세요. 412가 발생하면 다른 쓰기가 있었는지 확인하고 덮어쓰기가 허용될 때만 기존 파트로 완료를 재시도하세요. 사용하지 않을 파트는 직접 정리해야 합니다.

- 이 버전에서 완료한 멀티파트 객체는 GetObject와 HeadObject의 `PartNumber`로 파트별 본문과 크기, 전체 파트 수를 조회할 수 있습니다. 이전 버전에서 완료해 경계 정보가 없는 객체는 파트 조회 시 501을 반환합니다. 전체 GET과 Range는 계속 사용할 수 있습니다. 전환 전에 [`--check-parts`로 이전 버전까지 점검](versions.md#업그레이드-전-파트-점검)하세요. 구형 Go 전송 관리자에서 파트 크기가 다르면 다운로드 성공 후에도 파일이 손상될 수 있어 `--require-fixed-stride` 옵션을 권장합니다.
- 파트 번호는 1~10,000입니다. 네트워크 업로드는 파트당 기본 32 MiB(서버의 `CUTIE_PART_MIB`로 최대 768 MiB), 한 업로드에 보관하는 파트의 합계는 기본 512 MiB입니다. 서버 환경 변수 `CUTIE_MULTIPART_MIB`로 32~768 MiB 범위에서 조정할 수 있습니다. 마지막을 제외한 파트는 완료 시 최소 5 MiB여야 합니다.
- 같은 번호를 다시 올리면 그 파트를 교체합니다. 완료 요청에는 최신 ETag를 번호 순으로 보냅니다. 체크섬 알고리즘을 지정하면 1부터 연속 번호를 사용하세요. CRC64NVME는 FULL_OBJECT, SHA256은 COMPOSITE를 지원합니다. CRC32와 CRC32C는 두 방식을 지원하며 기본값은 COMPOSITE입니다. [업그레이드와 복구 절차](adoption.md#체크섬-형식과-업그레이드)를 확인하세요.
- 수동 재개 시 버킷, 키, UploadId를 보관하고 ListParts로 확인하세요. 완료 전까지 이전 객체가 유지됩니다. 커밋 전 실패하면 이전 객체와 파트가 유지됩니다. 완료 응답이 유실된 경우 아래 절차로 확인하세요.
- 기본값에서는 미완료 업로드가 만료되지 않습니다. [수명주기 규칙](bucket-controls.md#미완료-업로드-정리)을 설정하면 자동으로 중단할 수 있습니다. ListMultipartUploads로 확인한 뒤 중단할 업로드만 AbortMultipartUpload로 정리하세요. 미완료 업로드가 있는 버킷은 삭제할 수 없습니다. 목록은 prefix와 마커를 지원하며 delimiter와 encoding-type은 지원하지 않습니다.
- 조립 시 파트와 완성 객체, SQLite 쓰기 로그(WAL)을 위한 여유 공간을 확보하세요. 콘솔에서 완성된 객체와 미완료 파트의 용량은 별도로 집계합니다. 용량 경계 검사는 임시 공간 1 GiB 이상을 확보하고 릴리스 빌드 후 `.venv/bin/python tests/multipart_limit.py`로 실행합니다.

### 완료 요청의 결과가 불분명할 때

1. 연결이 끊기거나 서버 오류가 나면 새 업로드를 시작하기 전에 원래 버킷, 키, UploadId와 파트별 ETag 목록을 보존하세요. 완료 직후 응답을 받지 못했다면 재시도에서 `NoSuchUpload`가 반환돼도 객체는 이미 저장됐을 수 있습니다.
2. HEAD로 크기, 예상 메타데이터와 사용 가능한 체크섬을 대조하세요. 같은 키를 여러 작업이 쓴다면 업로드 시작 시 고유한 작업 ID를 메타데이터에 넣어 두세요. 식별이 어렵다면 GET으로 본문 해시를 원본과 비교하세요. 멀티파트 ETag는 전체 파일의 MD5가 아닙니다.
3. 기대한 결과가 없고 ListParts에 기존 파트가 그대로 남아 있다면 실패 원인을 해결하고 같은 UploadId와 조건으로 완료를 재시도하세요. 기존 객체를 교체할 때는 처음 확인한 ETag를 If-Match로 보내 다른 작업의 변경을 보호하세요.
4. 객체와 파트가 모두 예상과 다르면 자동 덮어쓰기와 취소를 멈추고 다른 쓰기나 취소 기록부터 확인하세요. UploadId가 없다는 사실만으로 완료와 취소를 구분할 수 없습니다.

같은 키로 여러 업로드가 진행 중이면 각 작업은 자체 UploadId를 사용합니다. 보안 프로필에서 writer, backup과 object_manager는 본인이 시작한 미완료 업로드만 볼 수 있습니다. **업그레이드 이전에 소유자 정보 없이 시작한 작업은 관리자가 처리하세요.** 키를 교체할 때 같은 사용자라면 프로필의 name을 유지하세요. 쓰기 조건은 완료 요청에서 검사합니다. 412를 받으면 조건을 제거해 덮어쓰기 전에 최종 객체와 작업 ID를 대조하세요. 직접 완료를 요청한 경우 실패한 작업의 파트는 남아 있고, SDK의 자동 전송 기능은 오류 후 파트를 취소할 수 있습니다. Java 비동기 전송에서는 412가 반환된 직후에도 정리가 진행 중일 수 있습니다. 같은 키의 다른 작업을 취소하지 않도록 UploadId를 대조하고 목록을 다시 확인하세요.

### 미완료 업로드 점검

콘솔과 ListMultipartUploads는 요청마다 읽기 전용 스냅샷을 사용합니다. 여러 페이지를 조회하는 사이에 목록이 바뀔 수 있습니다. 이미 지나간 키나 마지막 페이지 응답 후에 추가된 작업까지 확인하려면 전송을 중지한 뒤 첫 페이지부터 다시 조회하세요. 다음 페이지에는 응답의 NextKeyMarker와 NextUploadIdMarker를 함께 보내세요. 같은 키에서 새로 시작한 업로드는 서버가 생성한 순서대로 표시됩니다. 업그레이드 전에 시작한 업로드는 기존 ID 순서로 먼저 표시되므로 시작 시각은 Initiated로 확인하세요.

첫 기동 시 SQLite에 업로드 순번을 저장하는 `upload_sequence` 테이블을 추가합니다. 기존 ID와 파트는 그대로 유지됩니다. UploadId의 길이와 형식은 달라질 수 있으므로 SDK 응답값 전체를 저장해 그대로 보내세요. 이전 백업으로 복원한 경우에는 복원 후 목록을 처음부터 다시 조회하세요.

콘솔의 **Incomplete uploads**에서 전체 건수와 저장된 파트의 합계를 확인하세요. 최근 파트가 저장된 시각이 오래된 순으로 최대 50건을 표시합니다. 파트가 없으면 시작 시각으로 정렬합니다. Age는 시작 후 경과 시간이고 Last part는 마지막으로 저장된 파트의 UTC 시각입니다. 전송 중인 파트는 아직 집계되지 않습니다.

[읽기 전용 점검 도구](../tools/pending_uploads.py)는 버킷에서 마지막 활동이 기준일보다 오래된 업로드를 JSON으로 출력합니다. 아래 예시는 서버와 같은 호스트에서 7일간 활동이 없는 후보를 조회합니다. Python 3.10 이상과 botocore 1.45.0을 준비하세요.

```sh
set -a
. ./.env
set +a
.venv/bin/python tools/pending_uploads.py cutie-demo --prefix backup/ --idle-days 7
```

기본 주소는 127.0.0.1이고 포트는 `--port`로 바꿀 수 있습니다. `--prefix`를 생략하면 버킷 전체를 조회합니다. 오래된 업로드마다 모든 파트 페이지를 읽으므로 대상이 많으면 접두사로 범위를 좁히세요. `LastActivity`는 시작 시각과 저장된 파트의 수정 시각 중 가장 늦은 값입니다. `CandidateBytes`는 후보의 파트 크기 합계이고 `Vanished`는 파트 조회 중 사라진 업로드 수입니다. 보고서에 키와 업로드 ID가 포함되므로 접근을 제한하세요.

**도구는 업로드를 취소하지 않습니다.** 보고서에 전송 중인 파트가 보이지 않을 수 있고 조회 후 활동이 재개될 수 있습니다. 후보를 검토하고 취소 직전에 다시 조회하세요.

1. 버킷, 전체 키와 펼친 Upload ID를 함께 확인하세요. 같은 키에 여러 업로드가 있을 수 있습니다. 50건을 넘으면 SDK의 ListMultipartUploads 페이지를 모두 조회하세요.
2. 전송 주체에게 재개 여부를 확인하고 해당 작업의 전송과 재시도를 중지하세요. 오래됐다는 이유만으로 취소하면 재개에 필요한 파트를 잃을 수 있습니다.
3. ListParts에서 마지막 페이지까지 번호, 크기와 ETag를 대조하세요. 폐기하기로 한 ID에만 AbortMultipartUpload를 호출하세요. 콘솔은 조회 전용입니다.
4. 같은 ID의 ListParts가 NoSuchUpload를 반환하고 새로 고친 목록에서 ID가 사라졌는지 확인하세요. 완료와 취소가 겹쳤다면 HeadObject로 최종 객체도 확인하세요. SQLite는 비워진 공간을 재사용하므로 DB 파일 크기가 즉시 줄지 않을 수 있습니다.

## 운영과 복구

- 기본 바인딩은 루프백입니다. 기본 모드는 HTTP 평문이라 루프백이 아닌 주소에서는 기동을 거부합니다. 신뢰하는 TLS 프록시 뒤나 루프백 포트 매핑에서만 `CUTIE_INSECURE_HTTP=1`로 허용하세요. 원격 사용 시 보안 프로필을 적용하세요. TLS 프록시를 사용한다면 Host, 경로와 쿼리를 유지하세요. 콘솔은 관리망에서만 허용하세요. 서명 URL을 로그에 남기지 마세요.
- 키는 `CUTIE_ACCESS_KEY`(영문·숫자·하이픈·밑줄 3자 이상), `CUTIE_SECRET_KEY`(공백 없는 인쇄 가능 ASCII 24자 이상)입니다. 교체 후 재시작하면 기존 키로 서명한 URL도 무효가 됩니다. 데이터 디렉터리와 백업에 OS 접근 제한과 디스크 암호화를 적용하세요.
- 전체 GET과 단일 Range는 256 KiB씩 읽습니다. 응답마다 별도 읽기 트랜잭션을 사용해 전송 중 같은 키를 덮어써도 시작 시점의 내용을 유지합니다. WAL 파일이 `CUTIE_WAL_MIB`(기본 256 MiB)를 넘으면 진행 중인 다운로드는 스냅숏을 잠시 놓고 같은 행에서 이어 읽습니다. 그사이 객체가 바뀌면 응답을 중간에 끊고 두 내용을 섞지 않습니다. 쓰기는 직렬화되고 멀티파트 조립은 한 파트씩 처리됩니다.
- 연결은 keep-alive로 재사용합니다. S3 포트의 동시 연결은 `CUTIE_CONNECTIONS`(기본 1024개)이고 한 IP는 `CUTIE_CONNECTIONS_PER_ADDRESS`(기본 그중 8분의 7)까지 씁니다. 전체 처리 시간에는 제한이 없습니다. 상대가 `CUTIE_IDLE_SECONDS`(기본 60초) 동안 응답을 받지 않거나 요청 본문을 보내지 않으면 연결을 끊습니다. TLS 협상은 10초, 요청 헤더와 다음 요청 대기는 `CUTIE_KEEPALIVE_SECONDS`(기본 30초)까지입니다. 연결의 수명은 `CUTIE_CONNECTION_SECONDS`로 정하며 기본값은 제한 없음, stripe-v1은 120초입니다. 수명이 지나면 응답을 마친 뒤 연결을 닫습니다.
- 백그라운드 스크럽이 저장된 본문을 분당 `CUTIE_SCRUB_MIB_PER_MINUTE`(기본 256 MiB)씩 다시 읽습니다. ETag와 저장된 체크섬이 맞지 않으면 버킷, 키 해시, 행 번호를 오류 로그에 남깁니다. `cutie_scrub_mismatches_total` 지표가 0보다 크면 백업에서 복원합니다. 0으로 설정하면 끕니다.
- GET `CUTIE_READ_SLOTS`(기본 64개), PUT·POST 합계 `CUTIE_WRITE_SLOTS`(기본 12개, stripe-v1은 64개), HEAD·DELETE 등 나머지 합계 `CUTIE_CONTROL_SLOTS`(기본 32개)까지 동시 처리합니다. 슬롯이 차면 `CUTIE_QUEUE_MS`(기본 1500 ms)까지 기다린 뒤 503 SlowDown을 반환합니다. 슬롯은 응답 본문을 다 보내면 반환되고 유휴 연결은 슬롯을 차지하지 않습니다. SDK에서 지수 백오프로 재시도하고 업로드가 많으면 메모리와 WAL 공간을 확인하세요.
- `GET /_health`는 위 요청 한도를 공유하지 않습니다. S3 연결 자체가 포화된 경우를 대비해 `CUTIE_HEALTH_BIND=127.0.0.1:9001`을 지정하면 별도 루프백 HTTP 포트에서도 `/_health`를 제공합니다. 프로세스 응답 확인용이며 데이터베이스 쓰기 가능 여부는 별도로 확인하세요.
- 병렬 다운로드는 여러 요청에 걸쳐 진행됩니다. 각 요청에 같은 VersionId를 지정하거나 첫 응답의 ETag를 이후 요청의 If-Match로 보내세요. 412가 발생하면 부분 파일을 폐기하세요. [검증 다운로드 도구](versions.md#검증-다운로드)로 미리 보관한 SHA256과 일치하는 파일만 새 경로에 저장할 수 있습니다.
- 쓰기 요청이 HTTP 500 `InternalError`로 실패하면 서버 로그를 확인하세요. `SQLITE_FULL`이 기록됐다면 쓰기를 일시 중단하고 데이터 볼륨의 여유 공간, 할당량과 DB 크기 제한을 점검하세요. 용량을 확보한 뒤 기존 객체의 ETag와 `ListParts` 결과를 대조하고 실패한 파트부터 다시 전송하세요. 완료 응답이 유실된 경우에는 먼저 최종 객체를 확인하세요.
- 첫 기동 시 SQLite를 WAL 모드로 전환하며 synchronous=FULL을 사용합니다. 업그레이드 전에 백업하고 로컬 디스크에만 배치하세요. 긴 읽기와 연속 쓰기가 겹치면 체크포인트가 지연되어 WAL 파일이 커질 수 있습니다. 콘솔의 WAL file은 `cutie.db-wal`의 현재 파일 길이입니다. 실제 디스크 여유 공간도 함께 확인하세요. `-wal`과 `-shm` 파일을 임의로 삭제하지 마세요.
- SQLite가 체크포인트를 마치고 로그를 다시 사용할 때 남기는 파일 크기를 16 MiB로 설정했습니다. 진행 중인 읽기나 큰 쓰기 때문에 사용 중인 WAL은 16 MiB를 초과할 수 있습니다. 다운로드 종료 직후 쓰기가 없다면 큰 파일이 그대로 남을 수도 있습니다. 증가가 계속되면 장시간 읽기와 백업 작업을 확인하고, 디스크가 부족하면 새 쓰기 유입을 줄이세요.
- 백업은 별도 디스크의 새 경로에 보관하세요. 실행 중 DB 파일만 복사하면 일관성이 깨질 수 있습니다. [복구 시점 이후의 변경](standby.md#복구-시점-이후의-변경-확인)에서 마지막 수신 사본과 다음 사본의 객체, 보존 상태와 미완료 파트를 비교할 수 있습니다. 아래 SQLite CLI 예제는 평문 모드 전용입니다. 암호화 모드에서는 [실행 중 백업, 변경분 전송과 읽기 전용 복구](standby.md) 또는 [콜드 백업 절차](security.md)를 따르세요. 아래는 SQLite CLI를 사용하는 바이너리 배포 예입니다.

```sh
umask 077
mkdir -p backups
backup="backups/cutie-$(date +%Y%m%d-%H%M%S).db"
test -f data/cutie.db && sqlite3 data/cutie.db ".backup '$backup'" &&
  sqlite3 -readonly "$backup" 'PRAGMA integrity_check;'
```

결과가 `ok`인지 확인하세요. 복구 시 쓰기를 중지하고 서버를 종료한 다음 새 디렉터리에 백업을 `cutie.db`로 복사하세요. `CUTIE_DATA`를 해당 경로로 바꾸고 기동 전 [`./cutie-storage --check-all`](security.md#복원-사본의-본문-검사)으로 현재 객체와 버전 이력, 미완료 업로드의 저장된 파트를 검사하세요. 같은 시점의 원본이 있으면 [`--verify-copy`](security.md#원본과-복원-사본-대조)로 보존 상태와 설정까지 대조하세요. 기동 후 실제 객체의 내용과 메타데이터를 대조하세요. 원본 디렉터리는 검증이 끝날 때까지 보존하세요. Compose에서는 서비스를 정지하고 볼륨 전체를 백업한 뒤 새 볼륨으로 복원하세요.

| 증상 | 확인할 항목 |
| --- | --- |
| 서명 오류 | 서버 시각, 키, 프록시 Host, URL 인코딩 및 경로 방식 |
| 501 | 체크섬 종류, 지원하지 않는 헤더·작업 |
| 재기동 후 빈 목록 | 실행 폴더, CUTIE_DATA, Compose 프로젝트 이름과 연결된 볼륨 |
| 쓰기 실패 | 여유 공간, 디렉터리 쓰기 권한, 컨테이너 UID 10001, 서버 표준 오류 |

## 개발 검증

[기여 가이드](https://github.com/wonjangcloud9/cutie-storage/blob/main/CONTRIBUTING.md)에 따라 테스트 의존성을 준비하고 소스 폴더에서 `./tools/check.sh`를 실행하세요. 이전 버전에서 전환하는 경우 아래 명령으로 별도 확인합니다.

```sh
CUTIE_PREVIOUS_BIN=/path/to/previous/cutie-storage CUTIE_BIN=target/release/cutie-storage .venv/bin/python tests/smoke.py
```

테스트는 임시 디렉터리와 임의의 로컬 포트에서 인증, SigV4, 목록, 한글 키, 부분 읽기, 체크섬 실패, 강제 종료 후 재기동, 백업 복원, 동시 덮어쓰기, 용량 경계 및 삭제를 확인합니다. Linux SDK CI에서는 별도 64 MiB tmpfs에서 멀티파트 조립 도중 WAL이 남은 공간을 모두 사용할 때의 복구도 검사합니다. 실제 정전과 물리 디스크 고장은 모사하지 않습니다.

업그레이드 검증은 Python 테스트 실행 시 `CUTIE_PREVIOUS_BIN`에 이전 실행 파일 경로를 지정하세요. 이 테스트는 체크섬 테이블이 없던 c1dc8c5에서 현재 버전으로 전환하는 경우를 다룹니다. 기존 객체의 체크섬을 소급 생성하지 않습니다.

## 라이선스

프로젝트 코드는 [Apache-2.0](../LICENSE)으로 제공합니다. 상업적 배포 시 라이선스 사본, 변경 표시 및 해당 고지 의무를 확인하세요. [의존성 고지 자료](../THIRD_PARTY.txt)는 `python3 tools/notices.py`로 갱신합니다. 실제 납품 패키지에 들어가는 OS 구성 요소와 추가 라이브러리도 별도로 검토하세요.
