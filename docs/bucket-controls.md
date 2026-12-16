# 버킷 관리와 객체 속성 조회

관리자만 버킷 설정과 ACL을 조회하거나 설정을 변경할 수 있다. [시험](../tests/bucket_controls.py)은 업그레이드, 재시작, 버킷 삭제 후 같은 이름으로 다시 생성, 암호화 DB 복원까지 확인한다. 업그레이드 전에 서버를 정지하고 데이터 디렉터리와 키 복구 자료를 별도 보관한다. **기존 바이너리는 새 정책을 검사하지 않는다.** 롤백 시 이전 백업으로 복원하고 접근 권한을 다시 확인하기 전까지 트래픽을 차단한다.

## 접근 범위 좁히기

아래 예시는 finance 버킷에서 records/ 아래의 객체 쓰기와 삭제를 관리자에게도 거부한다. PutBucketPolicy는 이전 정책 전체를 교체한다. 관리자에게는 정책 교체와 삭제 권한이 있으므로 법적 보존이 필요하면 [Object Lock](versions.md)을 적용한다.

```python
import json

policy = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Deny", "Principal": "*",
        "Action": ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion"],
        "Resource": "arn:aws:s3:::finance/records/*"
    }]
}
s3.put_bucket_policy(Bucket="finance", Policy=json.dumps(policy))
```

- 최대 20 KiB다. 같은 버킷의 정확한 키 또는 끝에 별표 하나를 붙인 접두사를 지정한다. 조건, 개별 Principal, Allow, 알 수 없는 작업은 거부한다. 목록과 태그 조회 권한은 별도로 유지된다.
- s3:GetObject와 s3:GetObjectVersion은 각각 현재 객체와 명시한 버전의 GET, HEAD, 속성 조회, 복사 원본 읽기를 제한한다. 두 경로 모두 막으려면 두 작업을 지정한다.
- s3:PutObject는 직접 쓰기, 복사 대상, 멀티파트 생성·파트 쓰기·파트 복사·완료에 적용한다. 삭제는 버전 ID 지정 여부에 따라 두 작업으로 나뉜다. 일괄 삭제는 각 키의 결과를 확인한다. 이미 진행 중인 읽기는 시작할 때의 정책을 따른다.
- PutObject, CopyObject와 CreateMultipartUpload는 ACL을 생략하거나 `bucket-owner-full-control`을 지정할 수 있다. 설치 전체에 소유자가 한 명이고 공개 권한을 부여할 수 없다. private을 포함한 다른 객체 ACL과 명시적 grant 헤더는 AccessControlListNotSupported로 거부한다. 사용자 역할과 버킷 정책은 그대로 적용된다. PutBucketAcl과 PutObjectAcl은 미지원이다.
- 버킷 태그는 최대 50개다. 태그로 권한을 부여하지 않는다. 소유권은 BucketOwnerEnforced만 허용한다. ACL 조회는 DB별 소유자 한 명과 FULL_CONTROL을 반환한다. 공개 차단 설정은 네 필드를 모두 지정한다. 설정을 지우거나 false로 바꿔도 설치 전체에서 익명 접근과 공개 권한 부여를 지원하지 않는다.
- 알림·로깅·전송 가속·ABAC·요청자 지불 조회는 비활성 또는 기본 상태를 알려 준다. 이 기능들을 켜거나 외부로 이벤트를 전송할 수 없다.

## 미완료 업로드 정리

아래 설정은 시작 후 7일이 지난 incoming/ 업로드를 취소한다. **마지막 파트 전송 시각과 관계없이 진행 중인 업로드도 취소할 수 있다.** 최장 전송 시간보다 충분히 길게 설정한다. 빈 Filter는 버킷 전체에 적용된다. 규칙 교체 전 기존 설정을 백업한다.

```python
s3.put_bucket_lifecycle_configuration(
    Bucket="finance",
    LifecycleConfiguration={"Rules": [{
        "ID": "stale", "Status": "Enabled", "Filter": {"Prefix": "incoming/"},
        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}
    }]},
)
```

시작 직후와 이후 60초마다 최대 64건을 처리한다. 하루는 86,400초로 계산하고 취소 직전 트랜잭션에서 규칙과 시작 시각을 재확인한다. 일수는 1~36,500, 규칙은 1~1,000개, 설정 본문은 최대 64 KiB다. 구형 Prefix도 허용한다. 완료 객체의 만료, 보관 등급 전환과 태그 필터는 지원하지 않는다. 복원한 서버에서도 즉시 실행되므로 복원 전 미완료 업로드의 보존 필요성을 확인한다.

## 본문 없이 객체 확인

```python
attrs = s3.get_object_attributes(
    Bucket="finance", Key="records/2026",
    ObjectAttributes=["ObjectSize", "ETag", "StorageClass", "Checksum", "ObjectParts"],
    MaxParts=100,
)
```

reader와 writer는 현재 객체를 조회할 수 있다. 특정 VersionId는 관리자만 지정한다. 저장된 CRC32 또는 SHA256을 돌려주며 본문 무결성을 새로 검사하지 않는다. ObjectParts가 잘렸으면 NextPartNumberMarker를 다음 요청의 PartNumberMarker로 사용한다. 파트 경계가 없는 구형 멀티파트 객체에 ObjectParts를 요청하면 501을 반환한다.

## 버킷 목록

관리자 ListBuckets는 Prefix와 MaxBuckets(1~10000), ContinuationToken을 받는다. 한 페이지는 기본 최대 10000개다. 응답의 ContinuationToken이 있으면 같은 Prefix로 다음 요청에 전달한다. 각 페이지를 이름 순으로 읽으며 페이지 사이의 생성과 삭제를 고정하지 않는다. 단일 논리 리전 us-east-1과 설치 소유자 ID를 반환한다. 다른 BucketRegion, 잘못된 토큰과 접두어 변경은 거절한다. 일반 사용자는 버킷 전체 목록을 요청할 수 없다.

## 버킷 접근 로그

관리자가 PutBucketLogging으로 같은 설치 안의 별도 버킷을 지정한다. 요청을 받는 버킷과 로그 대상 버킷을 먼저 만든다. 로그 버킷의 읽기 권한을 운영 담당자에게만 부여하고 공간과 보존 기간을 관리한다.

```python
source = {"Bucket": "reports"}
route = {"TargetBucket": "delivery", "TargetPrefix": "logs/"}
s3.put_bucket_logging(**source, BucketLoggingStatus={"LoggingEnabled": route})
assert s3.get_bucket_logging(**source)["LoggingEnabled"]["TargetBucket"] == "delivery"
s3.head_bucket(**source)
```

- `delivery`에서 `logs/`로 시작하는 객체를 확인한다. 지원하는 키 형식은 기본값 또는 SimplePrefix다. UTC 시각과 임의 ID가 붙는다. 접두어는 제어 문자를 제외한 972바이트까지 허용한다. 같은 버킷, 존재하지 않는 버킷과 Object Lock 버킷을 대상으로 지정할 수 없다. 파티션 접두어와 TargetGrants는 거부한다.
- 서명 인증을 거쳐 대상 버킷을 식별한 요청만 기록한다. 권한 거부도 포함한다. 인증 이전 실패, 콘솔, 내부 작업과 읽기 전용 사본의 요청은 대상에서 제외한다. 요청 한 건마다 텍스트 객체를 새로 쓴다. 기존 키를 덮어쓰지 않는다. 로그 저장 자체는 추가 로그를 만들지 않는다.
- 로그에는 소유자, 원본 버킷, 시각, 접근 키 ID와 객체 키의 SHA256, 요청별 임의 ID, 작업과 HTTP 상태를 담는다. 원문 키, URL, 서명, IP와 응답 크기는 기록하지 않는다. 대표 작업은 REST.GET.OBJECT 등으로, 나머지는 서버 작업명으로 표시한다. AWS 로그 필드와 분석 도구의 완전한 호환은 미검증이다. 응답 상태는 본문 전체가 전송됐음을 증명하지 않는다.
- 대상의 PutObject 거부 정책을 적용하고 버전 관리 시 이력을 남긴다. 전송은 비동기이며 1024건까지 메모리에 대기한다. 프로세스 종료, 대기열 초과, 설정 변경, 공간 부족, 정책 거부로 기록이 빠질 수 있다. 표준 오류에서 `S3 server access log`를 감시한다. 보존 증적은 [외부 감사 저널](security.md)을 별도로 사용한다.
- `s3.put_bucket_logging(**source, BucketLoggingStatus={})`로 중지한다. 설정이 남은 대상 버킷은 비어 있어도 삭제할 수 없다. 설정을 바꾸면 이전 설정으로 대기 중인 요청을 새 대상에 보내지 않는다. 원본 버킷을 삭제하면 연결 설정도 삭제된다.

기동 시 bucket_logs 테이블이 추가된다. 이전 바이너리는 로그를 전달하지 않는다. 업그레이드 후 첫 백업은 [전체 세대](standby.md)로 다시 만들고 로그 설정과 실제 쓰기를 대조한다.
