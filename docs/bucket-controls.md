# 버킷 관리와 객체 속성 조회

관리자만 버킷 설정과 ACL을 조회하거나 설정을 변경할 수 있다. [시험](../tests/bucket_controls.py)은 업그레이드, 재시작, 버킷 삭제 후 같은 이름으로 다시 생성, 암호화 DB 복원까지 확인한다. 업그레이드 전에 서버를 정지하고 데이터 디렉터리와 키 복구 자료를 별도 보관한다. **기존 바이너리는 새 정책을 검사하지 않는다.** 롤백 시 이전 백업으로 복원하고 접근 권한을 다시 확인하기 전까지 트래픽을 차단한다.

[버킷별 기본 암호화](security.md#버킷의-기본-암호화와-쓰기-정책)에서 AES256 설정과 초기화, 서명된 암호화 요청을 요구하는 정책, 변경 전 미완료 업로드 점검을 설명한다.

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

- 최대 20 KiB다. 같은 버킷의 정확한 키 또는 끝에 별표 하나를 붙인 접두사를 지정한다. 아래 명시한 조건 외의 조건, 개별 Principal, 알 수 없는 작업은 거부한다. Allow는 조건 없는 s3:GetObject만 받는다. 목록과 태그 조회 권한은 별도로 유지된다.
- [GetPart](versions.md#getpart)는 버전 관리 여부에 따라 s3:GetObject 또는 s3:GetObjectVersion 거부를 적용한다. 진행 중인 파트에는 s3:GetIncompleteUpload 거부도 적용한다. 이 작업만 거부해도 완료 후 읽기는 가능하다.
- s3:GetObject와 s3:GetObjectVersion은 각각 현재 객체와 명시한 버전의 GET, HEAD, 속성 조회, 복사 원본 읽기를 제한한다. 두 경로 모두 막으려면 두 작업을 지정한다.
- s3:PutObject는 직접 쓰기, 복사 대상, 멀티파트 생성·파트 쓰기·파트 복사·완료에 적용한다. 삭제는 버전 ID 지정 여부에 따라 두 작업으로 나뉜다. 특정 ETag를 지정한 삭제는 현재 객체의 s3:GetObject 거부 정책도 검사한다. 일괄 삭제는 각 키의 결과를 확인한다. 이미 진행 중인 읽기는 시작할 때의 정책을 따른다.
- PutObject, CopyObject와 CreateMultipartUpload는 ACL을 생략하거나 `bucket-owner-full-control`을 지정할 수 있다. 설치 전체에 소유자가 한 명이고 공개 권한을 부여할 수 없다. private을 포함한 다른 객체 ACL과 명시적 grant 헤더는 AccessControlListNotSupported로 거부한다. 사용자 역할과 버킷 정책은 그대로 적용된다.
- 버킷 태그는 최대 50개다. 태그로 권한을 부여하지 않는다. 기본적으로 BucketOwnerEnforced만 허용한다. ACL 조회는 DB별 소유자 한 명과 FULL_CONTROL을 반환한다. 공개 차단 설정은 네 필드를 모두 지정한다. BlockPublicPolicy는 공개 읽기 정책의 저장을 거부하고 RestrictPublicBuckets는 저장된 공개 읽기를 무시한다. 객체 ACL로는 공개 권한을 부여할 수 없다.
- 전송 가속 설정은 `Suspended`만 허용하며 재시작 후에도 유지한다. 최초 설정 전 조회에서는 상태를 생략한다. 요청 비용 부담은 `BucketOwner`로 고정된다. 같은 값을 다시 적용할 수 있다. 가속 활성화와 요청자 과금은 501로 거부한다. 접근 로그와 객체 알림은 설치 내부의 별도 버킷으로 보낼 수 있다.

- s3:ListMultipartUploadParts와 s3:AbortMultipartUpload는 지정한 키의 파트 목록과 직접 취소를 각각 거부한다. 수명주기 작업과 ListMultipartUploads에는 적용하지 않는다.
- [Object Lock 정책](security.md#보존-설정-변경)은 보존 상태 조회, 변경, 거버넌스 우회를 개별적으로 거부한다.

### 익명 공개 읽기

아래 정책은 서명 없는 GET과 HEAD로 site 버킷의 public/ 아래 객체를 누구나 읽게 한다. 같은 키에 Deny가 있으면 거부가 우선한다. 기본 엔진과 stripe-v1이 같은 규칙을 쓴다.

```python
policy = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::site/public/*"
    }]
}
s3.put_bucket_policy(Bucket="site", Policy=json.dumps(policy))
```

- 익명 요청은 현재 버전의 객체 GET과 HEAD만 받는다. 목록, 버전 지정, 응답 헤더 변경, 하위 리소스와 모든 쓰기는 403이다.
- 버킷 공개 차단의 BlockPublicPolicy가 true면 이 정책 저장을 AccessDenied로 거부한다. RestrictPublicBuckets가 true면 저장된 공개 읽기를 무시한다.
- **공개한 키는 인터넷의 누구나 받을 수 있다.** 서명 URL로 충분하면 공개 정책 대신 서명 URL을 쓴다. 보안 프로필에서는 익명 요청도 actor가 anonymous인 감사 기록을 남긴다.

### 소유자 전용 ACL

기본 설정에서는 PutBucketAcl과 PutObjectAcl을 400 AccessControlListNotSupported로 거부한다. 소유자 전용 ACL 재적용이 필요한 경우 서버에 `CUTIE_PRIVATE_ACLS=1`을 설정하고 관리자가 해당 버킷의 PutBucketOwnershipControls에서 `BucketOwnerPreferred`를 지정한다. 두 조건이 모두 충족되면 `ACL="private"` 또는 GetBucketAcl이 반환하는 Owner와 Grants의 정확한 조합을 받을 수 있다. 설치 단위 CanonicalUser 한 명의 FULL_CONTROL만 허용한다. 모든 버전에 같은 소유자 ID를 고정하며 객체의 바이트와 보존 기간은 변경하지 않는다. BucketOwnerEnforced로 되돌리면 ACL 쓰기가 차단된다. [검증](../tests/private_acl.py)

### 기본 스토리지 클래스

GetBucketDefaultStorageClass와 PutBucketDefaultStorageClass의 기본값은 `STANDARD`로 고정된다. 목록 V1·V2, 버전 목록, 객체 속성과 인벤토리에는 실제 객체의 등급을 표시한다. CopyObject와 CreateMultipartUpload는 대상 등급으로 STANDARD만 허용한다.

### 로컬 아카이브

버전 관리를 켜지 않은 버킷에서 다음과 같이 새 객체를 명시적으로 등록한다. 버킷당 전체 키에 적용하는 규칙 하나와 ARCHIVE_ACCESS 90~730일을 지원한다. 데이터는 동일한 DB에 보관한다. 물리 저장 장치 이동이나 용량 절감 효과는 없다.

```python
rule = dict(Id="reports", Status="Enabled",
            Tierings=[dict(Days=90, AccessTier="ARCHIVE_ACCESS")])
s3.put_bucket_intelligent_tiering_configuration(
    Bucket="reports", Id=rule["Id"], IntelligentTieringConfiguration=rule)
s3.put_object(Bucket="reports", Key="daily.csv", Body=data,
              StorageClass="INTELLIGENT_TIERING")
```

- 128 KiB 이상인 등록 객체는 마지막 PUT, 본문 읽기, 복사 원본 사용 또는 복원부터 지정 기간이 지나면 HEAD에서 `ArchiveStatus="ARCHIVE_ACCESS"`로 표시된다. HEAD는 접근 시각을 갱신하지 않는다. 아카이브 상태에서 GET과 원본 복사는 403 InvalidObjectState로 거부한다.
- 관리자가 `s3.restore_object(Bucket="reports", Key="daily.csv", RestoreRequest={})`를 호출하면 즉시 다시 읽을 수 있다. Days와 별도 복원 사본은 지원하지 않는다. 규칙 중지나 삭제로는 이미 전환된 객체가 복원되지 않는다.
- 등급을 지정한 객체가 남아 있으면 버전 관리를 켤 수 없다. Object Lock이나 버전 보존이 필요하면 처음부터 별도 버전 관리 버킷을 사용한다. [시각을 조정한 임시 DB 시험](../tests/tiering.py)

### 디렉터리 객체 이름 변경

[RenameObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_RenameObject.html)는 로컬 디렉터리 버킷 안에서 관리자만 수행한다. `RenameSource`는 같은 버킷의 URL 인코딩된 키이며, `x-amz-rename-source`는 서명에 포함해야 한다. 기존 대상을 덮어쓰지 않으려면 `DestinationIfNoneMatch="*"`를 지정한다.

변경과 재시도 기록은 한 트랜잭션에서 저장한다. 동일한 ClientToken과 요청을 24시간 이내에 다시 보내면 원래 키에 새로 쓴 객체를 옮기지 않는다. 토큰만 같고 매개변수가 다르면 400을 반환한다. 본문별 암호화 사용 시 새 키 이름으로 다시 암호화하고 읽어서 검증하므로 큰 객체에서는 시간이 걸릴 수 있다. 보호 버킷, 버전 관리, 버킷 정책, 알림 경로, 계층 등록 객체에는 적용할 수 없다. [재시작·서명·암호화 시험](../tests/rename.py)

### 객체 태그로 읽기 제한

다음 예시는 reports 버킷의 `out/` 아래에서 state 값이 open인 객체만 읽을 수 있도록 기존 권한을 제한한다. 해당 태그가 없는 경우에도 읽기가 거부된다. 관리자도 정책 적용 대상이다. 바꾸기 전에 현재 정책을 백업하고 기존 Statement와 합친다.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny",
      "Principal": "*",
      "Action": ["s3:GetObject", "s3:GetObjectVersion"],
      "Resource": "arn:aws:s3:::reports/out/*",
      "Condition": {"StringNotEquals": {"s3:ExistingObjectTag/state": "open"}}
    }
  ]
}
```

- 한 Statement의 조건 연산자와 여러 키를 모두 만족하면 거부한다. 별도 Statement는 하나라도 일치하면 거부한다. `StringEquals`는 나열한 문자열 중 하나와 일치해야 하고 `StringNotEquals`는 모두 달라야 한다. 누락된 키는 각각 거짓과 참이다. `Null`의 값은 문자열 `"true"`(키 없음) 또는 `"false"`(키 있음)다.
- 태그별 조건의 키 이름은 ASCII로 대소문자를 구분하지 않는다. 값은 대소문자를 구분한다. 조건이 참조하는 키에 대소문자 변형이 둘 이상 있으면 거부한다. 중복 연산자·키, 빈 배열, 변수 치환, 다른 연산자와 지원하지 않는 작업 조합은 정책 등록 시 거부한다.
- [회귀 시험](../tests/tag_policy.py)은 기존 서명 URL, 복사 원본, 객체 속성, 진행 중·완료 파트와 과거 버전을 검사한다. GetPart는 진행 중인 업로드의 지정 태그 또는 완료한 버전의 태그를 사용한다. 정책을 넣어도 객체 목록과 태그 자체가 자동으로 숨겨지지 않는다.
- 태그를 직접 변경하거나 객체를 덮어쓸 수 있는 사용자는 읽기 조건에 영향을 줄 수 있다. 승인된 자료를 별도 버킷에 게시하고 일반 소비자에게 reader만 부여한다. 정책 자체를 변경할 수 있는 관리자와 운영체제 소유자는 신뢰 경계 안에 있다.
- 태그 조회·설정·삭제 거부는 각각 `s3:GetObjectTagging`, `s3:PutObjectTagging`, `s3:DeleteObjectTagging`이다. 요청에 versionId를 지정하면 각각 `s3:GetObjectVersionTagging`, `s3:PutObjectVersionTagging`, `s3:DeleteObjectVersionTagging`을 사용한다. 빈 태그 집합 PUT에는 설정과 삭제 권한이 모두 필요하다.
- 조회를 거부하면 GET·HEAD의 태그 수를 생략하고 CopyObject의 기본 태그 복사를 거절한다. 태그를 전달하지 않으려면 TaggingDirective를 REPLACE로 지정한다. 새 태그를 넣는 PUT·복사·멀티파트 생성에는 PutObjectTagging을 검사하며 완료할 때 다시 검사한다. 삭제 거부만으로 다른 태그로 교체하거나 객체를 새로 쓰는 행위까지 막을 수 없다.
- DB 형식 변경은 없다. 새 정책을 이해하지 못하는 이전 버전에서는 정책 평가가 실패할 수 있다. 정책을 임의로 지우지 말고 호환되는 버전에서 정책과 접근 시험을 함께 복원한다.

### 요청 태그로 쓰기 제한

아래는 새 자료에 `state` 값으로 `pending` 또는 `sealed`를 요구하고, `team` 외의 다른 키를 추가하지 못하게 한다. 태그 삭제도 별도로 제한한다. 기존 역할의 쓰기 권한이 있어야 하며 정책 등록 전 자료는 일괄 변경되지 않는다.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny", "Principal": "*",
      "Action": ["s3:PutObject", "s3:PutObjectTagging", "s3:PutObjectVersionTagging"],
      "Resource": "arn:aws:s3:::reports/in/*",
      "Condition": {"StringNotEquals": {"s3:RequestObjectTag/state": ["pending", "sealed"]}}
    },
    {
      "Effect": "Deny", "Principal": "*",
      "Action": ["s3:PutObject", "s3:PutObjectTagging", "s3:PutObjectVersionTagging"],
      "Resource": "arn:aws:s3:::reports/in/*",
      "Condition": {"ForAnyValue:StringNotEquals": {"s3:RequestObjectTagKeys": ["state", "team"]}}
    },
    {
      "Effect": "Deny", "Principal": "*",
      "Action": ["s3:DeleteObjectTagging", "s3:DeleteObjectVersionTagging"],
      "Resource": "arn:aws:s3:::reports/in/*"
    }
  ]
}
```

- `s3:RequestObjectTagKeys`는 키 목록의 대소문자를 구분한다. `ForAnyValue`는 적어도 한 키가, `ForAllValues`는 모든 키가 `StringEquals` 또는 `StringNotEquals` 조건을 만족하는지 검사한다. 빈 집합에서는 각각 거짓과 참이다. 필수 태그에는 별도 조건을 사용한다.
- 이 서버는 복사 시 실제 전달할 태그를 검사한다. COPY는 원본에서 가져오며 REPLACE는 새 태그만 사용한다. 멀티파트의 PutObject 검사는 시작 시 받은 태그를 파트 업로드·파트 복사·완료 시점의 정책과 대조한다. 중간에 정책이 변경되면 기존 파트는 보존하고 쓰기를 거절할 수 있다. 중단 후 재개 또는 취소 여부를 결정한다.
- 태그 없는 내부 알림, 인벤토리, 로그 전달이나 주석 쓰기도 PutObject 제한에 걸릴 수 있다. 별도 버킷이나 접두사를 사용한다. 위 정책은 태그 값 사이의 상태 전환을 통제하지 않는다. 승인 담당자 분리에는 별도 버킷 권한을 사용한다. 이 동작은 AWS 전체 IAM 조건과 동등하다고 가정하지 않는다.

## 조건부 쓰기와 삭제 요구

여러 클라이언트가 같은 키를 갱신할 때 한쪽이 읽은 뒤 다른 쪽이 쓴 내용을 덮어쓰지 않도록 서버에서 조건을 요구할 수 있다. 아래 예시는 finance 버킷의 records/에 새로 쓰거나 교체할 때 조건이 없으면 거부한다. 현재 객체를 삭제할 때는 구체적인 ETag가 필요하다. 적용 전 기존 정책과 합치고 시험 버킷에서 모든 쓰기 경로를 점검한다.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::finance/records/*",
      "Condition": {
        "Null": {"s3:if-match": "true", "s3:if-none-match": "true"},
        "Bool": {"s3:ObjectCreationOperation": "true"}
      }
    },
    {
      "Effect": "Deny", "Principal": "*", "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::finance/records/*",
      "Condition": {"Null": {"s3:if-match": "true"}}
    },
    {
      "Effect": "Deny", "Principal": "*", "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::finance/records/*",
      "Condition": {"StringEquals": {"s3:if-match": "*"}}
    }
  ]
}
```

- 첫 규칙은 두 조건이 모두 없을 때 거부한다. 신규 생성만 허용하려면 Null에서 `s3:if-match`를 제거하고 클라이언트에 `IfNoneMatch="*"`를 지정한다. 현재 객체가 있으면 412다. 삭제 마커가 최신이면 새 버전을 쓸 수 있다.
- 교체할 때는 기존 객체에서 읽은 ETag를 `IfMatch`로 전달한다. 조건을 비교한 뒤 같은 트랜잭션에서 쓰기를 확정한다. 첫 규칙은 `IfMatch="*"`도 허용한다. 존재 확인만으로 덮어쓰는 것을 막으려면 세 번째 규칙을 같은 리소스의 `s3:PutObject`에도 추가한다. 오래된 ETag로 412가 나오면 최신 버전을 확인하고 충돌을 해결한다.
- 복사는 대상의 IfMatch·IfNoneMatch가 적용된다. 원본 보호용 CopySourceIfMatch로는 대상 조건을 충족할 수 없다. 멀티파트 개시·파트 전송·파트 복사는 생성 작업 값이 false다. 완료 시에는 true이며, 시작 후 바뀐 정책도 적용한다. Bool을 생략하면 헤더가 없는 준비 단계부터 차단될 수 있다.
- 단일 삭제의 IfMatch와 일괄 삭제 각 항목의 ETag를 같은 방식으로 판정한다. 일괄 응답은 HTTP 200이라도 Errors를 확인한다. 특정 버전 삭제는 별도의 `s3:DeleteObjectVersion` 거부와 Object Lock으로 보호한다. 현재 버전 조건만으로 이전 버전 삭제를 막을 수 없다.
- 지원하는 값은 Null 및 Bool의 문자열 `"true"`·`"false"`와 StringEquals·StringNotEquals의 단일 리터럴 `"*"`이다. 조건 키 철자를 그대로 사용한다. 태그 조건과 조합하면 같은 문장의 조건을 모두 충족할 때 거부한다. 허용 정책과 임의의 ETag 문자열을 정책에 넣는 방식은 지원하지 않는다.
- 내부 알림, 접근 로그, 인벤토리 전달과 주석 쓰기는 대상 조건 헤더가 없다. 그 경로까지 제한하면 내부 쓰기도 막힐 수 있다. 대상 버킷이나 접두사를 분리한다. 정책을 적용한 DB는 이를 모르는 이전 바이너리로 열지 않는다.

## 버킷 태그로 객체 접근 제한

일반 버킷의 ABAC를 켜면 관리자가 부서나 업무 상태 태그로 기존 권한을 더 좁힐 수 있다. 다음은 테스트용 finance 버킷에서 승인 대기 중인 문서의 현재 버전과 과거 버전 읽기를 차단하는 예다. PutBucketPolicy는 기존 정책을 교체하므로 운영에서는 기존 거부 규칙을 함께 유지한다. 버전 목록 등 별도 작업은 그대로 남는다.

1. TLS 보안 프로필에 12자리 `bucket_owner_id`를 설정하고 `CUTIE_S3_DOMAIN`을 지정한다. 기본 도메인과 `*.<도메인>`을 인증서와 사내 DNS에 등록한다. S3 Control 클라이언트가 엔드포인트 앞에 계정 번호를 붙인다. 프록시에서 Host, 서명된 경로와 반복 쿼리 값을 보존한다.
2. 같은 리전과 관리자 자격 증명, 신뢰하는 CA, 기본 도메인으로 boto3의 `s3`와 `s3control` 클라이언트를 만든다. 계정 번호를 엔드포인트에 직접 덧붙이지 않는다. 먼저 `list_tags_for_resource`로 연결을 확인한다.
3. 현재 정책과 태그를 백업한다. 비어 있는 시험 버킷에 다음 설정을 적용하고 새 요청의 거부와 해제를 확인한다.

```python
import json

bucket = {"Bucket": "finance"}
target = {"AccountId": "123456789012", "ResourceArn": "arn:aws:s3:::finance"}
control.list_tags_for_resource(**target)
s3.put_bucket_abac(**bucket, AbacStatus={"Status": "Enabled"})
control.tag_resource(**target, Tags=[{"Key": "stage", "Value": "pending"}])
rule = {
    "Effect": "Deny", "Principal": "*",
    "Action": ["s3:GetObject", "s3:GetObjectVersion"],
    "Resource": "arn:aws:s3:::finance/records/*",
    "Condition": {"StringNotEquals": {"s3:BucketTag/stage": "approved"}},
}
s3.put_bucket_policy(**bucket, Policy=json.dumps({
    "Version": "2012-10-17", "Statement": [rule],
}))
# stage가 없거나 pending인 동안 records/ 읽기를 거부한다.
# 승인 후 관리자가 해당 키만 교체한다.
control.tag_resource(**target, Tags=[{"Key": "stage", "Value": "approved"}])
```

- 기본값은 Disabled다. 활성화 중에도 GetBucketTagging으로 읽을 수 있다. PutBucketTagging과 DeleteBucketTagging은 InvalidRequest가 된다. TagResource는 같은 키만 교체하며 UntagResource는 지정한 키만 제거한다. 태그가 없을 때 ListTagsForResource는 빈 목록을 돌려준다. 서명된 계정 헤더, 같은 계정의 호스트, 본문 해시와 TLS 관리자 자격이 필요하다.
- 지원하는 객체 작업에서 `s3:BucketTag/<키>`에 StringEquals, StringNotEquals, Null을 쓸 수 있다. 조건 키는 ASCII 대소문자를 구분하지 않으며 값은 구분한다. 활성 버킷은 대소문자만 다른 중복 키를 거부한다. 객체 태그 조건과 함께 쓰면 모두 충족할 때 거부한다. 같은 키라도 버킷 태그와 객체 태그를 따로 평가한다.
- 버킷 태그 조건이 남아 있으면 비활성화를 거부한다. 정책부터 동등한 정적 거부 규칙으로 바꾼 뒤 Disabled로 전환한다. 사용 중인 정책을 삭제하면 기존 역할의 접근 범위가 넓어질 수 있다. 태그를 바꾸기 전에 연관된 거부 규칙을 확인한다.
- 지원 범위는 로컬 일반 버킷 ARN과 기존 객체 작업의 명시적 거부다. IAM Allow, 사용자 속성, aws:ResourceTag, 액세스 포인트, 계정 간 위임, 디렉터리 버킷, 생성 시 태그 지정은 지원하지 않는다. 관리자도 정책과 태그를 바꿀 수 있으므로 보존해야 하는 버전에는 Object Lock을 별도로 사용한다.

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

시작 직후와 이후 60초마다 객체 만료와 합쳐 최대 500건을 처리한다. 하루는 86,400초로 계산하고 취소 직전 트랜잭션에서 규칙과 시작 시각을 재확인한다. 일수는 1~36,500, 규칙은 1~1,000개, 설정 본문은 최대 64 KiB다. 구형 Prefix도 허용한다. 보관 등급 전환과 태그 필터는 지원하지 않는다. 복원한 서버에서도 즉시 실행되므로 복원 전 미완료 업로드의 보존 필요성을 확인한다.

## 객체 만료

아래 설정은 logs/의 현재 객체를 30일 뒤 만료한다. 이전 버전은 최신 3개를 남기고, 이전 버전이 된 지 7일이 지나면 삭제한다. 버전 관리 버킷에서 현재 객체가 만료되면 삭제 마커가 추가된다. 버전 관리를 쓰지 않는 버킷에서는 객체를 바로 삭제한다.

```python
s3.put_bucket_lifecycle_configuration(
    Bucket="finance",
    LifecycleConfiguration={"Rules": [{
        "ID": "logs", "Status": "Enabled", "Filter": {"Prefix": "logs/"},
        "Expiration": {"Days": 30},
        "NoncurrentVersionExpiration": {"NoncurrentDays": 7, "NewerNoncurrentVersions": 3}
    }, {
        "ID": "markers", "Status": "Enabled", "Filter": {"Prefix": ""},
        "Expiration": {"ExpiredObjectDeleteMarker": True}
    }]},
)
```

- Expiration에는 Days(1~36,500), 자정 UTC의 Date, ExpiredObjectDeleteMarker 중 하나만 지정한다. 현재 객체의 나이는 마지막 쓰기 시각부터 센다. ExpiredObjectDeleteMarker는 다른 버전이 남지 않은 삭제 마커만 제거한다.
- NoncurrentVersionExpiration의 일수는 다음 버전이 쓰인 시각부터 센다. NewerNoncurrentVersions(1~100)를 지정하면 그 수만큼 최신 이전 버전을 남긴다.
- Filter의 And에는 Prefix, ObjectSizeGreaterThan, ObjectSizeLessThan을 함께 쓸 수 있다. 태그 필터와 전환은 501로 거부한다.
- 보존 기간이나 법적 보존이 걸린 버전은 삭제하지 않는다. 버킷 정책의 거부 규칙은 수명주기 작업에 적용되지 않는다. 작업마다 감사 기록이 남는다. stripe-v1 엔진도 같은 만료 규칙을 지원하며 보관 등급 전환은 거부한다. 게이트웨이가 여러 대면 한 대씩 돌아가며 한 시간마다 실행한다.

## 버킷 쿼터

관리자 자격 증명으로 `/_cutie/admin/quotas`에 버킷별 저장 한도를 바이트 단위로 설정한다. 한도를 넘기는 쓰기는 400 QuotaExceeded로 거부하고 아무것도 저장하지 않는다. 삭제와 크기를 줄이는 덮어쓰기는 항상 허용한다.

```sh
curl -u "$CUTIE_ACCESS_KEY:$CUTIE_SECRET_KEY" -X PUT -H 'Content-Type: application/json' \
  -d '{"bytes": 107374182400}' https://storage.internal/_cutie/admin/quotas/media
curl -u "$CUTIE_ACCESS_KEY:$CUTIE_SECRET_KEY" https://storage.internal/_cutie/admin/quotas
```

- 현재 객체와 보존 중인 모든 버전의 저장 바이트를 센다. 버전 관리 버킷은 현재 버전이 이력에도 저장되므로 두 번 센다. 진행 중인 멀티파트 파트는 완료할 때 센다.
- 현재 사용량보다 낮은 한도도 설정할 수 있다. 그때는 삭제로 한도 아래로 내려갈 때까지 늘어나는 쓰기만 막는다. DELETE로 한도를 지운다.
- 알림, 접근 로그, 인벤토리 같은 내부 쓰기도 센다. **대상 버킷이 한도에 걸리면 원본 쓰기도 실패한다.** 대상 버킷에는 넉넉한 한도를 둔다.
- 기본 엔진에서만 동작한다. 보안 프로필에서는 변경 전에 감사 기록을 남기고, 기록하지 못하면 503을 반환한다.

## 본문 없이 객체 확인

```python
attrs = s3.get_object_attributes(
    Bucket="finance", Key="records/2026",
    ObjectAttributes=["ObjectSize", "ETag", "StorageClass", "Checksum", "ObjectParts"],
    MaxParts=100,
)
```

reader와 writer는 현재 객체를 조회할 수 있다. 특정 VersionId는 관리자만 지정한다. 저장된 CRC32, CRC32C, CRC64NVME 또는 SHA256을 돌려주며 본문 무결성을 새로 검사하지 않는다. ObjectParts가 잘렸으면 NextPartNumberMarker를 다음 요청의 PartNumberMarker로 사용한다. 파트 경계가 없는 구형 멀티파트 객체에 ObjectParts를 요청하면 501을 반환한다.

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

## 객체 알림

관리자 키로 기존 원본 버킷과 수신 전용 버킷을 연결한다. `arn:cutie:sqs:local:000000000000:delivery`는 이 설치의 `delivery` 버킷을 가리킨다. 기본은 S3 API로 알림을 읽는다. 운영자가 설정하면 [웹훅](#웹훅-전달)으로 보낸다. AWS SQS API, AWS ARN, SNS, Lambda와 EventBridge 연동은 지원하지 않는다.

```python
rule = {
    "Id": "reports",
    "QueueArn": "arn:cutie:sqs:local:000000000000:delivery",
    "Events": ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
    "Filter": {"Key": {"FilterRules": [
        {"Name": "prefix", "Value": "incoming%2F"},
        {"Name": "suffix", "Value": ".pdf"},
    ]}},
}
s3.put_bucket_notification_configuration(
    Bucket="reports", NotificationConfiguration={"QueueConfigurations": [rule]})
assert s3.get_bucket_notification_configuration(Bucket="reports")["QueueConfigurations"] == [rule]
```

- 버킷당 큐 한 개다. 설정은 전체 교체하며 먼저 대상에 `s3:TestEvent`를 기록한다. 같은 버킷, 연결된 큐의 재전송, 미존재 버킷, Object Lock 대상과 대상 검증 생략은 거부한다. 실패하면 기존 설정이 유지된다. 빈 `NotificationConfiguration={}`으로 중지해도 발행된 알림은 남는다.
- 직접 PUT, 복사, 멀티파트 완료, 삭제, 삭제 마커 생성을 지원한다. 개별 이벤트 이름도 지정할 수 있다. 필터는 접두어와 접미어를 각각 하나까지 허용한다. 공백은 `+`, 특수 문자는 퍼센트 인코딩한다. JSON의 `Records[0].s3.object.key`는 Python의 `urllib.parse.unquote_plus`로 복원한다. 요청자 신원과 네트워크 정보는 포함하지 않는다.
- 객체와 알림을 한 트랜잭션에서 커밋한다. **대상 쓰기가 차단되면 해당 원본 변경도 실패한다.** 일괄 삭제 중 전달 실패는 배치 전체를 되돌린다. 대기열의 객체 수, 디스크 여유 공간과 수신 지연을 감시한다. 설정을 해제한 동안에는 새 알림이 생성되지 않는다. 읽기 전용 사본에서는 확인 삭제가 불가능하다.

### 알림 수신

전용 [event_consumer 역할](security.md#알림-접근과-복구)에 대상 버킷만 허용한다. POSIX 서버에 botocore를 준비하고, 별도 비밀 저장소에서 `CUTIE_EVENT_ACCESS_KEY`와 `CUTIE_EVENT_SECRET_KEY`를 설정한다. 인증서에 127.0.0.1이 포함돼야 한다. 파일에는 객체 키가 평문으로 들어가므로 접근을 제한한 암호화 볼륨을 사용한다.

```sh
mkdir -m 700 inbox
python3 tools/receive_events.py delivery inbox --ca ca.pem --limit 100
```

도구는 기본적으로 첫 페이지를 저장하고 큐에 남긴다. 검증 후 같은 명령에 `--ack`을 추가하면 각 파일의 SHA256, 파일 내용과 디스크 동기화를 확인한 뒤 해당 ETag의 메시지만 삭제한다. 기존 파일의 내용이 다르거나 심볼릭 링크면 덮어쓰지 않고 중단한다. 중단 전 처리한 항목은 이미 삭제됐을 수 있다. `more`가 참이면 다음 페이지를 받기 위해 확인 모드로 다시 실행한다. 한 디렉터리에 한 수신 프로세스를 사용하고, 파일 이름으로 중복 처리를 막는다. 버전 관리 대상은 삭제 마커와 과거 버전이 남으므로 별도 보존 계획이 필요하다. 이 도구는 로컬 저장까지 확인하며 이후 업무 처리의 성공을 보장하지 않는다.

### 웹훅 전달

`CUTIE_WEBHOOKS_FILE`에 큐 버킷과 수신 주소를 적으면 서버가 알림을 순서대로 POST한다. 2xx 응답을 받은 메시지만 큐에서 지운다. 실패하면 1초부터 60초까지 간격을 늘려 다시 보낸다. 실패한 메시지 뒤의 알림은 기다린다.

```json
[{"queue": "delivery", "url": "https://hooks.internal/cutie",
  "auth_token_file": "/run/secrets/hook-token",
  "signing_key_file": "/run/secrets/hook-signing"}]
```

- 같은 알림이 두 번 올 수 있다. 수신 측은 `X-Cutie-Event-Key` 헤더로 중복을 거른다.
- `signing_key_file`이 있으면 본문의 HMAC-SHA256을 `X-Cutie-Signature: sha256=<hex>`로 보낸다. `auth_token_file`은 `Authorization: Bearer` 헤더가 된다. 두 파일 모두 한 줄이어야 한다.
- HTTPS는 시스템 CA 묶음이나 `ca_file`로 검증한다. 루프백이 아닌 주소로 평문 http를 보내려면 `insecure_http`를 지정한다. 알림에는 객체 키가 평문으로 들어간다.
- 쓰기 가능한 기본 엔진에서만 동작한다. 설정이 잘못되면 서버가 시작하지 않는다. `cutie_webhook_delivered_total`과 `cutie_webhook_failures_total`로 지연을 감시한다.

## 버킷 분석과 비공개 인덱스

관리자는 현재 STANDARD 객체의 개수와 논리 용량을 접두사별로 확인할 수 있다. 과거 버전과 미완료 파트, DB 여유 공간은 집계에서 제외한다. 첫 집계 후 24시간마다 갱신하며 콘솔은 최근 집계 50개를 표시한다. 버킷당 최대 1,000개 규칙, 목록은 페이지당 100개다. 필터는 생략하거나 단일 Prefix를 사용한다.

```python
job = dict(Bucket="warehouse", Id="daily")
s3.put_bucket_analytics_configuration(
    **job, AnalyticsConfiguration=dict(
        Id="daily", Filter={"Prefix": "docs/"}, StorageClassAnalysis={}
    )
)
print(s3.get_bucket_analytics_configuration(**job)["AnalyticsConfiguration"])
```

CSV가 필요하면 [실행 예제](../tests/bucket_analytics.py)처럼 `StorageClassAnalysis.DataExport`에 V_1, CSV와 로컬 대상 ARN을 지정한다. 인벤토리와 같은 `CUTIE_INVENTORY_BUCKET`으로 운영자가 승인한 별도 버킷에만 쓴다. 접두사 아래 `<원본 버킷>/<규칙 ID>/analytics/<임의 ID>.csv`에 저장한다. ALL에는 작은 객체도 포함하며 연령별 12개 구간은 128 KiB 이상만 포함한다. Storage_MB는 1,048,576바이트 단위다. 필터 문자열, 전송량, 조회 빈도와 계층 전환 추천 열은 비워 둔다. 보고서를 읽을 수 있는 사용자는 용량과 규칙 ID를 알 수 있으므로 대상 권한을 제한한다.

인벤토리와 함께 5초마다 기한이 된 작업 하나를 처리한다. 대상 정책이 쓰기를 거부하면 결과를 발행하지 않고 재시도한다. `AnalyticsDelivery` 감사 이벤트에서 결과를 확인한다. 설정 교체나 삭제로 진행 중인 집계가 무효가 되면 409를 기록한다. 설정 삭제 후에도 이미 저장된 CSV는 남는다.

### 비공개 문서의 인덱스

PutBucketWebsite, GetBucketWebsite, DeleteBucketWebsite는 IndexDocument.Suffix만 지원한다. [인덱스 조회 도구](../tools/website_index.py)는 설정을 읽고 최종 키로 별도의 서명된 GetObject를 수행한다. 관리자 권한이 필요하다. 공개 웹 서버, 오류 페이지와 리디렉션은 제공하지 않는다. 설정을 지워도 문서는 유지된다.

```python
from tools.website_index import get_index

s3.put_bucket_website(Bucket="manuals", WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
with get_index(s3, "manuals", "guide/")["Body"] as body:
    page = body.read()
```

## 객체 인벤토리

관리자가 설치 내부의 별도 버킷에 객체 목록을 일별 또는 주별로 기록할 수 있다. 키 이름과 과거 버전 ID가 노출될 수 있으므로 대상 버킷을 관리자 전용으로 유지한다. 업그레이드 전 정지 백업을 보관한다. 쓰기 서버는 `inventory_jobs` 테이블과 인덱스를 추가하므로 새 전체 스냅샷부터 시작한다. 구버전으로 복귀하려면 이전 백업을 사용한다.

서버 환경에 `CUTIE_INVENTORY_BUCKET=reports`를 지정한다. 이름이 있는 사용자에게 해당 버킷을 할당하면 이 설정으로 기동할 수 없다. 변수를 제거하면 배달을 중단하며 저장된 작업과 보고서는 유지한다. 기존 파일과 버킷 권한은 운영자가 계속 보호해야 한다. 복구 시 같은 변수를 지정하면 기한이 된 작업을 재개한다.

아래 boto3 예제에서 warehouse와 reports 버킷은 같은 설치에 미리 생성한다. 관리자 S3 클라이언트로 실행한다.

```python
job = dict(Bucket="warehouse", Id="daily")
s3.put_bucket_inventory_configuration(
    **job,
    InventoryConfiguration={
        "Id": job["Id"], "IsEnabled": True,
        "Destination": {"S3BucketDestination": {
            "Bucket": "arn:aws:s3:::reports", "Format": "CSV", "Prefix": "inventory"
        }},
        "Schedule": {"Frequency": "Daily"},
        "IncludedObjectVersions": "All",
        "Filter": {"Prefix": "data/"},
        "OptionalFields": ["Size", "LastModifiedDate", "ETag", "StorageClass"]
    },
)
print(s3.get_bucket_inventory_configuration(**job)["InventoryConfiguration"])
print(s3.list_bucket_inventory_configurations(Bucket=job["Bucket"]))
```

- 활성화 후 서버는 5초마다 기한이 된 작업 하나를 선택한다. 성공하고 24시간 또는 7일 뒤 다시 실행한다. 중단 기간의 누락분을 소급 생성하지 않는다. 설정을 그대로 다시 보내도 실행 시각은 바뀌지 않는다. `s3.delete_bucket_inventory_configuration(**job)`으로 중단해도 기존 보고서는 남는다.
- Current는 현재 객체를, All은 이전 버전과 삭제 마커까지 포함한다. CSV의 키는 URL 디코딩을 한 번 적용한다. 열은 manifest.json의 fileSchema를 따른다. 예제의 출력은 `inventory/warehouse/daily/` 아래에 생성된다. manifest.checksum으로 JSON의 MD5를, files 항목으로 gzip 파일 크기와 MD5를 확인한다. Hive용 symlink.txt도 함께 저장한다.
- 네 파일과 다음 실행 시각은 트랜잭션 하나로 기록한다. 대상의 PutObject 거부, 이름 충돌, 용량 초과 시 부분 보고서를 남기지 않는다. 일반 생성 실패는 5분 뒤 다시 시도한다. 감사 이벤트는 InventoryDelivery다. 대상의 버전 관리와 기본 보존은 적용하며 내부 기록에서 추가 알림을 만들지 않는다.
- 버킷당 설정 1,000개, 한 페이지 100개다. 목록이 잘리면 NextContinuationToken을 다음 ContinuationToken으로 전달한다. ID는 영숫자와 점·밑줄·하이픈으로 최대 64자다. 대상 접두사는 같은 문자와 슬래시로 최대 512바이트다. 소스 필터는 UTF-8 접두사만 지원한다.
- 보고서 한 건은 최대 10만 행, CSV와 gzip 각각 32 MiB다. 선택 열은 예제의 네 개로 한정한다. 계정 지정, 외부 목적지, 객체별 암호화 지정, Parquet·ORC, 대규모 분할 보고서는 지원하지 않는다. 전체 목록 검사가 진행되는 동안 WAL 사용량이 증가할 수 있다. [보고서 검증과 복구 시험](../tests/inventory.py)을 참고한다.

## 요청 지표

관리자는 전체 버킷이나 객체 키의 접두사 하나를 기준으로 요청 수를 집계할 수 있다. 아래 예시에서 `s3`는 관리용 boto3 클라이언트다.

```python
rule = {"Id": "monthly", "Filter": {"Prefix": "reports/"}}
s3.put_bucket_metrics_configuration(Bucket="archive", Id=rule["Id"], MetricsConfiguration=rule)
print(s3.get_bucket_metrics_configuration(Bucket="archive", Id="monthly"))
```

서버의 기본 호스트에서 [지표 수집 전용 토큰](security.md#지표-수집-전용-토큰) 또는 관리자 Basic 인증으로 `GET /_cutie/metrics`를 요청하면 Prometheus 텍스트 형식으로 응답한다. 운영 환경에서는 HTTPS와 신뢰할 CA를 사용한다. 별도 상태 점검 포트에는 노출하지 않는다. 수집기에는 지표 전용 토큰만 제공한다.

```text
cutie_s3_requests_total{bucket="archive",filter_id="monthly",status="2xx"} 17
```

- 인증을 거쳐 S3 접근 검사에 진입한 요청의 응답 상태를 2xx·3xx·4xx·5xx로 나누어 집계한다. 서명 검증 전 거절, 콘솔, 상태 점검, 내부 배달과 CORS 사전 요청은 제외한다. 응답 시작 뒤 전송이 끊겨도 이미 집계한 상태는 바뀌지 않는다. 접두사 규칙은 키가 있는 요청만 집계한다. 필터가 겹치면 규칙마다 한 번씩 센다.
- 프로세스가 재시작되면 설정은 유지되고 카운터는 0부터 시작한다. 같은 설정을 재전송하면 집계를 유지한다. 필터 교체와 삭제 후 재생성은 새 집계를 시작한다. 변경 전 요청의 늦은 응답은 새 집계에 포함되지 않는다.
- ListBucketMetricsConfigurations는 ID 순으로 최대 100개씩 반환한다. IsTruncated가 참이면 NextContinuationToken을 다음 요청의 ContinuationToken으로 전달한다. DeleteBucketMetricsConfiguration은 버킷과 ID를 받는다.
- 버킷별 1,000개, 설치 전체 10,000개까지다. ID는 ASCII 영문·숫자·점·밑줄·하이픈 1~64자로 제한하고 점 하나나 두 개만 있는 값은 제외한다. 키 접두사는 1~1,024바이트다. 태그·복합 조건·액세스 포인트 필터, CloudWatch 전송, 장기 시계열 저장은 지원하지 않는다. [시험](../tests/metrics.py)은 실제 응답 수, 재시작, 암호화 이관과 설정 손상을 확인한다.

버킷 필터와 별도로 모든 S3 요청의 작업별 지표를 항상 내보낸다.

| 지표 | 내용 |
| --- | --- |
| `cutie_s3_request_duration_seconds` | 작업 이름과 상태 분류별 응답 헤더까지의 시간 히스토그램 |
| `cutie_s3_requests_in_flight`, `cutie_s3_slowdown_total` | 응답 헤더를 보내기 전인 요청 수, 슬롯 대기 후 503 SlowDown 수 |
| `cutie_s3_slots_in_use`, `cutie_s3_slots`, `cutie_s3_slot_utilization` | 응답 본문을 다 보낼 때까지 쓰는 슬롯 수, 전체 슬롯 수, 가장 찬 묶음의 사용 비율(0~1) |
| `cutie_database_bytes`, `cutie_wal_bytes` | DB 파일과 WAL 크기 |
| `cutie_scrub_*`, `cutie_webhook_*` | 스크럽 진행과 웹훅 전달 |

- 서명 검증 전에 거절된 요청은 작업 이름을 알 수 없어 `Other`로 센다. 시간은 응답 본문 전송 전까지만 잰다. 큰 다운로드의 전체 전송 시간은 포함하지 않는다.

### 요청 추적

모든 응답에 W3C `traceparent` 헤더를 붙인다. 요청에 올바른 값이 있으면 같은 추적 ID를 이어 쓰고, 없으면 새로 만든다. 감사 기록에도 같은 `trace_id`와 `span_id`를 남긴다.

`CUTIE_OTLP_ENDPOINT`를 지정하면 S3 요청마다 span 하나를 OTLP/HTTP JSON으로 보낸다. Jaeger, Tempo, OpenTelemetry Collector가 받는다.

```sh
CUTIE_OTLP_ENDPOINT=http://127.0.0.1:4318/v1/traces cutie-storage
```

- span에는 작업 이름, 메서드, 상태 코드, 시간만 담는다. 버킷 이름, 객체 키, 자격 증명, 피어 주소는 담지 않는다. 호출자가 샘플링하지 않은 요청(플래그 00)은 보내지 않는다.
- 원격 수집기에는 HTTPS를 쓴다. `CUTIE_OTLP_CA_FILE`로 CA를, `CUTIE_OTLP_TOKEN_FILE`로 Bearer 토큰을 지정한다. 루프백이 아닌 곳에 평문 HTTP를 쓰려면 `CUTIE_OTLP_INSECURE_HTTP=1`이 필요하다.
- 최대 512개씩 1초마다 보낸다. 실패해도 재시도하지 않고, 요청 처리를 늦추지 않는다. 대기열 8,192개가 차면 버린다. `cutie_trace_spans_exported_total`, `cutie_trace_spans_failed_total`, `cutie_trace_spans_dropped_total`로 확인한다. [시험](../tests/tracing.py)은 가짜 수집기로 부모 span, 비샘플링, 실패 집계와 감사 기록의 ID를 확인한다.

Prometheus 설정의 예시다. 서버 인증서에 포함된 DNS 이름으로 접속하고 수집기 쪽에서 신뢰하는 CA와 전용 토큰 파일을 지정한다.

```yaml
scrape_configs:
  - job_name: cutie
    scheme: https
    metrics_path: /_cutie/metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/cutie.token
    tls_config:
      ca_file: /etc/prometheus/cutie-ca.pem
    static_configs:
      - targets: ["storage.example.org:9000"]
```

`.venv/bin/python tests/prometheus_scrape.py /path/to/prometheus`는 임시 TLS 인증서와 DB를 만들고 루프백에서 실제 수집기를 실행한다. 2026-12-17에 macOS ARM64 Prometheus 3.17.0에서 X25519MLKEM768 연결과 PromQL 조회를 확인했다. 서버와 수집기 양쪽이 하이브리드 키 교환을 지원해야 이 시험이 통과한다.

## 목록의 소유자와 미완료 업로드

ListObjects와 ListObjectVersions는 객체, 버전과 삭제 마커에 GetBucketAcl과 같은 설치 단위 소유자 ID를 반환한다. ListObjectsV2는 `FetchOwner=true`일 때만 포함한다. ListMultipartUploads의 업로드와 ListParts 응답에도 소유자 ID와 STANDARD 등급을 반환한다. 이 ID는 사용자 액세스 키 및 12자리 계정 번호와 별개다. 개별 사용자 이름이나 Initiator는 반환하지 않는다.

미완료 업로드는 요청자가 볼 수 있는 행에 한해서만 접두사로 묶는다. `Delimiter`로 묶은 CommonPrefixes 한 건은 MaxUploads 한 칸을 사용한다. 마지막 결과가 그룹이면 다음 요청에 NextKeyMarker만 사용한다. 개별 업로드이면 NextUploadIdMarker도 함께 사용한다. URL 인코딩을 직접 지정하면 키와 접두사, 키 마커를 UTF-8 기준으로 인코딩한다. 다음 요청의 KeyMarker에는 한 번만 디코딩한 키를 사용한다. 업로드 ID는 바꾸지 않는다. 객체·버전·미완료 업로드 목록에서 url 이외의 EncodingType은 400으로 거부한다.

## 버킷 메타데이터와 변경 기록

관리자는 `CreateBucketMetadataConfiguration`으로 버킷별 변경 기록을 시작한다. 저널의 `RecordExpiration`을 `DISABLED`로 설정하면 기록이 계속 쌓인다. `ENABLED`는 `Days`를 7 이상으로 지정한다. 쓰기 서버가 시작 시점과 이후 1분마다 만료된 기록을 최대 10,000건씩 지운다. 목록과 주석은 각각 `InventoryTableConfiguration`, `AnnotationTableConfiguration`의 `ConfigurationState`로 켜고 끈다. 별도 IAM 역할, 테이블별 암호화 옵션, 외부 전송은 지원하지 않는다.

세 가지 결과는 같은 로컬 DB에 있다. 운영 DB 접근 권한은 모든 버킷에 대한 접근 권한이므로 신뢰할 수 있는 관리자만 검증된 백업을 읽기 전용으로 열고 `WHERE bucket = ?`로 범위를 지정한다. 보안 프로필의 SQLCipher 암호화가 메타데이터에도 적용된다. 평문 개발 모드의 DB와 WAL에는 키 이름 등이 그대로 남는다.

- `metadata_journal` 테이블은 설정 이후 커밋된 생성·덮어쓰기·복사·멀티파트 완료를 `CREATE`, 삭제 마커 생성을 `DELETE_MARKER`, 실제 삭제를 `DELETE`로 기록한다. `seq` 순으로 조회하며 `recorded`는 Unix 초 단위다. 생성 기록에 크기, ETag, 당시 저장 클래스가 포함된다. 접근, 보존 설정, 주석, 태그, 등급 내 이동은 기록하지 않는다.
- `metadata_inventory` 뷰는 설정 전부터 존재한 버전, 삭제 마커, 현재 저장 클래스와 아카이브 상태를 포함한다. 조회로 아카이브 시계가 갱신되거나 객체가 복원되지 않는다.
- `metadata_annotations` 뷰는 버전별 주석 이름, ETag, 수정 시각, 체크섬을 제공한다. 주석 본문은 포함하지 않는다.

구형 `CreateBucketMetadataTableConfiguration`은 로컬 식별자 `arn:aws:s3tables:us-east-1:000000000000:bucket/local`만 허용한다. `TableName`은 소문자 영문, 숫자, 밑줄로 된 1~255자 논리 이름이며 실제 기록은 동일한 `metadata_journal` 테이블에 버킷별로 저장된다. 두 설정 방식은 한 버킷에 동시에 쓸 수 없다. 외부 S3 Tables나 Iceberg 카탈로그를 생성하지 않는다.

**설정이나 버킷을 삭제하면 해당 버킷의 로컬 저널도 삭제된다.** 객체 잠금은 저널에 적용되지 않는다. 독립적인 감사 기록이 필요하면 감사 로그를 별도로 보관한다. 업그레이드 전 서버를 정지하고 복원 가능한 백업을 보관한다. 새 쓰기 서버가 테이블과 뷰를 추가한 뒤에는 새 전체 스냅샷부터 시작한다. 이전 바이너리는 저널 기록을 누락할 수 있으므로 새 DB에 연결하지 않는다. 다운그레이드에는 업그레이드 전 백업을 사용한다.
