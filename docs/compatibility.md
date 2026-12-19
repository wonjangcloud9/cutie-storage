# S3 호환성 시험과 적용 조건

기본 SQLite 엔진의 [작업별 표](s3.md)는 [파일 엔진](stripe.md)에 적용하지 않는다. 시험 기준은 저장소에 고정한 botocore 1.45.0이다. 하나의 작업에서 특정 요청과 결과를 검증해도 다른 인자 조합이나 클라우드 서비스의 운영 특성까지 확인한 것은 아니다. 도입 전에는 실제 애플리케이션의 요청을 임시 저장소에서 재현한다.

## 직접 호출과 구형 호출

Python에서는 119개 이름을 그대로 호출한다. JavaScript·Java·Go는 각각 115개의 직접 호출과 아래 네 가지 호환 호출을 구분한다. 이전 메서드가 없는 SDK의 경우 테스트 코드가 인자와 응답을 변환한다. 이 도우미는 SDK 패키지에 설치되지 않는다. 애플리케이션에서는 오른쪽 메서드를 사용한다.

| 이전 작업 | 대응하는 SDK 작업 | 시험 범위 |
| --- | --- | --- |
| PutBucketLifecycle | PutBucketLifecycleConfiguration | 접두사와 미완료 업로드 정리 |
| GetBucketLifecycle | GetBucketLifecycleConfiguration | 저장한 정리 규칙 대조 |
| PutBucketNotification | PutBucketNotificationConfiguration | 단일 내부 큐 설정 |
| GetBucketNotification | GetBucketNotificationConfiguration | 큐와 이벤트 대조 |

[JavaScript](../tests/js/virtual.mjs), [Java](../tests/java/Hybrid.java), [Go](../tests/go/main.go)의 호환 호출은 별도 버킷에서 실행한다. [감사 기록](../tests/hybrid_server.py)으로 네 번의 실제 요청을 확인하고 일반 호출 집계에서 제외한다. [권한 검사](../tests/sdk_scope.py)에서도 과거 작업명을 별도로 호출한다.

## 온프레미스 기능별 경계

| 기능 | 확인한 동작 | 적용하기 전에 |
| --- | --- | --- |
| [메타데이터](bucket-controls.md#버킷-메타데이터와-변경-기록) | 생성·조회·삭제 6개 및 저널·인벤토리·주석 설정 변경 3개 | 같은 DB의 저널과 뷰에 기록한다. 외부 S3 Tables, Iceberg 카탈로그 연결은 제공하지 않는다. 설정 삭제 시 저널도 삭제된다. |
| [계층과 복원](bucket-controls.md#로컬-아카이브) | 규칙 4개와 RestoreObject | 같은 DB에서 읽기 상태가 바뀐다. 물리적으로 다른 저장소로 옮기지 않는다. 시험은 복제한 DB의 시각을 조정했다. |
| [소유자 ACL](bucket-controls.md#소유자-전용-acl) | 버킷·객체 소유자 권한 재적용 | 기본값에서는 차단된다. 서버 설정과 버킷 설정을 둘 다 선택해야 한다. 공개 권한은 항상 거부한다. |
| [디렉터리](../tests/directory.py) | 목록, 5분 읽기 전용 세션, [이름 변경](bucket-controls.md#디렉터리-객체-이름-변경) | 로컬 단일 노드와 일반 DNS 버킷 이름을 쓴다. AWS의 가용 영역 라우팅과 S3 Express 자동 세션 발급은 지원하지 않는다. |
| [CSV 조회](../tests/derived.py) | Records, Stats, End 이벤트와 열 선택, WHERE, COUNT(*), LIMIT | 기본 구분자와 UTF-8을 사용한다. 입력과 출력 각각 8 MiB, 한 줄 1 MiB, 행당 1,024열, 지정 열 64개 이내다. WHERE는 비교, LIKE, IN, BETWEEN, IS NULL, AND·OR·NOT, CAST를 지원한다. FileHeaderInfo가 USE이면 헤더 이름으로 열을 지정한다. 숫자와 비교하면 필드를 숫자로 읽고, 숫자가 아닌 필드는 일치하지 않는다. 집계는 COUNT(*)만, 압축, JSON, Parquet, 따옴표 안의 줄바꿈은 지원하지 않는다. |
| [토렌트 메타데이터](../tests/derived.py) | v1 형식의 파일명·길이·256 KiB 조각별 해시 | 비공개 플래그가 있는 메타데이터만 반환한다. 외부 트래커 등록과 피어 연결, 시딩 기능은 없다. 해시 목록에도 접근 제어가 필요하다. |
| [키 변경](../tests/object_kms.py) | 기존 데이터 키를 운영자가 지정한 키로 다시 암호화 | SQLCipher와 본문별 암호화가 필요하다. 공급자 키는 시작할 때 로드한다. |
| [변환 응답](../tests/object_response.py) | 대기 중인 서명된 GET 한 건에만 결과 전달 | 로컬 처리기를 직접 실행한다. AWS Lambda 배포와 자동 트리거는 제공하지 않는다. |

### 디렉터리 버킷과 세션

관리자가 아래 설정으로 새 버킷을 만든다. ListBuckets는 일반 버킷을, ListDirectoryBuckets는 디렉터리 버킷을 조회한다. 페이지당 1~1,000개를 요청할 수 있다. 후속 요청은 직전 응답의 ContinuationToken을 그대로 전달한다.

```python
config = {
    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
    "Location": {"Type": "AvailabilityZone", "Name": "local-1"},
}
s3.create_bucket(Bucket="documents", CreateBucketConfiguration=config)
page = s3.list_directory_buckets(MaxDirectoryBuckets=50)
credentials = s3.create_session(Bucket="documents", SessionMode="ReadOnly")["Credentials"]
```

세션은 HTTPS 보안 프로필에서 관리자 직접 서명으로만 발급한다. 반환된 키 세 개를 일반 SigV4 클라이언트에 전달한다. GetObject와 HeadObject만 해당 버킷의 현재 객체에 허용된다. 키는 프로세스를 다시 시작하거나 버킷을 같은 이름으로 다시 만들면 사용할 수 없다. 버전 관리, Object Lock, 이름 변경 시 정책과 알림 조합의 제한을 사전에 확인한다.

### 객체 키 변경

1. 별도로 보관할 복구 키와 암호화된 백업을 준비한다. [본문별 암호화](security.md#완료-객체와-버전의-암호화)를 사용한다.
2. `CUTIE_OBJECT_KMS_CONFIG`에 관리자만 수정 가능한 JSON 파일의 절대 경로를 지정한다. 키는 `arn:aws:kms:us-east-1:<12자리 계정>:key/<UUID>`, 값은 절대 경로의 실행 파일과 인자로 이루어진 배열이다. 공급자마다 성공 종료와 32바이트 바이너리 표준 출력을 요구한다. 시간 제한은 5초이고 최대 16개를 등록할 수 있다. 요청에서 실행할 프로그램을 정할 수 없다.
3. 관리자 클라이언트에서 `s3.update_object_encryption(Bucket=bucket, Key=key, ObjectEncryption={"SSEKMS":{"KMSKeyArn":arn}})`을 호출한다. 일반 버킷의 버전 관리되지 않은 STANDARD 객체에 한정한다. GET과 HEAD에서 키 ARN을 확인하고, 이전 본문과 바이트·ETag·수정 시각을 대조한다.
4. 새 전체 백업과 복구 시험을 완료한다. 복구할 모든 세대의 공급자 키를 유지한다. 이전 백업과 WAL에는 변경 전 키 자료가 남을 수 있다.

ARN은 운영자가 등록한 공급자의 식별자다. 서버는 시작 시 받은 키로 AES-256-GCM을 사용해 객체별 데이터 키를 보호하며 요청마다 AWS KMS의 권한을 조회하지 않는다. 기존 S3 읽기 권한은 유지된다. 이 방식으로 보호한 객체는 복사, 덮어쓰기, 버전 활성화와 오프라인 본문 키 재교체에 제한이 있다. 기존 키가 사라지면 읽기와 복구가 실패할 수 있다. [시험의 임시 공급자](../tests/object_kms.py)는 테스트 전용이다.

### 별도 처리기의 변환 응답

HTTPS와 SQLCipher를 사용하는 관리자가 32바이트 난수를 소문자 64자리 16진수로 만들어 `x-amz-cutie-transform-token`에 넣고 GetObject를 서명한다. 별도 관리자 클라이언트가 같은 토큰을 RequestToken, 버킷 이름을 RequestRoute로 지정해 WriteGetObjectResponse를 호출한다. 호스트 접두사 자동 추가는 끈다. [실행 예제](../tests/object_response.py)에서는 다른 라우트, 재전송, 원본 보존을 확인한다.

대기 시간은 12초, 동시 대기는 4건, 응답 본문은 1 MiB까지다. 응답 상태 200만 허용하고 전달 헤더와 범위 요청은 거부한다. 토큰은 프로세스 메모리에서 15분간 재사용을 차단하고 최대 4,096개까지 보관한다. 요청마다 새 토큰을 사용한다. 서버는 변환된 본문을 객체로 저장하지 않는다.
