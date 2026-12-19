# 버전 관리와 삭제 복구

버전 관리는 버킷별로 선택한다. 새 일반 버킷에서는 같은 키에 쓰면 이전 값을 교체한다. 버전 관리를 켜면 이후 성공한 PutObject, CopyObject, CompleteMultipartUpload마다 별도 VersionId를 발급한다. 전환 시 남아 있는 객체에는 문자열 `null`을 버전 ID로 부여한다. 이미 사라진 데이터는 복구할 수 없다.

## 전환 전에 확인할 사항

- 쓰기를 중지하고 정상 종료한 뒤 DB 전체와 키를 분리해 백업한다. 임시 사본에서 복원과 전환 시간을 측정한다. 실행 중인 구버전 서버를 모두 중지한다.
- 이력에 각 버전의 본문을 보관하고 최신 본문을 별도로 한 번 더 저장한다. 버전 활성화는 기존 객체를 한 트랜잭션으로 복사한다. 복사 공간과 WAL, 재시도 공간을 확보한다. 콘솔의 Current data와 Older data를 구분해 확인한다. 실제 파일 크기와 남은 공간을 함께 감시한다.
- 활성화 이후 구버전 서버로의 다운그레이드는 지원하지 않는다. Suspended로 일시 중지할 수는 있다. 중지 중에는 새 쓰기와 삭제 마커가 키마다 하나인 `null` 버전을 교체하고 기존 버전은 남는다. Object Lock 버킷은 중지할 수 없다. 한 번이라도 활성화하면 DB 전체에 구버전 객체 쓰기와 버킷 삭제를 차단하는 트리거가 남는다. 되돌려야 할 경우 전환 전 백업을 별도 위치에 복원하고 이후 쓰기 내역을 대조한다.
- 보안 프로필에서는 관리자만 버전별 읽기, 목록, 영구 삭제와 보존 정책 변경을 할 수 있다. 일반 사용자는 허용된 버킷의 현재 객체와 버전 관리 상태를 조회한다. writer의 쓰기에는 기본 보존 정책이 적용된다. 별도 잠금 헤더는 관리자에게만 허용한다.

## 완료된 객체의 파트 읽기

- 새 버전에서 멀티파트 완료 시 선택한 각 파트의 번호, 시작 위치, 길이와 검증된 체크섬을 본문과 같은 트랜잭션에 저장한다. 기동 시 `object_parts`와 `history_parts` 테이블을 추가한다. 업그레이드 후 완료하는 기존 미완료 업로드에도 적용된다.
- GetObject와 HeadObject에 `PartNumber`를 지정하면 해당 파트의 길이와 전체 파트 수를 반환한다. 비어 있지 않은 파트는 Content-Range를 제공한다. `ChecksumMode=ENABLED`에서는 저장된 파트 체크섬을 반환한다. 일반 Range 요청에는 파트와 경계가 같아도 체크섬을 제공하지 않는다. 단일 PUT 객체의 1번은 전체 본문이다.
- Range와 PartNumber 동시 지정 또는 1~10,000을 벗어나는 번호는 400, 경계가 저장된 객체에서 존재하지 않는 파트는 416이다. 원본 ETag 조건, 버전별 접근 권한과 삭제 마커 처리는 전체 읽기와 동일하다. 보관 중인 버전마다 각자의 파트 경계를 유지한다.
- 이전 버전에서 이미 완료한 멀티파트 객체에는 경계 정보가 없다. ETag에서 파트별 길이를 추정하지 않고 PartNumber 요청을 501로 거부한다. 기존 전체 GET 또는 바이트 Range를 사용한다. 기본 다운로드가 파트 단위인 클라이언트는 전환 전에 기존 객체로 검증한다. 원본이나 보존 버전을 덮어쓰지 않는다.

### 업그레이드 전 파트 점검

새 바이너리로 서버를 시작하기 전에 복원한 임시 사본에서 버킷별로 실행한다. 사본의 `CUTIE_DATA`, 관리자 환경 변수와 해당 DB 키를 제공하는 보안 프로필을 설정한다.

```sh
./cutie-storage --check-parts archive-test
```

읽기 전용 스냅샷에서 파트 정보를 검사한다. 객체 키와 본문은 출력하지 않는다. JSON의 `current`와 `noncurrent`는 각각 현재 버전과 이전 버전의 집계다. 최신 항목이 삭제 마커면 그 아래 객체는 모두 이전 버전이다. `multipart`는 검사한 멀티파트 객체 버전 수이며 단일 PUT은 제외한다.

- `missing`은 파트 경계가 없는 버전 수다. 전체 GET 또는 Range를 사용한다.
- `sparse`는 번호가 1부터 연속되지 않는 버전 수다. 실제 번호를 지정하거나 Range를 사용한다.
- `invalid`는 파트 개수, 번호 범위 또는 바이트 경계가 맞지 않는 버전 수다. 전환을 멈추고 백업과 대조한다.

셋 중 하나라도 있으면 `ready=false`로 종료 코드가 0이 아니다. 명령 자체가 실패해도 전환을 보류한다. `ready=true`는 본문 무결성이나 복구 성공을 보장하지 않는다.

**구형 다운로드 클라이언트가 있거나 SDK 버전을 확인할 수 없다면** 다음처럼 추가 점검한다.

```sh
./cutie-storage --check-parts archive-test --require-fixed-stride
```

`variable_nonfinal`은 마지막 파트를 제외한 나머지 파트의 크기가 서로 다른 버전 수다. 마지막 파트만 짧으면 집계하지 않는다. 비연속 번호와 중복 집계될 수 있다. 기본 점검에서는 이 값만으로 실패하지 않는다. 옵션을 붙이면 `require_fixed_stride=true`가 출력되고 현재 또는 이전 버전에 이런 객체가 하나라도 있으면 `ready=false`와 0이 아닌 종료 코드를 반환한다.

이 구성은 유효한 멀티파트 업로드다. 다만 첫 파트 크기로 다음 파일 쓰기 위치를 계산하는 클라이언트는 성공을 반환하고도 잘못된 파일을 만들 수 있다. [실측 결과](security.md#go-sdk-검증-범위)를 참고해 SDK를 갱신하거나 Range로 내려받고 신뢰할 수 있는 원본 해시와 대조한다. 점검은 해당 시점의 버킷에만 적용된다. 이후 업로드의 파트 크기는 제한하지 않는다.

Go 전송 관리자 v0.6.8의 기본 GetObject는 파트 정보가 없으면 501로 실패한다. [실행 예제](../tests/go/main.go)처럼 입력에 읽을 VersionID를 고정하고 호출별로 범위 방식을 선택할 수 있다. `tmtypes`는 `github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager/types`다.

```go
out, err := manager.GetObject(ctx, input, func(o *transfermanager.Options) {
    o.GetObjectType = tmtypes.GetObjectRanges
})
```

Range 응답에는 SDK가 검증할 파트 체크섬이 없다. 모든 바이트를 읽고 전환 전에 따로 보관한 원본 SHA256 및 길이와 대조한 뒤 사용한다.

## 검증 다운로드

같은 키가 자주 교체되면 여러 GET이 서로 다른 버전을 읽을 수 있다. 각 요청에 동일한 VersionId를 지정하거나 첫 응답의 ETag를 다음 요청의 If-Match에 전달한다. 412가 발생하면 이전 조각을 재사용하지 않는다. ETag 자체를 전체 파일의 SHA256으로 사용하지 않는다.

[verified_download.py](../tools/verified_download.py)는 로컬 HTTPS 서버에서 단일 객체를 복구한다. Python 3.10 이상과 botocore 1.45.0, 127.0.0.1에 유효한 서버 인증서가 필요하다. 서버 계정과 분리된 신뢰할 수 있는 로컬 디렉터리에서 실행하고 저장 공간과 하드 링크 지원을 확인한다. 인증 정보는 환경 변수 CUTIE_ACCESS_KEY와 CUTIE_SECRET_KEY로 제공한다. STS 임시 키를 쓰면 같은 발급 결과의 CUTIE_SESSION_TOKEN도 설정한다. 정적 키로 돌아갈 때는 토큰을 해제한다. 아래 EXPECTED_SHA256은 백업 시 별도로 보관한 전체 파일의 64자리 16진수 해시다.

```sh
.venv/bin/python tools/verified_download.py archive report.bin ./recovered.bin \
  --ca ./ca.pem --port 9000 --range-mib 8 --sha256 "$EXPECTED_SHA256"
```

- 현재 객체는 해당 버킷의 reader로 읽을 수 있다. 특정 버전은 관리자 권한으로 `--version-id "$VERSION_ID"`를 추가한다. 객체 키는 명령행에 표시되므로 실행 환경의 접근 권한과 명령 기록에 주의한다.
- 기본 동작은 전체 GET 한 건이다. 위 예시는 8 MiB씩 순서대로 읽는다. `--range-mib`는 1~64를 허용한다. 빈 객체는 전체 GET으로 확인한다. 응답 본문을 받다가 연결이 끊기거나 읽기 시간이 초과되면 해당 구간의 불완전한 바이트를 버리고 같은 구간을 최대 두 번 더 요청한다. SDK 자체 요청 재시도는 별도다. 프로세스를 다시 실행하면 처음부터 시작한다.
- 모든 GET은 최초 HEAD의 ETag로 If-Match를 설정한다. 부분 응답은 206과 정확한 Content-Range가 필요하다. 응답의 버전 ID, ETag와 길이를 대조하고 임시 파일을 동기화한 다음 다시 읽어 SHA256을 비교한다. 기존 파일과 심볼릭 링크를 덮어쓰지 않는다.
- 412 또는 해시 불일치 시 새 결과 파일을 만들지 않는다. 원본 버전과 해시의 출처를 확인한다. 복구 파일과 같은 디렉터리의 임시 파일은 평문이다. 암호화된 볼륨을 사용하고 강제 종료 후 남은 `.cutie-*` 파일은 실행 중인 작업과 구분해 처리한다. 이 절차는 단일 파일 검증용이며 DB 전체 복원 시험은 별도로 수행한다.

### 다운로드 크기 선택

같은 파일을 여러 구간으로 나누면 실패 때 다시 받을 바이트가 줄어든다. 현재 SQLite 본문에서는 뒤쪽 구간의 시작 위치까지 이동하는 데 시간이 걸린다. 연결이 안정적이면 기본 전체 GET으로 시작하고, 자주 끊기는 연결에서는 구간별 소요 시간과 재시도 횟수를 함께 측정한다.

[재현 시험](../tests/range_restore.py)은 macOS ARM64에서 SQLCipher와 하이브리드 TLS로 32 MiB 파트 24개를 업로드하고 재기동했다. 768 MiB 파일을 로컬 HTTPS로 읽어 디스크에 동기화한 후 SHA256을 대조했다. 2026-12-17 실행 결과이며 같은 장비의 단일 측정이다.

| 복구 방식 | 73bbe5e | 본문 핸들 재사용 후 |
| --- | ---: | ---: |
| 전체 GET 1건 | 1.52초 | 1.46초 |
| 64 MiB씩 12건 | 11.09초 | 6.46초 |
| 8 MiB씩 96건 | 88.53초 | 43.91초 |

구간 요청 45건도 별도로 확인했다. 마지막 8 MiB를 읽는 시간은 3회 중앙값이 1,745.81 ms에서 889.82 ms로 줄었다. 변경 후 첫 8 MiB는 12.79 ms였다. 두 빌드 모두 같은 순서로 실행했고 OS 캐시와 다른 작업은 통제하지 않았다. 구간의 첫 바이트에 접근하는 비용과 디스크 성능은 도입 환경에서 다시 확인해야 한다.

재현하려면 하이브리드 TLS를 지원하는 Python 3.11 이상, 저장소의 SDK 시험 의존성, OpenSSL과 7 GiB 이상의 임시 공간이 필요하다. 아래 스크립트는 자체 임시 DB와 인증서를 만든다. 표준 출력에 각 요청의 위치와 크기, 헤더 수신 및 본문 완료 시간, 전체 복구 시간을 JSON으로 기록한다.

```sh
cargo build --release --locked
.venv/bin/python tests/range_restore.py
```

## 전환 공간 점검

Unix 환경에서 관리 콘솔의 Buckets 표는 아직 버전 관리가 꺼진 각 버킷의 전환 예상량을 표시한다. Low space가 보이면 추가 공간을 확보한다. 기존 버킷의 데이터와 운영 설정을 읽을 수 있는 서버 계정으로 다음 명령을 실행해 바이트 단위로도 확인할 수 있다.

```sh
# 서버와 같은 CUTIE_DATA, 관리자 환경 변수 및 사용 중인 보안 프로필을 적용한다.
./cutie-storage --check-versioning archive-test
```

서버를 새로 띄우지 않고 기존 DB를 읽기 전용으로 연다. 암호화 DB에는 같은 DB 키와 유효한 프로필이 필요하다. SQLite가 WAL 공유 메모리를 초기화할 수 있으므로 데이터 디렉터리 접근 권한을 확인한다. 컨테이너에서는 서비스와 같은 볼륨과 실행 계정으로 확인한다.

| JSON 항목 | 의미 |
| --- | --- |
| inventory.objects · body_bytes | 이번 전환 시 복사할 현재 객체 수와 본문 바이트 합계. 이미 활성화된 경우 현재 상태만 표시 |
| inventory.copy_bytes | 본문과 메타데이터, MIME, 인덱스를 포함한 이름 3벌, 객체당 256바이트를 합산한 계획값 |
| space.available_bytes | DB가 위치한 파일시스템에서 일반 계정이 사용할 수 있는 공간 |
| space.pending_growth_bytes | SQLite 논리 크기가 DB 파일 길이보다 클 때 체크포인트에 대비해 추가한 차이 |
| estimated_required_bytes | DB와 WAL에 각각 복사량의 125%를 적용하고 4 MiB 및 미반영 증가분을 더한 값. 이미 활성화된 버킷은 0 |
| sufficient · shortfall_bytes | 예상량 충족 여부와 부족한 바이트 수 |

충분하면 종료 코드 0을 반환한다. 부족하면 JSON과 함께 실패 코드를 반환한다. DB 또는 버킷이 없거나 키가 맞지 않는 경우도 명령이 실패하므로 JSON의 존재와 종료 코드를 함께 확인한다. 객체 키와 본문은 출력하지 않는다.

첫 활성화 요청은 SQLite 쓰기 잠금을 확보한 뒤 공간을 재검사한다. 부족하면 이력 복사 전에 HTTP 400 InvalidRequest로 거부한다. 여유 공간 조회 자체가 실패하면 500으로 중단한다. Object Lock을 켜서 새 버킷을 만드는 경우에도 기본 여유분이 필요하다. 이미 활성화한 버킷은 복사 검사를 반복하지 않는다.

예상량은 이 제품의 운영 기준이다. DB 내부 빈 페이지와 재사용 가능한 WAL은 차감하지 않는다. 공간을 예약하지 않으며 사용자별 할당량, 동시 디스크 사용, 실제 페이지 배치에 따라 결과가 달라질 수 있다. 버킷을 하나씩 전환하고 매번 다시 확인한다. Unix 이외의 환경에서는 이 점검과 자동 차단을 지원하지 않는다.

### 전환 중 공간이 소진된 경우

1. 다른 쓰기와 자동 재시도를 멈춘다. 서비스 표준 오류의 `SQLITE_FULL`과 볼륨 여유 공간, 할당량을 확인한다. DB, WAL, SHM 파일은 직접 삭제하거나 분리하지 않는다.
2. 다른 파일을 정리하거나 볼륨을 확장한다. 서버 재기동 후 GetBucketVersioning으로 활성화 여부를 확인한다. 응답 유실 시에도 실제 상태를 먼저 조회한다.
3. 미활성 상태라면 기존 객체 본문과 체크섬을 백업과 대조하고 공간 점검을 다시 실행한 뒤 전환한다. 활성 상태라면 ListObjectVersions와 GetObject로 기존 객체의 `null` 버전을 확인한다. 불일치가 있으면 쓰기 중단을 유지하고 별도 위치에 백업을 복원해 비교한다.

[전환 시험](../tests/version_capacity.py)은 전용 임시 저장소에서 최초 복사 직전부터 응답까지 약 1 ms 간격으로 DB, WAL, SHM의 할당 블록 합계를 조사하고 정상 종료 후에도 확인한다. 표본 사이의 짧은 증가, 외부 임시 파일, 파일시스템의 추가 비용은 놓칠 수 있다. 실제 대상 볼륨에서도 별도 사본과 여유 공간 감시를 사용한다.

## 보존 용량 확인

관리자 콘솔 `/_cutie/`에서 버전 관리가 활성화된 버킷이 있으면 Version history가 표시된다. 새로 고칠 때 같은 DB 스냅샷에서 집계한다.

| 표시 | 해석 |
| --- | --- |
| Current data | 현재 읽히는 객체의 본문 합계 |
| Older versions · Older data | 최신 본문을 제외한 과거 버전 수와 본문 크기. 최신 항목이 삭제 마커이면 해당 키의 모든 본문을 포함 |
| Delete markers | 현재와 과거의 삭제 마커 수. 본문 수와 크기에서 제외 |
| Active retention · Due in 30 days | 현재와 과거 버전 중 보존 기한이 남은 건수와 그중 30일 이내 만료되는 건수 |
| Expired retention | 보존 기한이 지난 버전 수. 기간을 지정하지 않은 버전은 제외 |
| Legal holds | 법적 보존이 켜진 버전 수. 기간 통계와 중복될 수 있음 |

기한이 지나도 자동 삭제되지 않는다. 법적 보존과 보호 버킷 정책을 함께 확인한다. Lock enabled는 버킷의 기능 활성화만 가리킨다. 개별 버전은 GetObjectRetention과 GetObjectLegalHold로 확인한다.

Database file과 WAL file은 요청 시점의 파일 길이다. 본문 외에 최신 버전의 중복 저장, 미완료 파트, 인덱스 및 재사용할 빈 페이지 등이 포함될 수 있다. 실제 볼륨 여유 공간은 파일시스템에서 별도로 확인한다. 전체 이력을 집계하므로 버전이 많은 환경에서는 새로 고침 주기에 주의한다.

## 버킷 설정

아래 예제는 관리자 자격 증명으로 만든 boto3 클라이언트 `s3`를 사용한다. 테스트용 새 버킷에서 먼저 확인한다. Object Lock을 켜면 버전 관리도 활성화된다. **잠금 활성화만으로는 보존 기간이 설정되지 않는다.** 기본 정책을 정하기 전에는 보호가 필요한 쓰기를 시작하지 않는다.

```python
bucket = {"Bucket": "archive-test"}
s3.create_bucket(**bucket, ObjectLockEnabledForBucket=True)
s3.put_object_lock_configuration(**bucket, ObjectLockConfiguration={
    "ObjectLockEnabled": "Enabled",
    "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 7}},
})
print(s3.get_bucket_versioning(**bucket))
print(s3.get_object_lock_configuration(**bucket))
```

기존 버킷에서는 CreateBucket 대신 다음 호출을 먼저 실행한다. 보존이 필요하면 위의 PutObjectLockConfiguration을 이어서 실행한다. 기본값은 새로 저장되는 버전에만 적용된다. 기존 버전은 개별 정책을 지정한다.

```python
s3.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
```

## 서버에서 객체 복사

같은 인스턴스에서 boto3의 `copy_object`를 사용한다. 아래 예제는 원본 버킷을 읽고 대상 버킷에 쓸 수 있는 계정으로 실행한다.

```python
source = {"Bucket": "source", "Key": "reports/결산 + 1.csv"}
head = s3.head_object(**source)
result = s3.copy_object(
    Bucket="archive", Key="reports/결산 + 1.csv",
    CopySource=source, CopySourceIfMatch=head["ETag"],
    IfNoneMatch="*", ChecksumAlgorithm="SHA256",
)
```

- 원본 조건과 대상 쓰기 조건을 한 트랜잭션에서 확인한다. 원본 ETag가 바뀌거나 대상 키가 이미 있으면 예제는 412로 실패한다. 동일 본문으로 메타데이터만 바꾸면 ETag가 유지될 수 있다. 정확한 버전이 필요하면 관리자가 CopySource에 VersionId를 추가한다.
- 기본 COPY는 Content-Type, Cache-Control, Content-Disposition과 사용자 메타데이터를 유지한다. REPLACE는 전달한 값으로 교체하므로 유지할 항목도 모두 명시한다. 같은 키의 현재 값을 같은 키로 복사하려면 MetadataDirective="REPLACE"를 지정한다. 관리자는 과거 버전을 같은 키에 복사해 새 버전을 만들 수 있다. 이때 기존 버전과 삭제 마커는 남는다.
- 원본 버전의 보존 기간과 법적 보존은 원본에 유지한다. 사본에는 대상 버킷의 기본 정책과 관리자가 복사 요청에 지정한 보존 설정을 적용한다. 원본과 같은 보존이 필요하면 대상 설정과 새 VersionId의 상태를 확인한다. 보호 버킷은 관리자도 IfNoneMatch="*"가 필요하다.
- 원본 ETag와 저장된 CRC32, CRC32C, CRC64NVME 또는 SHA256을 검증한다. 멀티파트 원본은 각 파트를 검증한 뒤 저장 방식에 맞춰 파트 체크섬의 합성값 또는 전체 바이트의 체크섬을 대조한다. 사본은 단일 객체로 기록하므로 ETag와 체크섬이 달라질 수 있다. 알고리즘을 생략하면 원본에 저장된 알고리즘을 사용한다. 파트 경계가 없는 구버전 원본은 501로 거부한다. 이 경우 전체 GET으로 내려받아 원본 해시를 검증한 뒤 새 키에 업로드한다.
- 256 KiB씩 읽고 쓰는 동안 다른 쓰기는 대기한다. 대상 버전 이력과 WAL까지 고려해 여유 공간을 확보한다. 액세스 포인트 ARN, ACL, SSE-KMS와 SSE-C는 지원하지 않는다. [본문별 암호화](security.md#완료-객체와-버전의-암호화)를 켜면 대상에 AES256을 적용한다.

### 큰 객체를 여러 파트로 복사하기

일반 버킷에서는 boto3의 `s3.copy(source, "archive", "reports/결산 + 1.csv")`로 크기에 따라 자동 분할할 수 있다. 대상 키가 이미 있으면 교체될 수 있다. 보호 버킷에는 완료 조건을 직접 지정하는 아래 방식을 사용한다. 예제는 8 MiB 초과, 512 MiB 이하의 원본에 사용한다.

```python
dest = {"Bucket": "archive", "Key": "reports/결산 + 1.csv"}
head = s3.head_object(**source)
step = 8 * 1024 * 1024
size = head["ContentLength"]
if not step < size <= 512 * 1024 * 1024:
    raise ValueError("Source outside example size range")
properties = {k: head[k] for k in ("CacheControl", "ContentDisposition") if k in head}
upload = s3.create_multipart_upload(**dest, **properties, ChecksumAlgorithm="SHA256",
                                    Metadata=head["Metadata"], ContentType=head.get("ContentType", "application/octet-stream"))
session = dict(**dest, UploadId=upload["UploadId"])
parts = []
try:
    for number, start in enumerate(range(0, size, step), 1):
        result = s3.upload_part_copy(
            **session, PartNumber=number, CopySource=source, CopySourceIfMatch=head["ETag"],
            CopySourceRange=f"bytes={start}-{min(start + step, size) - 1}",
        )["CopyPartResult"]
        parts.append(dict(PartNumber=number, ETag=result["ETag"],
                          ChecksumSHA256=result["ChecksumSHA256"]))
    s3.complete_multipart_upload(**session, MultipartUpload={"Parts": parts}, IfNoneMatch="*")
except Exception:
    s3.abort_multipart_upload(**session)
    raise
```

- 요청마다 원본을 다시 연다. 같은 ETag 조건을 모든 파트에 적용하거나 관리자가 같은 VersionId를 지정한다. 원본이 바뀌어 412가 발생하면 해당 UploadId만 취소한다. 완료 요청의 응답을 받지 못했다면 재시도 전에 대상과 미완료 목록을 확인한다.
- 5 MiB를 초과하는 원본에서만 양 끝을 포함한 단일 범위 `bytes=시작-끝`을 지정할 수 있다. 범위를 생략하면 원본 전체가 한 파트가 된다. 복사 파트 한도는 기본적으로 일반 파트 한도를 따르며 `CUTIE_COPY_PART_MIB`로 별도 지정할 수 있다. [합계 한도](adoption.md#멀티파트-용량-설정)는 기본 512 MiB이며 일반 파트와 복사한 파트를 합산한다.
- UploadPartCopy는 한 범위만 복사할 때도 같은 트랜잭션에서 원본 전체의 ETag와 저장된 체크섬을 검사한다. 불일치하면 BadDigest를 반환하고 교체 대상 파트를 유지한다. 원본의 크기가 S이고 복사 요청이 N개면 검증에만 S × N 바이트를 읽는다. 쓰기 잠금 유지 시간이 늘어나므로 객체 전체를 복사할 수 있다면 CopyObject를 우선한다. 복원 후에는 별도로 보관한 신뢰할 수 있는 해시와도 대조한다.
- 메타데이터는 업로드를 시작할 때 지정한다. 대상의 보존 정책과 최초 생성 조건은 완료할 때 적용된다.

## 조건부 삭제와 일괄 삭제

[조건부 삭제 정책](bucket-controls.md#조건부-쓰기와-삭제-요구)으로 현재 객체 삭제 시 IfMatch를 요구할 수 있다. DeleteObjects의 XML에서 VersionId, ETag 등 항목 필드가 중복되거나 알 수 없는 요소가 있으면 변경을 시작하기 전에 요청 전체를 거부한다. 올바른 XML에서 정책이나 ETag 검사가 실패하면 해당 항목에만 오류를 반환한다. 이전에 무시되던 확장 필드나 주석이 포함된 본문은 실패할 수 있다.

관리자는 같은 버킷의 1~1,000개 항목을 DeleteObjects로 처리할 수 있다. **버전 관리가 꺼진 버킷에서 삭제하면 본문을 복구할 수 없다.** 버전 관리가 켜져 있어도 데이터의 VersionId를 지정하면 해당 버전이 영구 삭제된다. 아래 예제는 검토한 키와 ETag 목록을 사용한다.

```python
items = [{"Key": key, "ETag": etag} for key, etag in reviewed]
result = s3.delete_objects(Bucket=bucket_name, Delete={"Objects": items})
failures = result.get("Errors", [])
if failures:
    raise RuntimeError(f"{len(failures)} deletions failed. Review Errors before retrying.")
```

- 단일 DeleteObject에서는 `IfMatch`, 일괄 삭제에서는 항목별 `ETag`로 현재 본문의 ETag를 지정한다. `*`는 현재 객체가 존재하는지 확인한다. 삭제 마커가 최신이거나 조건이 맞지 않으면 단일 요청은 412, 일괄 요청은 해당 항목에 PreconditionFailed를 반환한다. 같은 본문으로 교체된 버전은 ETag가 같을 수 있다.
- HTTP 200에서도 `Errors`를 확인한다. Quiet을 켜면 성공 항목이 생략된다. 같은 키를 반복하면 입력 순서대로 처리한다. 저장 오류가 발생하면 전체 트랜잭션을 되돌린다. 응답이 유실되면 버전과 마커를 먼저 대조한다. 조건 없는 요청을 반복하면 마커가 추가될 수 있다.
- XML 본문은 최대 8 MiB다. Content-MD5 또는 SDK가 전송한 CRC32, CRC32C, CRC64NVME, SHA256 중 하나를 검증한다. MD5와 SDK 체크섬을 함께 보내면 둘 다 일치해야 한다. 선언한 알고리즘과 실제 체크섬 헤더가 다르면 BadDigest, SDK 체크섬이 여러 개면 InvalidRequest를 반환한다. 이 범위는 DeleteObjects의 XML 본문에만 적용한다. 체크섬 누락이나 불일치, 1,000건 초과, Size나 LastModifiedTime 조건, VersionId와 ETag 동시 지정은 작업 시작 전에 요청 전체를 거부한다. MFA Delete와 트레일러 방식의 일괄 삭제는 지원하지 않는다.

## 삭제 복구

버전 관리가 켜진 버킷에서 버전 ID 없는 삭제는 삭제 마커를 남긴다. 기존 버전과 보존 상태가 유지되며 일반 GET은 404를 반환한다. 삭제 마커 자체를 버전으로 지정한 GET은 405다. 과거 버전이나 마커가 남은 버킷의 삭제는 거부한다.

```python
key = "reports/daily.csv"
for page in s3.get_paginator("list_object_versions").paginate(**bucket, Prefix=key):
    for group in ("Versions", "DeleteMarkers"):
        for item in page.get(group, []):
            if item["Key"] == key:
                print(group, item["VersionId"], item["IsLatest"], item["LastModified"])
```

1. 쓰기를 멈추고 모든 페이지에서 정확히 일치하는 키를 확인한다. 버전과 마커는 SDK에서 서로 다른 배열로 반환된다. 최신 항목은 IsLatest로 구별한다. 같은 초에 생성된 항목을 시간만으로 정렬하지 않는다.
2. 복구할 VersionId로 GetObject를 실행해 본문, 메타데이터, 체크섬을 확인한다. 최신 마커만 제거하려면 DeleteObject에 그 마커의 VersionId를 명시한다. 직전 항목도 마커이면 여전히 404다. **데이터 버전의 ID를 지정한 삭제는 영구 삭제다.**
3. 복구 직후 HeadObject와 GetObject로 최신 버전과 본문을 다시 확인한다. protected_buckets에서는 관리자도 마커를 삭제할 수 없다. 이 경우 검증한 과거 버전을 새 키로 저장한다.

## 보존 정책

- 기본 기간은 Days 1~36500 또는 Years 1~100 중 하나를 지정한다. UTC 기준으로 연 단위를 계산할 때 다음 연도에 2월 29일이 없으면 3월 1일로 올린다. 개별 보존 시각은 미래로 지정하고 밀리초 단위로 올림한다.
- GOVERNANCE는 관리자에게 명시적 BypassGovernanceRetention이 있어야 만료 전 삭제나 기간 단축이 가능하다. COMPLIANCE는 관리자도 만료 전에 영구 삭제, 기간 단축, 모드 변경을 할 수 없다. 기간 연장은 가능하다.
- PutObjectLegalHold의 ON은 기간과 독립적으로 삭제를 차단한다. 관리자가 OFF로 해제해도 남은 기간은 유지된다. 버전 ID를 명시해 대상이 바뀌지 않게 한다.
- 멀티파트는 시작할 때 지정한 개별 잠금을 완료 시 적용한다. 지정한 시각이 지나면 완료를 거부한다. 개별 기간을 생략하면 완료 시점의 버킷 기본값을 적용한다.
- 이 기능은 S3 요청 경로에서 동작한다. 호스트 관리자, 시스템 시계 변경, DB 파일 삭제 및 과거 백업으로의 교체는 별도 통제가 필요하다. 규제 인증을 받지 않았다. 다른 관리 계정과 매체에 복구 가능한 오프라인 사본을 보관한다.
- 버전 관리 중지, MFA Delete, 자동 만료는 지원하지 않는다. 대규모 기존 버킷의 전환 시간과 장기 보존 용량은 현장에서 측정한다.

## 객체 태그

```python
from urllib.parse import urlencode

obj = dict(Bucket="reports", Key="annual.pdf")
s3.put_object(**obj, Body=data, Tagging=urlencode({"team": "finance", "year": "2026"}))
print(s3.get_object_tagging(**obj)["TagSet"])
```

- PutObjectTagging은 전체 집합을 교체하고 DeleteObjectTagging은 전체를 비운다. 객체 본문과 ETag는 그대로 유지한다. 태그가 있으면 GET과 HEAD에서 `x-amz-tagging-count`를 반환한다. 버전 관리를 켜면 기존 태그는 null 버전에 남고 새 PUT은 새로 지정한 태그만 저장한다.
- 키는 중복 없이 1~128, 값은 0~256 UTF-16 코드 단위로 제한한다. 최대 10개다. 문자와 숫자, 공백, `_.:/=+-@`를 허용한다. `aws:` 접두사는 대소문자에 관계없이 거부한다. URL 인코딩에서 더하기 기호는 `%2B`로 보낸다. 사전 서명 PUT에서는 실제 전송할 `x-amz-tagging` 헤더를 서명에 포함한다.
- CopyObject는 기본적으로 원본 버전의 태그를 복사한다. 새 태그는 `TaggingDirective="REPLACE"`와 함께 보낸다. 이때 Tagging을 생략하면 빈 집합이다. MetadataDirective와 독립적으로 동작한다. 멀티파트 복사는 CreateMultipartUpload에서 태그를 지정한다. 개별 파트의 원본 태그는 상속하지 않는다.
- 보호 버킷이나 보존 중인 버전은 최초 저장 후 태그 변경을 차단한다. 이는 이 서버의 추가 제한이다. 태그 기반 접근 정책과 자동 만료는 지원하지 않는다. [권한과 감사](security.md)를 참고한다.

## 객체 주석

객체의 본문을 교체하지 않고 버전마다 검토 결과 같은 UTF-8 텍스트를 최대 1000개까지 저장한다. 다음 예시는 boto3 1.45.0 클라이언트와 이미 저장된 객체를 사용한다.

```python
obj = dict(Bucket="archive", Key="docs/report")
note = dict(**obj, AnnotationName="review.ko")
etag = s3.head_object(**obj)["ETag"]
s3.put_object_annotation(**note, ObjectIfMatch=etag,
                         AnnotationPayload="검토 완료".encode(), ChecksumAlgorithm="SHA256")
page = s3.list_object_annotations(**obj, AnnotationPrefix="review.")
result = s3.get_object_annotation(**note, ChecksumMode="ENABLED")
print(result["AnnotationPayload"].read().decode())
s3.delete_object_annotation(**note, ObjectIfMatch=etag)
```

- 이름은 1~512바이트다. 문자, ASCII 숫자, 밑줄, 점, 하이픈을 허용하고 대소문자 구분 없이 aws와 s3로 시작하는 이름은 거절한다. 본문은 1바이트~1 MiB다. CRC32, CRC32C, CRC64NVME, SHA256을 지원한다. 목록은 MaxAnnotationResults로 제한하고 다음 페이지에 NextContinuationToken 값을 ContinuationToken으로 전달한다.
- 같은 이름에 다시 쓰면 이전 주석이 교체된다. ObjectIfMatch는 부모 객체의 ETag를 비교한다. 동일한 ETag를 가진 다른 버전이나 동시 주석 편집을 구별하지 못한다. 관리자는 VersionId로 대상을 고정할 수 있다.
- 버전 관리 전에는 부모 객체 교체·삭제 시 주석도 사라진다. 버전 관리를 켜면 기존 주석은 null 버전으로 옮겨지고 이후 새 버전에 자동 상속되지 않는다. 과거 버전을 영구 삭제하면 해당 주석도 사라진다. CopyObject는 기본적으로 주석을 복사한다. 제외하려면 AnnotationDirective="EXCLUDE"를 지정한다. 파트 복사로 구성된 멀티파트 업로드는 주석을 옮기지 않는다.
- 새 테이블은 기동 시 추가된다. 업그레이드 전 별도 사본을 확보한다. 주석을 쓴 후 이전 바이너리로 되돌리면 버전 전환 시 주석이 누락될 수 있다. 롤백은 업그레이드 전 사본을 사용한다. 이전 실행 파일을 CUTIE_PRE_ANNOTATIONS_BIN으로 지정해 `python tests/annotations.py`로 임시 저장소 전환을 시험할 수 있다.

## GetPart

서명한 요청으로 버킷, 키, UploadId와 PartNumber를 함께 지정한다. [AWS GetPart](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html)의 진행 중(IN_PROGRESS) 및 완료(COMPLETED) 파트를 지원한다. 파트 전체 또는 파트 내부 단일 Range를 읽는다. 응답 전에 해당 파트의 ETag와 저장된 추가 체크섬을 대조한다. 조건부 헤더와 요청자 지불은 지원하지 않는다.

- 버전 관리가 꺼진 버킷에서 업로드 중에는 해당 writer와 관리자만 읽는다. 완료 후에는 해당 버킷의 reader도 읽을 수 있다. 버전 관리 버킷은 관리자만 읽는다. [버킷 정책](bucket-controls.md)도 적용한다.
- 완료할 때 선택한 파트와 업로드 ID를 연결한다. 버전 관리가 켜지면 기존 연결도 null 버전을 따라간다. 삭제 마커가 추가돼도 원래 버전이 남아 있으면 읽을 수 있다. 취소 또는 해당 버전의 영구 삭제 이후에는 같은 키의 다른 객체를 반환하지 않는다.
- 업그레이드 전 백업을 보관한다. 첫 쓰기 서버 시작 시 completed_parts 테이블과 인덱스를 추가한다. 기존 미완료 세션은 재개할 수 있다. 이미 완료한 과거 업로드의 ID는 복원할 수 없어 NoSuchUpload를 반환한다. 업그레이드 뒤 새 전체 스냅샷을 만든다. 이전 실행 파일로 되돌릴 때는 당시의 백업을 사용한다.

[SDK 및 업그레이드 시험](../tests/get_part.py)은 서명 URL, 소유권, 교체, 범위, 취소, 버전 삭제, 보존된 스냅샷과 손상 처리를 확인한다.

GetPart는 하나의 읽기 트랜잭션에서 256 KiB씩 파트 전체를 검증한 뒤 같은 시점의 요청 범위를 다시 읽어 전송한다. 작은 Range도 전체 파트 검증 비용이 든다. 전송이 느리면 WAL 회수가 지연될 수 있다. [동시 전송 검사](../tests/health.py)는 파트 16개를 전송 중에 교체해도 기존 읽기가 원본을 유지하는지 확인한다. [키 교체와 복구 검사](../tests/part_recovery.py)는 이전 버전과 진행 중 파트를 독립 키로 복원한다.

## 대형 버전의 메모리와 기존 DB 전환

새 DB는 이력 테이블의 마지막 열에 본문을 둔다. 대형 객체를 기록하거나 삭제 마커를 제거할 때는 같은 트랜잭션에서 최신 본문의 크기를 먼저 정한 뒤 256 KiB씩 채운다. 기존 쓰기 방지 트리거는 유지한다. 이 방식도 최신 본문과 이력을 각각 저장하고 WAL과 체크포인트 공간이 필요하다. 32 MiB를 넘는 단일 PUT과 네트워크 파트는 [암호화 임시 공간](security.md#큰-단일-put)을 사용한다.

기존 DB는 기동만으로 이력 열 순서가 바뀌지 않는다. 이전 배열을 유지하면 이력 추가 시 객체 크기만큼 메모리가 더 필요할 수 있다. 아래 절차는 기존 이력 열 순서를 쓰는 설치에서만 선택한다.

1. 쓰기와 예약 작업을 멈추고 모든 서버를 정상 종료한다. 기존 DB 전체, 키와 별도 매체의 복구 자료를 보존한다. 원본 대신 같은 시점에 복원한 작업용 사본을 사용한다. 변환 중에는 암호화 내보내기와 이력 재구성에 필요한 임시 디스크 및 메모리도 확보한다.
2. 새 전용 디렉터리와 복구 가능한 암호화 프로필을 준비한다. 예시의 경로를 설치 환경에 맞춘다. 평문 원본은 마지막 원본 프로필 인자를 두 명령에서 생략한다.

```sh
set -eu
export CUTIE_DATA=/srv/cutie-new CUTIE_SECURITY_FILE=/secure/new.json
./cutie-storage --repack-copy /backup/work/cutie.db /secure/old.json
./cutie-storage --verify-copy /backup/work/cutie.db /secure/old.json
./cutie-storage --check-all
```

3. 변환은 읽기 전용 원본에서 암호화된 임시 사본을 만들고 그 사본에서만 이력을 재구성한다. Unix에서는 원본과 대상 디렉터리에 각각 배타 잠금을 요청한다. 이 잠금은 다른 경로의 복사본이나 외부 호스트의 쓰기를 막지 못한다. 지원하는 이전 이력 정의와 정확히 일치해야 하며 재변환은 거절한다. 기존 DB를 덮어쓰지 않는다. 중단 시 `cutie.encrypting`이 남은 디렉터리를 격리하고 새 경로에서 재시도한다.
4. 종료 코드와 `verified`를 확인하고 외부 해시, 버전과 보존 정보, 삭제 마커, 미완료 파트 및 접근 권한을 격리 환경에서 확인한다. 새 전체 스냅샷부터 증분 백업을 시작한다. 이전 배열과 새 배열을 섞은 증분 복사는 거부한다. 변환 전후 대조에는 새 바이너리를 사용한다. 쓰기 재개 전에는 보관한 원본으로 돌아갈 수 있다. 재개 이후에는 새 쓰기까지 보존할 복구 계획이 필요하다.

[이력 전환 시험](../tests/history_layout.py)은 별도 임시 DB에서 구형 열 순서를 재현한다. `CUTIE_PRE_HISTORY_BIN`에 신뢰할 이전 실행 파일의 절대 경로를 지정하면 이전 바이너리로 원본을 만들고 새 배열의 사본도 읽어 본다. [대용량 인수 시험](../tests/attachment_restore.py)은 macOS 또는 Linux에서 다음처럼 실행한다. 768 MiB 시험은 여유 공간 8 GiB 이상을 준비한다. 256 MiB는 시험 호스트에서 선택한 표본 예산이며 프로세스 상한은 아니다.

```sh
.venv/bin/python tests/attachment_restore.py --max-rss-mib 256
.venv/bin/python tests/attachment_restore.py --extended --max-rss-mib 256
```


## 보존 이력과 체크섬 조회

`ListObjects`, `ListObjectsV2`, `ListObjectVersions`에서 저장된 체크섬이 있으면 `ChecksumAlgorithm`과 `ChecksumType`을 반환한다. 같은 키의 과거 버전은 각각의 기록을 따른다. `FULL_OBJECT`와 `COMPOSITE`의 구분에 ETag를 사용하지 않는다. 실제 체크섬 값은 `GetObjectAttributes`에서 조회한다. 목록 조회만으로 본문 무결성을 확인할 수는 없다.

세 작업에서 `OptionalObjectAttributes=["RestoreStatus"]`를 지정할 수 있다. STANDARD와 동기식 [로컬 아카이브](bucket-controls.md#로컬-아카이브)는 진행 중인 복원 작업이 없어 해당 필드를 생략한다. 아카이브 상태는 HeadObject의 ArchiveStatus로 확인한다. 삭제 마커 뒤의 보존 버전을 찾으려면 `ListObjectVersions`의 다음 키와 버전 ID를 함께 이어 받는다. boto3에서는 `get_paginator("list_object_versions")`를 사용할 수 있다.

## 응답 헤더와 이전 버전 호환성

PUT, 멀티파트 시작, 메타데이터를 교체하는 복사에서 Content-Encoding, Content-Language, Expires를 저장한다. 일반 복사는 원본 버전의 값을 이어받는다. REPLACE에서 누락한 값은 사라진다. 멀티파트는 시작할 때 정한 메타데이터를 사용한다. Expires는 HTTP 캐시 만료일이며 본문을 삭제하거나 보존 기간을 바꾸지 않는다.

- 세 헤더가 모두 없는 새 쓰기는 종전의 JSON 맵, null 또는 3개 항목 배열을 유지한다. 세 헤더 중 하나라도 저장하면 배열의 네 번째 항목에 확장 값을 기록한다. 전송에만 사용하는 aws-chunked는 저장하지 않는다. 기존에 저장하지 않은 값을 복구할 수는 없다.
- 이전 서버로 전환하기 전 쓰기를 중지하고 새 실행 파일로 `--check-all`을 수행한다. JSON의 `extended_metadata` 아래에 확장 형식을 쓴 현재 객체(`objects`), 보존 이력(`history`), 진행 중 업로드(`uploads`) 행 수가 표시된다. 0인 항목은 생략한다. 버전 관리 버킷의 현재 본문은 두 테이블에 동시에 있을 수 있어 행 수를 더해 객체 수로 해석하면 안 된다.
- **하나라도 있으면 23a1c2e로 직접 내리지 않는다.** 해당 버전의 읽기 전용 서버는 확장 헤더가 있는 버전에 HEAD 500을 반환했다. 이전 실행 파일과 키로 복구할 수 있는 업그레이드 전 사본을 보존하고 이후 쓰기와 보존 이력을 대조한다. 현재 버전만 다시 복사해도 과거 버전과 미완료 업로드는 바뀌지 않는다. 호환성을 위해 보존 이력이나 원본 DB를 직접 편집하지 않는다.
