# 암호화 사본에서 지정 버전만 복구하기

증적 한 건을 다른 복구 계정에 전달하거나, 보존 대상의 일부만 별도 키로 보관할 때 사용한다. [전체 사본](standby.md)의 SHA256과 버킷·객체 키·버전 ID를 미리 확보한다. 최신 버전이 삭제 마커여도 그 아래의 본문을 선택할 수 있다. 운영 서버를 시작할 필요가 없다.

**권한 경계**　원본 DB 키를 가진 계정은 해당 사본의 모든 데이터를 읽을 수 있다. S3 사용자 정책, STS, 접근 로그와 별개로 동작한다. 신뢰하는 복구 담당자만 원본 키와 백업을 다룬다. 파일 접근과 명령 실행은 호스트에서 감사한다. 전달용 마스터 키를 따로 발급하고 키 파일 또는 승인한 공급자 설정은 별도 경로로 관리한다. 같은 마스터 키로 만든 다른 파일도 그 키로 열 수 있으므로 전달 대상별로 키를 구분한다.

**복구 범위**　결과는 버전의 바이트와 출처 정보다. 보존 상태와 만료 시각은 사본 시점의 기록이다. 운영 DB의 Object Lock은 계속 적용되지만 내보낸 파일 자체의 삭제를 막지 않는다. 태그, 사용자 메타데이터, 파트 경계, 권한, 미완료 업로드, 감사 기록과 버킷 설정까지 복원하려면 기존 전체 사본과 별도 운영 설정을 보존한다. 서비스의 [AES256 설정](security.md#완료-객체와-버전의-암호화)은 전달 파일의 암호화와 독립적이다. 버킷의 기본 암호화 규칙은 전체 DB 사본으로 복원한다. 자동 복제는 지원하지 않는다.

## 준비

- Unix 로컬 파일시스템에서 작업한다. 원본은 전용 읽기 경로에 고정한다. 사본의 `cutie.db`와 `cutie.snapshot`을 함께 두고 다른 프로세스가 입력이나 출력 경로를 바꾸지 못하도록 한다.
- 쓰기 작업마다 아직 없는 `CUTIE_DATA` 경로를 지정하고 부모 디렉터리만 준비한다. 기존 출력 디렉터리는 비어 있어도 거부한다. 아래의 명시적 이어 쓰기만 전용 임시 파일을 재사용한다. 최종 파일이나 완료 영수증이 누락되면 원인을 확인한 후 새 경로에서 재시도한다.
- 아래 예시는 셸에서 `SNAPSHOT_SHA256`에 독립적인 기록에서 가져온 64자리 해시를 지정한 상태를 가정한다. 출력 영수증도 별도 보호 저장소에 보관한다. 파일과 함께 전송된 해시만으로 발신자를 인증할 수 없다.
- [DB 키 전용 프로필](security.md#복구-작업의-최소-권한)을 사용한다. 서비스의 TLS 개인 키, 관리자 키와 세션 토큰은 전달하지 않는다. 수신한 파일에서 실행 명령이나 키 설정을 가져오지 않는다.

## 한 버전 내보내기

선택 정보를 접근이 제한된 `one.json`에 저장한다. 객체 키는 URL 인코딩 없이 원문을 쓴다. 명시적인 버전 ID가 필요하다. 버전 관리 전환으로 이력에 편입된 버전의 ID는 문자열 `"null"`일 수 있다. 삭제 마커, 이력에 없는 객체와 미완료 업로드는 거부한다.

```json
{"bucket":"records","key":"reports/2026.pdf","version_id":"replace-with-version-id"}
```

```sh
set -eu
umask 077
export CUTIE_RECOVERY_RESERVE_MIB=1024
export CUTIE_SECURITY_FILE=/secure/delivery.json
db=/backup/g1/cutie.db
CUTIE_DATA=/work/one ./cutie-storage --seal-version "$db" "$SNAPSHOT_SHA256" /secure/archive.json < one.json
```

출력 JSON에서 `file`과 `sealed_sha256`을 각각 `FILE`, `PIN`으로 기록한다. `sha256`은 평문 해시다. `file`에는 공개 난수가 포함된다. 원래 이름을 유지한다. 다른 디렉터리로 옮겨도 된다.

```sh
./cutie-storage --check-sealed-version "/work/one/$FILE" "$PIN"
./cutie-storage --inspect-sealed-version "/work/one/$FILE" "$PIN" > private-record.json
CUTIE_DATA=/work/rotated CUTIE_SECURITY_FILE=/secure/next.json \
  ./cutie-storage --rekey-version "/work/one/$FILE" "$PIN" /secure/delivery.json
```

검사는 원본 사본 해시, 본문 길이와 SHA256, 법적 보존 여부와 보존 기한을 반환한다. 상세 조회에는 객체 이름과 버전 ID, ETag와 수정 시각도 포함되므로 결과를 공개 로그로 보내지 않는다. 키 교체는 다른 마스터 키로 새 파일을 만들고 다시 읽어 확인한다. 새 이름과 새 해시를 기록한 뒤 새 키로 복구 시험을 한다. 이전 키와 파일은 별도 보존 정책에 따라 처리한다.

## 여러 버전 계획과 내보내기

`versions.json`은 위 선택 객체를 1~1,000개 담은 JSON 배열이다. 중복을 거부한다. 표준 입력의 상한은 단일 선택 16 KiB, 배열 8 MiB다. 명령마다 원본 사본 전체의 해시, DB 무결성, 본문과 미완료 파트를 검증한다. 여러 버전을 한 번에 선택하면 원본 검증을 공유한다.

```sh
export CUTIE_DATA=/work/group1
CUTIE_SECURITY_FILE=/secure/archive.json \
  ./cutie-storage --plan-versions "$db" "$SNAPSHOT_SHA256" < versions.json
CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --seal-versions "$db" "$SNAPSHOT_SHA256" /secure/archive.json < versions.json
```

계획 명령은 사본을 해독하므로 원본 키가 필요하다. 출력 경로를 만들지 않는다. 추정치는 본문 합계에 25%를 올림해 더하고 파일당 128 KiB, 고정 4 MiB, 지정한 여유 공간을 더한다. 실제 쓰기 전에 추정치를 검사하려면 `CUTIE_RECOVERY_RESERVE_MIB`를 지정한다. 0도 사전 검사를 켠다. 쓰는 동안에도 여유 공간을 확인하나 공간을 선점하지 않는다. 재암호화 시에는 원본과 결과를 함께 보관할 공간이 필요하다.

성공 시 `versions/manifest.json`에 입력 순서대로 파일 이름과 암호문 해시가 기록된다. 출력의 `manifest_sha256`을 별도 보관해 `SET_PIN`으로 사용한다. 전체 확인 후 개별 파일의 해시를 사용해 상세 조회나 추출을 한다.

```sh
CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --check-version-set /work/group1/versions "$SET_PIN"
CUTIE_DATA=/work/group2 CUTIE_SECURITY_FILE=/secure/next.json \
  ./cutie-storage --rekey-version-set /work/group1/versions "$SET_PIN" /secure/delivery.json
```

검증은 누락, 추가 파일, 이름이나 해시 변경, 버전 중복, 다른 사본의 혼입을 거부한다. 교체 후에는 새 매니페스트 해시와 키를 사용한다. `versions.partial` 아래의 개별 파일이 열리더라도 전체 작업은 미완료 상태다. 최종 디렉터리 이름 변경 직후에도 동기화나 영수증 기록 전에 중단될 수 있다. 영수증이 없으면 작업을 다시 수행한다.

## 버킷의 모든 본문 버전 대조

보관 목록을 수작업으로 만들 때 삭제 마커 아래의 과거 버전이 빠질 수 있다. 버전 관리가 켜진 버킷에서 본문이 있는 이력을 키 오름차순, 같은 키는 최신 순으로 선택한다. 0바이트 버전과 과거 null 버전도 포함한다. **본문 버전이 0건이거나 10,000건을 넘으면 작업 전체를 거부한다.** 더 큰 버킷은 전체 스냅샷을 유지한다. 삭제 마커 자체, 미완료 파트, ACL, 태그와 기타 설정은 이 묶음으로 복구할 수 없다. 최신 상태를 재구성하거나 삭제된 객체를 자동으로 다시 공개하지 않는다.

1,000건까지는 기존 매니페스트 배열을 쓴다. 1,001~10,000건은 한 묶음에 최대 열 페이지를 담는다. `manifest.json`의 `pages_v1` 배열에 `page-0.json`부터 순서대로 각 파일의 SHA256을 기록한다. 마지막을 제외한 각 페이지에는 암호화 파일 1,000건의 이름과 SHA256이 들어간다. 수신자는 **루트 해시를 따로 보관하고 디렉터리 전체를 복사**한다. 일부 페이지만으로 복구할 수 없다. 52cafde의 도구는 새 페이지 형식을 읽지 못한다. 명시적으로 선택하는 `--seal-versions` 한도는 여전히 1,000건이다.


`bucket.json`에는 `{"bucket":"records"}`만 둔다. 사본 키와 전달용 마스터 키는 서로 달라야 한다. 원본 스냅샷과 해시를 먼저 확인하고 새 경로를 지정한다.

```sh
db=/archive/cutie.db
export CUTIE_DATA=/work/records
CUTIE_SECURITY_FILE=/secure/archive.json \
  ./cutie-storage --plan-bucket-versions "$db" "$SNAPSHOT_SHA256" < bucket.json
CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --seal-bucket-versions "$db" "$SNAPSHOT_SHA256" /secure/archive.json < bucket.json
```

발행 영수증의 `manifest_sha256`을 별도 보호한 뒤 `MANIFEST_SHA256`으로 지정한다. 발행자 측에서 아래 대조를 실행한다. 기존 `--seal-versions`로 만든 묶음이나 `--rekey-version-set`으로 키를 교체한 묶음도 대조할 수 있다. 교체 후에는 새 전달 키와 새 매니페스트 해시를 사용한다.

```sh
CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --check-bucket-versions "$db" "$SNAPSHOT_SHA256" /secure/archive.json \
  /work/records/versions "$MANIFEST_SHA256" < bucket.json
```

`--check-version-set`은 전달받은 묶음 자체를 검사한다. `--check-bucket-versions`는 별도로 고정한 스냅샷을 읽어 버전별 키와 ID, 원본 해시, 수정 시각, ETag, 보존 상태, 길이와 본문 SHA256을 순서와 무관하게 대조한다. 성공하면 `body_versions`와 `bytes`를 기록한다. 다른 버킷의 같은 건수나 새로 해시를 계산한 부분 목록은 거부한다.

## 묶음 키 교체 검증

키 폐기 전에 두 묶음의 발행 영수증에서 각각 해시를 가져온다. 아래 명령은 원본 DB 없이도 실행된다. 운영 중인 DB 경로나 서비스 계정 설정을 넘기지 않는다.

```sh
CUTIE_SECURITY_FILE=/secure/next.json \
  ./cutie-storage --verify-version-set-rotation \
  /work/group1/versions "$SET_PIN" /secure/delivery.json \
  /work/group2/versions "$NEW_SET_PIN"
```

두 마스터 키가 달라야 한다. 양쪽의 모든 암호문과 본문을 검증하고 파일 식별자의 재사용을 거부한다. 버전 순서와 ID, 사본 해시, 본문 SHA256, 길이, 수정 시각, ETag, 법적 보존과 보존 기한을 대조한다. 성공하면 `verified`, `versions`, `bytes`, `source_manifest_sha256`, `manifest_sha256`을 기록한다. 원본 묶음에서 이미 빠진 버전은 알 수 없다. 버킷 전체를 보존하려면 독립적으로 보관한 스냅샷과 `--check-bucket-versions`로도 대조한다.

## 묶음에서 지정 버전 복구

수신자는 원본 DB와 사본 키 없이 전달 키, 매니페스트 해시와 [단일 선택 파일](#한-버전-내보내기)을 사용한다. 묶음 전체를 검증한 후 일치하는 버전 하나를 고정 경로에 복구한다. 입력한 키 이름은 파일 경로로 사용하지 않는다. 다른 버전이 손상된 경우에도 출력 발행을 중지한다.

```sh
CUTIE_DATA=/private/one CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --recover-from-set /work/records/versions "$MANIFEST_SHA256" < one.json
CUTIE_DATA=/private/part CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --recover-from-set /work/records/versions "$MANIFEST_SHA256" bytes=0-4 < one.json
```

전체는 `body`, 구간은 `range`에 평문으로 기록한다. [재개 조건](#중단한-복구-이어가기)은 단일 파일과 같다. 전달 키와 전체 묶음을 받은 사람은 모든 버전을 열 수 있다. 한 구간에만 접근을 허용하려면 [구간 전용 파일](#암호화된-구간만-전달하기)을 발급한다.

## 평문이 필요한 경우

암호화된 전용 작업 볼륨을 사용한다. 원래 객체 키를 파일 경로로 사용하지 않는다. 아래 명령은 처음 내보낸 한 버전을 새 디렉터리의 고정 이름 `body`로 복구한다.

```sh
CUTIE_DATA=/private/recovered CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --extract-version "/work/one/$FILE" "$PIN"
```

복구한 파일의 SHA256을 별도 기록과 대조한다. 프로그램은 임시 파일을 동기화하고 다시 읽어 길이와 SHA256을 검증한 후 최종 이름을 만든다. 강제 종료 후 `body.partial`에 평문이 남을 수 있다. 임시 파일도 복구 결과와 같은 정책으로 접근을 통제하고 처리한다.

## 암호화된 구간만 전달하기

수신자가 일부 바이트만 볼 수 있어야 하면 원본 `.cv1`과 그 마스터 키를 넘기지 않는다. 아래 예시는 위에서 만든 파일에서 1 MiB 위치부터 4 KiB만 별도 마스터 키로 봉인한다. 시작·끝은 0부터 세고 양쪽을 포함한다. `bytes=1048576-`와 `bytes=-4096`도 지원한다. 한 요청에 한 구간만 지정한다.

```sh
set -eu
umask 077
export CUTIE_RECOVERY_RESERVE_MIB=1024
src="/work/one/$FILE"
range=bytes=1048576-1052671
CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --check-version-range "$src" "$PIN" "$range"
CUTIE_DATA=/work/selected CUTIE_SECURITY_FILE=/secure/recipient.json \
  ./cutie-storage --seal-version-range "$src" "$PIN" /secure/delivery.json "$range"
```

사전 검사에서 `content_range`, `bytes`, 구간 평문 해시 `sha256`, 전체 평문 해시 `object_sha256`을 확인한다. 범위 끝이 파일보다 크면 마지막 바이트에서 끝난다. 발급 시 결과가 전체 버전이 되거나 원본과 전달용 마스터 키가 같으면 거부한다. 원본 키, 전달용 키와 출력 경로를 분리한다. 기존 파일을 덮어쓰지 않는다.

수신자에게는 출력의 `file`에 해당하는 `.cr1` 한 개만 전달한다. `sealed_sha256`은 독립적으로 인증한 기록에서 받는다. 아래 `SEGMENT`는 원래 파일명을 유지한 경로이고 `SEGMENT_PIN`은 해당 암호문 해시다.

```sh
export CUTIE_SECURITY_FILE=/secure/recipient.json
./cutie-storage --check-sealed-version "$SEGMENT" "$SEGMENT_PIN"
CUTIE_DATA=/private/portion ./cutie-storage --recover-version "$SEGMENT" "$SEGMENT_PIN"
```

결과는 `/private/portion/range`다. 영수증의 `parent_sealed_sha256`을 발급자가 보관한 원래 `PIN`과 대조한다. 수신자는 원본 전체를 재검증할 수 없으므로 원본 해시와 보존 상태는 발급자가 제공한 정보로 취급한다. **메타데이터도 전달된다.** 수신자는 상세 조회로 버킷, 키, 버전 ID, ETag, 시각, 보존 정보와 전체 길이를 알 수 있다. 파일명이나 해시까지 숨겨야 할 때는 사용하지 않는다.

## 중단한 복구 이어가기

Unix에서 `--recover-version`은 새 전용 디렉터리에 평문을 기록한다. 전체 `.cv1`은 `body`, 구간을 지정한 `.cv1`이나 `.cr1`은 `range`로 공개한다. `.cr1`에는 다시 범위를 지정할 수 없다. 다음 명령을 중단했다면 같은 파일, 해시, 범위와 경로로 반복한다.

```sh
CUTIE_DATA=/private/retry CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --recover-version "/work/one/$FILE" "$PIN" bytes=-4096
```

- 암호화 작업 볼륨과 신뢰하는 상위 경로를 사용한다. 로컬 파일 잠금과 하드 링크가 필요하다. 출력 폴더는 0700, 파일은 0600으로 만든다. 작업 계정 소유의 전용 폴더에 해당 요청의 `.partial` 하나만 있을 때 재개한다. 연결된 다른 이름, 심볼릭 링크, 과도한 권한, 활성 작업과 기존 최종 파일을 거부한다.
- 재개할 때 원본 암호문과 복호화한 전체 본문을 재검사하고 기존 평문 앞부분의 SHA256을 원본의 같은 구간과 비교한다. 불일치하면 기존 파일을 보존한다. 성공하면 남은 부분만 추가하고 동기화·재검사한 뒤 공개한다. `reused_bytes`는 다시 쓰지 않은 길이다. 작은 범위도 원본 전체를 읽으므로 읽기 비용이 구간 길이에 비례하지 않는다.
- 임시 파일에는 평문이 남는다. 기존 `--extract-version`의 `body.partial`은 이어 쓰지 않는다. 공개 중 장애로 최종 이름이 있고 영수증이 없다면 자동 재개하지 말고 원본 보존, 해시 대조 후 새 경로에서 복구한다.

## 여러 운송 파일로 나눠 복구하기

전달 단위가 제한된 경우 하나의 `.cv1`을 2~1,000개로 분할한다. 마지막 인자는 각 조각의 평문 MiB 한도다. 1~1,024 중 정수를 지정한다. 파일시스템과 SQLCipher의 추가 공간을 고려한다. 아래 예시는 32 MiB보다 큰 버전을 대상으로 한다.

```sh
CUTIE_DATA=/work/send CUTIE_SECURITY_FILE=/secure/transit.json \
  ./cutie-storage --split-version "/work/one/$FILE" "$PIN" /secure/delivery.json 32
```

`parts` 디렉터리 전체를 전달하고 영수증의 `manifest_sha256`을 별도로 보호한다. 수신 측은 이 값을 `MANIFEST_PIN`에 넣는다. 조각은 같은 전달 마스터 키와 파일별 독립 키로 암호화된다. 전달 마스터 키의 소유자는 모든 조각을 읽을 수 있다.

```sh
CUTIE_SECURITY_FILE=/secure/transit.json \
  ./cutie-storage --check-version-parts /incoming/parts "$MANIFEST_PIN"
CUTIE_DATA=/work/joined CUTIE_SECURITY_FILE=/secure/restored.json \
  ./cutie-storage --join-version /incoming/parts "$MANIFEST_PIN" /secure/transit.json
```

검사와 결합 모두 순서, 누락, 중복, 추가 파일, 원본 암호문 해시와 객체 식별 정보, 보존 정보, 전체 길이와 평문 SHA256을 대조한다. 결합은 다른 마스터 키로 새 `.cv1`을 만든다. 평문 파일을 중간 결과로 쓰지 않는다. 키 교체나 결합 뒤에는 새 파일명과 암호문 해시를 사용한다. `parts.partial`과 `version.partial`은 미완료다. 이 절차는 S3 멀티파트 한도와 운영 DB의 객체 한도를 변경하지 않는다.

## 형식과 호환성

`.cv1`은 독립된 SQLCipher 파일이다. 파일마다 24바이트 난수를 생성하고 소문자 16진수 파일 ID를 HKDF-SHA256의 salt로 사용한다. 입력은 32바이트 마스터 키의 표준 SQLCipher 표기 ASCII 바이트이고 info는 `cutie-storage/sealed-version/v1/sqlcipher-256`이다. 출력 32바이트를 파일 키로 사용한다. 본문은 256 KiB씩 읽고 쓴다. 기존 운영 DB, 사본 및 전송 형식은 바뀌지 않는다. 이전 실행 파일은 새 명령과 파일을 읽을 수 없다. 파일과 함께 검증한 실행 파일, 실행 환경, 키 복구 절차와 별도 해시 기록을 보존한다.


구간 파일 `.cr1`은 HKDF info로 `cutie-storage/sealed-range/v1/sqlcipher-256`을 사용한다. 원본의 위치·길이·해시를 별도로 기록한다. `--rekey-version`으로 교체해도 구간 파일로 유지된다. 버전 묶음 명령, `--extract-version`과 구간 재분할에는 사용할 수 없다. 99d3a8c는 새 구간 형식과 명령을 지원하지 않는다. 결합된 전체 버전은 99d3a8c에서 기존 명령으로 다시 검사할 수 있다.
