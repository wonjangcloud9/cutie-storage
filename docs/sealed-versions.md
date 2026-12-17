# 암호화 사본에서 지정 버전만 복구하기

증적 한 건을 다른 복구 계정에 전달하거나, 보존 대상의 일부만 별도 키로 보관할 때 사용한다. [전체 사본](standby.md)의 SHA256과 버킷·객체 키·버전 ID를 미리 확보한다. 최신 버전이 삭제 마커여도 그 아래의 본문을 선택할 수 있다. 운영 서버를 시작할 필요가 없다.

**권한 경계**　원본 DB 키를 가진 계정은 해당 사본의 모든 데이터를 읽을 수 있다. S3 사용자 정책, STS, 접근 로그와 별개로 동작한다. 신뢰하는 복구 담당자만 원본 키와 백업을 다룬다. 파일 접근과 명령 실행은 호스트에서 감사한다. 전달용 마스터 키를 따로 발급하고 키 파일 또는 승인한 공급자 설정은 별도 경로로 관리한다. 같은 마스터 키로 만든 다른 파일도 그 키로 열 수 있으므로 전달 대상별로 키를 구분한다.

**복구 범위**　결과는 버전의 바이트와 출처 정보다. 보존 상태와 만료 시각은 사본 시점의 기록이다. 운영 DB의 Object Lock은 계속 적용되지만 내보낸 파일 자체의 삭제를 막지 않는다. 태그, 사용자 메타데이터, 파트 경계, 권한, 미완료 업로드, 감사 기록과 버킷 설정까지 복원하려면 기존 전체 사본과 별도 운영 설정을 보존한다. 서비스의 SSE-S3 헤더, 버킷 기본 암호화 설정과 자동 복제는 지원하지 않는다.

## 준비

- Unix 로컬 파일시스템에서 작업한다. 원본은 전용 읽기 경로에 고정한다. 사본의 `cutie.db`와 `cutie.snapshot`을 함께 두고 다른 프로세스가 입력이나 출력 경로를 바꾸지 못하도록 한다.
- 쓰기 작업마다 아직 없는 `CUTIE_DATA` 경로를 지정하고 부모 디렉터리만 준비한다. 기존 출력 디렉터리는 비어 있어도 거부한다. 최종 파일이나 완료 영수증이 누락되면 원인을 확인한 후 새 경로에서 재시도한다.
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

## 평문이 필요한 경우

암호화된 전용 작업 볼륨을 사용한다. 원래 객체 키를 파일 경로로 사용하지 않는다. 아래 명령은 처음 내보낸 한 버전을 새 디렉터리의 고정 이름 `body`로 복구한다.

```sh
CUTIE_DATA=/private/recovered CUTIE_SECURITY_FILE=/secure/delivery.json \
  ./cutie-storage --extract-version "/work/one/$FILE" "$PIN"
```

복구한 파일의 SHA256을 별도 기록과 대조한다. 프로그램은 임시 파일을 동기화하고 다시 읽어 길이와 SHA256을 검증한 후 최종 이름을 만든다. 강제 종료 후 `body.partial`에 평문이 남을 수 있다. 임시 파일도 복구 결과와 같은 정책으로 접근을 통제하고 처리한다.

## 형식과 호환성

`.cv1`은 독립된 SQLCipher 파일이다. 파일마다 24바이트 난수를 생성하고 소문자 16진수 파일 ID를 HKDF-SHA256의 salt로 사용한다. 입력은 32바이트 마스터 키의 표준 SQLCipher 표기 ASCII 바이트이고 info는 `cutie-storage/sealed-version/v1/sqlcipher-256`이다. 출력 32바이트를 파일 키로 사용한다. 본문은 256 KiB씩 읽고 쓴다. 기존 운영 DB, 사본 및 전송 형식은 바뀌지 않는다. 이전 실행 파일은 새 명령과 파일을 읽을 수 없다. 파일과 함께 검증한 실행 파일, 실행 환경, 키 복구 절차와 별도 해시 기록을 보존한다.
