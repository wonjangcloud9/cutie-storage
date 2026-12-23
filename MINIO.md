# MinIO 전환 리허설

현재 버전은 개발 프리뷰입니다. 먼저 운영 환경과 분리된 빈 저장소에서 [전환 절차](CLI.md)를 실행하세요. 원본을 유지하고 버전, 삭제 표시, 보존 조건, 정책과 애플리케이션 동작을 대조한 뒤 전환 여부를 결정하세요.

## S3 동작 비교

[67개 회귀 시험](tests/minio_regressions.txt)은 Ceph s3-tests 5b3987116eca0b4b8fa57d6b10f3db57bab196b6에서 MinIO 7aac2a2c5b7c가 통과하고 Cutie 1df5767이 통과하지 못한 사례입니다. GitHub Actions는 기본 설정의 전체 시험 결과와 별도 서버의 67개 필수 시험 결과를 각각 XML로 저장합니다. 전체 시험에는 지원하지 않는 기능과 별도 계정이 필요한 항목이 있으며 실패해도 보고서를 생성합니다.

### MinIO 통과 목록과의 차이

[MinIO 통과 목록](tests/minio_baseline.txt)은 위와 같은 s3-tests 판에서 MinIO 7aac2a2c5b7c가 통과한 495개입니다. HTTP, 보조 사용자를 추가한 HTTP, 보조 사용자와 KMS를 추가한 HTTPS의 세 환경에서 한 번이라도 통과하면 포함합니다. Cutie는 같은 방식으로 호환 모드의 HTTP 서버와 본문을 암호화하는 HTTPS 서버 중 한 곳에서 통과하면 통과로 셉니다. 한 서버 설정에서 모두 통과한다는 뜻이 아닙니다.

남은 차이 13개와 이유는 [예외 목록](tests/minio_gap.txt)에 있습니다. SigV2 서명이 필요한 10개, 업로드와 다른 KMS 키를 지정한 파트를 받아야 하는 2개, IAM Query를 지원하지 않는 MinIO의 400 응답을 기대하는 1개입니다. `test_s3select.py`의 결과 비교 함수는 값이 비어 있지 않은지만 확인합니다. 이 파일의 통과는 Select 결과가 같다는 근거가 아닙니다.

CI는 495개를 모두 실행합니다. 예외가 아닌 시험이 하나라도 통과하지 못하거나 예외가 통과하기 시작하면 중단합니다. 로컬에서는 다음과 같이 확인합니다.

```sh
mkdir -p minio-gap
s3-tests/.venv/bin/python tools/minio_gap.py verify s3-tests minio-gap
```

목록을 다시 만들려면 `MINIO_BIN`과 `MC_BIN`에 실행 파일을 지정하고 `run s3-tests minio-gap minio-http minio-alt minio-tls`로 측정한 뒤 생성된 XML 세 개를 `record`에 전달하세요.

### stripe-v1 엔진의 차이

위 결과는 기본 SQLite 엔진의 값입니다. 실험용 `stripe-v1` 엔진은 같은 495개 중 448개를 통과합니다. HTTPS 서버 한 대와 로컬 볼륨 3개에서 측정했습니다. 나머지 47개는 같은 HTTPS 조건의 기본 엔진도 통과하지 않습니다. 대부분 SigV2 서명, 공개 ACL, 보조 계정 허용처럼 로컬 개발용 HTTP 서버에서만 여는 기능입니다. `stripe-v1`은 TLS와 암호화 키 없이 시작하지 않으므로 이 기능을 열지 않습니다. [통과 목록](tests/minio_stripe.txt)에서 빠지는 시험이 생기면 CI가 중단합니다.

- 수명 주기의 만료 규칙은 모두 실행하지만 저장 등급 전환은 거부합니다.
- SSE-C는 `BlockedEncryptionTypes`를 `NONE`으로 설정한 버킷에서만 받습니다. 서버는 고객 키를 저장하지 않으므로 키를 잃으면 객체를 읽을 수 없습니다. 주기 검사는 키 없이도 손상된 조각을 복구합니다.
- SSE-KMS와 버킷 기본 KMS 키는 버전 관리가 없는 버킷에서만 지원합니다.
- 버킷 정책은 거부 규칙과 모두에게 여는 `s3:GetObject` 허용만 받습니다. 공개 ACL과 그 밖의 허용은 기본 엔진에서도 루프백 개발 서버에서만 동작합니다.
- 브라우저 POST 양식은 SigV4 서명만 받습니다.

```sh
s3-tests/.venv/bin/python tools/minio_gap.py stripe s3-tests minio-gap
```

### 호환 옵션

세 옵션의 기본값은 모두 꺼짐입니다. CI는 일회용 SQLite 저장소에만 세 옵션을 함께 적용합니다.

- `CUTIE_MINIO_COMPAT=1`로 조건부 쓰기, 기본 콘텐츠 유형, 수명 주기 헤더, 소유자 ACL, 버전 응답 등 일부 S3 동작을 전환합니다. 빈 버킷 삭제 시 미완료 멀티파트 업로드도 제거됩니다. SHA-256을 서명한 요청은 길이를 알리지 않은 청크 전송으로도 32 MiB까지 업로드할 수 있습니다.
- `CUTIE_COMPAT_PUBLIC=1`을 함께 설정하면 지원되는 공개 ACL과 정책이 실제로 익명 읽기, 목록 조회 또는 쓰기를 허용할 수 있습니다. 객체 ACL은 버전 관리가 없는 버킷에서만 지원합니다. 정식 사용자 ID로 기록한 권한은 별도 계정이나 로그인 수단을 생성하지 않습니다. 버킷 정책으로 키 하나의 태그 조회, 설정, 삭제 중 한 동작을 서명한 개발용 보조 계정에 허용할 수 있습니다. 모든 버킷을 가리키는 `arn:aws:s3:::*`는 정책을 저장한 버킷에만 적용됩니다. 전체 IAM 권한 평가를 지원하지 않습니다.
- `CUTIE_LEGACY_POST=1`은 서명된 구형 브라우저 POST 양식의 일부를 허용합니다. 파일은 마지막 필드여야 합니다. 공개 쓰기를 허용한 버킷에는 서명 없는 양식도 업로드될 수 있습니다. 만료 시간과 정책 조건을 검증합니다.

공개 ACL과 구형 양식은 로컬 개발용 HTTP 서버에 한정합니다. 프록시, 포트 전달, 공유 호스트, 운영 데이터에 사용하지 마세요. 시험이 끝나면 서버와 임시 데이터 디렉터리를 폐기하세요. 옵션을 꺼도 저장된 정책은 남을 수 있습니다.

## 이전 실패와 미실행 사례 재검증

[기존 실패 목록](tests/ceph_failures.txt)은 SQLite 호환 모드에서 실패했던 348개입니다. TLS와 본문 암호화가 필요한 129개를 분리하고 나머지 219개를 로컬 HTTP 서버에서 실행합니다. [기존 건너뜀 목록](tests/ceph_extended.txt)의 94개 중 매개변수가 없던 수명 주기 시험 하나는 24개 조합으로 확장돼 [총 117개](tests/ceph_expanded.txt)가 됩니다. 다른 설정의 결과를 더해 기본 서버의 통과율로 해석하지 마세요.

[CI](.github/workflows/conformance.yml)는 매 실행마다 네 서버 환경을 새로 만들고, 시험 누락이나 건너뜀 또는 [필수 통과 목록](tests/ceph_required.txt)의 실패가 있으면 중단합니다. 나머지 실패는 XML에 기록합니다. 로컬에서는 같은 워크플로의 고정 버전, 준비 단계와 s3tests.conf를 사용한 뒤 저장소 루트에서 다음을 실행하세요.

```sh
cargo build --locked --release
for mode in compat sealed extended transitions; do
  s3-tests/.venv/bin/python tools/ceph_extended.py s3-tests s3tests.conf "ceph-$mode.xml" "$mode" || exit 1
done
```

- HTTP 시험에서만 소유자 표시 ID(`CUTIE_DEV_OWNER`), 공개 권한과 위임한 버킷 권한을 행사하는 보조 키(`CUTIE_DEV_GUEST_KEY`, `CUTIE_DEV_GUEST_SECRET`), IAM 조회용 12자리 계정 번호(`CUTIE_DEV_ACCOUNT_ID`)를 설정합니다. 사용자 관리는 아래 개발용 옵션을 따릅니다. 별도 테넌트는 지원하지 않습니다.
- `CUTIE_CEPH_LOGS=1`은 이 환경에서만 테스트용 로그 묶음과 명시적 전송을 켭니다. **객체 이름을 인코딩한 형태로 로그에 기록하므로 복원할 수 있습니다.** 수신 버킷 정책에서 원본과 경로를 허용해야 합니다. 권한 철회 후 로깅을 해제하면 미전송 로그는 폐기합니다. 완전한 감사 기록으로 사용하지 마세요.
- TLS 시험은 임시 인증서와 로컬 명령 기반 키 공급자를 사용합니다. `CUTIE_MINIO_COMPAT=1`과 본문 암호화 환경에서 `CUTIE_NEW_BUCKET_SSE_C=1`로 새 버킷의 고객 키 사용을 허용합니다. 기존 버킷은 변경하지 않습니다. 관리자 서명이 있는 단일 객체 쓰기와 복사에 등록된 KMS 키를 사용할 수 있습니다. 버전 관리, 디렉터리, 계층화, 진행 중인 업로드가 없는 버킷에 기본 KMS 키를 지정할 수 있습니다. 해당 버킷에서는 다른 암호화 방식이나 다른 키로 재정의할 수 없습니다. 기본 키 설정을 지워도 기존 데이터에 필요한 키 공급자를 유지하세요.
- 추가 엔드포인트도 같은 컴퓨터에서 실행하는 별도 서버입니다. 외부 클라우드로의 계층 이동, 복원, 실물 장비 장애 대응은 이 설정으로 입증할 수 없습니다.

## SQLite 호환 기능의 적용 범위

### 멀티파트 암호화

TLS 보안 프로필, SQLCipher, `CUTIE_SEAL_BODIES=1`, `CUTIE_MINIO_COMPAT=1`이 설정된 서버에서 관리자가 서명한 요청으로 사용합니다. 새 버킷의 SSE-C 허용 여부는 위 설정을 따릅니다. 업로드 시작 시 고객 키 또는 등록된 KMS 키를 지정할 수 있습니다. KMS 기본 키가 있는 버킷에서는 기본 키를 적용합니다. 업로드 도중 키를 바꾸거나 등록되지 않은 키를 전달하면 거부합니다.

- SSE-C는 시작, 파트 쓰기, 파트 복사 대상, 완료 요청에 동일한 고객 키가 필요합니다. 복사 원본의 고객 키는 별도 헤더로 지정합니다.
- 서버는 고객 키 자체를 저장하지 않습니다. 각 파트와 최종 객체의 데이터 키를 별도로 보호합니다. 진행 중인 암호화 업로드가 있으면 오프라인 파트 키 교체를 거부합니다. 완료 또는 취소 후 교체하세요.
- 버전 관리, 디렉터리 모드, Intelligent-Tiering과 함께 사용하는 구성은 지원하지 않습니다. 진행 중인 업로드는 구버전 바이너리로 처리하지 마세요.

### TLS 서버의 IAM Query

단일 계정의 SQLite 쓰기 서버 또는 etcd를 사용하는 stripe-v1 게이트웨이에서 사용합니다. `CUTIE_SECURITY_FILE`로 TLS와 SQLCipher를 설정하고 별도의 난수 32바이트를 권한 0600인 파일에 저장하세요. 데이터 디렉터리 외부에 두고 DB 키와 따로 보관합니다. 아래 예시는 기존 파일을 덮어쓰지 않습니다.

```sh
umask 077
python3 -c 'import secrets,sys; open(sys.argv[1],"xb").write(secrets.token_bytes(32))' /secure/cutie-iam.key
export CUTIE_IAM_KEY_FILE=/secure/cutie-iam.key
export CUTIE_IAM_ACCOUNT_ID=123456789012
export CUTIE_IAM_BINDINGS='{"analyst":{"role":"reader","buckets":["reports"]}}'
```

관리자 영구 키로 같은 HTTPS 엔드포인트의 IAM Query API를 호출합니다. `CreateUser` 후 `CreateAccessKey`를 호출하고 발급 응답을 즉시 비밀 저장소에 보관하세요. 키는 한 번만 표시됩니다. `ListUsers`, `GetUser`, `ListAccessKeys`, `DeleteAccessKey`, `DeleteUser`를 지원합니다. 사용자당 키 2개를 이용해 새 키를 검증한 다음 이전 키를 폐기합니다. 폐기 전에 인증을 마친 요청은 완료될 수 있습니다.

바인딩은 이름별로 `reader`, `writer`, `object_manager` 역할과 버킷 목록을 지정합니다. 등록하지 않은 이름은 키를 발급받지 못합니다. 프로필 전용 보호 버킷과 인벤토리 대상은 지정하지 마세요. 이름을 재사용하면 바인딩도 재사용됩니다. SQLite에서는 설정 변경이 재시작 시 반영됩니다. 기존 키의 바인딩을 제거하려면 먼저 키를 폐기하세요. 발급한 키는 기존 S3 역할 검사에 연결됩니다. 전체 AWS IAM 정책 문법, 다른 계정 및 읽기 전용 서버에는 적용되지 않습니다.

새 IAM 비밀 키는 저장하기 전에 AES-256-GCM으로 암호화하며 계정, 사용자 ID, 키 ID 및 실행 모드에 연결합니다. 활성 키를 해독할 수 없으면 서버가 시작되지 않습니다. 복구에는 DB 백업 외에 별도로 보관한 IAM 키 파일과 설정이 필요합니다. 이전 백업을 복원하면 폐기했던 키가 다시 활성화될 수 있으므로 격리 상태에서 목록과 폐기를 확인하세요. SQLite에서 키 파일을 교체하려면 발급한 키를 모두 폐기하고 서버를 중단한 뒤 교체하고 다시 발급하세요.

분산 모드에서는 모든 게이트웨이에 동일한 계정 번호, 바인딩, IAM 키 파일 내용을 배포하세요. 초기화 시 구성을 고정합니다. 다른 키나 바인딩으로 시작하면 검증에 실패합니다. 계정과 사용자 및 암호화된 비밀 키를 하나의 Raft 레코드에 보관합니다. 레코드 한도는 384 KiB입니다. 발급 키로 요청할 때마다 최신 상태를 조회하므로 정족수를 잃으면 해당 키로 인증할 수 없습니다. 분산 IAM 키 교체와 바인딩 변경은 아직 지원하지 않습니다. etcd 백업과 키 파일을 분리해 보호하세요.

### 개발용 IAM과 ACL

**격리된 로컬 시험 전용입니다.** 개발용 IAM 사용자 발급에도 별도의 CUTIE_IAM_KEY_FILE이 필요합니다. 기존 평문 키가 있으면 구버전에서 먼저 폐기하고 새로 발급하세요. 개발용 HTTP 통신은 암호화되지 않습니다. 외부 공개, 운영 키 재사용, 공유 디스크, 운영 데이터와의 혼용을 피하세요. 이전 백업에는 평문 키가 남을 수 있습니다.

`CUTIE_MINIO_COMPAT=1`, `CUTIE_COMPAT_PUBLIC=1`, 12자리 `CUTIE_DEV_ACCOUNT_ID`, 별도의 `CUTIE_DEV_GUEST_KEY`와 `CUTIE_DEV_GUEST_SECRET`을 설정한 뒤 `CUTIE_DEV_IAM_USERS=1`로 활성화합니다. 기본값은 꺼짐입니다. IAM Query는 사용자 생성·조회·목록·삭제와 액세스 키 생성·목록·삭제를 지원합니다. 경로와 사용자명은 제한된 문자만 허용하며 계정당 사용자 100명, 사용자당 키 2개로 제한됩니다. 키를 먼저 폐기한 뒤 사용자를 삭제합니다.

사용자 ID에 버킷 ACL 권한을 부여할 수 있습니다. 개발용 보조 계정에 CUTIE_DEV_GUEST_EMAIL을 지정하면 버킷 ACL의 해당 이메일을 사용자 ID로 변환합니다. 버킷 생성 시 권한 헤더마다 사용자 ID 한 개를 지원합니다. 버킷 READ는 목록 조회, WRITE는 객체 업로드, READ_ACP와 WRITE_ACP는 버킷 ACL 조회와 설정에 적용됩니다. 객체 읽기에는 객체 ACL의 권한이 필요합니다. 원본 읽기와 대상 버킷 WRITE 권한이 모두 있으면 버전 관리가 꺼진 버킷으로 복사할 수 있습니다. 태그나 주석이 있는 원본은 거부합니다. 발급한 키는 관리자 기능 및 IAM에 접근할 수 없습니다. AWS IAM의 전체 정책 평가, 조직, 교차 계정 위임, 모든 객체 작업을 지원하지 않습니다.

### 계층 전환과 임시 복원

SQLite에서 `STANDARD`, `STANDARD_IA`, `GLACIER`, `REDUCED_REDUNDANCY`를 **논리적 저장 등급**으로 관리합니다. `CUTIE_MINIO_COMPAT=1`에서 업로드, 복사, 멀티파트 시작 시 지정할 수 있습니다. `REDUCED_REDUNDANCY`는 표시만 유지하며 중복 저장량을 줄이지 않습니다. 수명 주기 전환 대상으로는 사용할 수 없습니다. 이 등급이 있는 저장소는 이전 바이너리로 열지 마세요. 본문과 암호문은 같은 데이터베이스에 남습니다. 비용 절감, 물리 디스크 간 이동, 외부 클라우드 복제를 보장하지 않습니다. 이 기능은 stripe-v1 자동 회수와 별개입니다.

접두사와 일수 기반의 현재 버전 및 이전 버전 전환을 처리합니다. GLACIER 상태에서는 본문 읽기와 복사가 차단됩니다. `RestoreObject`의 `Days`로 임시 복원하고 `HeadObject`의 `Restore` 응답에서 만료 시각을 확인합니다. 이전 버전은 해당 버전 ID로 복원합니다. 기존 기록에 사용한 호환 옵션을 유지하세요. 가속 시계는 일회용 시험에만 사용하세요.

### 별도 S3 저장소로 버전 이동

[tools/tier.py](tools/tier.py)는 외부 S3 버킷에 본문과 복원용 메타데이터를 함께 기록합니다. Python 3.11 이상과 boto3가 필요합니다. 원본은 버전 관리가 활성화된 Cutie TLS SQLite 버킷, 대상은 독립적인 Object Lock 버킷입니다. 대상의 암호화와 접근 제한은 별도로 설정합니다. 도구가 읽은 평문은 TLS를 통해 대상에 전송됩니다. COMPLIANCE 보존 기간에는 관리자도 보관본을 삭제할 수 없으므로 시험용 저장소에서 기간과 비용을 먼저 확인하세요.

원본 서버에서 `CUTIE_TIER_EXPORT=1`을 명시적으로 켜야 버전 정리가 가능합니다. 도구에서 `CUTIE_HOT_URL`, `CUTIE_HOT_ACCESS_KEY`, `CUTIE_HOT_SECRET_KEY`와 대상의 `CUTIE_COLD_URL`, `CUTIE_COLD_ACCESS_KEY`, `CUTIE_COLD_SECRET_KEY`를 설정하세요. 사설 인증 기관을 사용하면 각각 `CUTIE_HOT_CA`와 `CUTIE_COLD_CA`에 인증서 경로를 지정합니다. 관리 키를 명령줄이나 로그에 남기지 마세요. 영수증 디렉터리를 만들고 소유자만 접근하도록 설정하세요.

```sh
python3 tools/tier.py copy reports daily/a receipts/a.json --version VERSION --archive vault --retention-days 30
python3 tools/tier.py restore reports recovered/a receipts/a.json
python3 tools/tier.py sweep reports daily/ receipts --after-days 90 --archive vault --retention-days 30 --limit 20
```

- `copy`는 원본을 유지합니다. `move`는 새 영수증 경로를 사용하며 보관본의 버전, SHA-256, 보존 기간 검증과 영수증 동기화 후 지정한 원본 버전만 삭제합니다. 최신 버전이면 삭제 마커도 같은 트랜잭션에 생성합니다. 이전 버전은 그대로 남습니다.
- `sweep`은 지정한 접두사의 오래된 최신 버전을 조회합니다. 기본은 미리보기입니다. 정기 작업에서 같은 명령에 `--apply`를 추가하면 실제 이동합니다. 보관 영수증이 있는데 원본 버전도 남아 있으면 중단합니다. 실패한 작업은 잠긴 보관본이 남을 수 있으므로 영수증과 양쪽 버전을 확인하세요. 영수증은 별도로 백업합니다.
- `restore`는 검증한 본문과 지원하는 메타데이터를 새 버전으로 복구하고 다시 읽어 확인합니다. 현재 객체가 있으면 덮어쓰지 않습니다. 버전 ID, ACL, 생성 시각 및 멀티파트 구성을 그대로 재현하지 않습니다.
- 8 MiB 단위로 전송하고 큰 객체는 멀티파트로 처리합니다. 각 서버의 객체 크기, 파트 수 및 요청 제한은 그대로 적용됩니다. 원본과 보관본을 여러 번 읽으므로 네트워크 사용량을 확인하세요. 태그, 보존 잠금, SSE-C, 명시적 KMS 키가 있는 원본은 이동 대상에서 제외하세요.

### 수명 주기로 외부 이동과 임시 복원 실행

TLS와 SQLCipher를 구성한 SQLite 쓰기 서버에서 사용합니다. 먼저 위의 외부 S3 대상과 인증 정보를 설정하세요. 서버의 인증서는 127.0.0.1로 검증할 수 있어야 합니다. 작업자는 서버 관리자 키를 전달받으므로 관리자가 소유하고 일반 사용자가 변경할 수 없는 Python 환경과 스크립트를 지정하세요. 영수증 디렉터리는 소유자 전용 0700으로 만들고 DB와 함께 백업합니다.

```sh
export CUTIE_TIER_EXPORT=1
export CUTIE_TIER_PYTHON=/opt/cutie/venv/bin/python
export CUTIE_TIER_WORKER=/opt/cutie/tools/tier.py
export CUTIE_TIER_RECEIPTS=/var/lib/cutie/receipts
export CUTIE_TIER_BUCKET=vault
export CUTIE_TIER_RETENTION_DAYS=30
export CUTIE_HOT_CA=/etc/cutie/ca.pem
```

버전 관리가 켜진 전용 버킷에 아래와 같이 접두사가 있는 규칙 한 개를 설정하세요. 기존 규칙을 교체하기 전에 백업하세요. 현재 버전만 이동합니다. 만료 규칙, 이전 버전 전환, 태그 필터와 함께 사용하지 마세요.

```json
{"Rules":[{"ID":"archive","Prefix":"daily/","Status":"Enabled","Transitions":[{"Days":90,"StorageClass":"CLOUDTIER"}]}]}
```

서버가 기본 60초 간격으로 한 건씩 처리합니다. 원격 버전과 보존 기간을 검증하고 영수증을 저장한 뒤 원본 버전을 삭제합니다. 이동 시점에 새 버전이 생기거나 규칙이 바뀌어 처리가 거절되면, 남은 영수증과 원격 보관본을 확인하세요. 원본이 남은 상태에서 영수증이 발견되면 자동 삭제를 중단합니다. COMPLIANCE 기간이 끝난 뒤에도 별도 삭제 정책이 없다면 보관본은 유지됩니다.

관리자 키로 HeadObject에서 CLOUDTIER를 확인한 뒤 RestoreObject에 Days를 지정합니다. 삭제 마커가 최신일 때 원래 버전 ID를 지정하거나 생략할 수 있습니다. 복원 중에는 HeadObject의 Restore가 ongoing-request="true"입니다. 검증이 끝나면 새 버전으로 읽을 수 있고 원래 ID를 통한 GET과 HEAD도 최신 복원본으로 연결됩니다. 만료 작업은 임시 버전만 삭제합니다. 더 새 버전이 있으면 그 버전을 유지합니다. 마커를 삭제하면 자동 복원 연결도 사라집니다. 이 경우 영수증을 이용해 별도 키로 복구하세요. 영구 복원, 자동 읽기 복원, 분산 계층 이동은 지원하지 않습니다.

## 분산 저장 공간 자동 회수

새 stripe-v1 클러스터에서만 사용하세요. etcd와 독립 샤드 서버가 필요합니다. 기존 클러스터는 이전 쓰기의 색인이 없으므로 설정만 바꾸어 전환할 수 없습니다. 별도의 새 클러스터로 데이터를 옮기고 검증하세요.

1. 모든 샤드 서버, 초기화 명령(`--init-stripes`), 게이트웨이에 `CUTIE_STRIPE_GC_SECONDS=0`을 지정해 보호 프로토콜과 색인을 켭니다. 옵션을 생략하면 프로토콜이 달라집니다.
2. 회수를 실행할 게이트웨이 한 곳에 양수 간격을 설정합니다. 예를 들어 `CUTIE_STRIPE_GC_SECONDS=3600`은 한 시간 간격입니다. 1~604800초를 허용합니다. 회수만 중단하려면 해당 게이트웨이를 0으로 재시작하세요.
3. 자동 회수는 작업이 없는 시점에 전체 메타데이터를 검사합니다. 현재 객체와 복사본, 과거 버전, 업로드 중인 파트를 보존합니다. 참조되지 않는 색인 항목을 회당 최대 128개 처리합니다. 샤드 서버에 연결하지 못하면 항목을 남겨 재시도합니다. etcd 파일 크기는 자체 압축과 조각 모음 정책에 따라 달라집니다.

회수 중 새 요청은 503을 받을 수 있고 부하가 계속되면 회수가 미뤄집니다. 작업 보호 키는 자동 만료되지 않습니다. 비정상 종료 후 etcd의 `/cutie/stripe-v1/<namespace>/gc/pin/`에 키가 남으면 회수가 멈추며 `gc/sweep`이 남으면 일반 작업도 차단될 수 있습니다. 모든 게이트웨이와 유지보수 작업을 완전히 중지하고 재시작을 차단한 뒤 etcd 백업과 작업 종료를 확인한 경우에만 관리자가 해당 잔여 잠금 키를 정리하세요. 색인과 데이터 키는 보존하세요. 실행 중인 작업의 잠금을 제거하면 데이터가 손실될 수 있습니다.

`ETCD_BIN=/path/to/etcd CUTIE_BIN="$PWD/target/release/cutie-storage" .venv/bin/python tests/stripe_cluster.py --gc`로 임시 디렉터리에서 재현할 수 있습니다. 한 호스트에서 실행하므로 물리 서버 장애, 장기 부하, 데이터센터 단절에 대한 검증은 별도로 필요합니다.
