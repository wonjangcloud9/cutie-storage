[English](CONTRIBUTING.md) · [한국어](CONTRIBUTING.ko.md)

# 기여하기

보안 문제는 [비공개 신고 절차](SECURITY.md)를 이용하세요. 일반적인 SDK 동작 차이는 [호환성 이슈 양식](https://github.com/wonjangcloud9/cutie-storage/issues/new?template=compatibility.yml)에서 공유할 수 있습니다.

## 로컬 검증

저장소 루트에서 Rust 1.96.0과 rustfmt, Clippy, C/C++ 컴파일러, Make, Perl, OpenSSL 3 이상, Python 3.14, Node.js 22와 npm을 준비하세요. 동시 다운로드 검사는 Linux 또는 macOS의 `ps`와 임시 디스크 공간 1 GiB를 권장합니다. 최초 의존성 설치에는 인터넷이나 로컬 미러가 필요합니다.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install boto3==1.45.0 botocore==1.45.0
npm --prefix tests/js ci --ignore-scripts
./tools/check.sh
```

스크립트는 포맷, Clippy, Rust 테스트, 릴리스 빌드, Python과 JavaScript SDK 테스트, 작업 목록 일치를 차례대로 확인합니다. SDK 테스트는 로컬 임시 디렉터리와 임의 포트에 테스트용 프로세스를 띄웁니다. 운영 키와 데이터는 필요하지 않습니다. main 푸시와 main 대상 PR에서 [같은 검사](.github/workflows/sdk.yml)를 실행합니다.

## SDK별 응답과 권한 대조

[작업 목록](docs/s3.md)에 표시된 작업마다 성공 사례, 범위 밖 사용자 요청, 별도 관리자 오류를 확인합니다. Python은 `.venv/bin/python tools/s3_inventory.py --verify`, JavaScript는 `.venv/bin/python tests/sdk_scope.py`로 각각 실행합니다. Go와 Java는 아래 하이브리드 검사에 포함됩니다. CI에서는 `CUTIE_REQUIRE_HYBRID_PYTHON=1`로 시험 서버를 준비하는 Python도 하이브리드 TLS를 사용합니다.

- Python은 SDK 응답 훅, JavaScript는 응답 미들웨어, Go와 Java는 SDK 시험 중의 서버 감사 기록으로 성공을 관측합니다. 일괄 삭제가 200이어도 오류 항목이 있으면 성공 사례로 세지 않습니다.
- [공통 입력](tests/scope_denials.py)에서 임시 자격증명과 대상 버킷·업로드를 생성합니다. [SDK 실행기](tests/sdk_scope.py)는 자격증명을 표준 입력으로만 넘깁니다. 각 SDK에서 서명한 요청의 HTTP 상태와 오류 코드를 검사하고 HEAD는 상태를 대조합니다. 클라이언트에서 직렬화가 실패하거나 서버의 키별 오류 기록이 누락되면 시험이 실패합니다.
- 작업을 추가할 때 필수 인자와 잘못된 요청의 기대 결과도 확인하세요. 새 스트리밍 필드나 자료형은 각 언어의 시험용 변환 코드에 추가합니다. 응답 상태 외에 본문과 변경된 상태도 해당 작업의 개별 시험에서 대조하세요.

## Go SDK 하이브리드 TLS 검사

릴리스 빌드와 Python 환경을 준비한 뒤 Go 1.26에서 실행합니다. 첫 의존성 다운로드에는 인터넷이나 로컬 모듈 프록시가 필요합니다. Go 모듈은 테스트 전용입니다.

```sh
go -C tests/go mod download
go -C tests/go mod verify
go -C tests/go vet -mod=readonly ./...
GOPROXY=off .venv/bin/python tests/go_hybrid.py
```

시험용 바이너리와 서버는 각각 임시 디렉터리를 사용합니다. 멀티파트 체크섬 자동 검증을 생략한다는 SDK 경고가 발생할 수 있습니다. [시험 코드](tests/go/main.go)가 합성 체크섬과 실제 본문을 별도로 비교합니다.

## Java SDK 하이브리드 TLS 검사

SDK CI에서 릴리스 빌드 후 별도 단계로 실행합니다. 로컬에서는 X25519MLKEM768을 지원하는 JDK(검증 환경은 Temurin 25.0.5.1)와 Maven 3.9를 준비하고 `JAVA_HOME`, `java`, `keytool`이 같은 JDK를 가리키는지 확인하세요.

```sh
.venv/bin/python tests/java_hybrid.py
```

[비동기 시험](tests/java/AsyncHybrid.java)은 버전 관리 버킷을 준비하고 암호화 사본을 다시 읽을 때 boto3를 사용하므로 Python의 TLS 런타임도 X25519MLKEM768을 지원해야 합니다. 별도 writer로 전송한 두 버전의 원본 해시와 복원본을 비교합니다.

처음에는 [테스트 의존성](tests/java/pom.xml)과 Maven 플러그인을 받습니다. Maven이 HTTP 429를 반환할 때만 30초 후 의존성 확인을 한 번 재시도합니다. 같은 Maven 캐시로 다시 실행할 때는 `MAVEN_ARGS=-o .venv/bin/python tests/java_hybrid.py`로 오프라인 확인이 가능합니다. 테스트 전용 인증서와 신뢰 저장소는 임시 디렉터리에 생성합니다. 서버 배포에는 JDK와 Maven이 필요하지 않습니다.

## 파서 퍼즈 시험

`cargo test fuzz`는 신뢰할 수 없는 입력을 받는 파서에 퍼즈 시험을 돌립니다. 대상은 S3 Select 식, CSV 레코드, 태그 헤더와 XML, 버킷 정책, STS 쿼리 본문, SSE-C 키 헤더, `traceparent`입니다. 대상마다 올바른 시드를 기본 2만 번 변형하고, 패닉이 나면 실패합니다. 오래 돌리려면 `CUTIE_FUZZ_ITERATIONS=1000000`을 지정하세요. 같은 실행을 재현하려면 같은 `CUTIE_FUZZ_SEED`를 지정하세요. 구현은 [src/fuzzing.rs](src/fuzzing.rs)에 있고 테스트 빌드에만 들어갑니다.

## 멀티파트 장애 복구 검사

릴리스 빌드 후 `.venv/bin/python tests/recovery.py`로 별도 실행할 수 있습니다. `./tools/check.sh`에도 포함돼 있습니다. `cargo test`에서 ignored로 표시되는 `recovery::server`는 이 스크립트만 호출하는 테스트 서버입니다. 장애 주입 코드는 `cfg(test)`에만 포함됩니다.

각 시나리오에서 임시 DB에 기존 객체와 파트 두 개를 저장합니다. 조립 중, 커밋 직전, 커밋 직후에 테스트 서버를 종료하고 릴리스 바이너리로 복구합니다. 별도 시나리오에서는 SQLite 페이지 수를 제한해 SQLITE_FULL을 유도합니다. 조건부 PUT, 파트 교체와 추가, 조립 실패 직후와 재기동 후에 기존 객체와 파트 목록을 대조합니다. 오류 코드는 서버 로그에서 확인하고 클라이언트에는 HTTP 500 InternalError가 전달되는지 검사합니다. 호스트 디스크를 채우지 않습니다. 실제 전원 차단이나 저장 장치 자체의 결함은 별도 시험이 필요합니다.

Linux SDK CI는 추가로 [파일시스템 용량 고갈 검사](tests/filesystem_full.py)를 실행합니다. [워크플로](.github/workflows/sdk.yml)의 마지막 단계에서 새 64 MiB tmpfs를 만들고 일반 사용자로 릴리스 바이너리를 실행합니다. 이 검사는 지정한 마운트의 여유 공간을 전부 소진하므로 전용 임시 마운트에서만 실행하세요. 운영 데이터 경로나 공유 메모리 디렉터리를 지정하지 마세요. 기본 `./tools/check.sh`는 마운트 권한이 필요하지 않습니다.

## WAL 회수 검사

릴리스 빌드 후 `CUTIE_WAL_SOAK=1 .venv/bin/python tests/downloads.py`로 약 1분간 다운로드 세 건을 보류한 채 같은 키에 1 MiB씩 120번 덮어씁니다. 기본 검사는 대기 없이 32번 실행합니다. 로그 회수는 강제 체크포인트 없이 측정하고, 테스트 전용 프로세스를 강제 종료한 뒤 마지막 쓰기와 DB 무결성을 확인합니다. 느린 환경에서는 연결 제한 시간 120초를 고려하세요.

## 호환성 변경 예시

1. [작업 목록](docs/s3.md)에서 작업과 SDK를 고르세요. AWS API 문서에서 해당 요청의 헤더, 응답과 오류 코드를 확인하세요.
2. Python은 `tests/smoke.py`, JavaScript는 `tests/js/sdk.test.mjs`에 작은 가상 데이터로 실패하는 예를 추가하세요. 예를 들어 체크섬 오류는 반환 코드와 기존 객체 보존을 함께 검사합니다.
3. 수정 전 실패와 수정 후 성공을 확인하세요. SDK 작업을 추가하면 [권한 시험](tests/scope_denials.py)에서 허용되지 않은 키와 별도 오류 사례도 검증하세요. 개별 오류 상태를 추가할 때는 릴리스 빌드 후 `.venv/bin/python tools/s3_inventory.py --record-errors`로 [상태 목록](tests/sdk_errors.json)을 만들고 기존 검사 누락이 없는지 diff를 확인하세요. CI는 `--verify`로 저장된 상태의 재현을 확인합니다. 호출한 작업이 바뀌면 `.venv/bin/python tools/s3_inventory.py > docs/s3.md`로 목록을 갱신하고 변경 내용을 검토하세요.
4. 데이터 형식을 바꾸면 기존 DB를 읽는 방법과 복구 방법을 기록하세요. 컨테이너 관련 변경은 [폐쇄망 리허설](docs/offline.md) 결과도 첨부하세요.
5. PR에 원인, 수정 범위, 실행한 테스트와 미검증 환경을 적어 주세요. 라이브러리 변경 시 잠금 파일과 `python3 tools/notices.py` 결과를 검토하세요. 로그에서 인증 정보와 고객 식별 정보를 제거하세요.

## 보안 통합 검사

기본 검사에서 임시 CA를 신뢰하도록 구성한 JavaScript SDK와 boto3가 같은 HTTPS 서버를 사용해 사용자 권한과 키 교체를 확인합니다. Linux의 전용 64 MiB 마운트 검사는 평문과 SQLCipher에서 차례로 실행합니다.

기본 CI의 [PKCS#11 오류 주입 검사](tests/pkcs11_publish.py)는 모의 제공자가 잘못된 키를 돌려줬을 때 새 파일이 생성되지 않는지 확인합니다. 실제 AES-GCM 연산과 키 교체 후 백업 복원은 [SoftHSM 검사](tests/softhsm.py)에서 다룹니다.

추가로 SoftHSM 2.7.0과 `python-pkcs11==0.10.1`을 설치한 테스트 환경에서 `.venv/bin/python tests/softhsm.py /path/to/libsofthsm2.so`를 실행할 수 있습니다. PATH에 softhsm2-util이 필요합니다. 전용 임시 토큰을 초기화하므로 SoftHSM 테스트 모듈만 지정하세요. 기본 CI에는 이 선택 검사가 포함되지 않습니다.

## 보존과 외부 키 검증

- `./tools/check.sh`는 [버전과 삭제 복구](tests/versions.py), TLS 전용 SDK 연결, 감사 기록 검증을 포함한다. 하이브리드 TLS를 지원하지 않는 런타임은 별도로 표시한다. 이전 바이너리와 대조하려면 `CUTIE_PREVIOUS_BIN=/path/to/b09a5fe .venv/bin/python tests/versions.py`를 실행한다. 이 테스트는 이전 바이너리의 객체 쓰기 거부도 확인한다.
- 기본 검사 [KMS 복원](tests/kms_recovery.py)은 합성 자격 증명과 루프백 응답으로 키 변경 후 SQLCipher 사본의 복원과 이전 프로필 복귀를 시험한다. 모의 서비스는 암호문 대신 임시 핸들을 사용하며 AWS 권한이나 암호 연산은 구현하지 않는다.
- 선택 검사 [KMS 모의 서버](tests/kms_local.py)는 별도 Python 환경에 `moto[kms]==5.2.7`, `boto3==1.45.0`, flask, flask-cors를 설치하고 `python tests/kms_local.py`로 실행한다. 루프백 HTTP에서만 모의 KMS를 띄운다. 운영 자격 증명은 사용하지 않는다.

### 버킷 내부 역할별 확장 검사

Python 권한 검사에는 지정된 버킷 내부에서 아홉 역할이 수행할 수 없는 작업 검사가 포함됩니다. 다른 SDK는 아래 명령으로 추가 실행합니다. 각 명령은 별도의 임시 저장소와 합성 자격증명을 사용합니다. Go와 Java는 앞서 설명한 개발 도구와 의존성을 준비합니다.

```sh
CUTIE_ROLE_MATRIX=1 .venv/bin/python tests/sdk_scope.py
CUTIE_ROLE_MATRIX=1 .venv/bin/python tests/go_hybrid.py
CUTIE_ROLE_MATRIX=1 .venv/bin/python tests/java_hybrid.py
```

금지된 작업은 [역할별 기준](tests/scope_denials.py)과 [확인 결과](docs/security.md#버킷이-지정된-사용자의-역할-검사)를 대조하세요. 허용 기능을 변경할 때는 해당 리소스의 소유권, 버전과 정책 조건에 따른 성공 및 거부 사례도 개별 시험에 추가하세요.

### 임시 자격 증명 확장 검사

`CUTIE_SESSION_MATRIX=1`은 기존 장기 키 검사 후 GetSessionToken과 AssumeRole로 각각 같은 권한 검사를 반복합니다. 네 SDK 모두 발급 지문과 실제 요청의 키 지문을 대조합니다. 아래 명령은 하이브리드 TLS가 가능한 도구 체인에서 실행합니다.

```sh
(
  set -e
  export CUTIE_SESSION_MATRIX=1 CUTIE_ROLE_MATRIX=1 CUTIE_REQUIRE_HYBRID_PYTHON=1
  ./tools/check.sh
  .venv/bin/python tests/go_hybrid.py
  .venv/bin/python tests/java_hybrid.py
  .venv/bin/python tests/session_limits.py
)
```

마지막 명령은 임시 서버에 4,096개 세션을 생성합니다. 백업·분석 프로그램은 [도입 시험](docs/adoption.md#백업과-분석-클라이언트의-임시-키)에서 별도로 실행합니다. 확장 검사는 기본 CI에 포함되지 않습니다.

## 공간 부족과 SDK 오류 검사

`./tools/check.sh`는 [여유 공간 회귀](tests/write_reserve.py)와 [SDK별 오류 전용 입력](tests/sdk_gaps.json)을 확인합니다. 오류 전용 입력은 [공통 실행기](tests/sdk_gaps.py)에서 동일한 일반 버킷 조건으로 검증합니다. Java와 Go는 각 하이브리드 검사에서 실행합니다. ListDirectoryBuckets는 Java와 Go의 해당 로컬 설정에서 서비스 오류를 확인하지 못했습니다. Java의 SelectObjectContent 이벤트 스트림과 Python 이외의 WriteGetObjectResponse도 미검증으로 남깁니다. 네 가지 구형 API는 Python에서만 검증했습니다. 신규 기능이 성공하면 해당 입력을 오류 목록에서 제거하고 본문과 상태 변화를 확인하는 성공·권한·오류 회귀를 함께 추가하세요.

이전 버전에서 보존 중인 객체와 업로드를 만든 뒤 최신 빌드로 검사하려면 `CUTIE_PREVIOUS_BIN=/path/to/previous .venv/bin/python tests/write_reserve.py`를 실행합니다. 별도로 AWS CLI와 하이브리드 TLS 지원 환경에서 `.venv/bin/python tests/native_capacity.py`로 256 MiB 쓰기를 확인할 수 있습니다. 임시 디스크 5 GiB 이상을 확보하고 다른 대용량 시험과 순차 실행하세요.

### 버전 이력 복사 시험

서명 검증과 지표 파일은 `python3 -S tests/offline_reports.py`로 검사합니다. 경보 규칙을 변경하면 [오프라인 검사](docs/offline.md#복제-감시-도구-업그레이드)로 임계값 초과, 지표 누락 및 정상 복귀를 재현할 수 있습니다. 세 서명 대조는 아래의 `--rule --outage` 시험에 포함됩니다.

`--rule`은 원본에 S3 복제 규칙을 만들고 현재 도구로 역할과 대상이 일치할 때만 전송합니다. 이전 도구를 시험할 때는 이 옵션을 제외합니다. 다음 명령은 임시 서버를 사용합니다.

```sh
export CUTIE_BIN="$PWD/target/release/cutie-storage"
.venv/bin/python tests/replication.py
.venv/bin/python tests/replication_worker.py --previous /opt/previous/cutie-storage
.venv/bin/python tests/replica_multipart.py --rule --aws-cli /opt/aws-cli/bin/aws
.venv/bin/python tests/replica_multipart.py --rule --mib 768 --source-offline
.venv/bin/python tests/replica_follow.py --rule --outage
.venv/bin/python tests/restic_replica.py --rule --follow
.venv/bin/python tests/restic_replica.py --rule --follow --archive
```

`--outage`는 로컬 시험용 수신 프로세스를 종료한 뒤 같은 루프백 주소로 재기동합니다. 멀티파트 시험의 기본 모드는 원본과 수신 서버가 모두 가동 중일 때 사본을 만듭니다. `--source-offline`은 임시 원본을 제거한 후 가동 중인 수신 서버에서, `--cold-snapshot`은 두 서버가 종료된 후 수신 저장소에서 사본을 만듭니다. 세 시험의 여유 공간 검사는 같습니다. 복구 공간 부족이 발생하면 사용 가능한 공간과 두 서버의 가동 상태를 기록하세요.

`./tools/check.sh`에서 두 HTTPS 저장소의 복사, 응답 유실, 기한·권한 거부, 스냅샷 복원과 키 교체를 확인합니다. 추가 시험은 [복사 인수 기록](docs/adoption.md#서로-다른-서버의-버전-이력과-restic-복구)을 참조하세요. 실행 파일과 restic은 신뢰한 경로를 사용합니다.

```sh
export CUTIE_BIN="$PWD/target/release/cutie-storage"
.venv/bin/python tests/replicate_versions.py --previous /opt/previous/cutie-storage
.venv/bin/python tests/replica_capacity.py --previous /opt/previous/cutie-storage
.venv/bin/python tests/replica_multipart.py --previous-tool /opt/previous/tools/replicate_versions.py
.venv/bin/python tests/replica_multipart.py --aws-cli /opt/aws-cli/bin/aws
.venv/bin/python tests/replica_multipart.py --mib 300
.venv/bin/python tests/replica_multipart.py --mib 512
.venv/bin/python tests/replica_multipart.py --mib 768
.venv/bin/python tests/replica_multipart.py --mib 768 --source-offline
.venv/bin/python tests/replica_multipart.py --mib 768 --cold-snapshot
.venv/bin/python -S tests/offline_reports.py
.venv/bin/python -S tests/offline_archive.py
.venv/bin/python tests/replica_follow.py --outage
.venv/bin/python tests/replica_pages.py
.venv/bin/python tests/replica_limits.py --extended
.venv/bin/python tests/restic_replica.py
.venv/bin/python tests/restic_replica.py --follow
```
