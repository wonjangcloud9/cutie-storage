# 온프레미스 도입 점검표

## stripe-v1 인수 조건

[분산 구성과 시험 절차](stripe-cluster.md)에 따라 로컬과 분산 환경에서 각각 작업별 JSON을 남긴다. 실제 사용하는 SDK와 버전, 인증 흐름, 크기 분포, 재시도, 보존 기한, 복구 목표를 별도로 대조한다. 원본을 보존한 채 독립 장비에서 과반수 상실, 디스크 교체, 장기 쓰기와 백업 복구를 시험한다. 아래 기본 엔진 결과와 분리해 판정한다.

2026-12-18 기준이다. 현재 SDK별 수치는 [호환성 시험과 적용 조건](compatibility.md), 최신 운영 시험은 [작업자 이력 유실과 승인된 재처리](#작업자-이력-유실과-승인된-재처리)을 참고한다. 아래 시험별 수치는 각 시험 당시의 기록이다. 검증 결과는 임시 데이터와 명시된 SDK 버전에 한정한다. [SDK별 인수 표](s3.md)는 성공, 오류만 확인한 요청과 미검증 작업을 구분한다. 네 SDK 각각에서 ✓로 표시된 작업의 2xx 성공, 권한 범위 밖 키의 403, 별도 관리자 오류와 두 오류의 감사 기록을 확인한다. 일괄 삭제의 일부 항목만 성공한 경우는 제외한다. Python의 구형 API 네 개가 기존 서버 경로를 사용한다. Python은 119개, JavaScript·Java·Go는 각각 115개를 직접 호출했다. 후자의 세 SDK에서 구형 작업 4개는 시험용 변환 코드로 별도 확인했다. 변환 코드는 배포 SDK에 포함되지 않는다. 각 작업의 선택 인자, 장기 운영 안정성, 애플리케이션 호환성은 별도로 판단한다.

| 사용 환경 | 확인한 동작 | 도입 전에 남은 검증과 개발 |
| --- | --- | --- |
| 단일 노드 문서·증적 보관 | [이력 재배치와 삭제 복구 중단 시험](versions.md#대형-버전의-메모리와-기존-db-전환), [버킷 내부 역할별 거부](security.md#버킷이-지정된-사용자의-역할-검사), [보존 설정 체크섬과 접근 통제](security.md#보존-설정-변경), [버전별 법적 보존과 삭제 제한](versions.md), [암호화 사본과 보존 상태 대조](security.md#원본과-복원-사본-대조), 키 교체, [보존 정보 손상 16종 거부](security.md#보존-정보-검사), [감사 저널 순환](security.md#크기-기준-감사-저널-순환) | 실물 KMS·HSM, 장기 보존 용량, 복구 시간, 별도 매체 백업과 현장 인수 |
| 애플리케이션 첨부파일 | [길이 미상 입력](#길이-미상-입력), [응답 헤더와 서명된 스트림](#첨부파일-헤더와-서명된-스트림), [암호화 정책 전환](#암호화-정책-전환-시험), [AES256과 복구](#본문별-암호화-인수), [서명 URL과 암호화 변환](#서명-url과-암호화-변환), [조건부 변경](#조건부-변경과-구간-복구), [버킷 태그 정책과 복구](#버킷-태그-정책과-복구), [로컬 STS 임시 키](#임시-키로-첨부파일-전송), [SDK 4종의 하위 도메인 요청](security.md#버킷-하위-도메인), [생성·삭제 알림과 수신 확인](bucket-controls.md#객체-알림), [버킷 접근 로그 전달](bucket-controls.md#버킷-접근-로그), 서명 URL, [검증 다운로드와 구간 재시도](versions.md#검증-다운로드), 목록 V1·V2, 복사, 일괄 삭제, 표준 응답 헤더, [768 MiB 멀티파트 복원](#멀티파트-용량-설정), [Prometheus 수집과 요청 지표](bucket-controls.md#요청-지표), [진행 중·완료 파트 읽기](versions.md#getpart), [전체·합성 체크섬](#체크섬-형식과-업그레이드), Chrome CORS, 소유자 전용 ACL을 지정한 전송, 버전별 객체 태그와 [주석](versions.md#객체-주석), [필수 태그와 키 제한](bucket-controls.md#요청-태그로-쓰기-제한), [태그 조건부 읽기](bucket-controls.md#객체-태그로-읽기-제한), [버킷 관리와 객체 속성](bucket-controls.md) | 다른 브라우저와 프록시, 사용자별 버킷 정책과 나머지 IAM 조건, 외부 IAM 위임과 MFA, 외부 메시지 서비스, SSE-KMS와 SSE-C |
| 백업 대상 | [별도 서버에서 restic 복구](#서로-다른-서버의-버전-이력과-restic-복구), [복원 시험 시간](#복원-시험-시간-검증), [전송 재개](#전체와-증분-사본-전송-재개), [1,004개 본문 검증](#보존-버전의-다중-페이지-검증), [미완료 파트 키 교체](#미완료-파트의-키-수명), [DB 키 교체와 권한 정보 복구](#db-키-교체와-권한-정보-복구), [구간 발급과 분할 운송](#조건부-변경과-구간-복구), [지정 버전 1,000개 복구 시험](#지정-버전의-분리-복구), [이전 세대 격리 복원](standby.md#이전-세대-격리-복원), [전송 키 교체와 최신 세대 복원](standby.md#전송-인증-키의-계획-교체), [rclone 기본 전송과 재기동 복원](#단일-put-용량과-rclone-복구), [키 3개로 순차 복원](../tests/part_recovery.py), [알림 대기열 증분 복원](../tests/snapshot.py), [restic 백업과 복원](#restic-백업과-복원), 보존 버전, 멀티파트, 실패 후 이전 데이터 유지, [복원 사본 본문 검사](security.md#복원-사본의-본문-검사) | 다른 백업 제품, 장기 보존과 대규모 복원, 더 큰 객체, 객체 만료와 원격 매체 복구 |
| 데이터레이크·AI | [이전 버전·삭제 마커 CSV 인벤토리](bucket-controls.md#객체-인벤토리), [DuckDB 파티션 조회와 두 PyIceberg 프로세스의 커밋 재시도](#duckdb와-pyiceberg), 조건부 쓰기와 분할 읽기 | Spark, 분산 카탈로그, 별도 호스트의 동시 커밋, 대규모 목록, 처리량 및 장애 복구 부하 시험 |
| 다중 노드 고가용성 | [새 버전 추적과 복구 기록](#새-버전-추적과-복구-기록), [중단 후 버전 복사 재개](replication.md), [계획 전환과 사고 복구](#계획-전환과-사고-복구), [복구 시점 간 변경](#복구-시점-간-변경), [복원 기록 조건](security.md#복원-기록과-승인-조건), [미완료 세대의 승인 차단](security.md#전송-미완료-시-승인-제한), [두 승인 원장의 중단 시험](#두-승인-원장의-중단-시험), [외부 서명과 복귀 시험](#외부-서명과-복귀-시험), [단일 Unix 호스트에서 서로 다른 DB 간 쓰기 권한 이전](standby.md#단일-호스트의-쓰기-권한-이전), [전체·증분 전송과 읽기 전용 S3 복구](standby.md) | 실제 별도 호스트 간 전송, 외부 쓰기 차단, 자동 장애 전환, 현장 복구 시점과 복구 시간 측정 |

## 운영 중 백업과 복구 인수

[스냅샷 시험](../tests/snapshot.py)은 보존된 버전과 미완료 파트를 둔 채 읽기 시점을 고정한다. 원본의 이후 PUT과 업로드 취소가 두 번째 세대에만 반영되는지 검사한다. 원본과 운영 DB 키를 제거한 임시 환경에서 독립 키로 복원해 과거 데이터, 태그, 주석, 법적 보존과 삭제 거부, 미완료 업로드 재개를 대조한다. 인증된 전송은 로컬 프로세스 간에 시험했다. 매체와 별도 호스트의 운영 권한은 미검증이다.

[Linux 인수 시험](../tests/offline.py)은 `--standby`로 암호화 사본을 다른 볼륨에 옮긴다. 수신 컨테이너에는 원본 볼륨, TLS 개인 키와 S3 관리자 자격증명을 제공하지 않는다. 종료 후 복구 시점의 데이터 검사까지 수행하며 트래픽 전환이나 실제 디스크 분리를 검증하지 않는다.

## 버전별 주석과 완료 응답의 복구 경계

- Python, JavaScript, Java, Go에서 주석을 쓰고 조회·나열·삭제했다. [Python 추가 시험](../tests/annotations.py)은 보존 중 변경 거부, 이름과 본문 제한, 부모 ETag 조건, 복사와 암호화 사본 복원을 다룬다. 나머지 SDK에서 같은 오류 경로는 미검증이다. 대량 주석의 공간과 복사 비용은 도입 전에 측정한다.
- [체크포인트 전 강제 종료](../tests/checkpoint_recovery.py) 후 WAL을 포함한 로컬 사본으로 검사와 재기동을 확인했다. 세대 전송은 수동이며 실시간 S3 복제와 자동 장애 전환은 미지원이다. [완료와 후속 PUT 측정](roadmap.md#2026-12-17--46차-멀티파트-완료-후-wal-처리)은 단일 클라이언트 결과다.

## DuckDB와 PyIceberg

릴리스 바이너리와 별도 Python 3.14 환경을 사용한다. 기본 시험과 botocore 버전이 다르다. 아래 준비 단계는 패키지 저장소 접근이 필요하다. 오프라인에서는 미리 준비한 패키지와 운영체제·아키텍처·DuckDB 버전이 일치하는 서명된 httpfs 확장을 사용한다.

```sh
python3 -m venv target/analytics
target/analytics/bin/python -m pip install 'duckdb==2.0.1' 'pyiceberg[sql-sqlite,pyarrow,s3fs]==0.12.0' 'pyarrow==26.0.1' 's3fs==2026.9.0' 'boto3==1.43.117'
CUTIE_HTTPFS=/path/to/httpfs.duckdb_extension target/analytics/bin/python tests/duckdb_parquet.py
target/analytics/bin/python tests/iceberg_catalog.py
target/analytics/bin/python tests/iceberg_catalog.py --concurrent
target/analytics/bin/python tests/analytics_s3fs.py
```

분석 시험은 임시 인증서와 SQLCipher를 사용하고 X25519MLKEM768 연결만 허용한다. 관리자 키로 버킷을 미리 만든 뒤 도구에는 별도 사용자 키를 준다.

- [DuckDB](../tests/duckdb_parquet.py)는 writer로 파티션 2개에 각각 50만 행을 멀티파트로 쓴다. 서버를 정지하고 DB 사본에서 다시 기동한다. reader로 목록과 범위 읽기를 거쳐 각 파티션의 행 수, 합계와 모든 해시를 대조한다.
- [s3fs](../tests/analytics_s3fs.py) 2026.9.0의 기본 블록은 50 MiB다. 서버에서 `CUTIE_PUT_MIB=100`, `CUTIE_PART_MIB=64`, `CUTIE_COPY_PART_MIB=128`을 함께 설정했다. 파일 스트림에 1 MiB씩 쓸 때 49 MiB는 단일 PUT, 101 MiB는 3개 파트로 전송됐다. `put_file`에서는 99 MiB가 단일 PUT, 101 MiB가 3개 파트였다. 대형 파트가 겹치면 503 SlowDown이 발생할 수 있다. 이 시험에서 기본 재시도로 완료했다. 재시도를 끈 클라이언트와 임의 크기의 쓰기는 미검증이다.
- 같은 키에 `mode="create"`로 다시 쓰면 단일 PUT과 멀티파트 완료 모두 412에 대응하는 FileExistsError가 발생했다. s3fs가 실패한 업로드를 중단해 미완료 세션은 남지 않았다. 암호화 DB를 정지 복사하고 기본 한도로 재기동한 뒤 reader로 네 본문의 SHA256과 복사본의 50 MiB 경계 범위를 대조했다.
- s3fs의 추가 모드(`ab`)는 기존 객체를 한 파트로 복사한다. 64 MiB 한도에서 실패했던 65 MiB 객체와 별도의 101 MiB 객체에 서버 측 복사 한도 128 MiB로 추가했다. 101 MiB 사본은 기본 한도로 돌아간 뒤 추가한 바이트까지 다시 읽었다. 한도를 넘으면 EntityTooLarge와 함께 미완료 세션이 남을 수 있다. 해당 UploadId를 확인한 뒤 실패한 세션만 중단한다.
- [PyIceberg](../tests/iceberg_catalog.py)는 별도 SQLite 카탈로그와 S3의 메타데이터·Parquet 파일을 함께 사용한다. 이전 상태에서 시작한 추가 작업을 재시도하고 불필요한 매니페스트를 일괄 삭제한다. 이를 위해 **전용 버킷에만** [object_manager](security.md#권한과-보호-정책)를 지정한다. 쓰기를 멈춘 시점의 카탈로그와 S3 사본을 함께 복원한 뒤 reader로 세 스냅샷의 10,000행, 10,123행, 10,579행을 대조한다. 커밋 충돌 조정은 카탈로그와 클라이언트가 담당한다. 운영 중인 두 저장소의 동시 백업은 별도로 설계해야 한다.
- `--concurrent`는 독립된 Python 프로세스 두 개가 같은 초기 스냅샷을 읽은 뒤 함께 쓰기를 시작한다. 123행과 456행의 ID 범위는 겹치지 않는다. 복원된 중간 스냅샷이 먼저 성공한 한 쪽의 행만 포함하며 최종 스냅샷에 양쪽 행이 정확히 한 번씩 있는지 대조한다. 두 프로세스는 같은 전용 사용자와 한 호스트의 SQLite 카탈로그를 쓴다. 여러 노드나 분산 카탈로그는 미검증이다.

## restic 백업과 복원

[restic 0.20.0](https://github.com/restic/restic/releases/tag/v0.20.0)을 PATH에 둔다. 저장소 루트에서 릴리스 빌드 후 다음 명령을 실행한다. 로컬 시험에는 하이브리드 TLS를 지원하는 Python과 restic을 사용했다.

```sh
CUTIE_REQUIRE_HYBRID_PYTHON=1 .venv/bin/python tests/restic_backup.py
```

[시험](../tests/restic_backup.py)은 임시 인증서, SQLCipher, 별도 backup 키와 전용 버킷을 사용한다. 20 MiB 난수 파일, 한글 파일명과 빈 파일을 백업하고 파일 변경·추가·삭제 후 다시 백업한다. 서버를 정지해 DB를 복사하고 원본 파일을 지운 뒤 다른 포트에서 사본을 연다. 캐시 없이 `check --read-data`와 두 시점의 파일별 SHA256을 확인한다. 첫 스냅샷을 `forget --prune`으로 제거한 뒤 전체 검사와 최신 복원을 반복한다. 해당 버킷에는 버전 관리와 Object Lock을 켜지 않았다. 사본은 같은 호스트에 있으며 독립된 재해 복구 시험은 남아 있다.

## 복원 후 알림 대조

restic, DuckDB, PyIceberg 시험은 비어 있는 버전 관리 미사용 버킷에 생성·삭제 알림을 켠다. 복원 후 [알림을 순서대로 읽어](../tests/queue_replay.py) 계산한 현재 키, 크기와 ETag를 실제 객체 목록과 비교한다. 2026-12-17 한 실행에서 시험 알림을 제외하고 restic 38건으로 객체 8개, DuckDB 2건으로 2개, PyIceberg 17건으로 13개를 대조했다. 알림만으로 객체 본문을 복구할 수 없다. 버전 관리와 여러 원본이 같은 큐를 쓰는 경우에는 이 시험의 연속 순번 가정을 적용하지 않는다.

## 첨부파일 인수 시험

`./tools/check.sh`는 Rust 검사와 빌드 후 Python·JavaScript SDK 시험을 실행한다. 모든 시험은 임시 저장소를 사용한다. 다음 명령은 추가 로컬 시험이다. 순차 실행하며 여유 디스크 5 GiB 이상을 확보한다. CLI 시험에는 PATH에 AWS CLI가 필요하다. 암호화 시험에는 X25519MLKEM768을 지원하는 Python TLS 환경이 필요하다.

```sh
# AWS CLI 1.46.3 기본 전송
.venv/bin/python tests/cli_attachments.py
# AWS CLI 2.44.1 기본 체크섬과 하이브리드 전용 TLS
.venv/bin/python tests/cli_attachments.py --hybrid --classic
.venv/bin/python tests/attachment_restore.py --rss
.venv/bin/python tests/multipart_limit.py
# 임시 디스크 8 GiB 이상 확보 후 한 번에 하나씩 실행
.venv/bin/python tests/multipart_limit.py --extended
.venv/bin/python tests/attachment_restore.py --extended --rss
```

- [태그 시험](../tests/tags.py)은 이전 버전에서 생성한 객체, 버전 관리 활성화, 과거 버전 복사, 멀티파트 재시작, 권한과 암호화 복원을 확인한다. 이전 실행 파일 경로를 `CUTIE_PRE_TAGS_BIN`으로 지정하고 `.venv/bin/python tests/tags.py`를 실행한다. 기본 검사는 같은 바이너리로 재시작한다.
- [버킷 CORS](security.md#브라우저-첨부파일과-cors) 관리 요청을 Python·JavaScript·Java·Go SDK와 CLI에서 확인했다. [Chrome 시험](../tests/browser_cors.py)은 임시 프로필과 별도 루프백 출처를 사용해 사전 서명 PUT, ETag 노출, GET과 미허용 헤더 차단을 확인한다. Chrome 또는 Chromium 실행 파일 경로를 `CUTIE_TEST_CHROME`으로 지정하고 `.venv/bin/python tests/browser_cors.py`를 실행한다. 이 시험은 로컬 HTTP로 동작한다. 하이브리드 TLS의 관리 요청은 별도 SDK 시험에서 확인했다.
- [기본 호환성](../tests/attachments.py)에서 V1의 구분자 사용 여부에 따른 Marker 페이지 순회, GetBucketLocation, 표준 헤더와 사용자 메타데이터의 분리, 재기동 후 버전별 조회를 확인한다. 단일 논리 리전은 us-east-1이며 GetBucketLocation은 빈 LocationConstraint를 반환한다. V1의 소유자 정보와 리전별 배치는 지원하지 않는다.
- [AWS CLI 1.46.3](../tests/cli_attachments.py)에서 sync, 단일 복사, 40 MiB 분할 복사, V1 페이지 순회와 일괄 삭제를 확인했다. 기본 분할 복사 시 Cache-Control과 Content-Disposition이 누락됐다. 두 속성이 필요하면 `--metadata-directive REPLACE`에 `--cache-control`과 `--content-disposition`을 함께 지정하고 유지할 다른 메타데이터도 전달한다.
- [키 교체 시험](../tests/rotation_integrity.py)은 두 버킷의 평문 DB를 암호화하고 키를 교체한 뒤 이전 버전과 법적 보존, 정책, 태그, 미완료 업로드 재개를 확인한다. 보존 상태나 본문 등이 다른 사본 11개와 같은 파일을 가리키는 경로를 거부한다. `CUTIE_PRE_ROTATION_BIN`으로 버킷 정책을 지원하는 이전 실행 파일을 지정할 수 있다. 기본 검사는 같은 바이너리를 사용한다.
- [본문 검사](../tests/check_bodies.py)는 평문과 암호화 사본의 집계 일치 및 본문 손상, 체크섬 변경, 파트 정보와 현재 행 누락, 미완료 파트 손상과 개별 파트 체크섬 변조·누락 등 10개 오류를 검사한다. `CUTIE_PRE_BODIES_BIN`에 이전 실행 파일 경로를 지정하면 이전 서버에서 만든 버킷을 검사한 뒤 새 서버로 연다.

## 여유 공간과 재시도

- [문서 보관·첨부파일](../tests/write_reserve.py)에서 151def1로 만든 암호화 DB를 열었다. [여유 공간 설정](security.md#쓰기-전-여유-공간-점검)으로 8개 요청을 거부하고 감사 로그와 지표를 대조했다. 권한 거부 403과 조건 불일치 412가 유지됐다. 이전 보존 버전과 파트를 읽고 다른 업로드를 취소한 후 재기동해 남은 업로드를 완료했다.
- [프로필 시험](../tests/profile_sdk.py)은 JavaScript·Go·Java에서 AWS_PROFILE로 source_profile과 credential_process 두 경로를 선택한다. 각 SDK에서 원본 저장과 재기동 후 503, 원본 읽기와 범위 밖 403을 확인했다. 하이브리드 TLS 로그에서 SDK당 서로 다른 발급 키 네 개를 대조했다. 장시간 실행 중 자동 갱신과 외부 IAM은 미검증이다.
- [백업·대기 서버](standby.md#대기-서버-공간-계획)는 첫 세대와 변경분 수신, 최신·과거 복원, 전송 키 교체를 공간 부족으로 거부한 뒤 재시도했다. [인벤토리](../tests/inventory.py)는 네 파일이 일부만 발행되지 않는지 검사하고 암호화 전환 후 보존된 보고서를 확인한다. 실제 분산 분석 부하와 자동 장애 전환은 남았다.
- macOS ARM64 전용 64 MiB 시험 볼륨으로 [고갈 및 복원](../tests/filesystem_full.py)을 확인했다. AWS CLI 2.44.1의 [호스트 시험](../tests/native_capacity.py)은 151def1과 현재 빌드 모두 256 MiB PUT, 조건부 복사, 양쪽 법적 보존, 재기동 후 SHA256을 통과했다. Docker 데몬이 응답하지 않아 이번 Linux 컨테이너의 256 MiB 재시험은 보류했다. 대용량 시험은 클라이언트와 DB 볼륨에 각각 5 GiB 이상 남아 있어야 한다. Docker의 가상 디스크와 호스트 물리 볼륨을 모두 점검한다.

## 단일 PUT 용량과 rclone 복구

기본 단일 PUT 한도는 32 MiB다. 서버의 `CUTIE_PUT_MIB`를 정수 32~768로 설정할 수 있다. rclone 1.76.1의 S3 Other 기본 전송 방식을 유지하려면 여유 메모리와 디스크를 확인하고 서버에 `CUTIE_PUT_MIB=200`을 지정한다. 작은 서버는 기본값을 유지하고 rclone에서 `--s3-upload-cutoff 32Mi`를 쓸 수 있다. [메모리와 동시성](security.md#큰-단일-put)을 확인한다.

```sh
# 임시 서버, 사설 CA와 테스트 키만 사용한다. 실제 백업 경로와 프로필은 사용하지 않는다.
for size in 40 199 200 201; do
  .venv/bin/python tests/rclone_backup.py /path/to/rclone --mib "$size" || exit 1
done
.venv/bin/python tests/large_put_upgrade.py /path/to/trusted-c4084d9-binary
CUTIE_REQUIRE_HYBRID_PYTHON=1 .venv/bin/python tests/part_recovery.py --extended
```

- [rclone 시험](../tests/rclone_backup.py)에서 40·199 MiB는 단일 PUT, 200·201 MiB는 멀티파트로 전송했다. 빈 파일과 한글 키, 다운로드 대조, 서버 복사와 복사본 SHA256 검증, 삭제와 동기화, 한도를 기본값으로 되돌린 뒤 재시작과 전체 복원, 정리를 확인했다. macOS ARM64와 X25519MLKEM768에서 실행했다. 타사 백업 어플라이언스 검증은 남아 있다.
- [이전 빌드와 전환](../tests/large_put_upgrade.py)은 c4084d9에서 생성한 법적 보존 버전을 유지하면서 256 MiB를 조건부 PUT으로 추가한다. 이전·현재 실행 파일로 두 버전의 내용을 확인하고 삭제가 거부되는지 검사한다. 시험한 조합에서 DB 형식은 동일하다. 이전 빌드는 확대 한도를 알지 못한다. 실제 전환 전에는 쓰기를 중단하고 DB와 키를 별도로 백업한다.
- [확장 복원](../tests/part_recovery.py)은 768 MiB 한도에서 544 MiB 보존 버전과 32 MiB 미완료 파트를 만들고 기본 한도로 돌아간다. 키 교체와 원본 대조, 구 키 거절, 별도 키의 읽기 전용 스냅샷, 복원과 업로드 재개, 두 버전 삭제 거부까지 GetPart 20건을 확인한다. 여유 디스크 5 GiB 이상을 확보해 단독 실행한다.

## 멀티파트 용량 설정

서버를 시작할 때 `CUTIE_MULTIPART_MIB`에 32~768 사이의 정수 MiB를 지정한다. 생략하면 512다. 범위를 벗어난 값은 기동 시 거부한다. 개별 파트 한도는 `CUTIE_PART_MIB`로 지정한다. 기본값은 32이고 정수 32~768을 허용한다. 단일 PUT 한도는 별도로 적용한다.

- `CUTIE_COPY_PART_MIB`는 UploadPartCopy 한도다. 생략하면 `CUTIE_PART_MIB`를 따른다. 32~768의 정수 MiB로 설정하며 합계 한도를 넘을 수 없다. 원본 전체를 검증한 뒤 선택한 범위를 256 KiB 단위로 기록한다. 네트워크로 받는 본문 한도는 그대로다.
- [복사 복구 시험](../tests/part_recovery.py)의 `--copy`는 65 MiB 보존 버전에서 한 파트를 복사한다. `--copy --large`는 32 MiB 네 파트를 이어 만든 128 MiB 버전으로 같은 절차를 실행한다. 같은 크기의 네트워크 업로드 거절, 키 교체, 독립 키 복원, 기본 한도에서 GetPart·완료·삭제 차단을 확인한다. `CUTIE_PRE_WIDE_BIN`으로 b60cff7에서 시작한 세션을 검증했다. cbd9a7a의 GetPart는 64 MiB 초과 파트를 지원하지 않는다.
- 파트 한도를 낮춘 뒤에도 기존 파트 조회와 완료가 가능하다. 합계 제한은 계속 적용된다. [64 MiB 복구 시험](../tests/part_recovery.py)은 `--wide`로 실행한다. `CUTIE_PRE_WIDE_BIN`에 신뢰하는 이전 실행 파일의 경로를 지정하면 그 버전에서 시작한 세션의 첫 파트를 교체한다. b60cff7에서 시작한 세션으로 검증했다. 기본값으로 복귀한 뒤 키 교체, 독립 키 스냅샷 복원, 보존 버전과 미완료 파트 조회, 재개와 삭제 차단을 검사한다.
- DB 형식은 같다. 이전 빌드 b60cff7의 GetPart는 32 MiB 초과 파트를 읽을 수 없다. 확장 전 백업을 검증하고, 확장 후에는 보존 버전과 진행 중인 세션까지 읽을 수 있는 빌드로 복구한다.

- 새 파트와 복사한 파트는 같은 업로드에서 교체되는 번호를 뺀 합계로 검사한다. 완료 시 선택한 파트 합계도 검사한다. 상한을 낮춰도 이미 저장한 객체와 보존 버전은 읽을 수 있다. 진행 중인 업로드가 상한을 넘으면 원래 설정으로 재기동해 완료하거나 해당 업로드를 중단한다. 이전 릴리스는 확대된 설정을 인식하지 못한다. 되돌리기 전에 512 MiB 초과 업로드를 정리하고 정지한 DB와 키 사본을 확보한다.
- [용량 시험](../tests/multipart_limit.py)은 기본값과 확장값에서 분할 업로드, 범위 복사, 한 바이트 초과 거부, 두 객체의 전체 SHA256을 검사한다. [재시작 시험](../tests/multipart_capacity.py)은 48fba49로 시작한 업로드에 더 작은 한도를 적용한 뒤 보존 버전 복사 도중 프로세스를 종료한다. 이전 법적 보존과 파트가 복구되고 재시도 후 빈 객체로 교체해도 보존 버전과 개별 파트를 읽을 수 있었다.
- [암호화 복원](../tests/attachment_restore.py)은 boto3 전송, 현재 키 교체, 정지 후 사본 대조와 전체 본문 검사, 이전 버전의 SHA256·법적 보존·다운로드 헤더를 확인한다. 768 MiB는 응답 대기 60초로 실행한 뒤 512 MiB 기본 설정으로 복원했다. 2026-12-17 macOS ARM64의 한 실행에서 완료 요청은 21.85초, 후속 PUT은 8.78초가 걸렸고 업로드 중 250 ms 간격으로 관측한 서버 RSS 최댓값은 2,084 MiB였다. 기본 시험의 응답 대기 15초보다 길었다. 요청 시간 초과가 발생하면 버전 목록과 저장한 시도 식별자를 확인한 뒤 재시도한다.
- 256 KiB 단위로 버전 본문을 복사한다. SQLite 내부 버퍼, 동시 업로드, 현재 본문과 버전 사본, WAL, 백업은 별도 자원을 쓴다. 메모리와 디스크가 작은 장비에서는 먼저 기본값 이하로 시험한다. 위 수치는 설치 최소 사양이나 동시 요청 보장이 아니다.

- [완료 시간 초과 시험](../tests/completion_timeout.py)은 시험용 서버를 커밋 직전에 멈추고 SDK가 2초 후 응답 대기를 중단하게 한다. 그 시점에는 이전 버전이 보인다. 커밋 재개 후 사용자 메타데이터의 식별자가 새 버전에 나타나고, 같은 UploadId로 재시도하면 NoSuchUpload가 반환된다. 재기동 후 보존 버전이 정확히 2개이고 두 본문이 일치함을 확인한다. 실제 클라이언트의 자동 재시도나 프록시에서 같은 순서가 보장되지는 않는다.
- [연결 시험](../tests/health.py)은 32 MiB 다운로드 16건을 일시 정지하고 기본·별도 포트 상태 확인, HEAD와 PUT, 추가 GET 거부와 슬롯 반환을 확인한다. 호스트 전체의 CPU·메모리·디스크 고갈과 프록시의 연결 제한은 별도 시험이 필요하다.

## 데이터 형식과 복구

태그 도입 이전 DB를 열면 객체·버전·미완료 업로드용 테이블을 추가한다. 기존 객체는 태그가 없는 상태로 시작한다. 구버전 서버는 이 태그를 관리할 수 없으므로 새 DB에 구버전 서버를 연결하지 않는다.

CORS 도입 이전 DB를 열면 정책 테이블을 추가한다. 기존 버킷은 관리자가 규칙을 설정하기 전까지 교차 출처 응답을 허용하지 않는다. 기존 메타데이터는 그대로 읽는다. Cache-Control 또는 Content-Disposition을 지정한 새 객체와 미완료 업로드는 확장된 메타데이터 형식을 쓴다. 이전 서버는 이 형식을 해석하지 못한다. 업그레이드 전 서버를 정지하고 DB 디렉터리와 키 복구 자료를 분리 보관한다. 롤백에는 업그레이드 전 사본을 사용하고 이후 발생한 쓰기를 별도 보전한다.

본문과 버전 이력은 여전히 SQLite 안에 있다. 서버나 디스크 한 대가 중단되면 서비스도 중단된다. 외부 본문 저장은 암호화, 원자적 공개, 보존 만료 전 삭제 방지, 고아 파일 정리, 구버전 이관과 일관된 백업 복원을 검증한 후 도입한다. 단방향 복제에서는 삭제 마커와 보존 상태까지 비교하고 대기 서버 승격 전에 이전 서버의 쓰기를 차단해야 한다.

### 외부 본문 저장 실험

새 시험용 파일은 [파일별 SQLCipher 키](security.md#외부-본문-키-분리-실험)를 사용한다. 같은 내용을 두 번 저장한 뒤 암호문을 서로 바꾸면 길이와 SHA256이 같아도 검증과 새 세대 공개가 거부됐다. `e5cc844`의 실제 시험 바이너리로 만든 이전 카탈로그와 빈 파일을 포함한 혼합 세대도 읽었다. 이전 형식의 멀티파트 사본은 새 키로 복원한 뒤 과거 본문, 태그와 법적 보존을 대조했다.

이전 시험 바이너리를 별도 경로에 보관한 후 아래처럼 실행한다. 운영용 실행 파일을 넣지 않는다.

```sh
CUTIE_PRE_EXTERNAL_TEST=/path/to/previous-test .venv/bin/python tests/external_bodies.py
CUTIE_PRE_EXTERNAL_TEST=/path/to/previous-test .venv/bin/python tests/multipart_mirror.py
```

[격리 시험](../tests/external_bodies.py)은 운영 서버와 별도의 테스트 바이너리에서 실행한다. 새 SQLCipher 파일에 최대 256 KiB씩 기록하고 다시 열어 전체 SHA256을 확인한다. 파일을 동기화해 최종 이름을 만든 뒤 암호화된 목록에 파일 ID·길이·해시를 커밋한다. 목록에 없는 파일은 읽기 대상에서 제외한다. 프로세스 중단으로 남은 파일은 자동 삭제하지 않는다.

`./tools/check.sh`가 쓰기 중 일곱 지점의 프로세스 중단, 재시도, 사본 복원, 누락·교체·손상 및 잘못된 키를 검사한다. 별도 대용량 시험은 임시 디스크 여유 3 GiB를 확보하고 `.venv/bin/python tests/external_bodies.py --large`로 실행한다. 로컬에서 513 MiB 파일의 복원 SHA256이 원본과 일치했다.

[범위 읽기 실험](../src/recovery/external/ranges.rs)은 암호화한 카탈로그에 청크 시작 위치와 SHA256을 기록한다. 임시 공간을 5 GiB 이상 확보한 뒤 `.venv/bin/python tests/external_bodies.py --gib`로 최적화한 시험 바이너리를 실행한다. 1,025 MiB 파일을 새 키로 복원하고 전체 SHA256을 대조했다. 원본과 복원본에서 1 GiB 경계 7바이트 앞부터 23바이트를 읽을 때 각각 두 청크의 본문 524,288바이트를 검증했다. 이 수치는 애플리케이션이 읽은 본문 크기다. 물리 디스크 I/O와 SQLCipher 페이지 비용은 측정하지 않았다.

`CUTIE_PRE_RANGE_TEST`에 인덱스 도입 직전의 시험 바이너리 경로를 지정하면 구형 참조와 새 참조가 섞인 카탈로그를 검사한다. 구형 파일은 전체 해시 검증 후 요청 범위를 반환하고 키 교체 때 인덱스를 만든다. 운영 GET은 여전히 DB 본문을 사용한다. 외부 파일에서 S3로 직접 스트리밍하기, 동시 삭제 시점 관리, 파일 회수와 운영 백업은 남았다.

운영 서버의 멀티파트 상한은 기본 512 MiB, 설정 시 최대 768 MiB다. [조건부 완료 시험](../tests/multipart_mirror.py)은 시험용 서버에서 실제 S3 완료 요청을 받아 본문을 별도 암호화 파일에도 기록한다. 파일 참조는 버전·태그·보존 설정과 같은 트랜잭션에 넣는다. IfNoneMatch와 IfMatch별로 두 요청을 경합시켜 성공한 버전의 사본만 생기는지 확인한다. 복원 후 외부 사본의 SHA256을 원본과 비교하고 S3로 기존 DB 본문과 태그, 법적 보존 및 삭제 거부를 검사한다.

파일 공개 후 DB 커밋 전에 프로세스를 중단하면 참조가 없는 파일이 남는다. [읽기 전용 대조](../src/recovery/external/inventory.rs)는 시험용 DB의 모든 외부 참조를 읽고 파일 유무, 크기, SHA256을 확인한다. 삭제 마커 아래 보존 버전도 포함한다. 링크를 따라가지 않고 비정상 항목과 부분 파일을 따로 집계한다. 재시도 중 커밋 직전에는 미참조 파일 2개가 보였고 커밋 뒤에는 1개가 남았다. 디렉터리와 DB를 같은 시점에 고정할 수 없으므로 미참조 판정으로 삭제하지 않는다.

[외부 파일 키 교체 시험](../tests/external_rotation.py)은 원본을 유지하고 참조된 파일만 256 KiB 단위로 새 키로 암호화한다. 과거 버전 본문과 해시를 대조하고 임시 디렉터리를 검증한 후 공개한다. 다섯 지점의 중단, 잘못된 키, 손상, 기존 목적지 덮어쓰기를 검사했다. `tests/external_bodies.py --large`에서 513 MiB 파일을 새 키로 복원해 독립적인 SHA256과 대조했다. 참조가 없는 파일은 원본에 남는다.

운영 서버에는 외부 파일 쓰기와 읽기가 포함되지 않는다. 실제 전원 차단, 보존 버전과 진행 중인 읽기를 고려한 파일 회수, 운영 경로의 키 교체, 증분 백업, 이전 DB 이관 검증이 남아 있다.

## AWS CLI v2 전환 시 확인할 설정

2026-12-17 macOS ARM64의 AWS CLI 2.44.1로 시험했다. 기본 체크섬을 그대로 사용한 루프백 HTTP에서 업로드, 다운로드, 단일 및 분할 복사, 목록, 태그, 알림, 접근 로그와 일괄 삭제가 통과했다. 40 MiB 분할 복사에서 Cache-Control과 Content-Disposition이 유지됐다.

하이브리드 전용 TLS에서는 자동 전송 클라이언트가 `s3 sync`에서 협상에 실패했다. AWS CLI 프로필의 `s3` 아래에 `preferred_transfer_client = classic`만 설정하자 같은 시험이 통과했다. 인증서 검증을 유지했고 업로드한 40 MiB 객체에서 CRC64NVME와 FULL_OBJECT를 확인했다. [시험 스크립트](../tests/cli_attachments.py)는 임시 프로필을 사용한다. [TLS 진단](security.md#tls-연결-실패-진단)에서 자동 선택 시 버전 협상 오류가 6회였고 classic은 모든 오류가 0회였다. 이 결과는 시험한 macOS 빌드에 한정한다. Windows는 미검증이다.

### 오프라인 Linux CLI 시험

서버와 [공식 AWS CLI 이미지](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-docker.html)를 미리 반입한다. Linux Docker와 호스트의 OpenSSL이 필요하다. [시험](../tests/offline_cli.py)은 새 볼륨에 임시 키를 생성하고 외부 연결이 없는 서버 네트워크의 루프백만 공유한다. CLI에는 공개 인증서와 시험 파일만 마운트한다. 호스트 포트를 열거나 기존 자격 증명 파일을 읽지 않는다.

```sh
.venv/bin/python tests/offline_cli.py cutie-storage:0.1.0 public.ecr.aws/aws-cli/aws-cli:2.44.1
.venv/bin/python tests/offline_cli.py cutie-storage:0.1.0 public.ecr.aws/aws-cli/aws-cli:2.44.1 --classic
```

Linux ARM64의 CLI 2.44.1 컨테이너에서 자동 선택과 classic 모두 하이브리드 전용 TLS로 통과했다. 9바이트와 17 MiB 파일 동기화, 17 MiB 분할 복사, 다운로드 후 본문 및 CRC64NVME 대조를 포함한다. 같은 업로드 ID로 진행 중 파트의 SHA256과 실제 바이트를 대조하고 완료한 뒤 세 바이트를 읽었다. 각 실행의 감사 이벤트 31건 중 GetPart 상태는 200과 206이며 TLS 협상 실패는 없었다. 자동 선택 결과는 호스트에 따라 달라질 수 있어 특정 전송 엔진이 선택됐다고 가정하지 않는다.

### 호스트에서 Linux로 이전 세대 복구

```sh
cargo build --release --locked
.venv/bin/python tests/offline_cli.py "$NEW_IMAGE" public.ecr.aws/aws-cli/aws-cli:2.44.1 --restore-point
```

호스트의 릴리스 실행 파일, Python 3.11 이상과 하이브리드 TLS를 지원하는 OpenSSL, 같은 커밋의 반입 이미지를 사용한다. [시험](../tests/offline_cli.py)은 임시 원본 서버에서 보존 객체와 미완료 업로드를 포함한 첫 사본을 만들고 업로드를 취소한 뒤 객체를 교체해 변경분을 보낸다. 새 복구 키와 두 세대 검증값으로 첫 시점을 격리 복원한다.

Linux 서버에는 복원된 암호화 DB와 복구 키, 새 서비스 자격증명과 인증서만 제공한다. 이전 본문·버전, 법적 보존, 삭제와 필수 태그 누락 거부, 첫 사본의 업로드 완료와 본문을 확인한다. 복원 시점 이후 취소한 업로드가 다시 나타나므로 실제 복구 시 취소 기록을 대조한다. macOS ARM64와 같은 장비의 Linux ARM64 컨테이너를 사용했다. 세대 전송과 복원 명령은 호스트에서 수행한다. 별도 장비, 원격 전송과 자동 승격은 검증 범위 밖이다.

### 이전 서버 이미지에서 업그레이드

```sh
.venv/bin/python tests/offline_cli.py "$NEW_IMAGE" public.ecr.aws/aws-cli/aws-cli:2.44.1 --upgrade-from "$OLD_IMAGE"
```

두 이미지를 먼저 반입한다. 이전 이미지는 하이브리드 TLS, Object Lock, 기존 태그 읽기 조건과 SHA256 멀티파트를 지원해야 한다. Linux ARM64에서 이전 이미지 `25abb73`으로 만든 임시 암호화 볼륨을 새 서버가 열었다. 태그 조건에 따른 버전 조회 거부, 법적 보존에 따른 삭제 거부, 새 정책에 따른 기존 업로드 완료 거부를 감사 상태 403으로 확인했다. 임시 정책 제거 후 같은 세션을 완료하고 두 객체의 바이트를 확인했다. 실제 운영 정책을 제거하거나 운영 볼륨을 연결하지 않는다. 새 조건을 쓴 뒤 구버전으로 되돌리는 절차는 미검증이다.

### 용량 경계와 쓰기 실패

아래 추가 시험은 각각 새 컨테이너에서 실행한다. 서버 이미지 이름을 실제 반입한 태그로 바꾸고 여유 디스크 4 GiB 이상을 확보한다. Python 3.11 이상을 사용한다. 각 시험은 기본 동기화와 GetPart 회귀도 실행한다.

```sh
.venv/bin/python tests/offline_cli.py cutie-storage:0.1.0 public.ecr.aws/aws-cli/aws-cli:2.44.1 --classic --disk-full
.venv/bin/python tests/offline_cli.py cutie-storage:0.1.0 public.ecr.aws/aws-cli/aws-cli:2.44.1 --classic --large-put
.venv/bin/python tests/offline_cli.py cutie-storage:0.1.0 public.ecr.aws/aws-cli/aws-cli:2.44.1 --classic --large-put --parallel
.venv/bin/python tests/offline_cli.py cutie-storage:0.1.0 public.ecr.aws/aws-cli/aws-cli:2.44.1 --classic --copy-part
```

- `--disk-full`은 전용 384 MiB tmpfs에 한해 여유 공간을 줄인다. 20 MiB를 남기고 36 MiB PUT이 임시 공간 부족으로 503을 반환하는지 확인한다. 객체 복사, 파트 복사와 32 MiB PUT은 DB 쓰기에서 500과 SQLITE_FULL을 확인한다. 각 실패 뒤 보존 버전을 검사하고 기존 파트 및 공간 반환 후 재시도한 본문을 대조한다.
- `--copy-part`는 PUT과 서버 복사 파트 한도를 각각 128 MiB로 조정한다. 기본 클래스 STANDARD를 확인하고 태그 정책으로 101 MiB 복사를 거부한 뒤 파트가 없는지 확인한다. 정책 제거 후 같은 세션에서 복사하고 완료 전 SHA256과 완료 후 64 MiB 경계를 가로지르는 범위를 대조한다.
- `--large-put`은 단일 PUT 한도를 256 MiB로 올린다. 클라이언트와 서버 볼륨에 각각 5 GiB 이상의 여유 공간이 필요하다. 최대 크기의 파일을 업로드하고 원본 ETag를 지정해 복사한다. 양쪽의 법적 보존과 내려받은 복사본의 SHA256을 대조한다.
- `--classic --large-put --parallel`은 64 MiB 파트 네 개로 같은 파일을 추가 전송한다. 한 번의 시도에서 파트 네 건의 200 응답과 5xx 부재, 완료 객체의 SHA256 및 법적 보존을 확인한다. 전송 수신과 조회가 모두 서버 컨테이너의 루프백에서 이뤄진다.

## 체크섬 형식과 업그레이드

- 단일 PUT에 SDK 체크섬이 없거나 복사할 원본에 체크섬이 없고 별도 알고리즘을 지정하지 않으면 CRC64NVME를 계산한다. 멀티파트에서 알고리즘을 지정하지 않고 모든 선택 파트에 체크섬이 없으면 완료할 때 파트별 CRC64NVME와 전체 CRC64NVME를 함께 계산한다. 일부 파트에만 클라이언트 체크섬이 있는 경우 개별 값을 유지하며 새 전체 체크섬은 생성하지 않는다. 서버가 단독으로 계산한 값은 전송 전 원본과의 일치를 증명하지 않는다.

- [전체 CRC64 시험](../tests/crc64.py)은 독립적으로 계산한 기준값을 단일 업로드, 두 파트 조립, 과거 버전, 복사, 키 교체, 복원 뒤 미완료 세션 재개와 대조한다. [CRC32·CRC32C 시험](../tests/crc_modes.py)은 전체 바이트와 파트별 원시 체크섬을 이어 붙인 입력을 구분하고, 완료 실패 후 이전 객체 유지 및 주석 복사를 검사한다. CRC는 우발적 손상을 검사한다. 신뢰할 수 있는 원본 SHA256과 별도 백업을 보관한다.
- 전환 전에 쓰기를 중단하고 종료한 DB와 보안 설정 및 키를 별도로 백업한다. 복제본에서 새 바이너리로 `--check-all`을 실행하고 기존 보존 버전과 미완료 세션을 대조한다. `CUTIE_PRE_CRC64_BIN=/path/to/old .venv/bin/python tests/crc64.py`로 임시 DB를 사용한 전환 시험을 재현할 수 있다. f55bdb7의 CRC32 보존 버전과 SHA256 미완료 세션을 확인했다.
- 기존 CRC32는 TEXT로 유지한다. 같은 열에서 CRC64NVME는 8바이트 BLOB, CRC32C는 알고리즘 접두사를 붙인 BLOB으로 구분한다. CRC32·CRC32C의 FULL_OBJECT 세션은 알고리즘 문자열에 형식을 함께 저장한다. **새 체크섬이나 세션이 있는 DB에 구버전 바이너리를 사용하지 않는다.** 롤백은 전환 전 사본으로 수행하고 전환 이후 쓰기는 별도 보전 및 재처리한다.
- Java와 Go의 하이브리드 TLS 시험은 CRC64NVME 객체의 PUT·GET, CRC32C 변환 복사, UploadPartCopy, ListParts, AbortMultipartUpload 후 이전 객체의 본문과 체크섬 유지를 확인했다. JavaScript에서 길이를 아는 스트림의 두 CRC 트레일러를 확인했다. 각 SDK의 [직접 호출 수](s3.md)와 전체 조합의 검증 범위는 다르다.

## 다운로드 응답 헤더

전체 객체의 GET과 HEAD에 서명할 때 `ResponseContentDisposition`, `ResponseContentType`, `ResponseContentLanguage`, `ResponseContentEncoding`, `ResponseCacheControl`, `ResponseExpires`를 지정할 수 있다. 예를 들어 문서를 저장할 때의 파일명은 유지하면서 다운로드용 이름만 바꿀 수 있다. 서명 후 URL을 바꾸면 서명이 일치하지 않는다.

```python
params = dict(Bucket="archive", Key="report", ResponseCacheControl="no-store",
              ResponseContentDisposition='attachment; filename="report.pdf"')
head = s3.head_object(**params)
url = s3.generate_presigned_url("get_object", Params=params, ExpiresIn=300)
```

이 옵션은 본문을 변환하지 않는다. 실제 데이터와 일치하는 Content-Encoding을 지정한다. 부분 GET의 206에도 지정한 값이 반영되므로 범위 다운로드를 사용하는 클라이언트는 별도로 검증한다.

## 임시 키로 첨부파일 전송

네 SDK에서 각각 GetSessionToken과 [AssumeRole](security.md#발급-전용-키와-assumerole)을 호출했다. 역할은 ExternalId를 생략한 요청을 거부한 뒤 올바른 값으로 발급했다. 각 방식으로 신원과 S3 본문, 서명 URL, 미할당 버킷 거부, 감사 주체와 발급 지문을 대조했다. [Python 시험](../tests/assume_role.py)은 같은 세션 이름을 쓰는 다른 발급자와 다른 역할의 업로드 접근을 거부하고, 같은 논리 발급자가 장기 키를 교체한 뒤 업로드를 완료했다. 보존 버전도 유지됐다.

[프로필 설정](security.md#로컬-sts-임시-키) 후 같은 HTTPS 엔드포인트에서 발급한다. STS 세 작업은 S3 119개 작업과 별도이며 S3 Express의 CreateSession과 다르다.

| 2026-12-17 검증 | 확인한 동작 | 남은 범위 |
| --- | --- | --- |
| boto3 1.45.0 | 발급과 신원 조회, 업로드, 다운로드, 서명 URL, 복사 원본 제한, 타인 파트 격리, 키 교체 중 완료, 만료·재시작·상한, credential_process | 장시간 자동 갱신과 외부 프록시 |
| JavaScript 3.1190.0, Go STS 1.57.1, Java 2.61.1 | 각 SDK로 발급과 신원 조회 후 쓰기, 읽기, 서명 URL의 본문, 미할당 버킷 403, 하이브리드 TLS 및 감사 지문 연결 | 각 SDK의 교체·상한과 모든 허용 정책 조합 |
| AWS CLI 2.44.1 | macOS에서 별도 프로필의 credential_process로 HEAD, source_profile과 외부 프로세스 공급자 각각으로 역할을 맡아 GET, 네트워크를 격리한 Linux ARM64에서 CLI 자체로 발급·신원 확인·본문 검증·삭제 거부와 감사 대조 | 고객 운영 계정과 실제 배포 환경 |

[Python 회귀](../tests/session_tokens.py)는 `CUTIE_SESSION_CLI=1`로 CLI 검사를 추가한다. [다른 SDK의 감사 확인](../tests/session_sdk.py)은 JS, Go, Java 검증 과정에서 실행한다. 독립 Linux 인수 시험은 미리 반입한 이미지로 다음과 같이 실행한다.

```sh
.venv/bin/python tests/offline_cli.py "$NEW_IMAGE" public.ecr.aws/aws-cli/aws-cli:2.44.1 --classic --session
```

## 백업과 분석 클라이언트의 임시 키

`CUTIE_WORKLOAD_SESSIONS=role`은 장기 키의 직접 S3 접근을 차단하고 AssumeRole로 임시 키를 발급한다. 이 모드에서도 restic의 전체·증분 복원, rclone 40 MiB와 201 MiB 복사와 재기동, DuckDB 100만 행, PyIceberg 두 프로세스의 동시 커밋과 복원이 통과했다. 기존 장기 키 및 GetSessionToken 검사도 함께 실행했다. 201 MiB의 AssumeRole 재검증에서는 세션 2개, 클라이언트 요청 74건을 확인했다.

상단의 각 설치 절차에서 준비한 실행 파일과 라이브러리를 사용한다. 기존 시험 명령 앞에 `CUTIE_WORKLOAD_SESSIONS=1`을 추가하면 [테스트 도우미](../tests/workload_sessions.py)가 로컬 STS에서 발급하고 새 서버 연결 시 다시 발급한다. 서버 재시작 후 만료된 키를 클라이언트가 자동으로 갱신하는 기능은 검증하지 않았다.

| 2026-12-17 macOS ARM64 | 세션 | 클라이언트 요청 | 복구 후 대조 |
| --- | ---: | ---: | --- |
| restic 0.20.0 | 2 | 188 | 전체 및 증분 백업, 두 스냅샷 복원, 정리 후 전체 읽기와 재복원 |
| rclone 1.76.1 | 2 | 31 | 40 MiB 전송, 서버 복사, 재기동 후 SHA256 대조와 객체 삭제 |
| rclone 1.76.1 | 2 | 74 | 201 MiB 멀티파트, 서버 복사, 재기동 후 SHA256 대조와 객체 삭제 |
| DuckDB 2.0.1 | 2 | 74 | 두 파티션 멀티파트 쓰기와 100만 행 범위 조회 및 값 검증 |
| PyIceberg 0.12.0 | 4 | 89 | 두 프로세스 동시 커밋과 재시도, 세 시점 복구 및 최종 10,579행 대조 |

요청 수는 이 실행에서 발급 요청과 관리자 준비 작업을 제외한 역할별 감사 건수다. 재시도와 클라이언트 버전에 따라 달라질 수 있다. 각 발급 지문으로 성공 요청이 있었고 모든 해당 역할의 S3 요청이 발급 지문과 일치했다. rclone 임시 키 시험에서는 관리자가 버킷을 준비하며 backup 역할로 객체를 정리한다. 버킷 자체의 생성·삭제는 기존 관리자 시험에서 확인한다. 클라이언트의 인증 설정과 만료 전 재발급은 배포자가 관리한다.

### s3fs의 복원 전후 자격증명

[기본 스트리밍 시험](../tests/analytics_s3fs.py)은 정적 키, GetSessionToken과 AssumeRole을 각각 사용한다. 아래 명령은 위에서 준비한 분석용 Python 환경에서 실행한다.

```sh
CUTIE_WORKLOAD_SESSIONS=1 target/analytics/bin/python tests/analytics_s3fs.py
CUTIE_WORKLOAD_SESSIONS=role target/analytics/bin/python tests/analytics_s3fs.py
```

복원 전 object_manager가 단일 PUT, 멀티파트, 조건부 충돌, 서버 복사와 추가 쓰기를 수행한다. 암호화 DB 사본으로 다시 기동한 뒤 이전 임시 키로 첫 바이트 조회가 거부되는지 확인한다. 새 reader가 덮어쓰기를 시도하면 403이 발생하고 기존 파일의 내용이 유지돼야 한다. 감사 로그에서 인증 전에 거부된 요청과 인증된 reader의 쓰기 거부를 구분한다. 새 키는 시험 코드가 명시적으로 발급한다.

## 동시 멀티파트 재시도

[중복 요청 시험](../tests/multipart_pressure.py)은 임시 SQLCipher DB와 독립 Boto3 클라이언트 네 개를 사용한다. 업로드 두 건에 각각 클라이언트 두 개가 같은 파트 번호와 본문으로 요청을 반복하고 동시에 완료를 요청한다. 각 업로드에서 한 요청만 성공하고 다른 요청은 NoSuchUpload로 끝나야 한다. 재기동 후 키별 버전 한 개, 법적 보존, SHA256, 남은 업로드 부재와 전체 본문 검사 결과를 대조한다.

```sh
CUTIE_REQUIRE_HYBRID_PYTHON=1 .venv/bin/python tests/multipart_pressure.py --parts 16 --max-rss-mib 256
```

macOS ARM64에서 8 MiB 파트 4개씩 두 건을 전송할 때 서버 RSS의 최대 표본은 60.6 MiB, 16개씩은 62.8 MiB였다. 0.1초마다 ps로 확인했다. 서버 RSS에는 시험 클라이언트의 메모리를 포함하지 않는다. 위 명령에는 하이브리드 TLS를 지원하는 Python 환경이 필요하다. 실제 회선 단절과 장시간 반복하는 재시도 부하는 별도 검증 대상이다.

## 대형 요청의 수신과 복원

새로 설정할 수 있는 최대 단일 PUT과 네트워크 파트는 각각 768 MiB다. 두 기본값은 32 MiB로 유지한다. 768 MiB 파트를 받으려면 `CUTIE_PART_MIB=768`과 `CUTIE_MULTIPART_MIB=768`을 함께 설정한다. 후자는 보관하는 파트의 합계 한도이며 기본값은 512 MiB다. `CUTIE_PUT_MIB`는 단일 PUT에만 적용한다. 32 MiB를 초과하는 수신은 [기본 한 건, 설정 시 최대 네 건](#대형-업로드-병렬-수신)이며, [임시 파일과 WAL 공간](security.md#큰-단일-put)을 함께 확인한다.

- 768 MiB 단일 PUT을 계획하면 `--check-write`에 805306368바이트를 지정한다. 임시 파일 예상량은 인증 태그를 합쳐 805355520바이트다. 실제 DB와 WAL의 여유 공간은 추가로 필요하다. 임시 데이터는 수신 요청의 수명 동안만 필요하다. 연결이 불안정하거나 전체 HTTP 처리 시간 120초 안에 전송하기 어려우면 더 작은 파트로 나눈다.
- [수신 시험](../tests/streamed_upload.py)은 임시 SQLCipher DB의 기존 법적 보존 버전을 유지한다. 단일 PUT은 조건부 교체를, 파트는 진행 중인 업로드의 1번 파트 교체와 재기동 후 GetPart 및 완료를 확인한다. 두 경로 모두 기본 한도로 다시 기동해 SHA256과 보존 상태를 대조한다. 선택 인자 `--previous`에는 신뢰하는 이전 바이너리의 경로만 지정한다. 예시는 한 번에 한 명령씩 여유 공간 8 GiB 이상인 시험 호스트에서 실행한다. 128 MiB는 해당 시험의 RSS 표본 기준이다.
- bd8891c와 기존 DB 형식은 같다. 이 바이너리로 원본을 만들고 새 버전에서 대형 본문을 쓴 뒤 bd8891c와 새 버전 양쪽에서 조회 및 삭제 거부를 확인했다. 이전 실행 파일에 새 한도 설정을 전달하면 기동하지 못한다. 롤백 전 단일 PUT 설정은 256 MiB, 네트워크 파트 설정은 64 MiB 이하로 되돌린다. 전체 멀티파트 용량은 진행 중인 업로드 크기 이상으로 유지한다.

```sh
export CUTIE_REQUIRE_HYBRID_PYTHON=1
.venv/bin/python tests/streamed_upload.py --mib 768 --max-rss-mib 128 --previous /opt/test/previous/cutie-storage
.venv/bin/python tests/streamed_upload.py --part --mib 768 --max-rss-mib 128 --previous /opt/test/previous/cutie-storage
.venv/bin/python tests/streamed_js.py
CUTIE_STREAMED_SDK=1 .venv/bin/python tests/go_hybrid.py
CUTIE_STREAMED_SDK=1 .venv/bin/python tests/java_hybrid.py
```

| 로컬 하이브리드 TLS 시험 | 단일 PUT과 네트워크 파트 | 검증한 경로 |
| --- | ---: | --- |
| Boto3 | 768 MiB | 이전 실행 파일과 교차 조회, SHA256, 미완료 파트 재개, 법적 보존 |
| JavaScript | 96 MiB | 8 KiB 프레임, SHA256 트레일러, 초과 요청 거부와 기존 객체·파트 유지 |
| Java 동기 클라이언트 | 33 MiB | CRC32 단일 PUT, SHA256 파트, 완료와 GET |
| Go | 33 MiB | CRC32 단일 PUT, SHA256 파트, 조건 충돌 후 완료와 GET |

서버 설정에 따른 시험 크기다. SDK별 최대 전송량은 별도로 검증해야 한다. Windows 파일 삭제 동작, 실제 NAS와 장시간 업로드, 768 MiB 초과 객체는 검증 범위 밖이다.

멀티파트 완료 응답 시점에는 WAL에 커밋한 데이터를 DB 파일로 옮기는 작업이 남아 있을 수 있다. 768 MiB 파트의 완료 직후 동시에 다른 시험이 실행되던 환경에서 12초 종료 대기가 한 번 만료됐다. 운영 서버의 종료 유예 기간은 대표 데이터와 실제 디스크에서 측정한다. 쓰기를 중단하고 프로세스 종료를 확인한 뒤 백업하며, WAL을 임의로 지우지 않는다.

## 대형 업로드 병렬 수신

S3 클라이언트가 32 MiB보다 큰 본문을 여러 개 보낼 때 사용한다. Unix의 단일 노드 기준이다. 기본 슬롯은 하나다. 슬롯을 늘려도 DB 반영은 한 번에 한 트랜잭션씩 진행한다. 한 업로드의 파트 합계 및 객체 상한은 768 MiB다. 전송 시간과 처리량은 실제 디스크에서 측정한다.

다음은 64 MiB씩 네 건을 받을 때의 설정 예시다. Compose와 단일 바이너리에서 같은 변수를 사용한다. 기존 인증 설정과 DB 경로를 유지하고 재기동 전에 대상 버킷에서 [여유 공간을 점검](security.md#쓰기-전-여유-공간-점검)한다.

```sh
export CUTIE_PUT_MIB=64 CUTIE_PART_MIB=64 CUTIE_MULTIPART_MIB=512
export CUTIE_LARGE_WRITES=4 CUTIE_RESERVE_MIB=1024
./cutie-storage --check-write archive 67108864
```

`sufficient`와 종료 코드는 한 요청 기준이다. `planned_writes`와 `parallel_required_bytes`는 같은 크기의 단일 PUT을 동시에 받을 때의 건수와 예상 필요 공간이다. `parallel_sufficient`까지 확인한다. 실행 중인 요청의 예약은 별도 프로세스가 조회할 수 없으므로 트래픽을 중지한 상태에서 계획한다. 멀티파트 완료 시 추가로 필요한 공간도 남긴다. 구버전 실행 파일로 돌아가면 수신은 다시 한 건으로 제한된다. 이번 변경은 DB 형식을 바꾸지 않는다.

### 임시 데이터로 확인한 전송과 복구

2026-12-17 macOS ARM64에서 확인했다. 각 도구의 모든 옵션이나 별도 호스트 장애 전환은 검증하지 않았다.

| 시험 | 확인한 결과 |
| --- | --- |
| [서명된 조건부 PUT](../tests/parallel_writes.py) | 같은 ETag를 지정한 33 MiB 요청 네 건 모두 본문 전송을 허용했다. 하나만 성공하고 세 건은 412였다. 소형 읽기·쓰기 성공, 다섯 번째 대형 파트 503, 이전 법적 보존 버전과 승자 SHA256을 확인했다. |
| boto3 전송 관리자 | 33 MiB 네 파트를 조립한 뒤 기본 설정으로 재기동했다. ba82d10과 새 바이너리에서 같은 본문과 법적 보존을 조회했다. |
| [AWS CLI classic](../tests/native_capacity.py) | 동시성 4, 파트 64 MiB, 최대 시도 1회로 256 MiB를 보냈다. 재시작 후 보존과 SHA256이 일치했다. |
| [rclone](../tests/rclone_backup.py) | AssumeRole을 사용해 40 MiB 파일 네 개와 작은 파일 두 개를 전송했다. 201 MiB 별도 시험은 40 MiB씩 마지막 짧은 파트를 포함해 여섯 파트였다. 두 시험 모두 503 없이 서버 복사, 재기동, 새 세션과 파일 복원을 확인했다. |

릴리스 빌드와 하이브리드 TLS용 시험 환경을 준비한 뒤 실행한다. `--headroom`은 다른 쓰기가 없는 시험 볼륨에서 여유 공간 설정만 바꾼다. 한 건을 허용하고 두 번째를 본문 수신 전에 거부한 뒤, 첫 연결을 닫아 예약이 반환되면 다시 수신할 수 있는지 검사한다. `--previous`에는 신뢰하는 이전 바이너리만 지정한다.

```sh
.venv/bin/python tests/parallel_writes.py --headroom --previous /path/to/previous
.venv/bin/python tests/native_capacity.py --parallel
for size in 40 201; do
  CUTIE_WORKLOAD_SESSIONS=role .venv/bin/python tests/rclone_backup.py /path/to/rclone --parallel --mib "$size" || exit 1
done
```

## 복구 계정과 공간 부족

2026-12-17에 임시 데이터로 확인했다. 운영 절차는 [복구용 디스크 사전 점검](standby.md#복구용-디스크-사전-점검)과 [복구 작업의 최소 권한](security.md#복구-작업의-최소-권한)을 참조한다.

```sh
export CUTIE_BIN="$PWD/target/release/cutie-storage"
.venv/bin/python tests/recovery_space.py --large
.venv/bin/python tests/snapshot.py
```

- 첫 시험은 임시 서버의 단일 PUT 상한을 33 MiB로 올린다. 기본 32 MiB에서는 32 MiB + 17바이트 PUT이 EntityTooLarge로 거부됐다. 상한을 올린 뒤 법적 보존을 건 해당 객체, 덮어쓴 최신 버전과 미완료 파트 8 MiB를 전체·증분 사본, 격리 복원, DB 키 교체 후 읽었다. 보존 버전 삭제는 거부됐다. `CUTIE_RECOVERY_PREVIOUS`에 e22f986 실행 파일을 지정해 같은 DB를 이전·현재 서버에서 차례로 확인했다. 별도 이력 재배치 시험은 d70688d에서 만든 DB로 통과했다.
- 전체·증분·복원·암호화·재배치의 다섯 추정치를 입력 파일 크기로 대조했다. 한 실행에서 증분 입력은 DB 77,307,904바이트, WAL 34,492,672바이트, 기준 사본 77,307,904바이트였다. 여유 1 MiB를 포함한 계산 결과는 222,301,504바이트였다. 실제 최대 할당량은 측정하지 않았다. 공간 부족으로 거부되면 키 명령이 실행되지 않고 출력 디렉터리도 생기지 않는지 검사했다.
- 별도 64 MiB 임시 볼륨에서 읽기 시점 고정 직후 다른 파일을 늘려 22 MiB 여유 기준 아래로 내렸다. 실패 표시가 남고 최종 DB가 생기지 않았다. 원본의 보존 상태와 바이트를 확인하고 공간 반환 뒤 새 경로에 다시 복구했다. 서명한 세대 전송도 첫 1 MiB 수신 후 공간을 줄였다. 수신기는 임시 파일을 정리했고 완료 영수증을 내지 않았다. 여유 공간 확보 뒤 같은 바이트열을 다시 보내 원래 해시와 영수증을 대조했다. 세대 수신, 전송 키 교체와 과거·최신 세대 복원에서도 더 높은 여유 기준이 우선했다.
- Linux ARM64의 네트워크를 끈 컨테이너에서 서비스 자격증명 없이 암호화와 사본 검증을 실행했다. SoftHSM과 로컬 KMS 대역에서 키 재포장과 복원을 확인했다. AssumeRole을 사용한 restic의 두 복원, DuckDB 100만 행과 PyIceberg 동시 커밋 후 세 시점 복원도 통과했다.
- [119개 SDK 작업](s3.md)의 성공 수는 그대로다. 다섯 도입 환경 모두 추가 검증이 필요하다. 물리 HSM과 외부 KMS, 고객 장비의 할당량·정전, 별도 호스트 자동 장애 전환과 장기간 운영은 이 시험 범위에 포함하지 않았다.

## 지정 버전의 분리 복구

2026-12-17에 [버전별 복구 절차](sealed-versions.md)를 임시 키와 데이터로 시험했다. [선택·거부·중단 시험](../tests/sealed_version.py)은 버전 관리와 Object Lock을 사용하는 단일 노드 기준이다. 이전 서버를 지정하려면 `CUTIE_SEALED_PREVIOUS`에 별도로 보관한 실행 파일의 절대 경로를 넣는다. 중단 시험은 소스 트리의 Cargo 시험 바이너리를 사용한다.

```sh
cargo build --locked --release
.venv/bin/python tests/sealed_version.py
.venv/bin/python tests/sealed_version.py --large
.venv/bin/python tests/sealed_version.py --scale
```

- b6029f0 서버의 보존 버전 위에 새 버전과 삭제 마커를 쌓았다. 사본에서 빈 버전과 멀티파트 본문을 선택해 파일로 내보내고 키 교체 후 바이트, 원본 버전 ID, ETag, COMPLIANCE 만료 시각과 법적 보존을 대조했다. 현재 서버로 원본을 열어 해당 버전 삭제가 거부되는지 확인했다. 별도 대형 시험은 16 MiB 파트 8개를 사용했다.
- macOS ARM64 로컬 볼륨에서 4 KiB 본문 1,001개를 한 번에 요청하면 거부됐다. 1,000개 내보내기 14.572초, 전체 검사 0.268초, 키 교체 15.643초였다. 한 번의 관측이다. 교체 후 전체 파일을 다시 검사하고 첫 번째, 500번째, 마지막 파일을 추출해 대조했다.
- 잘못된 키, 파일 교환과 손상, 파일 누락과 추가, 매니페스트 순서 변경, 중복 선택, 삭제 마커, 공간 부족과 기존 경로 덮어쓰기를 거부했다. 암호화 파일 검증 직후, 묶음 공개 직전과 직후, 평문 공개 직전에 프로세스를 중단하고 원본을 재검사했다. 평문 임시 파일은 강제 종료 뒤 남을 수 있다.
- [Linux ARM64 오프라인 시험](../tests/offline_cli.py)의 `--restore-point`에서 별도 네트워크 차단 컨테이너로 파일과 전달용 키만 옮겼다. 키 교체와 추출 후 본문을 대조하고 호스트에서 새 파일의 출처를 확인했다. SoftHSM과 루프백 KMS에서 래핑 키 교체 후 복구와 공급자 오류 시 거부를 확인했다.
- 이 시험으로 [SDK 119개 작업](s3.md)의 성공 수를 늘리지 않았다. 일반 GET·HEAD로 최신 삭제 마커를 조회하면 404, 마커를 명시하면 405와 Last-Modified를 확인했다. 보존 파일의 물리적 삭제 방지, 실제 HSM, 사이트 간 키 관리, 다중 호스트 자동 복구 및 다섯 도입 환경의 최종 인수는 남아 있다.

## 버킷 태그 정책과 복구

2026-12-17 임시 DB에서 [SDK별 인수 표](s3.md)의 119개 중 성공·권한 거부·관리자 오류를 모두 확인한 작업은 Python 83개, JavaScript·Java·Go 각 79개다. 오류만 확인한 작업은 각각 36·35·33·34개, 미검증은 각각 0·5·7·6개다. 버킷 암호화 설정·조회·초기화는 본문별 암호화 DB에서 확인했다. PutBucketAbac는 네 SDK로 활성화, 조회, 조건에 따른 삭제 거부와 비활성화를 확인했다. S3 Control 세 작업은 이 합계에서 제외했다.

- [계정과 정책 시험](../tests/bucket_abac.py)에서 e3b61f5가 생성한 암호화 DB와 미완료 업로드를 열고 boto3로 태그를 바꿨다. S3의 태그 조회와 일치했고 기존 객체 읽기·덮어쓰기·복사, 일괄 삭제와 멀티파트 완료가 차단됐다. 재기동 후 조건을 해제하자 원본을 읽고 같은 업로드를 완료했다. 별도 키로 만든 읽기 전용 대기 사본에서도 읽기 제한과 태그 변경 거부를 확인했다.
- 계정 불일치, 서명하지 않은 계정 헤더, 쓰기 역할, 없는 버킷, 중복 키와 50개 초과를 검사했다. 세 S3 Control 작업의 관리자 성공, 관리자 403·404와 쓰기 역할 403을 감사 기록과 대조했다. [AWS CLI 2.44.1](../tests/control_cli.py)과 boto3는 로컬 TLS에서 계정 하위 도메인, 태그 병합·조회·다중 삭제와 X25519MLKEM768을 확인했다. 이 시험은 임시 DNS 해석과 루프백 터널을 쓴다. 고객 DNS·프록시와 다른 언어의 S3 Control 클라이언트는 미검증이다.
- [정합성 시험](../tests/lock_integrity.py)에서 SQLite 검사와 본문 해시가 통과하는 정책·태그 불일치 사본 5종과 보존 상태 불일치 16종을 검사했다. 버킷별 검사, 전체 검사, 기동과 암호화 사본 생성 단계에서 모두 거부했다. 로컬 KMS와 SoftHSM의 키 교체·복구 회귀도 통과했다. 실물 HSM과 고객 KMS는 미검증이다.
- [오프라인 복구](../tests/offline_cli.py)의 `--restore-point`로 호스트의 암호화 스냅샷을 Linux arm64 컨테이너에서 복구했다. AWS CLI 2.44.1에서 같은 요청 태그를 지정해도 제한한 접두사의 PUT은 403, 다른 접두사의 PUT은 성공했다. 법적 보존 버전의 삭제 거부, 원본 바이트와 미완료 업로드의 완료 결과를 함께 대조했다.
- 객체별 SSE, 고객 백업 제품, Spark, 별도 노드에서의 자동 장애 전환은 미완료다. 위 다섯 환경의 인수 기준을 그대로 유지한다.

## 조건부 변경과 구간 복구

2026-12-17의 임시 DB와 루프백 TLS에서 확인했다. [119개 작업](s3.md) 중 성공·권한·오류를 함께 확인한 수는 Python 80, JavaScript·Java·Go 각 76으로 유지한다. 오류만 확인한 수는 각각 39·38·36·37, 미검증은 0·5·7·6이다. 기존 작업에 추가한 조건과 별도 복구 명령은 새 작업으로 세지 않는다.

- **첨부파일과 동시 쓰기**　[정책 시험](../tests/conditional_policy.py)에서 같은 키의 신규 PUT 12개 중 1개만 저장됐고 나머지는 412였다. 99d3a8c에서 시작한 업로드에 새 정책을 적용했다. 조건 없는 완료 거부, 오래된 ETag의 412, 같은 업로드의 재시도와 이전 버전의 내용 보존을 확인했다. 복사와 파트 복사도 검사했다. JavaScript, Java, Go에서 버킷 태그와 IfMatch 유무에 따른 삭제 결과를 확인했다. Linux 격리 복구 후 AWS CLI 2.44.1에서 조건 없는 생성은 403, 조건을 갖춘 첫 생성은 성공, 재요청은 412였고 저장된 VersionId가 유지됐다. [일괄 삭제 시험](../tests/delete_objects.py)에서 잘못된 XML 6종은 첫 항목까지 보존했다.
- **보존과 복구**　[버전 복구 시험](../tests/sealed_version.py)에서 삭제 마커 아래에 있는 법적 보존·COMPLIANCE 버전의 첫 바이트, 끝 77바이트, 파트 경계, 열린 끝, 끝 초과 등 5개 구간을 SDK의 206 응답과 대조했다. 1 MiB 구간에서 256 KiB 기록 직후 프로세스를 종료하고 해당 길이를 재사용했다. 앞부분 변조, 원본·키·범위 변경, 잠금 충돌과 링크를 거부했다. 쓰기 완료 후 공개 전 중단도 재현했다.
- **백업 운송**　별도 마스터 키로 구간만 제공하고 키를 교체했다. 4조각 결합에서 절단, 순서 변경, 중복, 누락, 같은 본문이지만 다른 암호문에서 온 조각을 거부했다. 재결합한 전체 파일은 99d3a8c에서 검증했다. 별도 로컬 시험에서 보존 버전 1,000개를 12.851초에 내보내고 18.051초에 키를 교체했다. 이 측정은 작은 시험용 버전에 한정한다. [Linux arm64 격리 시험](../tests/offline_cli.py)에서 호스트의 파일을 재암호화하고 3개로 분할한 뒤 호스트에서 새 키로 결합해 전체 메타데이터와 해시를 대조했다. 로컬 KMS와 SoftHSM에서 키 교체 뒤 구간을 복구하고 공급자 오류 시 출력 거부를 확인했다.
- **남은 도입 조건**　실물 HSM 및 고객 KMS, 고객 백업 제품, Spark 분산 쓰기, 독립 호스트 간 장애 전환을 확인하지 않았다. 운영 객체별 SSE도 미지원이다. 단일 호스트 프로세스 종료 시험으로 실제 정전 시 장치의 쓰기 보존을 보장할 수 없다.

## DB 키 교체와 권한 정보 복구

2026-12-17에 임시 DB로 확인했다. [운영 절차](security.md#콜드-백업-전환과-db-키-교체)는 별도 대상 디렉터리를 사용한다. 운영 DB 형식은 바뀌지 않았다. 이전 바이너리는 새 점검을 수행하지 않으며 새 명령을 인식하지 못한다.

- **문서 보관과 첨부파일**　[태그·파트 시험](../tests/lock_integrity.py)에서 이전 커밋 `c927e81`이 전체 검사에 통과시킨 잘못된 태그 12종과 완료 파트 참조 4종을 새 버전에서 거부했다. 손상 버킷 검사, 전체 검사, 기동, 암호화 사본 발행을 각각 확인했다. 별도 정상 버킷의 개별 검사는 성공했다. 정상 사본에서는 보존 버전, 버전 관리 전 객체, 진행 중인 업로드의 태그가 유지됐다.
- **백업**　[키 교체 시험](../tests/rotation_integrity.py)에서 본문이 손상된 현재 객체, 법적 보존 이력, 진행 중인 파트를 각각 담은 암호화 DB의 교체를 거부했다. 정상 사본은 새 키로 재개하고 이전 키로 열리지 않는 것을 확인했다. [이전 버전 업그레이드 시험](../tests/part_recovery.py)에서는 64 MiB 파트와 65 MiB 서버 측 복사 파트를 각각 새 키로 복구했다. [로컬 KMS](../tests/kms_recovery.py)와 [SoftHSM](../tests/softhsm.py)에서는 보호 키만 바꾼 경우를 거부하고 다른 DB 키로 교체했다. 로컬 KMS를 끈 뒤 파일 키로 복원했고 SoftHSM에서는 새 키로 보존 버전을 읽고 삭제 거부를 확인했다.
- **오프라인 운영**　[Linux 컨테이너](../tests/offline.py)에서 네트워크와 서비스 자격 증명 없이 키 전용 프로필 두 개로 교체했다. 논리 대조와 암호문 길이·SHA256을 검증하고 별도로 전체·증분 스냅샷과 분리 볼륨 복원을 실행했다.
- **남은 범위**　단일 호스트 시험이다. 실물 HSM, 고객 KMS와 백업 제품, 데이터레이크 분산 쓰기, 다중 호스트 자동 장애 전환은 미검증이다. 객체별 SSE는 미지원이다. 새 S3 작업은 추가하지 않았으며 [119개 작업의 SDK별 성공·오류·미검증 구분](s3.md)을 유지한다.

## 서명 URL과 암호화 변환

2026-12-17에 격리한 데이터로 확인했다. [서명 URL 업그레이드](security.md#서명-url의-업로드-조건)와 [구형 사본 변환](security.md#이전-버전의-멀티파트-변환) 절차가 바뀌었다. DB 형식은 유지된다.

- **첨부파일**　[JavaScript SDK](../tests/js/sdk.test.mjs)로 PUT, 멀티파트 시작과 파트 전송에 서명했다. 다른 본문은 400으로 거부하고 정상 본문과 메타데이터·태그를 확인했다. JavaScript, Java, Go에서 GetSessionToken과 AssumeRole로 발급한 [임시 자격 증명](../tests/session_sdk.py)을 각각 사용했다. 하이브리드 TLS에서 세 SDK의 기본 서명 방식으로 PUT·GET, 잘못된 체크섬 거부, 실제 저장 내용과 감사 기록을 대조했다. 모든 SDK가 같은 필드를 쿼리에 넣는다고 가정하지 않는다. [로컬 Chrome](../tests/browser_cors.py)에서도 다른 출처의 페이지에서 실제 PUT을 보내고 잘못된 본문을 400으로 거부한 뒤 원래 태그, 메타데이터와 본문을 확인했다.
- **문서 보관**　[Python 시험](../tests/presigned_fields.py)에서 중복 옵션, 변경된 서명, 역할·태그 정책 위반, 확인할 수 없는 소유자와 지원하지 않는 암호화 옵션을 거부하고 쓰기 전 버전 수와 본문을 확인했다. COMPLIANCE와 법적 보존을 지정하고 재기동한 뒤 PUT 버전과 재개한 멀티파트 버전 모두 삭제가 거부됐다. 이전 바이너리로 만든 버전의 누락된 보존 정보는 업그레이드 후에도 그대로였다.
- **백업**　[사본 검사](../tests/check_bodies.py)는 손상된 사본 10종의 발행을 거부했다. [구형 배치 시험](../tests/go_hybrid.py)은 배치 테이블이 없는 사본의 일반 변환 실패와 명시적인 구형 변환 경고를 확인했다. 이 경우 본문 전체 GET과 Range는 사용할 수 있으나 확인할 수 없는 파트 경계는 복원되지 않는다. 구형 변환에서도 미완료 파트가 손상된 경우 발행을 거부했다.
- [SDK별 119개 작업](s3.md)의 기존 동작을 강화했다. 데이터레이크의 분산 쓰기, 다중 호스트 장애 전환, 실물 HSM, 고객 백업 제품과 운영 객체별 SSE는 아직 검증되지 않았다.

## 버킷 보존 이력과 목록 호환성

2026-12-17에 macOS arm64의 임시 DB와 로컬 SDK로 시험했다. [보존 이력 시험](../tests/sealed_version.py)에서 이전 커밋 `742e481`이 기록한 0바이트 버전, COMPLIANCE와 법적 보존이 적용된 멀티파트 버전, 덮어쓴 버전 위에 삭제 마커를 두었다. [버킷 단위 발행](sealed-versions.md#버킷의-모든-본문-버전-대조)으로 본문 세 건을 확인하고 전달 키를 교체한 뒤 다시 대조했다. 같은 건수의 다른 버킷, 사본 키 재사용, 잘못된 해시와 새 해시를 받은 부분 묶음을 거부했다. 지정한 버전의 첫 5바이트를 복구했고 다른 파일을 손상시키자 출력 전에 중지했다.

- **백업·WORM**　당시 1,004개 본문이 있는 버킷은 계획과 발행을 거부했다. 이후 [페이지 대조 시험](#보존-버전의-다중-페이지-검증)에서 같은 규모를 확인했다. 별도로 4 KiB씩 명시한 보존 버전 1,000개를 발행하는 데 18.082초, 묶음 검증에 0.284초, 키 교체에 19.051초가 걸렸다. 교체된 묶음에서 버전 ID로 한 건을 복구해 전체 바이트를 비교했다. 단일 실행 결과이며 서버 처리량이나 복구 시간 보장은 아니다.
- **복구 키**　[로컬 KMS](../tests/kms_local.py)와 [SoftHSM](../tests/softhsm.py)에서 사본 키의 래핑 키를 교체한 뒤 버킷을 대조했다. 별도 파일 키로 보존 본문을 복구하고 공급자 중단 또는 래핑 파일 손상 시 사본 대조가 실패하는지 확인했다. 실제 KMS 계정과 물리 HSM은 미검증이다.
- **첨부파일**　Python, Go, Java, JavaScript에서 [목록 소유자와 진행 중인 업로드](bucket-controls.md#목록의-소유자와-미완료-업로드)를 확인했다. Python은 URL 인코딩한 삭제 마커 다음 페이지의 과거 버전, 같은 키에 업로드 두 건과 그룹이 섞인 5페이지, 다른 사용자의 그룹 비노출까지 검사했다. JavaScript는 URL 인코딩한 다음 키 마커도 대조했다.
- **남은 범위**　[검증 작업 수](s3.md)는 Python 80개, 나머지 세 SDK 각각 76개로 유지한다. 이 변경으로 서비스 DB 형식은 바뀌지 않는다. 기존 바이너리에는 새 복구 명령이 없다. 운영 SSE, 1,000건 초과 일괄 대조, 데이터레이크의 분산 쓰기, 독립 호스트 간 자동 장애 전환은 검증을 마치지 못했다.

## 미완료 파트의 키 수명

2026-12-17에 임시 DB와 시험 자격증명으로 [미완료 파트 암호화](security.md#미완료-파트-암호화와-키-교체)를 검증했다. 서비스의 완료 객체와 버전은 기존 SQLCipher 형식이다. 이번 작업은 [S3 작업 수](s3.md)를 늘리지 않는다. 성공·권한·오류 검사 기준 Python 80/119, Go·Java·JavaScript는 각각 76/119다. 일부 작업은 기본 동작만 검사한다.

| 도입 상황 | 이번 시험에서 확인한 범위 | 남은 검증 |
| --- | --- | --- |
| 문서와 증적 | [기존 파트 전환](../tests/sealed_parts.py), 키 기록 직전 프로세스 종료 후 원본 재사용, 삭제 거부와 태그·메타데이터 보존 | 독립적인 불변 매체와 물리 장비 |
| 첨부파일 | [하이브리드 TLS 서버](../tests/hybrid_server.py)에서 Go·Java·JavaScript, Python에서 CRC32C 재시도와 프레임 경계 Range, 0바이트 취소, 64 MiB 직접 전송과 65 MiB 복사 파트의 재개 | 완성 객체별 암호화, 운영 부하에서 지연과 쓰기 증폭 |
| 백업 | [AWS CLI](../tests/offline_cli.py)로 macOS 사본의 암호화 파트를 네트워크 없는 Linux arm64에서 조회·완료, 101 MiB 파트 복사, 디스크 부족 시 기존 파트와 보존 버전 유지, [rclone](../tests/rclone_backup.py) 201 MiB 병렬 전송과 콜드 복원 | 고객 백업 제품의 장기 복구 |
| 데이터레이크 | 파트 보호를 켜고 임시 역할로 DuckDB 100만 행과 PyIceberg 두 프로세스 충돌 재시도 및 복원 | Spark와 분산 쓰기 |
| 고가용성 | 암호화 파트를 포함한 전체·증분 전송, [단일 호스트 쓰기 권한 이전과 복귀](../tests/writer_guard.py) | 독립 호스트 장애 차단과 자동 전환 |

이전 커밋 `75fc8fe`이 만든 미완료 파트를 새 DB 키로 옮겼다. 변환 중 강제 중단 시 목적 DB가 발행되지 않았고 이전 서버는 전환된 DB 시작을 거부했다. 키 교체 전후의 모든 파트 바이트를 대조했다. 외부 DB 키만 교체한 사본은 파트 키 교체 검사에서 거부했다. [루프백 KMS](../tests/kms_recovery.py)에서 로컬 키로 전환한 뒤 공급자를 끈 상태로 읽었고 [SoftHSM](../tests/softhsm.py)의 교체된 키로도 GetPart를 검증했다. 실제 클라우드 계정과 물리 HSM은 미검증이다.

[로컬 비교 시험](../tests/measure_parts.py)은 macOS arm64와 하이브리드 TLS에서 같은 16 MiB 파트를 같은 번호로 6회 쓰고 매번 전부 읽었다. 첫 회를 제외한 5회 중앙값이다. 병행 회귀 시험이 실행 중인 단일 호스트 수치로 용량 계획이나 지연 보장을 산정하지 않는다.

| 설정 | UploadPart | GetPart | 종료 후 DB 파일 |
| --- | ---: | ---: | ---: |
| SQLCipher | 288 ms | 98 ms | 17,362,944 바이트 |
| SQLCipher와 파트별 AES-256-GCM | 363 ms | 103 ms | 17,371,136 바이트 |

## 보존 버전의 다중 페이지 검증

2026-12-17에 단일 macOS arm64 호스트의 임시 데이터로 확인했다. 네 SDK의 성공·권한·오류 공통 확인 범위는 76/119다. Python은 80/119다. [세 목록 조회](versions.md#보존-이력과-체크섬-조회)와 복구 명령은 별도 작업 수로 더하지 않았다.

- **첨부파일**　Python에서 CRC32, CRC32C의 전체·복합 체크섬과 CRC64NVME의 전체 체크섬을 목록에서 확인했다. 알 수 없는 선택 속성은 거부했다. Go와 Java의 SDK 페이지 반복자, JavaScript의 두 마커로 삭제 마커 다음 페이지의 보존 버전과 체크섬 종류를 확인했다. Java와 Go에서 삭제 마커를 제거한 뒤 별도 복원 디렉터리에서 boto3로 본문과 보존 상태를 다시 읽었다.
- **문서 보관**　[확장 시험](../tests/sealed_version.py)에서 같은 키의 삭제 마커와 본문 1,004건을 boto3 두 페이지로 조회했다. 0바이트와 COMPLIANCE 멀티파트를 포함한 본문 묶음의 발행 14.275초, 키 교체 13.766초, 두 묶음 전수 대조 0.572초를 기록했다. 다른 시험을 병행한 단일 실행이다. 페이지 누락·변경, 페이지 간 파일 중복, 순서가 바뀐 교체 결과, 다시 해시한 부분 목록을 각각 해당 검증에서 거부했다. 메모리 DB 시험에서 10,001건 목록을 거부했다.
- **백업**　52cafde에서 생성한 DB의 이력을 읽었다. 이전 도구는 3건 묶음을 읽고 1,004건의 새 형식을 거부했다. [네트워크가 없는 Linux arm64](offline.md#다른-os에서-버전-묶음-키-교체-시험)에서 1,001건과 10,000건의 키를 각각 교체하고 호스트에서 스냅샷과 대조해 가장 오래된 보존 본문을 복구했다. 10,000건은 본문이 각각 4바이트인 데이터다. macOS 발행 156.320초와 Linux 키 교체 26.283초를 각각 한 번 측정했다. 서로 다른 작업과 파일시스템의 결과이므로 OS 성능 비교에는 사용할 수 없다. 로컬 KMS 모의 서버 중단과 SoftHSM의 래핑 파일 부재에서 검증을 거부했다. restic 전체·증분 복구와 rclone 201 MiB 병렬 전송 후 복원을 확인했다. 실물 HSM과 상용 백업 제품은 미검증이다.
- **데이터레이크**　DuckDB의 100만 행 Parquet 쓰기와 복원, PyIceberg 두 프로세스의 충돌 재시도와 스냅샷 3개를 확인했다. 분산 카탈로그와 여러 호스트의 쓰기는 미검증이다.
- **가용성**　느린 다운로드 16개와 GetPart 16개를 별도로 유지하며 각 10회 상태 확인에서 최장 시간이 각각 0.5 ms와 0.4 ms였다. 같은 호스트의 결과다. 자동 장애 전환과 쿼럼 기반 쓰기 보호는 미검증이다.

```sh
CUTIE_BIN="$PWD/target/release/cutie-storage" \
  CUTIE_PRE_PAGED_SET_BIN=/path/to/52cafde/cutie-storage \
  .venv/bin/python tests/sealed_version.py --scale
```

이전 도구가 없으면 `CUTIE_PRE_PAGED_SET_BIN`을 생략한다. 구버전 서버로 시험 데이터를 작성하려면 별도 실행에서 `CUTIE_SEALED_PREVIOUS`를 지정한다.


### 체크섬 목록의 응답 크기

[비교 시험](../tests/measure_listing.py)은 52cafde에서 만든 버전 관리 DB의 사본을 두 서버에서 번갈아 두 번씩 읽었다. 한 페이지에 SHA256이 있는 객체 1,000개를 담았다. 아래는 실행마다 첫 요청을 제외하고 각 서버에서 10회 측정한 boto3 호출 시간의 중앙값이다. 2026-12-17에 같은 호스트에서 SQLCipher와 하이브리드 TLS를 켜고 복구 시험을 병행했다.

| 작업 | 52cafde | 체크섬 표시 | 이전 응답 바이트 | 변경 후 바이트 |
| --- | ---: | ---: | ---: | ---: |
| ListObjects | 27.86 ms | 31.98 ms | 283,250 | 368,250 |
| ListObjectsV2 | 25.19 ms | 29.12 ms | 195,275 | 280,275 |
| ListObjectVersions | 31.14 ms | 34.89 ms | 369,254 | 454,254 |

이 데이터에서는 알고리즘과 유형을 표시하면서 항목당 85바이트가 늘었다. 측정에는 SDK의 XML 처리도 포함된다. 서비스의 처리량 상한은 별도 측정이 필요하다.

## 본문별 암호화 인수

2026-12-17에 단일 macOS arm64 호스트와 네트워크를 격리한 Linux arm64 컨테이너에서 시험했다. 아래 결과가 이전 회차의 운영 SSE 미지원 기록을 갱신한다. [설치와 변환](security.md#완료-객체와-버전의-암호화)은 SQLCipher 전용이다.

| 시나리오 | 임시 데이터에서 확인한 동작 | 현장 검증이 필요한 범위 |
| --- | --- | --- |
| 첨부파일 | 네 SDK에서 기본 암호화 조회와 AES256 PUT, boto3 서명 URL, 범위 읽기, 복사, 멀티파트, 재기동. 구형 저장소의 AES256 요청 거부 | 외부 IAM, SSE-KMS와 SSE-C |
| WORM | 보존 설정 변경 시 키 교체, COMPLIANCE와 법적 보존, 삭제 마커 제거 후 이전 본문 노출, 사본에서 보존 이력 추출 | 고객 장비의 정전·매체 장애와 장기 보존 |
| 백업 | restic 전체·증분 복원, rclone 201 MiB 병렬 전송과 복사, Linux에서 전달용 버전 1,001건의 키 교체와 가장 오래된 보존 버전 복구 | 고객 백업 제품, 실물 HSM, 외부 KMS와 매체 반출 절차 |
| 데이터레이크 | DuckDB 100만 행, 두 PyIceberg 프로세스의 충돌 재시도와 사본 복구 | Spark와 다중 호스트 분산 쓰기 |
| 고가용성 | 전체·증분 사본, 읽기 전용 대기 서버, 알림 대기열 복구 | 독립 호스트의 쓰기 차단과 자동 장애 전환 |

[원본 호환 시험](../tests/sealed_bodies.py)에 73e3c30 바이너리를 지정해 기존 DB의 현재 객체·보존 이력·미완료 파트를 새 DB로 옮겼다. 교체 중 강제 종료 시 미완성 사본이 게시되지 않았고 본문 쓰기 도중 종료하면 기존 내용이 남았다. 구형 서버는 변환한 DB를 거부했다. 별도로 macOS의 보존 객체와 파트 두 개를 Linux에서 교체·검증한 뒤 macOS에서 재검증하고 원래 키 없이 업로드를 완료했다. 로컬 KMS 모의 공급자와 SoftHSM에서 DB 키 교체, 보존 본문과 진행 중 파트를 확인했다.

AWS CLI 2.44.1에서는 아래 명령으로 [오프라인 시험](../tests/offline_cli.py)을 반복할 수 있다. 새 볼륨에서 명시적인 AES256 업로드와 복사, 기본값 조회, 다운로드 바이트를 확인한다. 임시 자격증명, 101 MiB 파트 복사의 정책 거부와 재시도, 디스크 부족 후 보존 버전 두 개와 기존 파트 복구를 각각 검사한다.

```sh
.venv/bin/python tests/offline_body_keys.py "$NEW_IMAGE"
for scenario in --session --copy-part --disk-full; do
  .venv/bin/python tests/offline_cli.py "$NEW_IMAGE" public.ecr.aws/aws-cli/aws-cli:2.44.1 --classic --sealed "$scenario" || exit 1
done
```

같은 호스트에서 16 MiB 난수 본문을 버전 관리 없이 덮어쓰고 복사한 뒤 전부 읽어 비교했다. SQLCipher만 사용한 경우 PUT·복사·GET 중앙값은 각각 276.0·279.6·24.0 ms, 본문별 암호화도 사용하면 349.5·357.8·25.9 ms였다. 두 모드 각각 임시 DB 두 개에서 준비 요청을 제외하고 총 6회 측정했다. 다른 시험과 함께 실행했으므로 현장 처리량 예측에는 쓸 수 없다.

## 암호화 정책 전환 시험

2026-12-17에 macOS arm64와 네트워크가 격리된 Linux arm64 컨테이너에서 [버킷의 기본 암호화와 쓰기 정책](security.md#버킷의-기본-암호화와-쓰기-정책)을 검사했다. [SDK별 결과](s3.md)에서 PutBucketEncryption과 DeleteBucketEncryption 두 작업이 늘었다. 네 SDK에서 규칙을 적용하고 실제 본문을 쓴 다음 기본값 복귀를 확인했다. 범위 밖 사용자로 확인한 403과 관리자로 확인한 버킷 부재 오류는 정상 동작과 구분한다.

| 환경 | 검증한 범위 | 남은 범위 |
| --- | --- | --- |
| 첨부파일 | Python·JavaScript·Java·Go의 설정 변경과 초기화, 서명 URL에 서명되지 않은 암호화 헤더 추가 거부, CLI 2.44.1의 17 MiB 멀티파트 전송과 원문 대조 | 고객 프록시와 브라우저, 전체 IAM 조건, SSE-KMS |
| WORM | 56bf502에서 시작한 업로드와 보존 본문을 전환했다. 정책 적용 후 헤더 기록이 없는 업로드의 교체·복사·완료가 거부되고 기존 파트가 남았다. 규칙 초기화 후에도 법적 보존 두 건이 유지됐다. | 실제 정전과 장기 보존, 실물 HSM |
| 백업 | [키 교체 후 소유권](../tests/encryption_policy.py), 로컬 KMS 모의 공급자와 SoftHSM의 엄격한 검사, Linux에서 DB 키와 본문 키 교체 후 호스트에서 파트 완료, 디스크 부족 후 두 보존 버전과 파트 복구 | 고객 KMS와 백업 제품, 원격 매체 |
| 데이터레이크 | 본문별 자동 암호화에서 DuckDB 100만 행과 PyIceberg 두 프로세스의 충돌 재시도·복원 | 헤더 의무화 정책 아래의 분석 도구, Spark 분산 쓰기 |
| 고가용성 | 읽기 전용 사본에서 규칙 조회, 초기화 거부, 보존 파트 읽기와 별도 디렉터리 복구 | 독립 호스트 간 쓰기 차단과 자동 장애 전환 |

기존 세션 한 개와 명시적으로 시작한 두 세션이 있는 사본에서 `--require-explicit-uploads`는 실패했다. 다른 쓰기 사용자가 업로드를 덮어쓰거나 완료할 수 없었고 원래 사용자로는 완료됐다. 기존 세션은 시험용 Deny 정책을 제거한 뒤 원래 파트로 완료했다. 마지막 검사에서 미완료 업로드는 0건이었다. 이전 바이너리는 새 조건을 사용한 버킷 정책이 있는 DB의 기동을 거부했고 현재 바이너리는 같은 원본을 검증했다.

규칙 변경 전의 전체 사본과 변경 후의 증분 사본을 각각 해시로 고정했다. 이전 사본에서는 명시적 규칙과 정책이 없었고 원래 보존 본문과 파트를 읽을 수 있었다. 증분 사본에는 바뀐 규칙과 새 업로드가 있었다. [단일 호스트 쓰기 권한 이전 시험](../tests/writer_guard.py)에서는 주 서버 프로세스를 종료하고 권한 이전 요청 16개를 경합시켰다. 대기 서버가 규칙을 초기화한 뒤 명시적으로 시작한 CRC64NVME 업로드를 완료했다. 복귀한 서버는 AES256을 유지하고 명시적 요청이 없는 덮어쓰기를 거부했다. 이 시험은 별도 호스트나 자동 장애 전환을 포함하지 않는다.

### 재현 방법

아래 명령은 소스 체크아웃에서 실행한다. `PREVIOUS`는 별도로 보관한 56bf502 바이너리의 절대 경로다. 현재 바이너리만 시험하려면 해당 환경 변수를 생략한다. Linux 시험에는 앞서 안내한 두 이미지를 미리 적재한다.

```sh
export CUTIE_BIN="$PWD/target/release/cutie-storage"
CUTIE_PRE_ENCRYPTION_POLICY_BIN="$PREVIOUS" .venv/bin/python tests/encryption_policy.py
.venv/bin/python tests/measure_encryption.py
.venv/bin/python tests/offline_body_keys.py "$NEW_IMAGE"
.venv/bin/python tests/offline_cli.py "$NEW_IMAGE" public.ecr.aws/aws-cli/aws-cli:2.44.1 --classic --sealed --session
```

[추가 인증 비용 시험](../tests/measure_encryption.py)은 버전 관리를 끈 임시 DB 네 개에서 같은 16 MiB 난수 본문을 올리고 복사한 다음 원문과 대조했다. 기본·명시·명시·기본 순으로 실행했으며 각 DB 첫 요청을 제외했다. 각 모드 6회 중앙값은 다음과 같다.

| 본문 암호화 | PUT | 서버 복사 |
| --- | ---: | ---: |
| 기본 AES256 | 378.3 ms | 376.4 ms |
| 명시적 AES256과 추가 인증 | 380.0 ms | 389.3 ms |

한 호스트에서 다른 시험과 함께 실행했다. 작은 표본으로 운영 지연 상한이나 장기 성능 차이를 판단하지 않는다.

## 외부 서명과 복귀 시험

2026-12-17에 임시 암호화 DB와 독립적인 로컬 잠금 디렉터리를 사용했다. [전환 절차](standby.md#외부-승인을-요구하는-수동-전환) 중 물리적 차단은 시험용으로 대체했다.

| 시험 | 확인한 결과 |
| --- | --- |
| [기동과 권한 경합](../tests/promotion.py) | 원본 실행 중, 정지 후 쓰기 권한이 남은 상태, 지난 전송 세대, 손상된 첫 사본, 잘못된 복호화 키, 남은 WAL, 승인 시간 초과와 서명 재사용을 거부했다. 서로 다른 복원본 두 개가 같은 허가를 요청해 한 개만 기동했다. |
| 원본 → 대기 → 새 원본 | 전체 1세대와 증분 2~4세대를 전송했다. 법적 보존 버전 삭제, 다른 작성자의 파트 취소와 암호화 헤더 누락을 거부하고 감사 기록을 대조했다. 원래 작성자는 파트 목록을 확인하고 완료했다. 버전 관리 버킷의 GetPart는 관리자에게만 허용했다. 복귀 뒤 AES256으로 완료한 본문을 읽고 새 쓰기를 검증했다. |
| 쓰기 응답 후 강제 종료 | 복귀한 서버의 쓰기를 읽은 직후 프로세스를 강제 종료했다. 기존 승인으로 재기동할 수 없었고 새 증분 사본에서 마지막 쓰기와 보존 상태를 읽었다. |
| 승인 응답 유실 | 4세대의 서명 발급 후 전달 프로세스가 응답을 버렸다. 후보는 기동하지 않았고 재요청도 거부됐다. 복원본 SHA-256은 그대로였다. |
| 미전달 승인 후 복구 | 4세대 후보의 쓰기 허가를 회수했다. 동결한 복원본을 새 DB 키로 교체한 전체 5세대를 같은 전송 계보에 연결했다. 기존 DB 키를 거부하고 신규 키로 보존·완료 본문을 읽고 기존 작성자의 새 쓰기를 확인했다. |
| 원장 감사 | 서명 개인 키 없이 네 승인 기록을 검증했다. 외부 고정 해시로 마지막 파일 삭제를 탐지했고, 위조 파일의 해시를 기준으로 주어도 서명이 맞지 않아 거부했다. |
| [오프라인 Linux](../tests/offline_promotion.py) | Linux ARM64 컨테이너에서 네트워크를 분리하고 호스트와 요청·서명만 전달했다. 서명 전 포트 차단, 서명 후 리스너 기동과 호스트의 공개 키 검증을 확인했다. |
| 이전 버전·복구 | fec8c65에서 생성한 DB에 새 버전으로 접근했다. 이전 실행 파일은 새 승인 필드를 거부했다. 별도 AWS CLI 2.44.1 시험에서 암호화 볼륨 업그레이드, 호스트에서 Linux로 복구, 공간 고갈 후 보존 버전 두 개와 미완료 파트 유지도 확인했다. |

기본 검사는 `tools/check.sh`에서 실행한다. 이전 버전 비교는 `CUTIE_PRE_PROMOTION_BIN`을 지정해 `tests/promotion.py`를 직접 실행한다. 이미지 검사는 오프라인 번들의 `python3 tests/offline.py --standby IMAGE`로 실행한다. 호스트에 Python 3.11 이상, botocore와 Ed25519 지원 OpenSSL 3 이상이 필요하다.

실제 장비 차단, 별도 호스트 간 인증 통신, 네트워크 분할, 장애 중 재시작, 운영 데이터의 복구 시점·소요 시간은 미검증이다. 로컬 KMS 모의 서버와 SoftHSM의 키 교체·복구 시험은 별개로 통과했다. 다섯 사용 환경의 완료 판정과 SDK 작업 수는 바뀌지 않았다.

## 첨부파일 헤더와 서명된 스트림

2026-12-17에 임시 DB에서 [기존 버전 호환성](versions.md#응답-헤더와-이전-버전-호환성)과 아래 동작을 확인했다.

| 경로 | 확인한 동작 |
| --- | --- |
| [Python](../tests/representation.py) | TLS PUT의 `gzip,aws-chunked`에서 gzip만 보존했다. Content-Language와 Expires, 사용자 메타데이터, 범위 GET, HEAD, 요청별 응답 재정의, 특정 버전 복사와 REPLACE를 확인했다. 서명 후 세 헤더를 각각 바꾸면 쓰기가 거부됐다. |
| [JavaScript](../tests/js/sdk.test.mjs) | 단일 PUT에서 서버 복사까지 세 헤더를 유지했다. 기존 접두사·구분자·V1 페이지 이동 시험도 통과했다. |
| [Go](../tests/go/main.go)와 [Java](../tests/java/Hybrid.java) | 전송용 코딩과 본문 코딩이 두 줄로 들어오던 PUT에서 기존 400 오류를 재현했다. 수정 후 Go의 HEAD와 Java의 GET에서 identity, ko-KR과 2030년 만료일을 확인했다. |
| [SigV4 청크 서명](../tests/signed_chunks.py) | 체크섬 트레일러 없이 각 청크를 서명했다. PUT과 UploadPart를 완료하고 압축된 바이트를 대조했다. 헤더 순서나 데이터 변경, 마지막 서명 손상, 마지막 프레임 누락과 추가 바이트를 거부하고 기존 객체와 파트를 보존했다. |
| 보존과 복구 | 23a1c2e에서 만든 객체를 읽고 새 헤더를 포함한 사본을 복구해 DB 키를 교체했다. 현재 행 1개·버전 행 3개·업로드 행 1개에 확장 형식이 있음을 확인했다. 법적 보존을 확인하고 미완료 업로드를 완료했다. 구형 서버에서 확장 레코드의 HEAD는 500이었다. |
| [AWS CLI](../tests/cli_attachments.py) | macOS ARM64에서 1.46.3과 2.44.1 classic의 업로드, 단일 복사, 명시적 REPLACE 분할 복사와 다운로드를 대조했다. 하이브리드 TLS 감사 기록은 각각 80건과 82건이었다. **CLI 1의 기본 분할 복사는 Cache-Control과 Content-Disposition을 모두 보존하지 못했다.** 필요한 값을 REPLACE에 명시한다. |
| [오프라인 CLI](../tests/offline_cli.py) | 네트워크를 격리한 Linux ARM64에서 2.44.1 classic으로 AES256을 요청한 뒤 서버 복사와 다운로드에서 세 헤더와 원문을 확인했다. |

추가 로컬 시험에서는 직접 PUT 한도를 33 MiB로 설정하고 압축한 33,568,751바이트를 8 KiB씩 서명해 올렸다. 전체 GET이 일치했고 종료 프레임이 없는 교체 요청을 거부했다. 빈 객체도 인증된 종료 프레임을 요구했다.

압축과 해제는 클라이언트가 담당한다. 서버는 저장한 바이트를 기준으로 ETag, 체크섬과 범위를 계산한다. 서명된 청크 업로드는 디코딩 길이가 필요하다. [길이 미상 입력](#길이-미상-입력)은 아래 범위에서 확인했다. 임의의 다중 헤더 조합, 모든 프록시의 헤더 재배열과 서명 변형을 검증하지 않았다.

## 두 승인 원장의 중단 시험

[복구 시험](../tests/witness_faults.py)은 임시 디렉터리 두 개를 사용한다. 각 파일과 상위 디렉터리의 fsync 네 지점에서 호출 오류와 호출 직후 프로세스 종료를 각각 주입했다. 여덟 경우 모두 서명 응답이 없었고 같은 요청을 재시도해도 승인되지 않았다. 한 원장의 마지막 파일만 없앤 경우에도 이전 인자로 재발급할 수 없었다.

로컬 소켓에서 응답 수신 측을 닫은 시험에서는 양쪽 원장에 같은 세대가 기록됐다. 새 경로에 고정 해시로 복사한 뒤 서명 키 없이 대조했다. 중첩 경로, 기존 경로, 잘린 파일과 잘못된 기준값을 거부했다. 23a1c2e로 초기화한 원장을 대상으로 세 복사 프로세스가 같은 목적지에 경합했을 때 한 개만 성공했다.

[이전 및 복구 절차](standby.md#승인-원장-이전과-불일치-복구)를 따른다. 파일시스템 호출 오류와 로컬 소켓 중단만 재현했다. 전원 차단, 실제 디스크 두 대의 독립성, 장비 장애, 호스트 간 분할과 자동 전환은 검증하지 않았다.

## 길이 미상 입력

2026-12-17에 임시 인증서와 임시 DB로 검사했다. 91364f1에서 boto3 직접 PUT은 HTTP 411로 실패했다. JavaScript의 WHEN_REQUIRED PUT도 411 또는 연결 종료 오류가 발생했다. 두 경우 모두 새 서버에서 읽은 바이트를 원본과 대조했다. [수신 제한](security.md#길이-미상-요청의-수신-제한)은 HTTPS에서 적용한다.

| 호출 | 확인한 결과 | 남은 차이 |
| --- | --- | --- |
| [boto3](../tests/unknown_length.py) | seek 없는 빈 본문과 11 MiB + 3바이트 직접 PUT, SHA256 및 CRC32 파트, 암호화 사본 복원과 DB 키 교체 후 완료 | 길이를 모르는 단일 요청은 32 MiB까지 |
| [JavaScript 3.1190.0](../tests/js/unknown.mjs) | WHEN_REQUIRED 직접 PUT, 길이 지정 PUT, lib-storage Upload의 262,147 및 11,534,339바이트 왕복 | 기본 직접 PUT은 길이를 생략하면 서버 도달 전에 ERR_HTTP_INVALID_HEADER_VALUE 발생 |
| [Java 비동기](../tests/java/AsyncHybrid.java)와 [Go 전송 관리자](../tests/go/main.go) | 길이 미상 입력을 SDK에서 분할해 업로드하고 읽기 | 두 SDK의 직접 단일 요청은 미검증 |
| [AWS CLI](../tests/cli_attachments.py) | 1.46.3과 2.44.1 classic에서 예상 크기 없이 표준 입력으로 두 크기 모두 업로드하고 원본 대조 | 1.46.3의 기본 멀티파트 복사는 Cache-Control과 Content-Disposition을 모두 보존하지 못한다. 명시적 REPLACE는 통과 |

법적 보존 중인 객체와 완료 전 파트를 사본으로 복원했다. 보존 버전 삭제를 거부했고 복원한 파트를 완료해 바이트를 비교했다. 91364f1도 새 사본에서 객체와 파트 목록을 읽었다. 저장 형식 변경은 없다. SDK 작업 수와 다섯 시나리오의 완료 판정은 유지한다.

격리된 Linux arm64의 [CLI 시험](../tests/offline_cli.py)에서는 표준 입력 17 MiB를 저장했다. GetSessionToken과 AssumeRole로 각각 받은 읽기 자격증명으로 표준 출력 전체를 대조했다. 두 사용자의 삭제 거부와 임시 키 지문을 감사 기록에서 확인했다. 감사 기록 73건에서 X25519MLKEM768을 확인했다. 물리적으로 분리된 장비와 외부 인증 서비스는 이 시험에 포함하지 않았다.

## 전체와 증분 사본 전송 재개

2026-12-17에 임시 암호화 DB와 별도 복구 키를 사용했다. [검증 명령](standby.md#끊긴-전송-재개)은 전체 전송과 64 KiB 블록 증분 모두에 적용한다.

| [인수 시험](../tests/standby_resume.py) | 관측한 결과 |
| --- | --- |
| 수신 강제 종료와 짧은 입력 | 1 MiB, 2 MiB에서 차례로 재개했다. 시간 초과와 여유 공간 부족 후 동일한 체크포인트를 유지했다. |
| 변조와 경쟁 | 다른 세대, 이전 진행 위치의 토큰, 심볼릭 링크, 하드 링크, 손상된 앞부분·부모 사본과 불필요한 꼬리 데이터를 거부했다. |
| 복원 | 2세대 수신 중 1세대를 복원했다. 증분 3,473,662바이트 중단 후 재개 패킷은 1,769,788바이트였다. 최종 사본의 키 교체 후 최신 객체와 보존 버전을 읽고 보존 버전 삭제 거부를 확인했다. SHA256 파트를 완료하고 원본과 대조했다. |
| 이전 도구 | 48819ca의 전송 도구가 완료된 두 세대를 모두 검증했다. 새 재개 토큰과 승인 차단은 구버전에서 사용할 수 없다. |

[네트워크 격리 Linux 시험](../tests/offline_cli.py)에서는 호스트에서 전체·증분 수신을 각각 중단하고 재개했다. 이전 세대를 Linux arm64에서 복원한 뒤 법적 보존, 버킷 속성 조건, 객체 태그와 미완료 파트를 확인했다. [로컬 KMS](../tests/kms_local.py)와 [SoftHSM](../tests/softhsm.py)에서도 두 세대의 중단과 재개를 시험했다. 실물 장비, 전원 차단, 별도 호스트 간 네트워크 단절, 자동 장애 전환과 실시간 S3 복제는 미검증 또는 미지원이다.

[조건부 PUT 경합](../tests/conditional_policy.py)은 12개 요청에 개별 TLS 클라이언트를 사용한다. 경쟁에서 하나만 성공해야 한다. [공유 TLS 컨텍스트의 간헐적 오류](security.md#python-병렬-tls-연결)는 별도 미해결 항목이다. SDK의 119개 작업과 다섯 사용 환경에 새 완료 판정을 추가하지 않았다.

수신 영수증을 원본의 난수와 대조해 일치, 미완료, 한 세대 지연, 한 세대 앞섬과 동일 번호의 해시 차이를 확인했다. 다른 난수·스트림과 변조·절단된 영수증은 거절했다. 보관 중인 이전 DB를 손상시켰을 때는 영수증이 발급되지 않았다.

## 복원 시험 시간 검증

2026-12-17에 임시 데이터로 [사본 생성과 실제 복원 시험](../tests/drill_age.py)을 수행했다. 명령과 시간 단위는 [운영 절차](standby.md#복원-시점과-시험-경과-시간-점검)를 따른다.

| 시험 | 결과 |
| --- | --- |
| 사본·복원·수신 기록 | 정상 조합에서 종료 0을 확인했다. 다른 난수, 변경된 JSON, 심볼릭 링크, 과도한 파일 권한과 검사 시각보다 미래인 복원 기록은 거부했다. |
| 한도 초과 | 사본 경과 시간, 시험 경과 시간과 복원 소요 시간을 각각 검사한다. 한도 초과 및 수신 미완료 시 종료 3과 경보를 확인했다. JSON과 Prometheus 출력을 대조했다. |
| 변경 없는 증분 | 동일한 해시는 세대 번호를 유지했다. 새 생성 기록에 과거 시험 기록을 붙이면 실패했다. 새 시험이 통과한 뒤에도 다음 세대가 도착하면 이전 기준값에 경보가 발생했다. |
| 보존과 키 | 복원본의 원문을 대조하고 법적 보존 버전의 삭제 거부를 확인했다. 잘못된 키로는 복원 성공 기록과 완성 DB를 만들지 않았다. |
| [외부 승인](../tests/promotion.py) | 기한이 지난 기록, 바꿔 넣은 기록과 차단 확인 도중 훼손한 기록을 거부했다. 두 원장을 전진시키지 않았고 유효한 기록으로 기존 경합과 복귀 시험을 통과했다. |
| 구버전 | bffe8e8에서 발급한 수신 영수증을 새 점검 도구로 확인했다. 이전 판독기로 새 영수증도 확인했다. 복원 증거와 승인 조건은 새 도구가 필요하다. |

로컬 KMS 모의 서비스와 SoftHSM에서 두 세대의 실제 복원과 영수증 점검을 수행했다. 호스트 측에서 생성·복원 후 격리된 Linux arm64 컨테이너로 이전 시점을 넘겨 보존, 태그 조건과 미완료 파트도 확인했다. 실제 KMS·HSM 장비, 외부 시간 동기화 장애, 다중 호스트 분할, 서비스 기동과 트래픽 전환까지의 복구 시간은 미검증이다. 119개 SDK 작업과 다섯 도입 시나리오의 완료 판정은 그대로다.

## 복구 시점 간 변경

2026-12-17에 [암호화 사본 두 개를 비교하는 시험](../tests/snapshot_gap.py)을 실행했다. 임시 원본 서버는 계속 쓰기를 허용했고 대기 측은 첫 번째 세대를 수신했다. [비교 절차](standby.md#복구-시점-이후의-변경-확인)는 수신 영수증의 새 난수와 두 생성 기록을 검증한다.

| 확인한 상황 | 관측 결과 |
| --- | --- |
| 변경 없는 증분과 별도 전체 사본 | 모두 변경 행이 없었고 증분은 1세대를 유지했다. |
| 크기가 같은 기존 객체와 파트 교체 | 262,145바이트 중 마지막 바이트를 바꿨다. 현재 객체와 파트에 각각 본문 교체 1건이 표시됐다. 4바이트 파트 추가 후 다음 사본의 신규·교체 파트 본문은 262,149바이트였다. |
| 버전 관리와 Object Lock | 기존 버전의 법적 보존과 COMPLIANCE 기한 변경은 해당 버전 1건, 보호된 새 버전은 추가 1건으로 표시됐다. 버전 태그와 삭제 마커 추가·제거 각 1건도 확인했다. |
| 후속 쓰기와 관측 경계 | 두 번째 사본을 만든 뒤 미완료 업로드를 취소했다. 두 번째 사본은 여전히 파트 두 개를 담았고 이후 새로 만든 사본에서만 기준 파트 제거를 확인했다. |
| 비교 실패 | 이전 난수, 전송 중인 상태, 이미 앞선 수신 세대, 다른 저장소 식별자, 바뀐 생성 기록, 복구 키 불일치, WAL 잔존과 본문 손상 시 정상 보고서를 출력하지 않았다. |
| 관측 도구 | 변경 전후 Prometheus 지표 이름 집합이 같았다. JSON과 지표에 시험한 객체 키와 버전 ID가 노출되지 않았다. |

서로 다른 물리 호스트에서의 지연, 원본을 잃은 뒤 미전송 쓰기의 재구성, 자동 장애 전환은 미검증이다. 이 도구는 운영자용이며 S3 API 검증 건수에 포함하지 않는다.

호환성 시험에서는 `a5a4e1b` 바이너리로 첫 전체 사본을 생성한 뒤 현재 바이너리로 증분을 만들고 대조했다. 법적 보존만 켰을 때는 버전과 암호화 메타데이터가 변경됐고 본문 변경량은 양쪽 모두 0이었다. 로컬 KMS 모의 서버와 SoftHSM에서는 두 번째 세대를 보내기 전에 원본 변경을 검출했다. 물리 장비와 실제 클라우드 계정은 사용하지 않았다. Linux ARM64에서는 네트워크를 차단하고 읽기 전용으로 마운트한 전체·무변경 증분 사본을 비교했다.

## 계획 전환과 사고 복구

2026-12-17에 [정지 원본 인수 시험](../tests/planned_handoff.py)과 [승인·복귀 시험](../tests/promotion.py)을 실행했다. [계획 전환](standby.md#계획-전환-전-마지막-쓰기-확인) 옵션을 사용하면 최종 사본과 중단한 DB를 대조한다. 사고로 원본을 잃은 경우에는 이 검사를 수행할 수 없다. 기존 방식은 운영자가 고정한 복구 지점과 외부 차단을 바탕으로 승인하며 사본 이후의 쓰기 유실을 배제하지 않는다.

| 인수 조건 | 관측 결과 |
| --- | --- |
| 공간과 가용성 | DB 키와 서명 키 없이 원본이 잠긴 상태에서도 임시 공간을 산정했다. WAL 크기를 더했고 과도한 여유 공간을 요구하면 종료 3으로 부족분을 반환했다. 원본이 실행 중이면 실제 검증은 거부했다. |
| 사본 이후의 쓰기 | 별도 복제한 원본에 PUT, 삭제 마커 생성, 법적 보존 해제, 같은 번호의 파트 교체를 각각 성공시켰다. 네 경우 모두 승인 응답과 원장 추가가 없었다. |
| 쓰기 중단과 재개 | [사본 간 변경 시험](../tests/snapshot_gap.py)에서 정상 종료 후 검사를 통과한 DB를 다시 열어 쓴 뒤 같은 사본을 재검사하자 거부했다. |
| 차단 확인 중 장애 | 원본 WAL 생성, 수신 DB 변경, 양쪽 승인 기록 변경과 디렉터리 교체를 하나씩 주입했다. 어느 경우도 새 서명을 전달하지 않았다. [격리한 Linux 컨테이너](../tests/offline_promotion.py)에서는 미완료 전송이 검사 도중 생기면 승인을 보류했다. |
| 키 분리 | 로컬 KMS 모의 서버와 SoftHSM에서 각각 두 번째 수신 세대를 정지한 원본과 대조했다. 원본 검사와 승인에는 별개 Ed25519 키를 사용한 별도 프로세스를 시험했다. 검사 키로 승인 키를 재사용하거나 이전 응답을 재전송하면 거부했다. |
| 응답 유실 | 검사 응답이 유실된 뒤 같은 후보 요청을 재시도해도 앞서 발행된 검사 서명을 받지 않았다. 새 확인과 최종 승인 후에는 같은 전환 요청을 다시 수락하지 않았다. |

두 프로세스는 같은 임시 호스트에서 동작했다. 실제 장치 차단, 서로 다른 호스트의 잠금과 네트워크 단절, 장시간 전환 및 트래픽 재연결은 미검증이다. 이 시험은 SDK별 S3 작업 수에 포함하지 않는다.

분리 시험에서는 검사 서명을 별도 파일에 저장했다. 기존 파일이 있으면 승인을 중단했다. 검사 개인 키를 제거한 뒤 두 공개 키와 독립적으로 고정한 해시로 [검사 서명과 두 승인 원장](standby.md#검사-서명-보관과-사후-대조)을 대조했다. 검사 파일을 수정하고 그 파일의 해시까지 다시 계산해도 서명 검증이 실패했다. 해당 승인이 없는 다른 원장도 거부했다.

#### 전환 기록의 누락과 복구

[프로세스 중단 시험](../tests/planned_handoff.py)에서 검사 파일과 디렉터리를 동기화한 직후 프로세스를 두 차례 종료했다. 하나는 새 요청으로 교체하고 다른 하나는 같은 요청으로 재시도했다. 최종 승인은 한 건이었다. 검사 키를 제거한 뒤 파일 세 개를 대조해 승인 한 건에 대한 검사 두 건과 원장에 연결되지 않은 검사 한 건을 구분했다. 최초 승인 전 원장과 비교하면 세 파일 모두 미연결이었다.

원장 한쪽의 최신 항목 유실, 파일 이름 변경, 링크와 복제본 추가, 여유 공간 부족을 각각 거부했다. 백업 파일 하나를 쓴 시점에 종료한 경로는 복원 근거로 사용하지 못했다. 새 경로로 다시 복사한 세 파일은 검증됐고 미연결 기록을 제거하자 고정 목록과 불일치했다. 로컬 임시 파일 시스템에서 수행한 시험이다. 원격 보관 장치의 삭제 방지와 전원 차단 내구성은 미검증이다.

### 검사 키 교체 후 보존 기록 복원

[계획 전환 인수 시험](../tests/planned_handoff.py)은 사본 2의 실제 로컬 전환에서 교체된 검사 키를 확인했다. 다른 키의 서명은 승인 전에 거부했다. 이후 격리된 두 원장 사본에 새로운 개인 키로 검사한 사본 4의 시험용 승인 기록을 서명해 추가했다. 두 번째 전환은 서명 자료를 합성한 시험으로 실제 서버를 승격하지 않았다.

- 사본 2와 4를 쓰기 세대 2와 3에 각각 연결했다. 교체 경계를 4에서 3으로 옮겨도 두 서명은 유효했지만 고정한 목록 해시와 대조하면 실패했다. 이전 단일 키 목록은 직전 도구와 현재 도구가 같은 결과를 냈다.
- 별도 임시 저장소에서 Boto3와 HTTPS를 사용해 두 원장의 파일 여섯 개와 검사 파일 두 개를 AES256 및 법적 보류 상태로 저장했다. 각 키에 다른 데이터를 쓰고 삭제 마커를 추가한 뒤 서버를 재시작했다. 보류된 버전 여덟 개 모두 직접 삭제가 거부됐다. 버전 ID를 지정해 복구한 두 원장과 검사 기록으로 동일한 목록 해시와 서명을 다시 검증했다.

별도 물리 장치, 검사 키의 현장 배포와 자동 보관은 미검증이다. 기존 API를 결합한 백업·WORM 시험으로 SDK 작업 수는 유지한다.

### 별도 S3로 전환 기록 보관과 복구

[전환 시험](../tests/planned_handoff.py)에서 HTTPS로 연결된 임시 저장소의 Object Lock 버킷에 원장 두 개와 검사 기록을 묶어 저장했다. 보관 도구가 PUT 성공 응답을 받은 직후 버전 ID를 출력하기 전에 프로세스를 종료했다. 로컬 원장을 인자로 주지 않고 고정한 해시로 버전을 다시 찾았다. 같은 입력의 보관을 두 번 더 실행한 뒤 실제 데이터 버전은 하나였다.

| 상황 | 관찰한 결과 |
| --- | --- |
| 현재 버전에 삭제 마커가 있음 | 보류된 과거 버전을 찾아 재사용하고 해당 버전에서 복원했다. |
| 두 번째 데이터 버전에 잘못된 내용을 저장 | 자동 선택과 재업로드를 거부했다. 재시작 후 별도 보존한 최초 버전 ID로 복원했다. |
| 보류 해제, 다른 목록 해시나 버전 지정, 여유 공간 부족 | 복원 대상 디렉터리를 만들지 않았다. 기존 경로 재사용도 거부했다. |
| 일반 reader와 전용 evidence_reader | 일반 reader는 버전 조회와 복원을 거부했다. 전용 계정은 고정한 버전의 본문과 보류를 읽었다. 이후 [복사 시험](#보관-요청의-과부하와-두-번째-서버-복원)에서 같은 버전의 보존 기간 조회도 확인했다. 목록, 다른 경로, 쓰기와 보류 해제는 거부했다. |
| [격리 Linux AWS CLI](../tests/offline_cli.py) | 삭제 마커 뒤의 본문과 법적 보류를 읽고 현재 버전 조회 및 삭제 거부를 감사 기록과 대조했다. |

로컬 프로세스 종료는 서버가 성공 응답을 보낸 뒤의 상황을 재현한다. 원격 장비의 전원 장애와 독립된 사이트 간 통신 단절은 미검증이다. 첨부파일과 데이터레이크 검증 범위는 유지한다. 보관과 복원은 기존 API를 결합한 WORM·백업·수동 전환 시험이며 실시간 HA 또는 신규 SDK 작업으로 계산하지 않는다.

### 보관 전용 계정과 조건부 쓰기

[전환 기록 시험](../tests/planned_handoff.py)은 관리자가 준비한 임시 버킷에서 전용 발급 키로 기존 보관 도구를 실행했다. 두 클라이언트 요청이 같은 키에 동시에 PUT하면 한 건만 저장되고 다른 요청에는 412가 돌아왔다. 관리자가 삭제 마커를 만든 뒤 같은 키에 다시 PUT해도 412였고 최초 버전의 본문과 법적 보류는 유지됐다.

| 검사 | 관찰 결과 |
| --- | --- |
| 쓰기 조건 | If-None-Match, 명시적 SHA256, AES256, 보류 헤더 중 하나라도 없으면 거부했다. 본문이나 키와 맞지 않는 체크섬도 거부했다. |
| 읽기 범위 | 전체 버킷과 상위 경로 조회를 차단했다. 해시 키 뒤에 접미사가 붙은 다른 객체는 지정한 키의 이력에서 제외했다. 버전 ID가 없는 본문 조회도 거부했다. |
| 변경과 삭제 | 삭제, 보류 해제, 태그 변경, 멀티파트 시작과 복사는 거부했다. |
| 경합 후 확인 | 최초 목록이 비어 있었다고 가정한 시험에서 실제 PUT의 412 응답 후 기존 버전 한 건을 검증했다. 데이터 버전이 두 개면 성공으로 처리하지 않았다. |
| [격리 Linux AWS CLI](../tests/offline_cli.py) | GetSessionToken으로 발급한 키의 지문과 감사 기록을 대조했다. 조건부 PUT과 지정 키 목록 조회가 성공했고 조건 없는 PUT, 전체 목록, 삭제는 거부됐다. |

[역할별 회귀](security.md#버킷이-지정된-사용자의-역할-검사)는 허용된 버킷 안에서도 일반 파일에 접근할 수 없는지 확인한다. 보관 도구의 정상 동작은 Boto3로, 임시 등록 계정의 주요 요청은 AWS CLI로 검증했다. 다른 SDK의 전용 계정 거부 시험을 정상 동작 수에 더하지 않았다. 이 결과는 WORM, 백업과 수동 전환에 해당한다. 다중 노드 자동 전환과 원격 매체의 내구성은 미검증이다.

2026-12-17 회귀 검사 중 병렬 업로드의 네 번째 파트에서 TLS 연결이 한 차례 `TLSV1_ALERT_DECODE_ERROR`로 중단됐다. 같은 빌드로 전체 검사를 다시 실행하고 [병렬 쓰기 시험](../tests/parallel_writes.py)을 별도로 세 번 반복했을 때 모두 통과했다. 최초 오류의 원인은 확인하지 못했다.

### 보관 한도와 암호화 복원

2026-12-17 단일 호스트에서 [보관 인수 시험](../tests/planned_handoff.py)과 [격리 Linux CLI 시험](../tests/offline_cli.py)을 실행했다. WORM, 백업 및 수동 전환 시나리오의 추가 조건이다.

| 조건 | 관찰한 결과 |
| --- | --- |
| 한도가 3버전·192바이트인 버킷 | 법적 보류가 설정된 96바이트에 삭제 마커를 붙인 뒤 2버전·96바이트를 사용했다. 96바이트는 사전 점검을 통과했고 97바이트는 거부됐다. |
| 서로 다른 96바이트 동시 등록 두 건 | 한 건만 저장됐다. 거부 지표는 1이었고 기존 키의 재사용은 412로 거부됐다. |
| 암호화된 스냅샷을 별도 키로 복원 | 이전 DB 키는 거부됐다. 복원 후 3버전·192바이트를 다시 계산했고 삭제 마커 뒤의 고정 버전과 보류를 확인했다. |
| 버전 한도와 본문 한도를 별도로 조정 | 3버전·500바이트와 5버전·191바이트 설정에서는 1바이트 등록도 거부됐다. 4버전·193바이트로 늘린 뒤 정확히 1바이트를 추가했다. |
| AWS CLI 2.44.1 임시 키 | 실행 중인 서버에서 9바이트를 한 차례 저장한 뒤 사전 점검의 잔여 버전과 바이트가 모두 0이 됐다. 다른 해시의 등록은 400으로 거부됐다. 권한 거부 403 및 성공 200과 구분해 동일한 임시 키 지문을 감사 기록에서 확인했다. |

[보관 한도](security.md#보관-버킷-등록-한도)는 로컬 운영 기능이다. SDK 작업 수는 그대로다. 다수 계정의 공정한 할당, 대규모 이력 집계 지연, 장기간 운영과 다중 노드에서의 일관성은 미검증이다.

[보관 계정 SDK 시험](../tests/evidence_capacity.py)에서는 Python·JavaScript·Go·Java에 각각 GetSessionToken으로 발급한 임시 키를 제공했다. 네 SDK가 반환한 첫 PUT의 버전 ID를 관리자 목록과 대조하고 본문 및 법적 보류를 다시 읽었다. 같은 키에 대한 재등록은 412, 다른 키의 한도 초과는 400이었다. 각 SDK별로 200·412·400 감사 기록 세 건의 키 지문과 하이브리드 TLS 그룹을 확인했다. STS 발급 호출 자체는 Boto3로 실행했다.

같은 시험을 별도로 실행해 로컬 HTTPS 연결을 예열한 뒤 Boto3로 96바이트씩 순차 등록했다. SQLCipher와 본문 암호화, Object Lock 활성 상태에서 단계마다 새 PUT 40건을 측정했다. 각 단계의 기존 본문 수가 달라 마커 수의 영향만 분리한 실험은 아니다.

| 삭제 마커 | 시작 시 본문 버전 | 중앙값 | p95 |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 1.79 ms | 2.03 ms |
| 1,000 | 40 | 1.86 ms | 2.31 ms |
| 10,000 | 80 | 2.36 ms | 3.04 ms |

10,120버전에서 다른 등록 계정으로 바꿔도 쓰기는 차단됐다. 별도 버킷은 같은 설정으로 두 계정의 쓰기를 허용했다. 전체 시험과 병행한 개발 장비의 관찰값으로 성능 보장이나 처리량 예측에는 사용하지 않는다.

### 보관 요청의 과부하와 두 번째 서버 복원

2026-12-17 임시 데이터로 실행했다. 문서 보관, 백업 및 수동 전환 시나리오의 추가 검증이다. 전체 버킷 복제 API와 자동 장애 전환은 미지원이다.

| 시험 | 확인한 동작 |
| --- | --- |
| [보관 역할과 임시 키](../tests/evidence_capacity.py) | Boto3로 발급한 임시 키를 Python·JavaScript·Java·Go에 전달했다. 네 SDK에서 자동 재시도를 끄고 등록 200, 중복 412, 용량 초과 400, 빈도 초과 503을 실제 응답과 감사 기록에서 대조했다. 버전 ID, 본문, 보류와 TLS 그룹도 확인했다. |
| 계정별 경합 | 장기 키와 임시 키, 서로 다른 AssumeRole 세션 이름이 각각 같은 주체 안에서 경합했다. 분당 1회 설정에서 첫 요청 한 건만 저장됐다. 재발급한 세션으로 다른 버킷에 시도한 PUT과 Boto3 표준 재시도 한 건이 모두 거부됐다. 보류 확인, 다른 계정의 등록과 일반 쓰기는 성공했다. |
| [전환 기록 복사](../tests/planned_handoff.py) | 서로 다른 HTTPS 인증서·암호화 키·계정을 가진 두 로컬 서버를 사용했다. 잘못된 버전, 해시, 보존 기한이 설정된 버전, 보류 미설정, 기간 조회 금지, 잠금 없는 대상과 비밀 키 재사용을 거부했다. |
| 수신 후 응답 유실 | 수신 PUT과 재검증 사이에 복사 프로세스를 중단했다. 예전 목록을 가정한 중복 PUT은 503으로 거부됐고 도구는 75로 종료했다. 같은 입력의 재실행이 기존 버전을 확인해 실제 데이터 버전은 한 건이었다. |
| 원본 중단 후 복원 | 수신 쪽에 삭제 마커를 추가하고 서버를 재시작했다. 원본 서버가 중지된 상태에서 수신 전용 읽기 키와 수신 버전 ID로 원장과 영수증을 복원하고 서명을 검증했다. |

S3 SDK 작업 수에는 변화가 없다. 이 시험에서는 [기한 없는 보류 기록 한 건](standby.md#고정한-전환-기록-한-건을-두-번째-서버로-복사하기)을 복사했다. 실물 사이트 분리, 양쪽의 동시 정책 변경, 장시간 부하, 네트워크 분할, 실제 KMS·HSM 장애는 검증하지 않았다.

**보관 이력과 일반 쓰기의 경합**　[선택 시험](../tests/evidence_contention.py)은 임시 DB에 법적 보류 상태의 4 MiB 본문 16개와 삭제 마커를 쌓고 다른 버킷의 4 KiB 쓰기를 측정한다. 동시 시험은 96바이트 보관 PUT과 일반 PUT 한 쌍을 매번 함께 출발시켰다. 각 구간 40건의 로컬 HTTPS 관찰값이다.

| 경로 | 중앙값 | p95 |
| --- | ---: | ---: |
| 일반 쓰기만 | 1.74 ms | 2.09 ms |
| 보관 요청과 함께 실행한 일반 쓰기 | 2.26 ms | 2.64 ms |
| 일반 요청과 함께 실행한 보관 쓰기 | 2.26 ms | 2.66 ms |

한도에 정확히 도달한 뒤 다음 등록은 거부됐다. 재시작한 뒤 일반 객체의 마지막 본문, 보류 버전 16개의 SHA-256과 보류를 대조했다. 이전 바이너리 `f34afd5`는 새 설정을 거부했다. `puts_per_minute`만 뺀 프로필로 조회한 사용량은 일치했다. 단일 개발 장비의 짧은 시험이므로 지속 처리량과 실제 서비스의 지연을 보장하지 않는다.

```bash
.venv/bin/python tests/evidence_contention.py --previous /path/to/trusted-f34afd5
```

이전 실행 파일이 없으면 `--previous`를 생략한다. 새 프로필의 하위 호환성 대조만 건너뛴다.

**격리 Linux**　AWS CLI 2.44.1의 GetSessionToken 계정으로 조건 없는 요청의 403, 정상 등록 200, 용량 초과 400, 빈도 초과 503을 확인했다. 읽기 계정으로 고정 버전의 보존 기간 조회는 성공했고 버전 ID 없는 조회는 거부됐다. 하이브리드 요청 89건은 S3 작업 종류 수에 합산하지 않는다.

### 기한 있는 기록 복사와 두 서버의 정기 점검

2026-12-17에 macOS ARM64 임시 저장소에서 실행했다. [점검 절차](standby.md#전환-기록의-보존-기한과-정기-점검)는 WORM과 수동 전환 후 기록의 검증에 해당한다.

| 시험 | 관찰 결과 |
| --- | --- |
| [기한을 보존하는 복사](../tests/planned_handoff.py) | 7일 GOVERNANCE 버전을 등록하고 재시도한 뒤 수신 본문 버전은 한 건이었다. 별도 허용이 없는 계정, 기한 없는 기존 사본, 버킷 기본 규칙, 14일 상한을 넘는 30일 요청을 거부했다. |
| 복사 중 원본 변경 | 수신 PUT 검증 직후 관리자 계정으로 원본 COMPLIANCE 기한을 연장했다. 도구는 성공을 보고하지 않았고 재시도해도 수신 버전은 한 건이었다. 관리자가 사본을 같은 기한까지 연장한 뒤 기존 버전으로 확인했다. 같은 시점에 원본 보류를 해제한 시험에서는 재시도도 실패했으며 수신 보류는 유지됐다. |
| [승인 목록 재검증](../tools/evidence_audit.py) | 원본 두 버전과 수신 두 버전의 서명, 해시, 보류와 기한을 확인했다. 10일 경고 설정에서는 두 건 모두 검토 대상으로 분류했다. 승인 해시 불일치와 중복 행은 시작 전에 거부했다. 한 행의 원장 해시가 틀리거나 사본의 모드가 약하면 해당 행만 실패했다. |
| 원본 격리 | 수신 서버를 재시작하고 원본 키를 제거한 뒤 접근할 수 없는 원본 주소로 수신 전용 검사를 통과했다. 사본 하나의 법적 보류를 해제하자 기한이 남아 있어도 한 건만 실패했다. |
| [등록 권한](../tests/evidence_capacity.py) | Boto3, JavaScript, Go, Java와 AWS CLI 2.44.1에서 임시 키로 상한 초과 403 → 6일 COMPLIANCE 200 → 재등록 412 → 용량 초과 400 → 빈도 초과 503을 확인했다. 각 요청의 서버 감사 상태와 키 지문을 대조하고 저장된 기한·모드와 본문, 보류를 다시 읽었다. |
| 권한 회귀 | AssumeRole 세션에서 서명 후 추가한 기한 헤더, 버전 없는 조회, 별도 PutObjectRetention을 거부했다. 상한 미설정 시에는 서명한 기한 지정과 고정 버전 기한 조회도 거부했다. |
| [업그레이드](../tests/evidence_contention.py) | 이전 실행 파일 `55c1fd0`과 `f34afd5`는 지원하지 않는 한도 필드를 거부했다. 해당 필드만 제외한 프로필로 같은 DB의 사용량을 대조했다. 재시작 후 64 MiB 보류 이력과 일반 쓰기 결과가 일치했다. |

```bash
export CUTIE_BIN="$PWD/target/release/cutie-storage"
.venv/bin/python tests/promotion.py
.venv/bin/python tests/evidence_capacity.py --aws-cli /opt/aws-cli/aws
.venv/bin/python tests/evidence_contention.py --previous /opt/previous/cutie-storage
```

AWS CLI가 없으면 `--aws-cli`를 생략한다. macOS AWS CLI 2.44.1에서 기본 전송 경로의 하이브리드 전용 TLS로 `s3 sync`를 실행하면 TLS 협상에 실패했다. classic 전송은 기본 체크섬과 CRC32 지정 모두 성공했다. 각각 감사 이벤트 92건과 91건을 확인했다. 이 제한은 `s3api put-object`로 검사한 등록 권한과 구분한다.

첨부파일은 복사·표준 헤더·동기화, 백업은 restic 복원 및 rclone 201 MiB 복사·복원, 데이터레이크는 DuckDB와 PyIceberg 동시 커밋 후 복원 회귀를 통과했다. WORM 기한이 있는 버킷을 그대로 restic 저장소로 쓰는 동작은 시험하지 않았다. 실제 두 사이트의 가용성, 자동 장애 전환과 일반 버킷 복제는 미검증이다. SDK 공통 성공·권한·오류 검증은 [79/119 작업](s3.md)으로 유지한다.

### 서로 다른 서버의 버전 이력과 restic 복구

2026-12-17에 macOS ARM64에서 임시 디렉터리, 서로 다른 DB 키·인증서와 STS 키를 사용했다. 원격 사이트의 물리적 장애 분리는 확인하지 않았다.

| 시험 | 확인한 결과 |
| --- | --- |
| [복사와 재개](../tests/replicate_versions.py) | 이전 실행 파일 `3f19c15`로 만든 보류 버전을 새 서버에서 읽었다. 한글·공백·기호가 있는 키, 메타데이터와 태그, 빈 본문, 같은 키의 연속 마커, 삭제 후 재등록을 대조했다. PUT과 마커 추가 직후 각각 응답을 잃게 해도 중복을 만들지 않았다. |
| 보존과 충돌 | 승인 이후 바뀐 한도나 이력, 주석, 14일 상한을 넘는 COMPLIANCE 요청, 수신 버전 추가, 보류 해제를 거부했다. 원본이 일반 버전 관리 버킷인 경우도 통과했다. |
| 원본과 수신 서버 중지 | 암호화 스냅샷을 복원하고 DB 키를 다시 교체했다. 새 주소에서 수신 전용 읽기 키로 본문 4개와 마커 3개를 대조했다. 잘못된 체크포인트 해시와 손상된 파일은 거부했다. |
| [전송 경계](../tests/replica_limits.py) | 8 MiB 파트 8개로 만든 64 MiB 보류 본문과 연속 마커 127개를 처리했다. 마지막 로컬 표본에서 계획 1.24초, 적용 8.00초, 검증 3.69초였다. 64 MiB보다 1바이트 큰 입력과 1,025개 이력은 기존 체크포인트를 바꾸지 않았다. |
| [restic 0.20.0](../tests/restic_replica.py) | 최초 백업, 증분, forget과 prune 후 버전·마커 합계는 8→14→23개였다. 두 스냅샷을 각각 복원해 SHA-256으로 대조했다. 원본 종료와 수신 재시작 후 별도 읽기 계정으로 `check --read-data`와 최신 복원을 통과했다. |
| [SDK 권한](../tests/evidence_capacity.py) | Python, JavaScript, Go, Java와 AWS CLI 2.44.1에서 임시 수신 키로 기한 초과 403, 보류된 COMPLIANCE 등록 200, 같은 키 조건 충돌 412, 무조건 쓰기 403을 서버 감사 상태·키 지문과 대조했다. |

[실행 방법](../CONTRIBUTING.md#버전-이력-복사-시험)과 [작업 절차](replication.md)를 참조한다. restic 시험에서는 버전 관리된 일반 원본과 기본 기한이 없는 Object Lock 수신 버킷을 사용했다. 수신 쪽은 다른 작성자가 없는 상태에서 `--no-lock`을 사용했다. restic이 임시 잠금 파일까지 장기 보존하는 버킷에 직접 쓰는 상황은 검증하지 않았다.

SDK 공통 79/119, Python 83/119를 유지한다. 오류만 확인한 작업은 Python 36개, JavaScript 35개, Java 33개, Go 34개다. 직접 확인하지 못한 작업은 각각 0개, 5개, 7개, 6개다. [세부 표](s3.md)에 따른 분류이며 도구의 GET과 PUT 반복은 새로운 SDK 작업으로 세지 않는다. 자동 복제 설정, 실시간 변경 전달, 외부 장비의 쓰기 차단과 장애 전환은 남아 있다.

### 보존 버전의 멀티파트 복구

2026-12-17 단일 호스트에 독립 HTTPS 서버 두 개와 임시 암호화 DB를 만들었다. [인수 시험](../tests/replica_multipart.py)은 이전 커밋 `872aa62`의 도구가 완료한 단일 PUT 기록을 읽고 같은 키에 큰 버전을 추가했다.

| 검증 조건 | 관측 결과 |
| --- | --- |
| 33 MiB, 5파트 | 생성 직후 응답을 잃으면 중복 생성을 막았다. 기록에 없는 ID는 관리자가 직접 확인해 중단했다. 파트 변경 후 재개와 기존 취소 승인은 거부됐다. 새 승인으로 중단하고 응답을 잃어도 같은 승인으로 정리했다. |
| 같은 키의 연속 대형 버전 | 추가 두 버전 중 첫 버전에서 2파트 후 멈췄다. 3파트를 더 보낸 뒤 다음 업로드를 열지 않고 멈췄다. 재개 후 최종 메타데이터와 총 4개 버전을 확인했다. |
| 300 MiB, 38파트와 512 MiB, 64파트 | 임시 키 갱신, 파트 응답 유실 후 재전송, 완료 응답 유실 후 중복 방지, 본문 SHA-256, 합성 체크섬, COMPLIANCE와 법적 보류를 확인했다. 두 서버를 종료하고 스냅샷을 복원해 DB 키 교체 후 별도 읽기 키로 2개 버전을 검증했다. |
| 수신 역할 | 다른 사용자에게 업로드가 보이지 않았고 조회·교체·완료·중단 요청을 거부했다. 14일 상한에서 17일 기한, AES256 누락, CRC32 생성, 조건·합성 체크섬 누락과 If-Match 별표도 거부했다. |

512 MiB 원본을 준비할 때 테스트 클라이언트의 15초 읽기 제한으로 완료 응답을 놓쳤다. 원본 준비용 클라이언트의 제한을 90초로 늘려 재시험했다. 복사 도구의 30초 읽기 제한은 유지했다. 운영 디스크의 완료 지연은 별도 측정이 필요하다.

재시작 시험에서 기본 설정과 잠금 없는 버킷은 생성을 거부했다. 파트를 저장한 후 옵션을 끄거나 보존 한도를 14일에서 2일로 줄이면 4일 기한의 완료 요청을 거부하고 파트를 보존했다. 원래 정책을 복구한 뒤 같은 ID로 완료했다. AWS CLI 2.44.1의 임시 키로 5 MiB와 4바이트 두 파트를 보내 목록과 합성 체크섬, 무조건 완료 거부, 조건부 완료와 별도 업로드 중단을 대조했다.

기본 설정에서 네 SDK와 세 자격 증명 방식의 거부 8,040건을 별도 검증했다. 복사 도구가 사용하는 기존 작업을 중복 집계하지 않는다. 첨부파일·WORM·백업의 단일 호스트 복구 증거다. 데이터레이크의 동시 변경, 장거리 회선 단절, 다중 노드 HA와 실물 HSM은 이 시험의 범위 밖이다.

**768 MiB 상한 추가 시험**　2026-12-17 두 서버에 `CUTIE_MULTIPART_MIB=768`을 지정한 격리 시험에서 처음에는 암호화된 96파트의 완료 응답 대기가 30초를 넘었다. 멀티파트 복사에 한해 수신 측 읽기 제한을 120초로 조정하고 다시 실행했다. 마지막 완료 응답을 버린 후에도 재전송이나 중복 버전 없이 본문과 합성 SHA-256을 대조했다. 원본과 수신 서버 종료 후 스냅샷을 복원하고 키를 교체한 뒤 보류와 COMPLIANCE가 있는 버전을 포함해 두 버전 모두 검증했다. 운영 성능 보장치는 아니다.

### 수신 공간과 파트 경합

2026-12-17~18 임시 HTTPS 서버 두 개와 암호화된 DB로 점검했다. 이전 버전은 `9e118dc`다.

| 시나리오 | 검증 결과와 한계 |
| --- | --- |
| 첨부파일 | [동시 요청 시험](../tests/replica_multipart.py)에서 미완료 업로드 2개, 파트 총 16바이트로 설정했다. 동시 생성 6건 중 2건이 성공했다. 별도 세션에서 10바이트씩 동시에 보내 한 건만 허용했다. 다른 버킷에서 16바이트를 독립적으로 저장했다. |
| WORM | 예비 공간을 의도적으로 크게 잡아 HTTP 503을 유도했다. 신규 파트와 기존 파트 덮어쓰기를 모두 거부하고 최초 체크섬을 보존했다. 보존 상한을 복원한 뒤 같은 업로드를 완료했다. 실제 디스크를 가득 채운 시험은 아니다. |
| 백업 | 33 MiB, 300 MiB, 512 MiB에서 수신 계획을 승인하고 2파트까지 기록했다. 응답 유실 후 수신 서버에 3파트가 있어도 확인한 2파트만 재사용했다. 완료 응답을 잃은 버전은 재검증 후 새 쓰기 예산에서 제외했다. 스냅샷 복원과 DB 키 교체 후 별도 읽기 계정으로 검증했다. |
| 데이터레이크 | DuckDB와 PyIceberg 동시 커밋·복원 회귀를 통과했다. 쓰기가 계속되는 여러 테이블의 일관된 복구 시점은 미검증이다. |
| HA | [복사 지연 점검](../tests/replicate_versions.py)에서 미확정 4건 중 마커 2건과 본문 합계 5바이트를 확인했다. 파트에 접근할 수 없는 읽기 전용 임시 키로도 미확정 33 MiB를 확인했다. 복사 후 원본과 확정 이력 해시가 일치했다. 원본을 종료한 다음 7건을 복원해 확정 이력 해시를 다시 대조했다. 사이트 장애, 실시간 복제와 자동 전환 시험은 남아 있다. |

[업그레이드와 롤백](../tests/replica_capacity.py)에서 이전 서버가 만든 미완료 파트가 새 서버의 한도에 반영됐다. 마커, 빈 본문, 64 MiB 단일 PUT과 1바이트를 섞은 합성 계획은 수신 PUT 한도가 32 MiB일 때 거부되고 64 MiB에서 통과했다. 새 필드를 제외한 이전 프로필과 실행 파일로 되돌려 교체한 파트의 체크섬과 기존 보류 버전을 확인했다.

[SDK별 복사 권한 시험](../tests/evidence_capacity.py)의 JavaScript·Go·Java는 임시 키로 생성, 목록 두 종류, 파트, 완료와 중단을 실행했다. 보존 상한 초과와 조건 없는 완료는 403을 확인했다. 요청별 상태와 발급 키 지문을 감사 기록에서 대조했다. Boto3와 AWS CLI 2.44.1은 [별도 시험](../tests/replica_multipart.py)으로 확인했다. 기본 프로필의 4개 SDK와 3가지 인증 방식에서 권한 거부 8,040건을 확인했다. 기존 작업을 다른 계정으로 호출한 결과이므로 공통 검증 수는 79/119, Python은 83/119를 유지한다.

## 새 버전 추적과 복구 기록

2026-12-18, macOS ARM64 한 대에서 분리된 두 HTTPS 프로세스와 임시 데이터를 사용했다. [반복 복사 절차](replication.md#새-버전과-삭제-마커-따라가기)는 원본이 기존 버전을 유지하고 수신 범위에 다른 작성자가 없는 경우에 한한다.

| 환경 | 이번에 확인한 동작 | 남은 검증 |
| --- | --- | --- |
| 사내 첨부파일 | [전송 중 추가](../tests/replica_follow.py)로 같은 키의 삭제 마커 2개와 새 본문, 정렬 순서가 앞선 다른 키를 넣었다. 첫 회차의 미확정 4건은 마커 2개와 본문 17바이트였다. 다음 회차에 이력 6개와 최신 본문을 확인했다. | 실제 사용자 트래픽에서 대역폭과 지연 |
| WORM | 이전 버전의 보류 해제와 물리 삭제, 손상된 복구 기록, 승인 시점보다 오래된 작업 기록을 거부했다. 원본 종료 후 DB 키를 교체한 초기 스냅샷에서 본문과 보류를 읽었다. 나중에 발급한 해시는 같은 사본에서 거부했다. | 외부 키 장비, 운영자 권한 분리와 장기 보존 |
| 백업 | [restic 0.20.0](../tests/restic_replica.py)의 초기 백업, 증분, 정리 후 이력 8·14·23건을 회차당 최대 3개씩 3·2·3회에 걸쳐 확정했다. 원본을 끄고 수신 서버를 재시작한 뒤 보관한 마지막 기록으로 전체 데이터 검사와 읽기 전용 복원을 통과했다. [33 MiB 멀티파트](../tests/replica_multipart.py)는 미완료 두 회차에서 복구 기록을 발행하지 않았다. | 다른 백업 제품과 원격 매체 복구 |
| 데이터레이크·AI | [목록 조회](../tests/replica_pages.py)에서 쓰기 영수증 1,024건과 순서를 대조했다. 같은 입력에 이전 도구 aef718a는 단건 요청 1,024회(4.960초), 변경 후에는 묶음 4회와 단건 5회(0.106초)였다. 페이지 경계의 혼합 이력, 잘못된 커서와 중복도 검사했다. | 단일 목록 조회 표본이다. 대형 본문 전송, Spark 작업과 분산 카탈로그 성능은 포함하지 않는다. |
| HA | 응답이 사라진 PUT과 마커 생성 뒤 중복 없이 재개했다. [지연 점검](../tools/replica_health.py)은 오래된 대조, 미래 시각과 복구 이력 불일치를 거부했다. 회차 사이 양쪽 임시 키를 교체하고 감사 기록에서 수신 키 두 개를 확인했다. | 별도 호스트 장애, 서버 내장 복제 규칙, 자동 승격과 실제 복구 목표 |

[경계 시험](../tests/replica_limits.py)에서는 64 MiB 보류 본문 하나와 삭제 마커 2,047개를 대조했다. 기존 128건에 1,024건을 계획 승인으로, 896건을 반복 모드로 추가했다. 양쪽 대조와 수신 전용 검사 결과가 일치했다. 2,049번째 항목을 거부하고 기존 기록을 보존했다. 기본 한도는 1,024개이며 긴 키와 메타데이터가 많으면 16 MiB 기록 한도에 먼저 도달할 수 있다. 이전 도구는 확장된 범위를 처리할 수 없다.

[SDK 표](s3.md)의 119개 중 Python은 83개, JavaScript·Java·Go는 각각 79개, 공통은 79개다. 네 SDK의 기본 권한 거부 시험 8,040건과 별도 임시 계정의 멀티파트 권한을 확인했다. 외부 도구에서 여러 API를 조합한 복사는 S3 복제 설정 API의 성공으로 집계하지 않았다. SoftHSM과 로컬 KMS 대역을 사용했으며 실물 장비와 외부 KMS는 미검증이다.

## 수신 중단과 서명 검증

2026-12-18에 macOS ARM64 한 대의 임시 HTTPS 서버와 독립 검증 프로세스에서 시험했다. [운영 절차](replication.md#분리된-호스트에서-서명-확인하기)와 [시험 명령](../CONTRIBUTING.md#버전-이력-복사-시험)을 따른다.

| 환경 | 확인한 동작 | 남은 검증 |
| --- | --- | --- |
| 애플리케이션 첨부파일 | [복사 중 서명 키 교체](../tests/replica_follow.py)로 새 쓰기가 이미 성공한 상황에서 보고서 발행이 중단됐다. 새 공개 키로 재검사해 추가 쓰기 0건과 동일 키의 버전 수를 대조했다. | 실제 고객의 키 배포와 폐기 절차 |
| 문서·WORM | 복사와 복원에 별도 Ed25519 키를 썼다. 서명 없는 입력, 변경된 개수, 잘못된 공개 키·복원 해시·접두사·복원 주소를 거부했다. [오프라인 검증](../tests/offline_reports.py)에서 프로세스 네 개 중 한 개만 같은 난수를 수락했다. | 감시 원장의 별도 매체 보관과 관리 권한 분리 |
| 백업 | [멀티파트](../tests/replica_multipart.py) 중 읽기 전용 임시 키로 33 MiB 미확정 이력을 서명하고 감시 프로세스가 경보를 반환했다. 768 MiB 96파트 시험에서는 임시 원본을 제거한 뒤 수신 서버 가동 중과 종료 후에 각각 스냅샷을 만들었다. 직전 양쪽 가동 시험은 공간이 1,520,905,416바이트 부족해 거부됐다. 여유 공간 약 19 GiB에서 양쪽 가동 시험도 통과했다. 세 사본 모두 복원과 DB 키 교체 후 보존 조건과 SHA-256을 확인했다. | 대용량 다중 객체와 실제 스토리지 장비의 여유 공간, 복원 시간 측정. 19 GiB는 시험 시작 시 관측값이다. |
| 데이터레이크·AI | 기존 버전과 마커를 키별로 대조하고, 복구한 이력의 해시가 재개 전 원본 이력과 일치하는지 확인했다. | 분산 카탈로그와 객체 이력의 동일 시점 복원, Spark 부하 |
| 다중 노드 HA | [수신 종료 시험](../tests/replica_follow.py)에서 보류된 PUT 직후 응답을 기록하기 전에 수신 프로세스를 강제 종료했다. 재시도 한도가 끝난 뒤 원본에 30건을 추가했다. 같은 주소로 재기동하고 임시 키를 다시 발급했다. 미확정 31건이 23·15·7·0건으로 줄었고 마지막에만 새 복구 해시를 발행했다. 본문 25개와 마커 6개, 최초 보류와 최신 본문을 확인했다. | 장기 망 단절과 다른 장비의 장애, 이중 쓰기 방지 및 자동 승격 |

이 결과는 복제 규칙 도입 전 외부 복사 도구의 시험이다. [SDK별 119개 작업](s3.md) 중 성공·권한·오류를 모두 확인한 범위는 Python 83개, JavaScript·Java·Go 각 79개다. 오류만 반환하는 S3 복제 규칙 API는 성공에 포함하지 않는다.

같은 회차에서 기본·GetSessionToken·AssumeRole 자격 증명과 역할별 권한 거부 8,040건, AWS CLI의 하이브리드 전송과 기본 경로, DuckDB·PyIceberg의 사본 조회, restic의 두 번째 백업 복원과 rclone 201 MiB 전송도 통과했다. SoftHSM과 로컬 KMS 대역에서 키 교체와 복구를 확인했다. 오프라인 보고서 시험은 Python 3.13과 3.14에서 외부 모듈 로딩을 끄고 수행했다. 실물 HSM과 외부 KMS, 실제 분리망을 사용하지 않았다.

## 복제 규칙과 실제 전송

2026-12-18 · [119개 작업별 표](s3.md)에서 네 SDK 공통으로 성공·권한·오류를 확인한 작업은 79개에서 82개로 늘었다. 새 작업은 PutBucketReplication, GetBucketReplication, DeleteBucketReplication이다. [규칙 지원 범위](replication.md#s3-복제-규칙으로-전송-제어하기)는 단일 접두사와 별도 작업자에 한정한다.

| SDK | 성공·권한·오류 | 오류만 확인 | 미검증 |
| --- | ---: | ---: | ---: |
| Python | 86 | 33 | 0 |
| JavaScript | 82 | 32 | 5 |
| Java | 82 | 30 | 7 |
| Go | 82 | 31 | 6 |

네 SDK에서 규칙의 등록, 조회 값, 삭제 후 부재 오류를 대조했다. AWS CLI 2.44.1의 기본 경로, classic과 classic CRC32 시험에서 V2 규칙을 왕복했다. 두 classic 실행에서 하이브리드 TLS를 확인했다. [권한 거부 8,388건](security.md#버킷이-지정된-사용자의-역할-검사)은 네 SDK와 세 인증 방식의 합계다. 작업 수에 중복 가산하지 않았다.

| 시나리오 | 격리한 로컬 서버의 실측 | 남은 차이 |
| --- | --- | --- |
| 첨부파일 | [규칙 시험](../tests/replication_worker.py)에서 역할·접두사·대상이 틀리면 쓰기 전에 중단했다. 전송 중 규칙을 삭제한 뒤 다음 쓰기와 복구 시점 발행을 막고 재등록 후 본문 3개와 마커 1개를 대조했다. | 진행 중인 요청 취소, 다중 규칙, 태그 필터 |
| 문서·WORM | 이전 빌드 `8800c11`의 법적 보류 객체를 복사했다. 암호화한 원본을 복원하고 DB 키를 바꿔도 규칙을 읽었다. 별도 [손상 시험](../tests/replication.py)에서 잘못된 규칙으로 기동이 차단됐다. | 실물 KMS·HSM 및 분리된 관리 조직에서의 키 복구 |
| 백업 | [멀티파트](../tests/replica_multipart.py) 33 MiB·768 MiB에서 규칙 비활성화 시 두 파트만 남았다. 재개 후 768 MiB 96파트의 원본을 제거하고 수신 사본으로 키 교체와 해시 확인을 마쳤다. [restic](../tests/restic_replica.py) 추적은 원본 종료 후 두 시점을 복구했다. | 대규모 저장소의 복원 시간, 상용 백업 클라이언트 |
| 데이터레이크·AI | 독립 회귀에서 DuckDB 100만 행과 PyIceberg 동시 커밋 후 세 시점을 복원했다. | 규칙 기반 복제 시 카탈로그와 파일의 일관성, Spark |
| 고가용성 | [수신 프로세스 종료](../tests/replica_follow.py) 후 규칙을 확인하며 미확정 31건을 네 차례로 나눠 복구했다. 서명된 지연 보고서의 역할이 다르면 난수를 소비하지 않고 거부했다. | 독립 사이트 장애, 쓰기 차단과 자동 승격, RPO·RTO 보장 |

[실행 방법](../CONTRIBUTING.md#버전-이력-복사-시험)에 따라 임시 데이터로 재현한다. 루프백 KMS, SoftHSM, 오프라인 라이선스 고지 재생성 및 이미지 반입 사전 검사를 통과했다. 로컬 Docker 서버는 8초 안에 응답하지 않아 이번 로컬 시험에서 컨테이너 기동을 확인하지 못했다.

## 복제 지연과 독립 복원 검증

2026-12-18 · 복사 작업자가 중단되거나 이력 파일이 과거로 돌아간 경우를 시험했다. [읽기 전용 점검](replication.md#이전-복구-시점과-지연-한도-확인)은 원본과 사본의 이력을 확인한다. 감시 호스트는 S3 키 없이 서명된 보고서를 검증한다. 이 시험은 [SDK 표](s3.md)의 성공 작업을 추가하지 않는다. 기준 119개 중 네 SDK 공통 82개, Python 86개이며 권한 거부 8,388건을 다시 확인했다.

| 시나리오 | 이번에 재현한 결과 | 남은 검증 |
| --- | --- | --- |
| 첨부파일 | [미완료 멀티파트](../tests/replica_multipart.py)에서 33 MiB 본문의 파트 두 개를 전송한 후 읽기 전용 STS 계정으로 확인했다. 바이트 한도를 전체 크기보다 1 작게 지정하면 경보를 발행하고 같은 크기까지 허용하면 정상으로 복귀했다. 이력은 바뀌지 않았다. | 클라이언트별 장기 업로드 지연 분포 |
| 문서·WORM | 이전 버전 `cf5d1b6`의 법적 보류 객체를 이전하고 암호화 복원 및 DB 키 교체를 확인했다. 독립적으로 고정한 시점보다 이전인 이력은 거부했다. | 실제 사이트별 시계 관리와 실물 HSM 복구 |
| 백업 | [복사 시험](../tests/replica_follow.py)에서 작업자·읽기 전용 점검자·복원 담당자의 세 서명과, 작업자 없이 두 서명만으로도 복구 시점을 대조했다. 이전 도구로 시작한 300 MiB 38파트 전송과 restic 두 시점 복원도 통과했다. | 대규모 백업 제품의 보존 정책 및 실제 반출 절차 |
| 데이터레이크·AI | 별도 회귀에서 DuckDB 100만 행과 동시 커밋을 거친 PyIceberg의 세 시점 복원을 재확인했다. | 스캔 중 변경되는 카탈로그와 여러 객체의 동일 시점 복구 |
| 고가용성 | 수신 프로세스 종료 후 미확정 31건을 네 차례에 복구했다. 미확정 4행 중 마커 2개, 본문 17바이트의 개별 한도와 과거 이력 거부를 확인했다. | 실제 네트워크 분단, 양쪽 쓰기 방지와 자동 장애 전환 |

[오프라인 검사](offline.md#복제-감시-도구-업그레이드)에서 node_exporter 1.13.1을 루프백으로 실행해 실제 지표 10개의 정상·경보·복구를 확인했다. promtool 3.17.0으로 텍스트 형식과 규칙 5개, 지표 누락과 시간 경과를 포함한 [규칙 시험](replication-alerts.test.yml)을 검증했다. 실제 알림 전달, 장기 수집과 감시 서버 장애는 미검증이다.

루프백 KMS와 SoftHSM, 이미지 반입 사전 검사, 네트워크 없이 생성한 라이선스 고지 대조를 통과했다. 로컬 Docker는 8초 안에 응답하지 않아 로컬 컨테이너 기동은 확인하지 못했다.

## 작업자 이력 유실과 승인된 재처리

2026-12-18 · [감시 호스트 보관](replication.md#감시-호스트에-복구-이력-별도-보관)을 켜고 작업자와 점검자의 독립 서명을 확인했다. 감시 호스트에 이력을 보관한 뒤 임시 작업자의 이력 디렉터리와 복구 시점 디렉터리를 모두 제거했다. 수신 사본과 복구 키는 유지했다.

| 도입 시나리오 | 확인한 결과 | 남은 검증 |
| --- | --- | --- |
| 첨부파일 | [계획 승인 시험](../tests/replication_worker.py)에서 기준 해시를 생략하거나 바꾸면 쓰기 전에 실패했다. 승인된 버전 하나를 복사한 후 같은 승인을 거부했다. 33 MiB 멀티파트에서는 기준을 빼면 수신 용량 승인도 달라졌다. | 서로 다른 작업자 사이의 실행 권한 위임과 승인 취소 |
| 문서·WORM | [시점별 복원](../tests/replica_follow.py)에서 최신 6행 중 처음 1행만 내보냈다. 원본 종료 후 수신 스냅샷을 복원하고 DB 키를 바꿔 보류된 본문과 이력 해시를 대조했다. | 실물 키 장비 유실, 관리 주체별 장기 보존 |
| 백업 | [restic 0.20.0](../tests/restic_replica.py)으로 최초·증분·정리 후 세 시점을 독립 보관했다. 작업자 이력을 제거하고 수신 서버를 재기동한 뒤 최신 시점을 내보내 전체 검사와 읽기 전용 복원에 성공했다. [멀티파트](../tests/replica_multipart.py)는 이전 도구로 시작한 300 MiB 38파트 및 규칙 기반 768 MiB 96파트를 복원했다. | 수신 본문과 별도 이력의 동시 유실, 대규모 저장소에서 매체 교체 |
| 데이터레이크·AI | 별도 회귀로 DuckDB 100만 행 및 PyIceberg 동시 커밋 후 세 시점을 다시 읽었다. | 카탈로그를 포함한 일관된 시점의 독립 반출과 복원 |
| 고가용성 | [보관 시험](../tests/offline_archive.py)에서 4개 경쟁 후보 중 하나만 반영됐다. 동기화 직후 다섯 지점에서 프로세스를 종료하고 재시도했다. 공간 부족과 개수 제한은 이전 해시를 보존했다. 별도 수신 장애 시험에서는 미확정 31건을 네 번에 나누어 복구했다. | 실제 전원 차단, 호스트 간 네트워크 분단, 자동 승격 |

이력 보관과 반출은 S3 호출 수에 추가하지 않는다. [119개 작업](s3.md) 중 공통 82개, Python 86개를 유지한다. 네 SDK와 세 인증 방식의 권한 거부 8,388건을 재검사했다. 루프백 KMS, SoftHSM, 오프라인 라이선스 고지와 이미지 반입 사전 검사도 통과했다. 로컬 Docker 서버는 8초 안에 응답하지 않아 로컬 컨테이너 기동을 확인하지 못했다.

## 버킷 분석과 설정 검증

2026-12-18 · [119개 작업](s3.md) 중 Python 96개, JavaScript·Java·Go 각각 92개에서 성공 응답, 역할별 거부와 관리자 오류를 확인했다. 공통 작업은 82개에서 92개로 늘었다. [인증 방식 세 가지와 역할별 검증](security.md#버킷이-지정된-사용자의-역할-검사)에서 403 응답 9,588건을 감사 로그와 대조했다.

- [분석 설정 4개](../tests/bucket_analytics.py)는 현재 객체의 접두사별 사용량, 관리자 콘솔, 승인된 로컬 버킷 CSV, 페이지 경계와 재시작을 확인했다. 자동 계층 이동과 비용 최적화 추천은 제공하지 않는다.
- [웹사이트 설정 3개](../tests/bucket_website.py)는 비공개 인덱스 문서의 저장·조회·설정 삭제를 확인했다. 익명 요청은 계속 거부한다.
- [기본 설정 3개](../tests/bucket_controls.py)는 STANDARD, BucketOwner, Suspended만 적용할 수 있다. 다른 계층, 요청자 과금과 가속 활성화를 요청하면 501을 반환한다.

나머지 27개 중 4개는 Python에만 있는 이전 수명주기·알림 호출이다. 나머지 23개는 메타데이터 테이블 9개, 지능형 계층 4개, 디렉터리 버킷 3개, ACL 변경 2개, 복원·Select·토렌트·암호화 갱신·Object Lambda 응답 각 1개다. 이 표는 SDK 작업 단위의 시험이다. 다섯 도입 환경에 필요한 실장비 검증과 다중 호스트 장애 전환 시험은 별도로 남아 있다.
