# stripe-v1 파일 엔진

실험용 단일 호스트 엔진이다. 실행 중 SQLite를 열지 않는다. 기본 엔진은 그대로 유지된다. 기존 데이터 디렉터리에 새 설정을 덮어쓰지 않는다. 운영 데이터에 적용하기 전에 격리한 환경에서 복구를 검증한다.

## 적용 조건

| 영역 | 지원 범위 |
| --- | --- |
| 접근 | 관리자 전용 HTTPS, SigV4, 기존 요청 감사 기록과 헬스체크 |
| 버킷 | CreateBucket, HeadBucket, ListBuckets, DeleteBucket |
| 객체 | PutObject, GetObject, HeadObject, DeleteObject, ListObjectsV2. 단일 범위 읽기, 조건부 쓰기, 사용자 메타데이터, 주요 응답 헤더, 접두사 및 목록 페이지 처리 |
| 멀티파트 | CreateMultipartUpload, UploadPart, ListParts, CompleteMultipartUpload, AbortMultipartUpload. 파트별 CRC32 또는 SHA256 검증. 완료 요청의 전체 체크섬 지정은 지원하지 않는다 |
| 제한 | 단일 PUT과 파트는 기본 32 MiB, 각각 CUTIE_PUT_MIB와 CUTIE_PART_MIB로 최대 768 MiB. 최대 10,000파트, 마지막을 제외한 파트는 최소 5 MiB. 완료 시 본문을 다시 합치지 않는다 |
| 미지원 | 버전 관리, 보존과 법적 보류, 사용자별 접근 제어, 버킷 정책, 복제, CopyObject, 구분자 목록, 콘솔, 기존 SQLCipher 백업·키 교체 명령, 다중 호스트 자동 전환 |

모든 옵션 조합을 검증하지 않았다. 일반적인 S3 앱도 지원 범위 밖의 호출을 할 수 있다. [기본 엔진 시험](s3.md)의 수치는 적용되지 않는다.

## 초기화

같은 호스트에서 독립적으로 장애가 발생하는 세 개의 파일시스템과 별도 카탈로그 저장소를 준비한다. 기존 디렉터리와 겹치지 않게 각각 비어 있는 전용 하위 디렉터리를 만들고 서비스 계정만 접근하게 한다. 세 경로가 같은 물리 디스크에 있어도 프로그램은 이를 구별하지 못한다. 마운트 상태와 장치 식별자를 직접 확인한다.

보안 프로필 예시에서 인증서, 개인 키, 32바이트 난수 키 파일은 운영자가 별도로 준비한다. 키는 외부에 안전하게 백업한다. 다른 시스템에서 사용하는 키를 재사용하지 않는다.

```json
{
  "certificate": "/run/cutie/cert.pem",
  "private_key": "/run/cutie/private.pem",
  "db_key_file": "/run/cutie/stripe.key",
  "hybrid_only": false,
  "users": [],
  "protected_buckets": []
}
```

```sh
export CUTIE_ENGINE=stripe-v1
export CUTIE_DATA=/srv/cutie/catalog
export CUTIE_VOLUMES='["/mnt/disk1/cutie","/mnt/disk2/cutie","/mnt/disk3/cutie"]'
export CUTIE_SECURITY_FILE=/run/cutie/stripe.json
export CUTIE_BIND=127.0.0.1:9000
# 새 저장소에서 한 번만 실행한다.
cutie-storage --init-stripes
# CUTIE_ACCESS_KEY와 CUTIE_SECRET_KEY는 서비스 관리자가 별도로 주입한다.
cutie-storage
```

볼륨 순서와 카탈로그 ID를 확인한다. 역할, 보호 버킷, 기존 쓰기 제어, 용량 예약 등 지원하지 않는 설정이 있으면 시작을 거부한다. 기존 정책을 제거해서 전환하지 않는다. 사용량과 남은 공간을 카탈로그 및 볼륨별로 감시한다.

## 쓰기와 복구

본문을 최대 4 MiB로 나눠 AES-256-GCM으로 암호화한다. 암호문을 두 조각으로 나눈 뒤 두 조각을 XOR한 복구 조각을 추가한다. 조각마다 SHA-256을 대조하고 복구 시 인증 태그까지 확인한다. 조각 파일과 파트 목록을 동기화한 후 버킷 카탈로그를 원자적으로 교체한다. 요청이 중단되면 이전 객체가 남거나 새 객체가 이미 게시됐을 수 있다. 재시도 전에 HEAD와 조건부 요청으로 확인한다.

카탈로그는 버킷별 암호화 파일과 파트 목록을 포함한다. 객체 키는 파일 경로에 사용하지 않는다. 버킷 이름과 파일 크기는 파일시스템에서 보인다. 버킷 단위로 목록을 읽고 갱신하며 레코드 하나의 직렬화 상한은 64 MiB다. 객체가 많거나 동시 쓰기가 많은 경우 처리량과 메모리 사용을 별도로 측정한다. 데이터 파일의 공간은 원본의 약 1.5배에 파일시스템 비용과 임시 공간이 추가된다.

- 개별 조각 하나가 손상되면 GET으로 읽은 범위에서 복구를 시도한다. 두 조각이 손상된 페이지는 읽기를 중단한다. 스트림 도중 문제가 생기면 응답이 끊길 수 있으므로 길이와 체크섬을 대조한다.
- 한 볼륨을 잃으면 해당 위치에 빈 디렉터리가 있을 때 남은 두 볼륨으로 읽기 전용 기동이 가능하다. 경로가 없거나 잘못된 볼륨 표식이 있으면 기동하지 않는다. 장치 I/O가 멈춘 상황에서 응답 시간을 보장하지 않는다.
- 서버를 정지하고 교체 장치의 마운트를 확인한다. 같은 순번에 빈 전용 디렉터리를 지정한 후 `cutie-storage --rebuild-stripe`를 실행한다. 중단 후 표식이 이미 생성됐다면 `cutie-storage --scrub-stripes`로 다시 검사하고 복구한다. 복구가 완료되기 전에 운영 쓰기를 재개하지 않는다.
- 삭제, 덮어쓰기, 업로드 중단, 실패한 조건부 쓰기로 참조되지 않는 파일이 남을 수 있다. 정지 상태에서 `cutie-storage --scrub-stripes`로 전체 본문과 미완료 파트를 확인한다. 검증된 백업을 확보하고 현재 카탈로그와 볼륨이 같은 시점인지 확인한 뒤 `cutie-storage --gc-stripes`로 참조되지 않는 파일을 삭제한다. 오래된 카탈로그로 실행하면 최신 데이터가 삭제될 수 있다.
- 카탈로그 또는 키를 잃으면 조각만으로는 복구할 수 없다. 백업 시 서비스를 정지하고 카탈로그와 세 볼륨을 같은 시점에 별도 매체로 복사한다. 복원은 원본과 격리된 네 경로에서 검사와 전체 GET을 마친 뒤 전환한다. 로컬 디렉터리 잠금은 여러 호스트의 동시 쓰기를 방지하지 못한다.

## 기존 버킷 복사

새 엔진을 별도로 초기화하고 양쪽 서버를 정지한다. 기존 SQLCipher 서버에서 보안 프로필과 일치하는 관리자 전용 일반 버킷만 대상으로 한다. 예시에서 환경 변수는 새 저장소를 가리킨다.

```sh
cutie-storage --import-stripe-bucket /srv/old-catalog /run/cutie/old.json reports
cutie-storage --scrub-stripes
```

원본을 읽기 전용 트랜잭션으로 검증하고 대상 키로 다시 암호화한다. 새로 쓴 모든 파트를 다시 읽은 후 대상 목록에 버킷을 게시한다. 기존 대상 버킷을 덮어쓰지 않는다. 버전·잠금·태그·버킷 설정·미완료 업로드 등 지원하지 않는 상태가 있으면 중단한다. 기존 멀티파트 객체는 완료된 본문과 ETag를 보존하고 이전 업로드 ID와 파트 경계는 옮기지 않는다. 앱 전환 전 양쪽 목록과 본문 해시를 대조한다. 전환 후 발생한 쓰기는 원본에 자동 반영되지 않는다.

## 재현

```sh
cargo build --locked --release
.venv/bin/python tests/stripe.py
CUTIE_STRIPE_LARGE=1 .venv/bin/python tests/stripe.py
```

[시험 코드](../tests/stripe.py)는 임시 디렉터리와 로컬 TLS를 사용한다. 확장 시험은 8 MiB 파트 129개로 1,032 MiB 객체를 만들고 전체 내용을 읽어 대조한다. 실제 장치 분리, 정전, 네트워크 분할, 다중 호스트 장애 전환, 수 TB급 전송은 이 시험에서 다루지 않는다.
