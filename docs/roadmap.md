# 기업 온프레미스 도입과 S3 호환성

## 2026-12-18 · stripe-v1 분산 시험 이후

[재현 절차](stripe-cluster.md)에서 Python SDK 작업 119종, 조건부 쓰기 경합과 프로세스 장애를 다룬다. 현장 검증 순서는 후보 10팀을 가정한 RICE 추정치다. 점수는 도달 팀 수 × 영향 × 확신도 ÷ 인주로 계산한다.

| 과제 | 도달 | 영향 | 확신도 | 인주 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 물리 장비 3대 이상에서 장기 부하와 복원 대조 | 10 | 3 | 0.8 | 2 | 12 |
| 분산 조각과 메타데이터의 안전한 공간 회수 | 10 | 3 | 0.8 | 4 | 6 |
| 게이트웨이 장애 후 임시 자격 증명 유지 | 6 | 2 | 0.7 | 2 | 4.2 |

## 2026-12-18 · 고정 SDK 119개 작업 검증

[호환성 시험](compatibility.md)에서 공통 직접 호출이 92개에서 115개로 늘었다. Python에서 구형 수명주기와 알림 메서드 4개도 직접 확인했다. 나머지 SDK의 변환 경로를 별도 집계한다. 신규 기능은 [메타데이터 설정](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucketMetadataConfiguration.html), [객체 이름 변경](https://docs.aws.amazon.com/AmazonS3/latest/API/API_RenameObject.html), [암호화 변경](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateObjectEncryption.html), [CSV 조회](https://docs.aws.amazon.com/AmazonS3/latest/API/API_SelectObjectContent.html)의 요청·응답 형식을 참고했다. 현장 인수에서는 로컬 구현의 제약과 실제 업무에 필요한 옵션을 대조한다.

다음 우선순위는 후보 10팀을 가정한 추정치다. RICE는 도달 팀 수 × 영향 × 확신도 ÷ 소요 인주로 계산한다.

| 검증 과제 | 도달 | 영향 | 확신도 | 인주 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 실제 첨부파일 앱의 요청 옵션과 권한 재현 | 9 | 3 | 80% | 2 | 10.8 |
| 별도 호스트에서 백업 복원 시간과 유실 구간 측정 | 8 | 3 | 80% | 3 | 6.4 |
| 현장 키 공급자 장애와 교체 후 복구 검증 | 6 | 3 | 70% | 3 | 4.2 |

## 2026-12-16 · 첫 평가

가설은 기존 SDK를 사용하는 애플리케이션을 폐쇄망에 납품하는 팀이 도입 전에 직접 호환성과 복구를 재현할 수 있으면 전환 비용이 낮아진다는 것이다. 고객 수나 구매 의향은 아직 측정하지 않았다. 성공 기준은 다음과 같다.

- 같은 SDK 호출을 엔드포인트와 자격 증명 설정만 바꿔 실행하고 응답 본문, 헤더, 오류 코드까지 대조한다.
- 인터넷을 차단한 깨끗한 Linux 환경에서 설치 시간, 재기동 후 해시, 복원 시간과 버전 업그레이드 결과를 기록한다.
- 납품 패키지에 라이선스, SBOM, 체크섬, 보안 신고 절차, 지원 버전과 복구 절차를 함께 제공한다.

### RICE 우선순위

향후 한 분기 가상 평가 팀 10곳 중 해당 문제를 만나는 팀 수 R, 도입 영향 I(0.5 경미, 1 보통, 2 큼, 3 차단), 근거 확신 C, 개발·검증 인일 E로 R × I × C ÷ E를 계산한다. 전부 계획용 추정이며 실측한 문의와 재현 사례가 생기면 교체한다. 데이터 유실과 권한 우회 결함은 점수보다 먼저 해결한다.

| 과제 | R | I | C | E | 점수 | 검증 목표 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 조건부 PutObject | 5 | 3 | 80% | 0.5 | 24 | 생성과 갱신 경쟁에서 각 1건 성공 · 완료 |
| Linux 폐쇄망 인수 테스트 | 9 | 3 | 80% | 1 | 21.6 | 외부 통신 없이 설치·재기동·복구 |
| SDK 간 호환성 회귀 테스트 | 9 | 2 | 80% | 1 | 14.4 | Python 외 SDK에서 기본 업로드 및 체크섬 검증 |
| 보안 신고 절차와 기여 가이드 | 6 | 1 | 50% | 0.25 | 12 | 신규 기여자가 로컬에서 실패 사례 재현 |
| 멀티파트와 대용량 스트리밍 | 8 | 3 | 80% | 4 | 4.8 | 자동 분할·중단·재개와 메모리 상한 |
| 키별 최소 권한과 감사 기록 | 8 | 3 | 60% | 4 | 3.6 | 별도 키 간 접근 차단과 비밀정보 미기록 |

### 근거와 검증 범위

- [AWS 조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)와 [공개 도입 요청](https://github.com/ovh/public-cloud-roadmap/issues/671)은 덮어쓰기 방지와 기존 앱의 호환성 요구를 뒷받침한다. [Terraform 구현](https://github.com/hashicorp/terraform/blob/ff79b3b490ca06ec4acc0003212f46a0e89c9008/internal/backend/remote-state/s3/client.go)은 잠금 파일을 만들 때 If-None-Match를 보낸다. Terraform 전체 연동은 미검증이다.
- [오류 코드 차이 사례](https://github.com/aws/aws-emulator/issues/251)를 참고해 없는 키의 If-Match는 404, 오래된 ETag는 412로 검증했다. 이전 값을 확인하고 교체하는 과정을 같은 SQLite 쓰기 트랜잭션에서 처리한다. 동시 삭제와 경합할 때의 409, CopyObject 및 멀티파트 완료 조건은 아직 검증하지 않았다.
- [작업 목록](s3.md)은 boto3 테스트 범위를 점검하는 출발점이다. 현재 Apple Silicon 로컬 바이너리에서 강제 종료, 백업 복원과 동시 쓰기를 검증했다. Linux 컨테이너, 실제 정전과 장기 부하는 남아 있다.

## 2026-12-16 · 2차 검증

[Docker 네트워크 격리](https://docs.docker.com/engine/network/drivers/none/)와 [볼륨 복원](https://docs.docker.com/engine/storage/volumes/#back-up-restore-or-migrate-data-volumes) 절차를 적용했다. [현장 리허설](offline.md)은 사전 반입한 이미지로 실행하며 서버 컨테이너는 외부 네트워크에 연결하지 않는다.

- Docker Desktop의 Linux ARM64, Engine 28.3.2에서 1 MiB 객체 업로드 직후 강제 종료, 동일 볼륨 재기동, 정지 백업 및 새 볼륨 복원 후 SHA-256이 일치했다.
- 첫 시험에서 정상 정지 요청도 종료 코드 137로 끝났다. SIGTERM 처리 추가 후 종료 코드 0을 확인했다. 수정 후 한 차례 측정에서 기동 및 상태 확인 0.53초, 정상 정지 0.09초, 복원부터 읽기까지 1.18초였다. 이미지 로드 시간은 제외했다.
- macOS ARM64에서 진행 중인 서명 PUT의 마지막 바이트를 종료 신호 뒤에 보내고 재시작 후 조회하는 테스트를 세 번 통과했다.

### RICE 갱신

기존 Linux 인수 테스트 중 ARM64 격리 실행과 복구는 완료했다. 남은 x86_64와 깨끗한 호스트 반입 검증은 별도로 추정했다. 아래 수치는 계획용 가정이며 실제 고객 수요는 여전히 미측정이다.

| 다음 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 두 번째 SDK의 업로드·체크섬 회귀 검증 | 9 | 2 | 80% | 1 | 14.4 |
| 보안 신고 절차와 기여 가이드 | 6 | 1 | 50% | 0.25 | 12 |
| 새 Linux x86_64 호스트에서 오프라인 반입과 복원 | 7 | 3 | 70% | 1.5 | 9.8 |

멀티파트와 접근 제어 추정은 유지한다. 실물 서버의 디스크 장애, 이전 버전 데이터 업그레이드, 대용량 복원은 미검증이다.

## 2026-12-16 · 3차 검증

[AWS JavaScript SDK 체크섬 문서](https://docs.aws.amazon.com/sdk-for-javascript/v3/developer-guide/s3-checksums.html)에서 기본 CRC32 처리를 확인했다. [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)와 [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html)의 체크섬 조회 옵션을 기준으로 테스트했다.

- Node.js 22.24.0과 @aws-sdk/client-s3 3.1190.0에서 기존 버전의 전체 GET 체크섬 누락과 길이를 지정한 스트림 PUT의 501 오류를 재현했다. SDK의 기본 체크섬 설정을 유지하고 서버에서 수정했다.
- [작업 목록](s3.md)의 동일한 9개 작업을 boto3와 JavaScript로 호출했다. JavaScript에서 기본 CRC32와 명시적 SHA256 트레일러, 부분 읽기, 덮어쓰기 시 이전 체크섬 제거를 확인했다. 잘못된 CRC32 트레일러는 400 BadDigest로 거부하고 기존 ETag를 유지했다.
- macOS ARM64에서 c1dc8c5가 만든 DB를 새 바이너리로 열어 기존 데이터와 메타데이터를 확인했다. 새 DB의 체크섬은 강제 종료 및 백업 복원 뒤에도 유지됐다. 기존 Linux 패키지는 2차 빌드이며 이 변경의 Linux 검증은 남아 있다.

두 번째 SDK 검증은 위 범위에서 완료했다. 다음 RICE 순위는 신고 절차·기여 가이드 12점, 새 x86_64 호스트 검증 9.8점이다. 신규 후보인 SDK별 자동 회귀 검사는 두 SDK에서 발견한 차이와 현재 수동 실행 의존성을 근거로 R 7, I 2, C 80%, E 1일로 추정해 11.2점으로 평가했다. 두 SDK의 호출 수는 합산하지 않는다.

## 2026-12-16 · 4차 검증

[공개 사례](https://github.com/Tencent/LoopForge/issues/1617)에서는 신고 링크가 문서에 있었지만 실제 비공개 접수가 꺼져 있었다. 이 저장소도 초기 조회에서 비활성 상태였다. [GitHub 설정 안내](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository)에 따라 저장소 단위로 활성화하고 API로 상태를 다시 확인했다. 실제 신고 제출과 알림 수신은 시험하지 않았다. [AWS 서명 URL 안내](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)에 따라 신고 양식과 기여 가이드에서 서명 URL을 공유하지 않도록 안내한다.

- 보안 신고와 일반 SDK 호환성 이슈를 분리했다. 초기 평가 12점의 신고·기여 문서 작업을 마쳤다.
- 11.2점의 SDK 자동 검사를 추가했다. macOS ARM64에서 공통 스크립트로 Python과 JavaScript의 동일한 9개 S3 작업과 목록 일치를 확인했다. 별도 실행한 c1dc8c5 데이터 전환 테스트도 통과했다. Rust 단위 테스트는 아직 0건이다.
- [Ubuntu 검사](https://github.com/wonjangcloud9/cutie-storage/actions/workflows/sdk.yml)는 네트워크로 의존성을 설치한다. 테스트 서버는 루프백과 임시 데이터를 사용한다. 이 검사는 인터넷 차단 상태에서 패키지를 반입하고 복구하는 시험을 대신하지 않는다.

### 다음 RICE 평가

아래 점수는 작업 순서를 정하기 위한 가정이다. 실제 도입 팀 수와 문의 빈도는 미측정이다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux x86_64 이미지 반입과 격리 복구 검사 | 7 | 3 | 70% | 1.5 | 9.8 |
| 배포본에 빌드 커밋과 대상 CPU 기록 및 검증 | 7 | 1 | 60% | 0.5 | 8.4 |
| 멀티파트와 대용량 스트리밍 | 8 | 3 | 80% | 4 | 4.8 |

같은 버전 표시를 쓰는 로컬 빌드 간 기능 차이가 있어 빌드 식별 작업을 추가했다. 다음 검증에서는 이미지 반입과 실행 중 네트워크 격리를 구분해 기록한다.

## 2026-12-16 · 5차 검증

[Docker 이미지 반입](https://docs.docker.com/reference/cli/docker/image/load/) 시 동일 태그가 교체될 수 있다는 [공개 이슈](https://github.com/moby/moby/issues/48591)를 검토했다. 배포 스크립트는 Git 커밋에서 빌드하고 이미지 태그와 OCI 레이블에 커밋을 기록한다. 반입 도구는 로드 전에 체크섬과 CPU를 대조하고 기존 태그가 있으면 덮어쓰지 않는다. 로드 뒤에는 이미지 ID까지 확인한다.

- [Linux x86_64 실행 기록](https://github.com/wonjangcloud9/cutie-storage/actions/runs/49580554026)에서 6334c2e 패키지를 빌드하고 태그 제거 후 반입, 재반입, 파일 변조 거부를 확인했다. CPU 불일치와 기존 태그 충돌은 모의 CLI로 검사했다.
- [루프백 전용 컨테이너](https://docs.docker.com/engine/network/drivers/none/)에서 1 MiB 객체를 저장하고 강제 종료했다. 재시작 및 새 볼륨 복원 후 [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html)의 SHA256과 GET 본문 해시가 각각 원본에 일치했다. 기동과 상태 확인 0.41초, 정상 종료 0.06초, 복원부터 조회까지 0.41초는 단일 실행 관측값이다.
- 빌드와 의존성 다운로드에 인터넷을 사용했다. 반입 테스트는 같은 러너의 새 디렉터리와 동일 Docker 엔진에서 수행했다. 별도 물리 호스트의 완전한 망 분리, 서명된 배포물과 최신 ARM64 패키지 검증은 남아 있다. CI는 패키지를 외부에 게시하지 않는다.

### 다음 RICE 평가

기존 9.8점과 8.4점 과제는 위 범위에서 완료했다. 다음 수치는 평가 팀 10곳을 가정한 계획값이다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 멀티파트 시작·파트 업로드·취소 및 잔여 데이터 정리 | 8 | 2 | 80% | 1.5 | 8.5 |
| 커밋별 ARM64 격리 복원 회귀 검사 | 4 | 2 | 70% | 1 | 5.6 |
| 멀티파트 완료와 조립 중 장애 복구 | 8 | 3 | 80% | 3.5 | 5.5 |

기존 대용량 전송 항목을 단계별로 분리했다. 시작과 취소만 구현한 상태에서는 자동 분할 업로드를 지원한다고 표시하지 않는다. 완료 시점의 원자성, 재시도와 메모리 상한을 별도로 확인한다.

## 2026-12-16 · 6차 검증

[AWS 파트 제한](https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html), [완료 시 오류](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [합성 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)을 기준으로 6개 멀티파트 작업을 구현했다. [boto3의 분할 복사 관련 이슈](https://github.com/boto/boto3/issues/3288)처럼 일반 업로드와 분할 복사의 경로가 다르므로 UploadPartCopy는 지원 목록에서 제외했다.

- macOS ARM64에서 Python과 JavaScript가 각각 동일한 15개 작업을 호출했다. boto3의 기본 upload_fileobj로 33 MiB + 123바이트를 5개 파트로 전송하고 전체 내용과 경계에 걸친 Range 응답을 대조했다. JavaScript에서는 두 파트를 병렬 전송하고 CRC32 합성 체크섬 응답과 내용을 확인했다.
- 파트 교체, 오래된 ETag, 잘못된 순서, 최소 크기 미달, 다른 키로 취소 시도, 조건부 쓰기 충돌을 검사했다. 강제 종료 후 기존 객체와 파트 목록을 확인했고, 조립 후 SHA256 실패를 유도해 이전 객체 보존과 동일 UploadId 재시도를 확인했다. 취소 후 임시 파트 행이 남지 않았다.
- 별도 경계 검사에서 32 MiB × 8개를 저장하고 1바이트 추가를 거부했다. 256 MiB를 완성해 전체 다운로드 SHA256을 대조했다. 단일 PUT은 32 MiB를 유지한다. 실제 조립 도중 전원 차단, 디스크 고갈, 장기 자동 정리는 미검증이다.

### 다음 RICE 평가

이전 멀티파트 두 과제의 기본 경로는 구현했다. 다음 점수는 계획용 가정이다. 데이터 보존 결함이 발견되면 점수보다 우선한다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 미완료 업로드 용량·경과 시간 표시와 운영자 정리 절차 | 7 | 2 | 80% | 1 | 11.2 |
| 동시 전체 다운로드 시 메모리 상한과 스트리밍 검증 | 8 | 3 | 80% | 2 | 9.6 |
| 조립 도중 저장 실패와 프로세스 종료 복구 검증 | 6 | 3 | 70% | 1.5 | 8.4 |
| 커밋별 ARM64 격리 복원 회귀 검사 | 4 | 2 | 70% | 1 | 5.6 |

## 2026-12-16 · 7차 검증

[실패 후 파트 정리가 남는 운영 사례](https://github.com/Braidplane/braidplane-core/issues/739)와 AWS의 [업로드 목록](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html), [파트 목록](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListParts.html), [취소 시 동시 전송 주의사항](https://docs.aws.amazon.com/AmazonS3/latest/API/API_AbortMultipartUpload.html)을 검토했다. 저장된 파트의 시각만으로 전송이 중단됐는지 판별할 수 없어 조회와 수동 점검 절차를 먼저 제공한다.

- 콘솔에서 미완료 업로드 수와 파트 바이트 합계를 완성 객체와 구분했다. [정리 절차](../README.md#미완료-업로드-점검)에 작업자 확인과 취소 후 검증을 명시했다. [SQLite의 공간 재사용](https://www.sqlite.org/faq.html#q12)을 고려해 논리 용량으로 표시한다.
- 로컬 테스트에서 51건 중 최근 활동이 오래된 50건만 표시하고 합계에는 51건의 103바이트가 포함됐다. 재시작 후 파트 유지, 같은 파트 교체 시 9바이트에서 3바이트로 변경, 완료와 취소 후 목록 제거, HTML 특수문자 처리를 확인했다.
- S3 작업 수는 Python과 JavaScript 각각 15개로 유지된다. 업로드가 대량으로 누적된 환경의 집계 지연과 모바일 화면은 미검증이다.

### 다음 RICE 평가

11.2점의 미완료 업로드 점검을 마쳤다. 이 점수와 아래 수치는 계획용 가정이며 실제 수요 통계가 아니다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 전체 GET 스트리밍과 동시 다운로드 메모리 측정 | 8 | 3 | 80% | 2 | 9.6 |
| 조립 실패와 강제 종료 복구 검사를 자동화 | 6 | 3 | 70% | 1.5 | 8.4 |
| 미완료 업로드 대량 집계와 조회 지연 측정 | 4 | 1 | 60% | 0.5 | 4.8 |

## 2026-12-16 · 8차 검증

[AWS GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)의 단일 범위 요청과 전체 조회에 같은 읽기 경로를 적용했다. [SQLite WAL 동작과 수정 이력](https://sqlite.org/wal.html), [장시간 읽기와 체크포인트 운영 사례](https://github.com/benbjohnson/litestream/issues/724)를 검토했다. 이전 내장 SQLite 3.51.1에서 WAL을 활성화하지 않고, WAL 재설정 오류 수정이 포함된 3.55.0으로 갱신했다. 읽기 트랜잭션이 유지되는 동안 로그 공간이 늘어날 수 있어 장기 부하 검증이 필요하다.

- [동시 다운로드 검사](../tests/downloads.py)에서 64 MiB 객체를 생성한 뒤 서버를 재시작했다. 4개 GET의 응답 헤더를 받고 본문 소비를 250 ms 보류했다. macOS ARM64에서 프로세스 RSS 증가량이 기존 빌드 256.4 MiB, 변경 후 7.6 MiB였다. 별도 재실행에서는 6.5 MiB였다. 특정 시점의 관측값이며 전체 프로세스 최대 메모리 보장은 아니다.
- 읽기 단위 256 KiB, 대기열 1개로 제한했다. 4개 중 하나의 연결을 끊고 다른 3개는 보류한 채 덮어썼다. 기존 응답은 원본 SHA256과 일치하고 새 GET은 교체된 내용을 반환했다. 여러 청크를 가로지르는 Range, 체크포인트, 무결성 검사도 통과했다.
- SDK 두 종의 기존 15개 작업, 구버전 전환, 백업 복원, 256 MiB 경계와 1바이트 초과 거부를 검증했다. 전송 제한 시간과 업로드 상한은 그대로다.

### 다음 RICE 평가

계획용 가정으로 산정했다. 쓰기 지연과 WAL 증가량은 아직 측정하지 않았다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 느린 읽기와 연속 쓰기 중 WAL 증가 및 회수 검증 | 7 | 3 | 70% | 1.5 | 9.8 |
| 조립 실패와 강제 종료 복구 검사 자동화 | 6 | 3 | 70% | 1.5 | 8.4 |
| 미완료 업로드 대량 집계와 조회 지연 측정 | 4 | 1 | 60% | 0.5 | 4.8 |

## 2026-12-16 · 9차 검증

[AWS의 단일 키 일관성 설명](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Welcome.html), [SQLite WAL 재사용 조건](https://www.sqlite.org/wal.html), [journal_size_limit](https://www.sqlite.org/pragma.html#pragma_journal_size_limit), [강제 체크포인트에서 쓰기가 지연된 운영 사례](https://github.com/benbjohnson/litestream/issues/724)를 검토했다. 서버는 기존 자동 체크포인트를 유지하고 안전한 재사용 시점에 남기는 WAL 크기를 16 MiB로 설정한다. 진행 중인 트랜잭션의 디스크 사용량에는 상한을 두지 않는다.

macOS ARM64의 임시 저장소에서 64 MiB GET 네 건 중 하나를 끊고 세 건의 소비를 보류했다. 각 PUT 후 새 GET으로 최신 값을 확인했다. 아래는 각 조건에서 한 번 관측한 결과다.

| 1 MiB 덮어쓰기 | PUT 중앙값 / 최대 | 마지막 덮어쓰기 후 WAL | 기존 GET 종료 후 |
| --- | --- | --- | --- |
| 변경 전 32회 | 12.3 / 24.3 ms | 33.0 MiB | 작은 PUT 10회 후 33.0 MiB |
| 변경 후 32회 | 12.6 / 27.7 ms | 33.0 MiB | 작은 PUT 2회 후 16.0 MiB |
| 변경 후 120회, 각 회차 0.5초 대기 | 15.0 / 26.8 ms | 123.6 MiB | 작은 PUT 2회 후 16.0 MiB |

기존 GET 세 건의 SHA256, 콘솔의 WAL 파일 길이, 강제 종료 후 최신 객체와 확인용 쓰기, SQLite 무결성을 확인했다. 두 번의 쓰기가 모든 환경에서 회수를 보장하지 않는다. 256 MiB 경계와 구버전 전환도 통과했다. 1분을 넘기는 반복 부하와 디스크 고갈은 미검증이다.

### 다음 RICE 평가

9.8점의 로그 회수 검증을 마쳤다. 아래 점수는 실제 고객 수요와 구분하는 계획용 가정이다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 조립 실패와 강제 종료 복구 검사 자동화 | 6 | 3 | 70% | 1.5 | 8.4 |
| 디스크 용량 부족 시 기존 객체 보존과 오류 응답 검사 | 7 | 3 | 70% | 2 | 7.35 |
| 미완료 업로드 대량 집계와 조회 지연 측정 | 4 | 1 | 60% | 0.5 | 4.8 |

## 2026-12-16 · 10차 검증

[AWS 완료 요청의 오류와 재시도](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [재시도에서 NoSuchUpload를 받았으나 파일이 존재했던 사례](https://github.com/Aiven-Open/tiered-storage-for-apache-kafka/issues/877), [SQLite 장애 시험](https://www.sqlite.org/testing.html)과 [페이지 상한](https://www.sqlite.org/pragma.html#pragma_max_page_count)을 검토했다. 응답 유실과 커밋 실패를 구분하도록 복구 절차를 고쳤다.

[자동 복구 검사](../tests/recovery.py)는 재시도를 끈 boto3로 5 MiB와 3 MiB 파트를 전송한다. 기존 객체 준비와 복구는 릴리스 바이너리, 장애 주입은 테스트 전용 프로세스에서 진행한다.

| 장애 시점 | 로컬 관측 결과 |
| --- | --- |
| 첫 파트 조립 직후 | 기존 객체, 메타데이터, 체크섬과 두 파트가 남아 동일 UploadId로 완료 성공 |
| 임시 파트 삭제 후 커밋 직전 | 트랜잭션 전체 복구 및 같은 조건으로 재시도 성공 |
| 커밋 직후 응답 전 | 새 객체 보존, 재시도는 NoSuchUpload, 본문 SHA256 일치 |
| SQLite 페이지 증가 제한 | SQLITE_FULL 및 HTTP 500 InternalError 확인, 제한 해제 후 기존 파트로 복구 성공 |

네 경우 모두 DB 무결성과 외래 키, 임시 파트 정리를 확인했다. 실제 파일 시스템 용량 고갈, 정전 및 디스크 자체의 오류는 모사하지 않았다. Python과 JavaScript의 직접 호출 작업 수는 각각 15개다.

### 다음 RICE 평가

조립 실패와 프로세스 종료 검사는 완료했다. 다음 점수는 평가 팀 10곳을 가정한 추정이며 실측 수요가 아니다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 공간 부족 시 PUT과 파트 교체 실패 및 복구 검증 | 7 | 3 | 70% | 1.5 | 9.8 |
| 조건부 GET과 HEAD의 캐시 재검증 호환성 | 6 | 2 | 60% | 1 | 7.2 |
| 미완료 업로드 대량 집계와 조회 지연 측정 | 4 | 1 | 60% | 0.5 | 4.8 |

## 2026-12-16 · 11차 검증

[AWS PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html)의 전체 객체 저장과 [UploadPart](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPart.html)의 동일 번호 교체 규칙을 검토했다. [SQLite 트랜잭션 오류 처리](https://www.sqlite.org/lang_transaction.html)와 [롤백 오류가 최초 원인을 가린 공개 사례](https://github.com/jimmie-potts/agent-device-hub/issues/1001)를 참고해 쓰기 오류를 반환하는 시점에 SQLite 오류 코드를 판별한다.

[복구 검사](../tests/recovery.py)에서 임시 DB의 [페이지 상한](https://www.sqlite.org/limits.html#max_page_count)을 고정했다. boto3 재시도를 끄고 같은 서버에서 다음 순서로 네 번 실패시켰다.

| 요청 | 로컬에서 확인한 결과 |
| --- | --- |
| If-Match PUT으로 8 MiB 덮어쓰기 | 이전 본문, 메타데이터, ETag, CRC32 보존 |
| 3 MiB인 파트 2를 8 MiB로 교체 | 기존 두 파트의 번호, ETag, SHA256 유지 |
| 8 MiB 파트 3 추가 | 새 파트가 목록에 남지 않음 |
| 원래 두 파트로 완료 | 기존 객체와 두 파트 유지, 제한 해제 후 재기동해 같은 UploadId와 ETag로 완료 성공 |

서버 로그에 SQLITE_FULL이 네 번 기록됐고 클라이언트는 매번 HTTP 500 InternalError를 받았다. 복구한 8 MiB 본문의 SHA256, DB 무결성, 외래 키와 임시 파트 정리를 확인했다. 실제 파일 시스템의 공간 고갈과 WAL 쓰기 실패, JavaScript SDK의 용량 부족 시 재시도는 미검증이다.

### 다음 RICE 평가

9.8점의 PUT과 파트 교체 복구 검사를 완료했다. 아래는 분기 평가 팀 10곳을 가정한 계획용 추정이다. 위의 장애 재현 횟수는 고객 발생 빈도에 반영하지 않았다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 조건부 GET과 HEAD의 캐시 재검증 호환성 | 6 | 2 | 60% | 1 | 7.2 |
| 미완료 업로드 대량 집계와 조회 지연 측정 | 4 | 1 | 60% | 0.5 | 4.8 |
| 격리된 Linux 볼륨에서 WAL 공간 고갈 복구 검사 | 5 | 3 | 60% | 2 | 4.5 |

## 2026-12-16 · 12차 검증

[AWS GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html), [HTTP 조건 평가 순서](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2.2)를 확인했다. [DynamicTrafficEngine 공개 이슈 #27](https://github.com/IABTechLab/DynamicTrafficEngine/issues/27)에는 주기적 갱신 때 변경되지 않은 파일도 매번 전송한 사례가 있다. 실제 절감량은 호출 주기와 변경 빈도에 따라 달라진다.

이전에는 읽기 조건을 보내면 501을 반환했다. 이제 본문과 같은 SQLite 스냅샷에서 Range 검사 전에 조건을 판정한다. If-Match가 있으면 If-Unmodified-Since를, If-None-Match가 있으면 If-Modified-Since를 생략한다. 304에 ETag와 Last-Modified를 포함한다.

| 로컬 검증 | 결과 |
| --- | --- |
| [boto3](../tests/smoke.py) | GET과 HEAD 각 13개 조합 통과. 초 단위 경계, 약한 태그, 와일드카드, 조건 우선순위, 304 헤더와 412 확인 |
| 멀티파트 완료 후 boto3 Range GET | 교체 전 ETag는 412, 새 ETag는 마지막 3바이트 일치 |
| [JavaScript SDK](../tests/js/sdk.test.mjs) | GET과 HEAD의 304·412 예외 확인. 교체 후 이전 ETag로 재검증해 새 본문 수신 |

직접 호출 작업은 SDK별 15개다. 쉼표로 구분한 복수 ETag와 버전 지정은 지원 범위 밖이다. JavaScript의 약한 ETag와 복합 조건, 실제 프록시 캐시 연동은 미검증이다.

### 다음 RICE 평가

7.2점의 조건부 읽기를 완료했다. 분기 평가 팀 10곳을 가정한 추정치다. JavaScript는 파트를 직접 전송한 결과만 있어 자동 분할 클라이언트의 호환성을 별도로 평가한다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| JavaScript @aws-sdk/lib-storage 자동 멀티파트 업로드 검증 | 5 | 2 | 60% | 1 | 6.0 |
| 미완료 업로드 대량 집계와 조회 지연 측정 | 4 | 1 | 60% | 0.5 | 4.8 |
| 격리된 Linux 볼륨에서 WAL 공간 고갈 복구 검사 | 5 | 3 | 60% | 2 | 4.5 |

## 2026-12-16 · 13차 검증

[AWS 멀티파트 업로드 절차](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html), [JavaScript Upload 구현](https://github.com/aws/aws-sdk-js-v3/blob/v3.1190.0/lib/lib-storage/src/Upload.ts)과 [파트 수 불일치 시 정리 누락 사례 #8299](https://github.com/aws/aws-sdk-js-v3/issues/8299)를 검토했다. 테스트 전용 의존성으로 클라이언트와 같은 버전의 lib-storage를 고정했다. 서버와 오프라인 실행 이미지에는 Node.js가 필요하지 않다.

[Node.js 22, SDK 3.1190.0 로컬 검사](../tests/js/sdk.test.mjs)에서 실제 HTTP 요청을 임시 서버로 보냈다.

| 입력 | 결과 |
| --- | --- |
| 전체 길이를 지정하지 않은 10 MiB + 123바이트 스트림, 동시 작업 2개 | 3개 파트로 완료. 독립 계산한 합성 CRC32, 메타데이터, 전체 본문과 첫 경계의 8바이트 일치 |
| 실제 2개 파트에 3개 분량의 길이 지정 | SDK에서 개수 불일치로 실패. 기존 ETag와 본문 유지, 목록에서 업로드 제거 및 NoSuchUpload 확인 |
| 기존 키에 If-None-Match 별표로 완료 시도 | PreconditionFailed 후 기본 SDK 정리와 기존 객체 보존 확인 |
| 파일 스트림, 오래된 If-Match와 leavePartsOnError 활성화 | 412 후 5 MiB와 123바이트 파트 유지. 원래 객체를 확인한 뒤 같은 UploadId로 재전송 없이 완료, 본문 일치 |

Python과 JavaScript의 직접 호출 작업 수는 각각 15개다. 브라우저, SDK 프로세스 강제 종료 후 자동 정리, 길이를 지정하지 않은 단일 PutObject는 이번 검증 범위 밖이다.

### 다음 RICE 평가

6.0점의 자동 분할 검사를 완료했다. 아래 값은 분기 평가 팀 10곳 기준의 계획용 추정이다. 오류 주입 결과로 고객 발생 빈도를 추정하지 않았다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 미완료 업로드 대량 집계와 조회 지연 측정 | 4 | 1 | 60% | 0.5 | 4.8 |
| 격리된 Linux 볼륨에서 WAL 공간 고갈 복구 검사 | 5 | 3 | 60% | 2 | 4.5 |
| 장시간 중단된 업로드의 선별 정리 절차 자동 검증 | 5 | 2 | 60% | 1.5 | 4.0 |

## 2026-12-16 · 14차 검증

[AWS ListMultipartUploads](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html), [미완료 파트가 계속 용량을 차지한 공개 사례](https://github.com/sinhaparth5/MonoBucket/issues/9), [SQLite 복합 키 페이지 조회](https://www.sqlite.org/rowvalue.html#scrolling_window_queries)를 검토했다. 콘솔 집계와 미완료 업로드 목록이 쓰기 연결을 점유하던 부분을 읽기 전용 스냅샷으로 옮겼다. 콘솔은 전체 합계와 최근 활동이 가장 오래된 50건을 따로 계산한다. 목록은 기존 인덱스에서 접두사와 마커를 이용해 시작점을 찾고 접두사를 벗어나면 멈춘다.

[재현 검사](../tests/backlog.py)는 릴리스 빌드 후 `.venv/bin/python tests/backlog.py`로 실행한다. macOS ARM64에서 임시 DB에 키 5천 개, 키당 업로드 4개, 업로드당 32바이트 파트 1개를 넣었다. 각 요청을 한 번 예열하고 로컬 HTTP 9회의 중앙값을 비교했다. CI는 응답의 정확성을 검사하며 시간 제한값으로 성능을 판정하지 않는다.

| 요청 | ea76097 | 변경 후 |
| --- | ---: | ---: |
| 콘솔 전체 집계 | 13.64 ms | 8.99 ms |
| boto3 첫 5건 | 0.56 ms | 0.63 ms |
| 마지막 12건에 해당하는 한글 접두사 첫 5건 | 1.38 ms | 0.74 ms |
| 두 마커로 이어서 5건 | 0.56 ms | 0.78 ms |

합계 625 KiB와 표시 순서, 같은 키 안에서 페이지가 나뉘는 12건의 중복·누락 여부를 확인했다. 첫 페이지와 이어 읽기는 이번 측정에서 느려졌다. 새 읽기 연결 비용과 측정 변동을 분리하지 않았다. 실제 대형 파트와 동시 쓰기 부하는 미측정이다. JavaScript의 다중 페이지 순회도 미검증이다. 같은 키에서 AWS가 설명하는 시작 시각 순서와 현재 ID 순서가 다를 수 있다. 이번 합성 데이터는 두 순서가 일치한다.

### 다음 RICE 평가

4.8점의 대량 조회 측정을 완료했다. 아래는 분기 평가 팀 10곳에 대한 계획용 추정이다. 로컬 지연 시간은 고객 수요와 별도로 기록했다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 같은 키의 시작 순서와 두 SDK의 페이지 재개 검증 | 4 | 2 | 70% | 1 | 5.6 |
| 격리된 Linux 볼륨에서 WAL 공간 고갈 복구 검사 | 5 | 3 | 60% | 2 | 4.5 |
| 장시간 중단된 업로드의 선별 정리 절차 자동 검증 | 5 | 2 | 60% | 1.5 | 4.0 |

## 2026-12-16 · 15차 검증

[AWS ListMultipartUploads](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html)는 같은 키에서 시작 시각 순서와 UploadIdMarker의 사전순 비교를 설명한다. [공개 이슈 #26](https://github.com/flyology-ada/flyology-object-storage/issues/26)에서는 두 순서가 달라 다음 페이지에서 항목이 누락됐다. 이전 구현은 정렬과 마커에 모두 임의 ID를 사용해 시작 순서가 달랐다.

새 ID에는 기존 16진수 ID보다 뒤에 정렬되는 접두사, 고정 폭 순번과 20바이트 난수를 쓴다. 순번 증가와 업로드 생성은 같은 트랜잭션에서 커밋한다. 마지막 업로드를 취소해도 순번은 남는다. 새 순번은 DB 단위라 ID를 비교하면 생성 건수를 추정할 수 있다. 기존 ID는 재발급하지 않으며 업그레이드 전 작업끼리는 이전 순서를 유지한다.

| 임시 DB 검사 | 로컬 관측 결과 |
| --- | --- |
| [boto3 paginator](../tests/upload_order.py) | 변경 전 시작 순서 검사 실패. 변경 후 같은 키 18건을 페이지당 3건씩 순회하고 백업을 복원해 순서 확인 |
| c42cc0e에서 업그레이드 | 기존 6건 중 첫 페이지의 마커로 나머지 3건과 신규 12건 조회. 이전 파트 ETag 유지 |
| [JavaScript SDK](../tests/js/sdk.test.mjs) | 변경 전 순서 검사 실패. 변경 후 두 키의 6건을 2건씩 조회하고 매 페이지를 취소한 뒤 다음 페이지를 중복과 누락 없이 조회 |
| [2만 건 회귀 검사](../tests/backlog.py) | 구형 ID 뒤에서 신규 업로드 조회 확인 |

이전 실행 파일을 지정해 `CUTIE_PREVIOUS_BIN=/path/to/previous .venv/bin/python tests/upload_order.py`로 전환을 재현한다. 기본 CI에서는 현재 버전의 재기동과 합성 구형 ID를 검사한다. SDK 직접 호출 작업은 각각 15개다. 구버전으로 되돌린 뒤 쓰기를 재개하는 경우와 여러 클라이언트의 동시 생성 순서는 미검증이다.

### 다음 RICE 평가

5.6점의 신규 업로드 순서와 페이지 재개 검사를 마쳤다. 아래는 분기 평가 팀 10곳을 가정한 추정이며 실측 수요는 없다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 격리된 Linux 볼륨에서 WAL 공간 고갈 복구 검사 | 5 | 3 | 60% | 2 | 4.5 |
| 장시간 중단된 업로드의 선별 정리 절차 자동 검증 | 5 | 2 | 60% | 1.5 | 4.0 |
| 여러 클라이언트의 동시 생성과 페이지 순회 검사 | 3 | 2 | 60% | 1 | 3.6 |

## 2026-12-16 · 16차 검증

[AWS 멀티파트 완료 오류 처리](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [SQLite 용량 오류 코드](https://www.sqlite.org/rescode.html#full), [WAL 증가 후 체크포인트에 필요한 공간이 부족해진 공개 사례](https://github.com/dotnwat/torx/issues/20)를 검토했다. 기존 페이지 상한 시험에 더해 [릴리스 바이너리의 파일시스템 고갈 검사](../tests/filesystem_full.py)를 추가했다.

- macOS ARM64의 전용 64 MiB HFS+ 이미지에 기존 객체와 SHA256 파트 5 MiB, 3 MiB를 저장했다. 재기동 후 임시 파일로 여유 공간을 줄이고 boto3 자동 재시도를 끈 채 If-Match로 완료를 요청했다.
- WAL이 0에서 1,437,696바이트로 증가하고 여유 공간이 0이 됐다. 서버 로그에서 SQLITE_FULL, 클라이언트에서 HTTP 500 InternalError를 확인했다. 공간이 없는 상태에서 이전 본문과 ETag, 메타데이터, CRC32, 두 파트의 ETag와 SHA256을 대조했다.
- 서버를 강제 종료하고 시험용 파일만 해제했다. 재기동 후 같은 UploadId와 두 파트로 완료하고 다시 기동해 전체 본문 SHA256, 임시 파트 정리, DB 무결성과 외래 키를 확인했다.
- [Linux CI](../.github/workflows/sdk.yml)는 전용 64 MiB tmpfs에서 같은 절차를 실행하고 여유 공간과 WAL 크기를 로그에 남긴다. 마운트별 수치는 다를 수 있다. 실제 전원 차단, 물리 디스크 오류, 용량 부족 상태의 JavaScript SDK 자동 재시도는 미검증이다.

### 다음 RICE 평가

4.5점의 격리된 파일시스템 복구 검사를 자동화했다. 아래 점수는 분기 평가 팀 10곳을 가정한 추정치다. 위 용량과 오류 응답은 로컬 실측이다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 장시간 중단된 업로드의 선별 정리 절차 자동 검증 | 5 | 2 | 60% | 1.5 | 4.0 |
| 여러 클라이언트의 동시 생성과 페이지 순회 검사 | 3 | 2 | 60% | 1 | 3.6 |
| 공간 확보 후 서버 재기동 없이 완료 재시도 검사 | 4 | 2 | 60% | 1.5 | 3.2 |

## 2026-12-16 · 17차 검증

[AWS AbortMultipartUpload](https://docs.aws.amazon.com/AmazonS3/latest/API/API_AbortMultipartUpload.html), [업로드 목록](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html), [파트 목록](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListParts.html)과 [동일 접두사의 다른 실행까지 취소한 공개 사례](https://github.com/wisecom-oy/atlas/issues/345)를 검토했다. 전송 중인 파트의 상태를 조회만으로 확정할 수 없어 [점검 도구](../tools/pending_uploads.py)는 후보만 출력한다. 폐쇄망 패키지의 기존 botocore 의존성을 사용한다.

[임시 서버 검사](../tests/cleanup.py)는 서버가 멈춘 동안 시험 DB에서 시작 시각을 10일 전, 일부 파트의 수정 시각을 9일 전으로 설정했다. 기준은 7일, 페이지 크기는 2건이다.

| 상황 | 로컬 관측 결과 |
| --- | --- |
| 5개 업로드 중 최근 파트가 두 번째 페이지에 있는 작업, 새 작업, 다른 접두사 제외 | 빈 업로드와 오래된 3파트 업로드만 후보로 표시, 총 6바이트 |
| 빈 업로드에 전송 재개 | 재조회에서 후보 1건만 남음 |
| 목록 조회와 파트 조회 사이에 시험용 ID 한 건 취소 | Vanished 1건, 후보 0건. 재기동 후 다른 4개 작업의 파트 크기와 기존 객체 본문·ETag 유지 |
| 잘못된 비밀 키 | 비정상 종료, 표준 출력에 부분 보고서 없음 |

직접 호출 작업은 두 SDK 모두 15개다. 실제 대규모 현장의 점검 소요 시간과 동시 전송 중의 일관성은 미검증이다. 자동 만료와 일괄 취소는 제공하지 않는다.

### 다음 RICE 평가

4.0점의 선별 정리 검사를 마쳤다. 아래 점수는 분기 평가 팀 10곳을 가정한 추정이다. 시험 데이터의 건수와 용량은 실측 고객 수요에 포함하지 않았다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 여러 클라이언트의 동시 생성과 페이지 순회 검사 | 3 | 2 | 60% | 1 | 3.6 |
| 공간 확보 후 서버 재기동 없이 완료 재시도 검사 | 4 | 2 | 60% | 1.5 | 3.2 |
| 대규모 점검의 요청 수와 실행 시간 계측 | 3 | 1 | 50% | 0.5 | 3.0 |

## 2026-12-16 · 18차 검증

[AWS 조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html), [멀티파트 완료](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [업로드 목록의 두 마커](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html)와 [다른 오픈소스 구현이 조건을 무시해 쓰기가 중복 성공한 사례](https://github.com/supabase/storage/issues/1635)를 검토했다.

다음 두 검사를 macOS ARM64의 임시 서버에서 각각 10회 반복했다. 자동 재시도는 껐다.

- [boto3 독립 클라이언트 6개](../tests/multipart_race.py)로 같은 키에 4개씩 5회 생성했다. 첫 8건을 저장한 뒤 2건씩 순회하면서 직전 페이지의 마지막 ID 취소, 다음 페이지 조회, 신규 4건 생성을 세 차례 동시에 시작했다. 각 순회에서 20개 ID를 한 번씩 읽고 새 목록에서 취소된 3건이 빠졌음을 확인했다.
- 4개 작업의 최초 생성 경쟁과 다른 4개 작업의 동일 ETag 갱신 경쟁에서 각각 1건이 성공하고 3건은 412였다. 각 작업의 본문은 서로 달랐다. 성공한 객체의 본문, 메타데이터, SHA256과 ETag를 대조했고 실패한 세션의 파트 정보를 확인했다. 재기동 후 남은 15개 세션을 취소해도 최종 ETag가 유지됐다.
- [JavaScript SDK](../tests/js/sdk.test.mjs)에서 단일 PUT과 멀티파트 완료에 모두 If-None-Match 별표를 지정했다. 한 요청은 성공하고 다른 요청은 412였다. 저장한 본문, 메타데이터, ETag와 CRC32가 성공 응답과 일치했다.

첫 시험에서는 마지막 페이지 응답 이후에 생성된 작업까지 같은 순회에서 기다려 실패했다. 이후 동시 요청 전에 다음 페이지가 남도록 구성했다. 전체 순회에 걸친 단일 스냅샷은 제공하지 않는다. 두 SDK 간 직접 경쟁과 조건부 완료 중 객체 삭제는 미검증이다.

### 다음 RICE 평가

3.6점의 동시 생성과 목록 검사를 완료했다. 아래는 분기 평가 팀 10곳을 가정한 추정치다. 테스트 반복 횟수는 실제 고객 수요와 구분했다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 공간 확보 후 서버 재기동 없이 완료 재시도 검사 | 4 | 2 | 60% | 1.5 | 3.2 |
| 대규모 점검의 요청 수와 실행 시간 계측 | 3 | 1 | 50% | 0.5 | 3.0 |
| 조건부 완료와 객체 삭제가 겹치는 경우의 응답 검증 | 3 | 3 | 60% | 2 | 2.7 |

## 2026-12-16 · 보안 프로필 도입

[운영 절차](security.md)와 [통합 검사](../tests/security.py)를 추가했다. 로컬 macOS ARM64에서 임시 키와 격리된 DB를 사용했다. 실제 운영 데이터는 전환하지 않았다.

| 우선순위 | 이번 구현과 로컬 검증 | 남은 범위 |
| --- | --- | --- |
| P0 전송과 저장 | TLS 1.3과 SQLCipher, DB 및 WAL 평문 표식 검사, 평문 사본 전환과 잘못된 키 거부 | 암호화 환경의 대형 파일 처리량과 정전 시험 |
| P0 접근 제어 | 버킷별 reader와 writer, 다른 버킷 및 관리자 작업 거부 | IAM 정책 호환, 사용자별 멀티파트 소유권 |
| P0 감사와 교체 | JSON 응답 로그, 사용자 비밀 키 교체, 다른 DB 키로 사본 생성 및 복원 | 외부 변조 방지 로그 보관과 무중단 교체 |
| P1 삭제 방지 | 관리자 삭제와 덮어쓰기 차단, 조건부 PUT과 멀티파트 완료 | S3 Object Lock, 버전, 보존 기간과 법적 보존 |
| P1 양자내성 키 교환 | OpenSSL로 X25519MLKEM768 전용 연결 성공 및 일반 X25519 차단 | 클라이언트별 하이브리드 협상과 인증서 전환 |
| P2 외부 키 관리 | KMS Decrypt 요청 모의 검사와 OpenSSL RSA-OAEP 외부 복호화 | 실 KMS 권한, HSM 제공자와 장비별 장애 복구 |

설계 근거는 [SQLCipher 저장 설계](https://www.zetetic.net/sqlcipher/design/), [rustls 하이브리드 그룹](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/static.X25519MLKEM768.html), [AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), [KMS 암호화 컨텍스트](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html)를 참고했다. 외부 장비와 규제 준수 인증은 별도 확인이 필요하다.

### 다음 RICE 평가

가상 평가 팀 10곳 기준의 추정치다. 권한과 복구 회귀는 점수와 관계없이 우선한다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 암호화 DB의 용량 고갈과 강제 종료 후 복구 | 6 | 3 | 70% | 1.5 | 8.4 |
| JavaScript SDK의 HTTPS와 버킷별 권한 검사 | 5 | 2 | 70% | 1 | 7.0 |
| 소프트웨어 HSM과 PKCS#11 제공자 연동 검사 | 3 | 2 | 60% | 1.5 | 2.4 |

## 2026-12-16 · 보안 2차 검증

[AWS 멀티파트 권한](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html), [동시에 실행 중인 다른 작업까지 정리된 사례](https://github.com/wisecom-oy/atlas/issues/345), [SQLCipher의 WAL 보호 범위](https://www.zetetic.net/sqlcipher/design/), [SoftHSM](https://github.com/softhsm/SoftHSMv2)과 [AES-GCM 표준](https://csrc.nist.gov/pubs/sp/800/38/d/final)을 검토했다.

| 과제 | 임시 환경 관측 결과 |
| --- | --- |
| 멀티파트 소유권 | 보안 프로필의 name을 생성 트랜잭션에 기록한다. [JavaScript HTTPS 검사](../tests/js/security.mjs)에서 같은 버킷의 다른 writer가 파트 조회·교체·완료·취소를 요청하면 NoSuchUpload를 받았다. 소유자 필터는 페이지 제한 전에 적용한다. |
| 키 교체와 감사 | [boto3](../tests/security.py)에서 콜드 백업을 복원하고 접근 키와 비밀 키를 함께 교체한 소유자가 기존 파트를 확인했다. 감사 로그의 접근 키 ID 지문 두 개를 대조했다. 소유자 없는 구형 작업은 관리자만 관리한다. |
| 암호화 복구 | macOS ARM64 전용 HFS+ 64 MiB에서 TLS와 SQLCipher 사용 중 WAL이 남은 1,269,760바이트를 모두 소비했다. [강제 종료와 재시도](../tests/filesystem_full.py) 후 암호화 사본의 무결성, 외래 키와 최종 본문 SHA256을 확인했다. 평문과 암호화 검사를 Linux CI에 포함했다. |
| 외부 키 관리 | [선택 검사](../tests/softhsm.py)에서 SoftHSM 2.7.0의 추출 불가 AES 키로 DB 키를 감싸고 원본 키 파일 없이 재기동해 객체를 읽었다. 인증 태그 변조 시 기동이 거부됐다. 물리 장비와 실제 KMS 호출은 미검증이다. |

### 다음 RICE 평가

이전 세 가지 검증을 완료했다. 아래는 분기 평가 팀 10곳을 가정한 계획용 추정이다. 접근 제어, 복구 결함과 키 유출 가능성은 점수보다 우선한다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 키 제공자 무응답·과다 출력 시 기동 제한과 회귀 검사 | 5 | 3 | 70% | 1.5 | 7.0 |
| 감사 이벤트의 외부 보관과 수집 장애 처리 | 6 | 3 | 60% | 2 | 5.4 |
| S3 버전 관리와 삭제 마커 저장 및 복구 | 7 | 3 | 60% | 3 | 4.2 |
| 버전별 Object Lock 보존 기한과 법적 보존 | 6 | 3 | 60% | 3 | 3.6 |

## 2026-12-16 · 보안 3차 검증

[Tokio 자식 프로세스 종료](https://docs.rs/tokio/latest/tokio/process/struct.Child.html#method.kill), [OWASP 보안 로그 지침](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)을 검토했다. 외부 키 제공자 출력은 고정 길이로 읽고 기동 전 제한 시간을 적용한다. 선택형 Unix 감사 수집기는 인증된 S3 작업의 처리 전 이벤트와 응답을 구분한다.

[임시 통합 검사](../tests/security.py)에서 짧은 출력, 33바이트 출력 뒤 대기, 키 출력 후 비정상 종료, 출력 종료 후 대기, 무응답 모두 DB 생성 전에 거부했다. 1초 제한을 사용했고 제공자의 표준 오류 표식은 서버 출력에 나타나지 않았다. 수집 소켓이 없으면 기동이 거부됐다. 실행 중 수집기를 중지한 뒤 조건부 PUT이 503을 반환했다. 소켓을 다시 열어 같은 키에서 404를 확인하고 서버 재기동 없이 쓰기에 성공했다. 외부 영구 보관과 위변조 방지는 수집기 측 검증이 남았다.

### 다음 RICE 평가

아래 수치는 가상 평가 팀 10곳 기준의 추정이다. 데이터 보호 회귀를 먼저 해결한다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| S3 버전 관리와 삭제 마커 저장 및 복구 | 7 | 3 | 60% | 3 | 4.2 |
| 버전별 Object Lock 보존 기한과 법적 보존 | 6 | 3 | 60% | 3 | 3.6 |
| 감사 수집기 재시작과 보관 내역 대조 절차 | 4 | 2 | 60% | 1.5 | 3.2 |

## 2026-12-16 · 보안 4차 검증

[키 발급과 교체](security.md#aws-kms-키-발급과-교체)를 서버 기동 권한과 분리했다. SDK 모의 응답으로 대칭 키 발급 요청, 컨텍스트 유지, 교체 전후 파일 보존, 기존 경로 덮어쓰기 거부, 잘못된 암호문 오류 후 대상 파일 부재를 확인했다. 실계정 권한과 키 비활성화 후 복원은 미검증이다.

RICE 추정으로 실장비·실계정 인수는 R 3 × I 3 × C 50% ÷ E 2 = 2.25다. 별도 시험 환경이 필요하다. 3차의 버전 관리와 삭제 마커 복구(4.2), 버전별 보존(3.6)을 다음 개발 우선순위로 유지한다.

## 2026-12-16 · 보안 5차 검증

[AWS CreateBucket](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html)의 Object Lock 활성화 및 권한 설정을 대조했다. 기존 서버가 버킷 생성 때 보호 요청을 무시하고 성공을 반환하는 사례를 재현해 RICE 순위보다 우선 수정했다. HTTPS에서 보호 요청과 ACL, 개별 읽기 권한 지정에 각각 501을 확인하고 버킷이 생성되지 않았음을 검증했다. 법적 보존을 지정한 PUT과 멀티파트 시작도 501을 반환하며 객체와 업로드가 남지 않았다. 기존 버킷에 소급해 보존 기능을 적용하지 않는다.

## 2026-12-16 · 보안 6차 검증

[AWS HeadBucket](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html)과 [CompleteMultipartUpload](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html)는 예상 소유자 불일치 시 403을 명시한다. [PyAthena 공개 이슈 #1372](https://github.com/pyathena-dev/PyAthena/issues/1372)(2026-11-07)는 목록 조회까지 해당 파라미터를 전달하려는 사례다. 2026-12-16에 확인했다. 32cf8a3에서 검증할 소유자 ID가 없어도 HeadBucket이 성공해 데이터 보호 회귀로 먼저 처리했다.

- 실측 범위는 임시 HTTPS 인스턴스 한 곳이다. boto3로 ID 일치 시 읽기·쓰기·삭제 및 멀티파트 완료, 불일치 시 버킷 삭제·덮어쓰기·객체 삭제·파트 업로드·취소·완료 거부를 확인했다. 잘못된 삭제 후 같은 본문을 읽었고 잘못된 완료 후 같은 업로드를 완료했다. HTTP에서도 확인할 수 없는 소유자를 지정한 쓰기가 거부됐다.
- JavaScript SDK로 일치하는 GET과 불일치하는 GET·목록·멀티파트 시작·파트 목록 요청을 검사했다. ID가 일치해도 다른 버킷 읽기는 거부됐다. PyAthena 전체 연동, 사전 서명 URL, 버킷별 서로 다른 계정은 검증하지 않았다. [서버 설정 및 업그레이드](security.md#버킷-소유자-확인)를 참고한다.
- 가상 평가 팀 10곳 기준 RICE 추정은 소유자 검증 R 3 × I 3 × C 70% ÷ E 1 = 6.3(완료), 버전 관리·삭제 마커 복구 7 × 3 × 60% ÷ 3 = 4.2, 버전별 보존 6 × 3 × 60% ÷ 3 = 3.6이다. 공개 이슈는 도달 수 실측에 포함하지 않았다.

## 2026-12-16 · 보안 7차 검증

[AWS 버전 처리](https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html), [삭제 마커 복구](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManagingDelMarkers.html), [목록 커서](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html), [Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)을 검토했다. [Java SDK 공개 이슈 #1620](https://github.com/aws/aws-sdk-java-v2/issues/1620)은 마커와 버전이 별도 목록으로 전달될 때 순서 판단이 어려운 사례다. 페이지 크기 1에서 마커와 같은 키의 두 버전을 순서대로 검증했다. Java 전체 연동은 미검증이다.

- b09a5fe에서 만든 객체와 미완료 업로드를 전환했다. 기존 객체를 null 버전으로 읽고 업로드를 완료했다. 동시 쓰기 8건, 버전별 본문, 마커 제거와 체크섬 복구, 구버전 객체 쓰기 거부를 확인했다. 64 MiB 격리 볼륨에서 암호화 상태로 여유 공간을 0까지 소진하고 강제 종료했다. 재시도 전에는 null 버전만, 복원 후에는 두 버전과 새 버전의 COMPLIANCE 설정을 확인했다.
- Python과 JavaScript SDK의 직접 호출 범위는 각각 15개에서 24개로 늘었다. 두 SDK로 기본 보존, 법적 보존, 관리자 거부와 삭제 복구를 확인했다. Python은 COMPLIANCE 단축 거부와 연장, 연 단위 기본값, 멀티파트별 잠금도 확인했다. [범위와 운영 제한](versions.md)을 참고한다.

## 2026-12-16 · 보안 8차 검증

[OWASP 로그 보호 지침](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)과 [CloudTrail 무결성 검증 절차](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)를 참고했다. 로컬 수집기는 공유 비밀을 사용하는 HMAC 체인과 별도 검증값을 사용한다. 임시 저널 6건으로 재시작, 내용 변경, 앞뒤 삭제, 역순, 잘못된 키를 검증했다. 외부 검증값의 독립 보관과 전송 누락 감시는 운영 환경에서 확인해야 한다.

- 로컬 하이브리드 전용 서버에서 Python(OpenSSL 3.5.9)과 JavaScript(OpenSSL 3.5.10)의 GetBucketVersioning을 확인했다. X25519 단독 연결은 실패했다. 다른 TLS 구현과 인증서의 양자내성은 미검증이다.
- Moto 5.2.7 루프백 KMS로 키 발급, 재래핑, 법적 보존 중인 과거 버전 읽기와 KMS 중단 시 기동 거부를 확인했다. SoftHSM에서 별도로 재기동과 변조 거부를 확인했다. 실제 AWS 권한과 물리 장비 장애 복구는 미검증이다.

### 다음 RICE 평가

아래는 분기 평가 팀 10곳 기준의 가정이다. 위 검증 결과는 제품 동작을 측정한 것으로 시장 수요와 구별한다.

| 과제 | 도달 | 영향 | 확신 | 인일 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 버전별 저장 용량과 보존 만료 현황 조회 | 7 | 2 | 70% | 1.5 | 6.53 |
| 대규모 버킷 전환 시간 및 여유 공간 사전 점검 | 6 | 3 | 60% | 2 | 5.4 |
| 외부 감사 수신 확인과 누락 대조 | 5 | 3 | 60% | 3 | 3.0 |
| 실제 KMS 및 물리 HSM 인수 | 3 | 3 | 50% | 2 | 2.25 |

## 2026-12-16 · 보안 9차 검증

[AWS Storage Lens 지표](https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage_lens_metrics_glossary.html)의 현재 본문, 과거 버전, 삭제 마커 구분과 [Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)의 기간 및 법적 보존 독립성을 참고했다. [이미지 복구와 과거 버전 누적을 함께 고려한 공개 이슈 #100](https://github.com/boversauros/admintonibover/issues/100)(2026-10-30)은 운영 사례 하나다. 2026-12-16에 확인했다.

- 관리자 콘솔에서 [버킷별 과거 버전 수와 용량, 마커, 기한과 법적 보존](versions.md#보존-용량-확인)을 확인할 수 있다. 삭제 마커 아래의 본문과 복구 후 최신 본문을 구분했다. 만료 시각과 30일 경계, 만료 후에도 남은 법적 보존, 암호화 백업 복원 후 HTTPS 조회를 검사했다.
- 로컬 임시 DB에서 미완료 업로드 2만 건의 콘솔 요청 9회 중앙값은 17.67 ms였다. 32바이트 과거 버전 2만 건과 삭제 마커 1건을 추가한 뒤 중앙값 24.37 ms, 최대 30.34 ms였다. 과거 본문 625.0 KiB, 만료 및 법적 보존 각 2만 건을 확인했다. 단일 실행의 합성 데이터이며 대용량 객체나 운영 부하의 결과는 미측정이다.
- [직전 Linux CI](https://github.com/wonjangcloud9/cutie-storage/actions/runs/49666367351)에서 하이브리드 전용 연결은 JavaScript에서 성공했고 Python의 OpenSSL 3.0.13에서는 사용할 수 없었다. 운영 전 실제 SDK로 확인한다.

다음 RICE는 분기 평가 팀 10곳을 가정한다. 용량 조회(6.53)는 완료했다. 버전 전환 전 디스크 여유 공간 점검은 R 6 × I 3 × C 60% ÷ E 2 = 5.4, 외부 감사 수신 확인은 5 × 3 × 60% ÷ 3 = 3.0, 실제 키 장비 인수는 3 × 3 × 50% ÷ 2 = 2.25다. 콘솔 조회 시간은 도달 수 추정에 사용하지 않았다.

## 2026-12-16 · 보안 10차 검증

[AWS PutBucketVersioning](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketVersioning.html), [SQLite WAL과 체크포인트](https://sqlite.org/wal.html), [statvfs의 사용 가능 블록](https://man7.org/linux/man-pages/man3/statvfs.3.html)을 확인했다. [CIRISPersist #1319](https://github.com/CIRISAI/CIRISPersist/issues/1319)(2026-12-07)는 WAL 크기 설정을 적용한 노드에서도 체크포인트가 밀려 디스크가 고갈된 사례다. 확인일은 2026-12-16이다.

[전환 공간 점검](versions.md#전환-공간-점검)을 CLI와 관리자 콘솔에 추가했다. 첫 활성화는 쓰기 트랜잭션 안에서 다시 확인한다. 여유분 25%, 객체당 256바이트와 고정 4 MiB는 초기 운영 가정이다. AWS 사양이나 모든 파일시스템에서의 상한으로 해석하면 안 된다.

- 로컬 격리 볼륨 64 MiB에서 본문 4 MiB의 전환 예상량은 14,680,888바이트였다. 평문에서 7,696,384바이트, 암호화 환경에서 7,614,464바이트가 남았을 때 두 요청 모두 400으로 거부됐다. WAL 길이, 버전 관리 상태와 본문은 그대로였다. 공간 확보 후 재시도와 재기동을 거쳐 null 버전을 확인했다.
- 한글 키와 메타데이터가 있는 32바이트 객체 2만 건의 전환은 로컬 두 차례 실행에서 각각 41.85 ms와 48.91 ms가 걸렸다. 예상량은 29,094,304바이트, 응답 시점의 DB와 WAL 파일 길이 합계 증가분은 8,309,224바이트였다. 2만 건의 null 버전을 확인했다. 일시적인 최대 점유량, 대형 운영 버킷, 사용자별 할당량 환경은 미측정이다.

분기 평가 팀 10곳 기준 RICE 추정에서 전환 점검(5.4)은 완료했다. 남은 항목은 외부 감사 수신 확인과 누락 대조 R 5 × I 3 × C 60% ÷ E 3 = 3.0, 실제 KMS와 HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 대형 객체 전환 중 최대 디스크 점유율 측정 4 × 2 × 50% ÷ 2 = 2.0이다. 로컬 측정으로 고객 도달 수를 보정하지 않았다.

## 2026-12-16 · 보안 11차 검증

[AWS CloudTrail 로그 무결성 확인](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html), [Linux fsync](https://man7.org/linux/man-pages/man2/fsync.2.html), [Vector 소켓 재연결 대기 이슈 #26687](https://github.com/vectordotdev/vector/issues/26687)(2026-10-14)를 확인했다. 수집한 파일의 변경 여부와 처리 전 수신 여부를 분리해 검사한다. 운영 환경에서 무한 대기를 피하도록 접속부터 수신까지 한 개의 제한 시간을 둔다.

- [선택형 수신 확인](security.md#감사-수신-확인과-누락-대조)을 도입했다. 임시 HTTPS 인스턴스와 별도 Unix 수집기에서 시작 기록 1건, GET과 삭제 거부 각 2건을 저장하고 정상 요청·응답 2쌍을 확인했다. 유효한 HMAC 체인에서 마지막 응답만 뺀 사본은 대조 검사에서 누락 1건으로 검출했다.
- 시작 확인값이 틀리면 기동을 거부했다. 처리 전 잘못된 확인값과 250 ms 초과 지연을 각각 재현해 PUT이 503으로 거부되고 같은 키가 404임을 확인했다. 이후 성공한 쓰기의 응답 확인값만 틀리면 경고를 남기고 같은 본문을 읽을 수 있었다. 기존 데이터그램 모드와 재시작 시험도 통과했다. 별도 호스트 영구 복제, 양쪽 이벤트가 모두 빠진 경우 및 장시간 부하는 미검증이다.

분기 평가 팀 10곳을 가정한 RICE에서 로컬 수신 확인과 대조(3.0)는 완료했다. 다음 추정치는 동시 요청 중 수집기 지연·복구 시험 R 5 × I 2 × C 70% ÷ E 1.5 = 4.67, 실제 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 대형 객체 전환 중 최대 점유율 측정 4 × 2 × 50% ÷ 2 = 2.0이다. 측정한 이벤트 건수는 고객 도달 수와 구분했다.

## 2026-12-16 · 보안 12차 검증

[AWS S3 서버 접근 로그 전달 한계](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html), [Python 동시 소켓 처리](https://docs.python.org/3/library/selectors.html), [Vector #27020](https://github.com/vectordotdev/vector/issues/27020)(2026-11-03)을 확인했다. Vector 사례는 이전 요청의 지연이 뒤따르는 작업의 처리에도 영향을 주는 운영 사례다. 여기서는 Unix 수집기의 순차 읽기에서 발생한 지연을 별도로 재현했다.

- aed66fe에서 한 연결이 JSON 일부만 보낸 상태로 기다리면 600 ms 확인 제한을 설정한 HTTPS PUT 4건이 모두 503으로 거부됐다. [수집기](../tools/audit_log.py)가 여러 입력을 동시에 읽도록 변경하되 저널 기록과 fsync는 순차 처리한다.
- [임시 SQLCipher 통합 시험](../tests/audit_concurrency.py)을 로컬에서 3회 반복했다. 미완료 입력이 있는 동안 동시 쓰기 4건 모두 성공했다. 수집기를 정지하자 덮어쓰기 4건이 모두 거부됐다. 같은 소켓과 검증값으로 수집기만 다시 기동해 원본 4건의 버전 ID와 본문을 확인하고 추가 4건을 저장했다. 매회 저널 31건에서 시작 이벤트 1건과 정상 요청·응답 15쌍을 확인했다. 중단 중 양쪽 기록이 모두 없는 4건은 서버 로그에서 별도 확인해야 한다.
- 가상 평가 팀 10곳 기준 RICE 추정에서 동시 수신 및 재연결(4.67)은 완료했다. 다음은 서버 로그와 저널의 요청 ID 대조 R 5 × I 3 × C 60% ÷ E 2 = 4.5, 실제 KMS 및 HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 대형 객체 전환 최대 점유율 측정 4 × 2 × 50% ÷ 2 = 2.0이다. 장시간 지연과 원격 복제는 미검증이다.

## 2026-12-16 · 보안 13차 검증

[AWS S3 접근 로그 요청 ID](https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html), [CloudTrail 전달 후 무결성 검증](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)과 [Vector의 순환 파일 중복 사례 #7990](https://github.com/vectordotdev/vector/issues/7990)(2021-06-22)을 참고했다. 전달 후 검증과 수집기 중단 중 누락을 구분하기 위해 [원본 서버 로그와 저널 대조](security.md#서버-표준-오류와-저널-대조)를 추가했다.

- 이전 회차의 HTTPS·SQLCipher 동시성 시험에서 서버 표준 오류를 별도 파일로 보관했다. 저널 31건은 시작 이벤트와 요청·응답 15쌍으로 내부 검증을 통과했다. 서버 응답 19건과 대조하자 수집기 중단 중 반환된 HTTP 503 네 건의 요청 ID가 모두 저널 누락으로 검출됐다.
- 정상 응답을 두 파일로 나누어 역순으로 대조해 15건이 일치했다. 앞 파일을 빼면 서버 누락 6건, 두 번 넣으면 중복 6건, 상태를 하나 바꾸면 불일치 1건을 검출했다. 잘린 JSON은 거부했다. 두 자료 모두에서 빠진 응답과 외부 로그 시스템의 형식 변환은 미검증이다.
- 분기 평가 팀 10곳 기준 RICE 추정에서 서버 로그 대조(4.5)는 완료했다. 다음은 대조 작업의 대용량 임시 공간과 메모리 측정 R 5 × I 2 × C 60% ÷ E 1.5 = 4.0, 실제 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 대형 객체 전환 최대 점유율 측정 4 × 2 × 50% ÷ 2 = 2.0이다. 합성 요청 수와 시장 도달 수는 별개다.

## 2026-12-16 · 보안 14차 검증

[AWS CloudTrail 로그 무결성 검증](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html), [SQLite 인덱스 크기 제한](https://www.sqlite.org/pragma.html#pragma_max_page_count), [페이지 캐시 설정](https://www.sqlite.org/pragma.html#pragma_cache_size), [Vector 메모리 버퍼 이슈 #8998](https://github.com/vectordotdev/vector/issues/8998)(2021-09-02)을 검토했다. 외부 사례의 수치와 별개로 이 도구에서 응답 대기 중인 요청 정보를 모두 메모리에 보관하던 동작을 측정했다.

- [합성 시험](../tests/audit_backlog.py)에서 요청 24,000건을 먼저 기록하고 응답을 뒤에 배치했다. 같은 macOS 호스트에서 서버 로그까지 대조한 단일 비교 실행의 프로세스 최대 RSS는 26307c7에서 55,820,288바이트, 변경 후 31,424,512바이트였다. 인덱스 논리 크기는 2,764,800바이트였다. 실제 요청 분포와 호스트에 따라 결과는 달라진다.
- [작업 공간 분리 및 상한](security.md#대용량-감사-로그-대조)을 적용했다. 1 MiB 제한으로 결과 없이 중단하고 16 MiB로 재실행해 전체 쌍과 외부 검증값을 대조했다. 두 경우 모두 임시 디렉터리 정리와 원본 저널 해시 유지를 확인했다. 최대 RSS는 성능 관찰값이며 CI의 고정 합격 기준에 사용하지 않는다.
- RICE 가정은 분기 평가 팀 10곳 기준이다. 대조 자원 측정(4.0)은 완료했다. 다음은 대형 객체 전환 시 최대 점유율과 실패 복구 R 5 × I 3 × C 60% ÷ E 2 = 4.5, 감사 저널 순환 경계의 미완료 요청 대조 4 × 2 × 60% ÷ 2 = 2.4, 실제 KMS 및 HSM 인수 3 × 3 × 50% ÷ 2 = 2.25다. 앞서 측정한 전환 직후 파일 길이만으로 최대 용량을 판단할 수 없어 디스크 고갈의 영향을 도입 차단 수준으로 재평가했다.

## 2026-12-16 · 보안 15차 검증

[AWS S3 버전 관리](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)의 기존 객체 null 버전과 [AWS 청크 및 후행 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)의 PutObject 및 UploadPart 동작을 확인했다. [SQLite WAL 체크포인트](https://www.sqlite.org/wal.html)와 [T3 Code 디스크 고갈 사례 #34413](https://github.com/pingdotgg/t3code/issues/34413)(2026-11-11)를 참고해 용량 점검 통과 후에도 공간이 사라지는 상황을 시험했다.

- boto3 1.45.0이 HTTPS에서 SHA256을 후행 전송할 때 32 MiB PutObject가 IncompleteBody로 두 차례 실패했다. 디코딩 전 바이트 제한에 청크 구분자와 체크섬이 포함됐다. 해당 PUT에 64 KiB 여유를 추가했다. [경계 시험](../tests/version_capacity.py)에서 TLS 1.3 PutObject와 UploadPart 모두 32 MiB 성공, 1바이트 초과 거부, 기존 객체와 파트 보존을 확인했다. JavaScript SDK의 같은 크기 경계 및 하이브리드 전용 모드에서의 이 조합은 미검증이다.
- macOS에서 32 MiB 한 객체의 이력 복사 직후 커밋 직전에 시험 서버를 종료했다. 재기동 후 본문, 메타데이터, ETag, SHA256 및 미활성 상태를 확인했다. 재시도와 덮어쓰기 후에도 null 버전을 읽었다. 로컬 전체 시험 한 회의 [관측 최대 할당량 증가](versions.md#전환-중-공간이-소진된-경우)는 SQLite 67,469,312바이트(72회), SQLCipher 84,885,504바이트(140회)였다. 예상량은 각각 88,081,230바이트였다. 표본과 파일시스템에 따라 달라지며 256 MiB 멀티파트 완성본과 다수 객체의 동시 전환은 별도 검증이 필요하다.
- [격리 볼륨 시험](../tests/filesystem_full.py)에서 64 MiB HFS+ 이미지에 10 MiB 객체를 넣고 공간 검사 직후 외부 할당을 모사했다. 두 저장 모드에서 WAL 쓰기 도중 여유 공간 0, HTTP 500 및 SQLITE_FULL을 확인했다. 원본을 읽고 강제 종료한 뒤 공간을 확보해 재기동, 전환 재시도, 단일 null 버전 검증을 통과했다.
- 분기 평가팀 10곳을 가정한 RICE 추정으로 전환 실패 복구(4.5)를 완료했다. 새로 확인한 SDK별 전송 경계 위험을 반영해 JavaScript SDK HTTPS 및 하이브리드 TLS 경계 검증 R 5 × I 2 × C 75% ÷ E 1.5 = 5.0, 감사 저널 순환 경계 대조 4 × 2 × 60% ÷ 2 = 2.4, 실제 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25로 갱신했다. 팀 수와 확신도는 시장 실측치가 아니다.

## 2026-12-16 · 보안 16차 검증

[AWS S3 체크섬 전송 규격](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html), [JavaScript SDK 청크 이슈 #7509](https://github.com/aws/aws-sdk-js-v3/issues/7509)(2025-11-19), [SDK 스트림 버퍼 설정](https://github.com/aws/aws-sdk-js-v3/blob/main/supplemental-docs/CLIENTS.md), [OpenSSL 3.5 키 교환 그룹](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)을 검토했다. 마지막 청크를 제외한 AWS의 최소 크기 8 KiB를 시험 입력으로 선택했다.

- [현장 TLS 점검 도구](security.md#nodejs에서-하이브리드-tls-점검)를 오프라인 묶음에 추가했다. 로컬 Node.js 22.24.0 / OpenSSL 3.5.10에서 기본 그룹과 X25519MLKEM768 단독 연결은 두 서버 모드 모두 통과했다. X25519 단독 연결은 전용 모드에서만 거부됐다. 신뢰하지 않는 CA는 양쪽에서 실패했다.
- [JavaScript SDK 3.1190.0 시험](../tests/js/hybrid.mjs)에서 8 KiB 입력 4,096개로 32 MiB를 전송했다. 일반 허용과 하이브리드 전용 TLS에서 각각 SHA256 PutObject, 전체 GET 해시, UploadPart를 확인했다. 1바이트 초과 요청은 EntityTooLarge로 거부되고 기존 본문과 파트의 ETag 및 길이가 유지됐다. 기존에는 하이브리드 조회 중 연결 오류도 시험을 통과할 수 있었다. CI는 하이브리드 전송 성공을 요구한다.
- boto3 전용 모드 GetBucketVersioning은 로컬에서 통과했다. 같은 모드의 boto3 대형 전송, Java 및 Go SDK, 실제 프록시·방화벽과 인증서 교체는 미검증이다. 시험은 임시 인증서와 SQLCipher DB를 사용했다.
- 분기 평가팀 10곳을 가정한 RICE에서 JavaScript 경계 검증(5.0)을 완료했다. 다음은 감사 저널 순환 경계 대조 R 4 × I 2 × C 60% ÷ E 2 = 2.4, 실제 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, boto3 전용 모드 대형 전송 3 × 2 × 70% ÷ 2 = 2.1이다. 시장 도달과 노력은 추정치다.

## 2026-12-16 · 보안 17차 검증

[AWS CloudTrail 검증 파일 구조](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-digest-file-structure.html), [Fluent Bit 순환 방식 논의 #4839](https://github.com/fluent/fluent-bit/issues/4839)(2022-02-16), [Filebeat의 복사 후 잘라내기 위험](https://www.elastic.co/docs/reference/beats/filebeat/file-log-rotation)을 검토했다. 파일별 인증과 별도로 수집 순서와 검사 범위를 확인할 수 있도록 [교체 저널 대조](security.md#교체된-감사-저널을-함께-대조하기)를 추가했다.

- [격리 시험](../tests/audit_rotation.py)에서 실제 수신 확인 수집기에 합성 요청 2건을 보낸 뒤 키와 파일을 교체해 역순 응답 2건을 기록했다. 단독 검사에서는 각각 응답 2건과 요청 2건이 누락으로 집계됐다. 결합 검사는 2쌍과 별도 서버 로그의 응답 2건을 모두 대조했다.
- 외부 목록 해시와 다른 순서 및 파일 누락, 잘못된 키, 끝부분 삭제, 내용 변경, 중간 검증값, 중복된 파일과 다른 키로 다시 기록한 응답을 거부했다. 24,000건 대기열 및 실제 병렬 수신 회귀도 통과했다. 운영자 목록 최초 작성 전의 누락과 실환경 자동 순환은 미검증이다.
- 분기 평가팀 10곳을 가정한 RICE에서 교체 경계 대조(2.4)를 완료했다. 다음은 감사 목록 작성 오류를 줄이는 검증값 기반 생성 도구 R 4 × I 2 × C 65% ÷ E 2 = 2.6, 실제 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, boto3 하이브리드 전용 대형 전송 3 × 2 × 70% ÷ 2 = 2.1이다. 팀 수와 확신도는 추정이며 실물 장비 검증은 별도다.

## 2026-12-16 · 보안 18차 검증

[AWS CloudTrail 검증 범위](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-cli.html), [restic 공유 캐시 동시 초기화 이슈 #21940](https://github.com/restic/restic/issues/21940)(2026-07-09), [Linux link의 기존 이름 보호](https://man7.org/linux/man-pages/man2/link.2.html)를 확인했다. 참조된 로그만 검증할 수 있으므로 보관 담당자의 교체 기록 대조와 도구의 파일별 인증을 구분했다.

- [목록 생성 명령](security.md#교체된-감사-저널을-함께-대조하기)은 독립적으로 보관한 마지막 검증값과 각 HMAC 체인을 대조하고 입력 순서대로 목록을 만든다. 생성된 목록의 SHA-256과 파일 수 및 기록 수를 출력한다. 외부 검증값을 저널에서 자동으로 추출하지 않는다.
- [임시 저널 시험](../tests/audit_rotation.py)에서 같은 출력 경로에 생성 프로세스 2개를 실행해 1개만 성공했다. 결과 파일 권한은 0600이며 저널 2개, 기록 4건, 서버 응답과 일치하는 2쌍을 확인했다. 중간 검증값, 키 불일치, 중복, 상대 경로, 기존 파일과 심볼릭 링크를 거부했다. 실제 정전과 네트워크 파일시스템의 내구성은 미검증이다.
- 분기 평가팀 10곳을 가정한 RICE에서 목록 생성(2.6)을 완료했다. 실제 KMS·HSM 인수 R 3 × I 3 × C 50% ÷ E 2 = 2.25는 외부 장비와 별도 시험 자격증명이 필요하다. 다음 로컬 과제는 boto3 하이브리드 전용 대형 전송 3 × 2 × 70% ÷ 2 = 2.1, 감사 목록 저장 중단과 복구 3 × 2 × 60% ÷ 2 = 1.8이다. 시장 도달과 노력은 추정이다.

## 2026-12-16 · 보안 19차 검증

[AWS boto3 관리형 다운로드](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/download_fileobj.html), [S3 합성 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html), [boto3 병렬 다운로드 파일 위치 이슈 #1304](https://github.com/boto/boto3/issues/1304)(2017-10-10)를 검토했다. 다운로드 후 임시 파일을 동기화하고 처음부터 다시 읽어 원문과 대조했다.

- [이전 SDK CI](https://github.com/wonjangcloud9/cutie-storage/actions/runs/49705660663)는 Ubuntu 24.04의 Python(OpenSSL 3.0.13)에서 하이브리드 전용 조회가 실패해도 통과했다. [Ubuntu 26.04 실행 환경](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2604-Readme.md)으로 SDK 작업을 옮기고 `CUTIE_REQUIRE_HYBRID_PYTHON=1`을 설정해 연결 실패를 CI 실패로 처리한다. 오프라인 설치 검증은 Ubuntu 24.04를 유지한다.
- [격리 시험](../tests/security.py)에서 로컬 boto3 1.45.0과 OpenSSL 3.5.9로 하이브리드 전용 서버에 32 MiB 단일 PUT을 실행했다. 1바이트 초과 시 거부와 원본 보존을 확인했다. 32 MiB + 123바이트 관리형 전송은 5개 파트의 SHA256 합성값, 5회 범위 요청과 다운로드 본문을 대조했다. 이 구간의 응답 기록 21건 모두 [협상 그룹](security.md#실제-sdk-연결의-키-교환-확인)이 X25519MLKEM768이었다. 일반 허용 모드에서 X25519 단독 연결도 별도 확인했다.
- 새 감사 필드의 요청·응답 불일치를 탐지하고 구버전 저널을 대조했다. 실제 TLS 종료 프록시, Java 및 Go SDK, 실물 KMS·HSM은 미검증이다.
- 분기 평가팀 10곳 기준 RICE 추정으로 boto3 전용 모드 전송(2.1)을 완료했다. 실제 KMS·HSM 인수 R 3 × I 3 × C 50% ÷ E 2 = 2.25는 외부 환경이 필요하다. 다음 로컬 과제는 기존 로그에 하이브리드 사용 근거가 없던 점을 반영한 키 교환 그룹별 감사 집계 4 × 2 × 70% ÷ 2 = 2.8, 감사 목록 저장 중단 복구 3 × 2 × 60% ÷ 2 = 1.8이다. 팀 수와 확신도는 시장 실측값이 아니다.

## 2026-12-16 · 보안 20차 검증

[AWS S3 접근 로그 필드](https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html), [CloudTrail TLS 기록](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [Prometheus Blackbox Exporter의 협상 그룹 요청 #1654](https://github.com/prometheus/blackbox_exporter/issues/1654)(2026-08-03), [Prometheus 집계 항목 설계](https://prometheus.io/docs/practices/naming/)를 확인했다. TLS 버전만으로 키 교환 그룹을 판정할 수 없어 실제 협상 그룹을 고정된 여섯 항목으로 집계했다.

- [감사 확인 옵션](security.md#감사-저널에서-하이브리드-사용-확인)을 구현했다. 실제 임시 HTTPS 서버와 수신 확인 저널에서 GET 성공과 보존 객체 삭제 거부를 대조했다. 응답 2건 모두 X25519MLKEM768이고 일치한 S3 성공은 1건이었다. 24,000쌍의 구버전 합성 로그는 그룹 정보 누락 24,000건으로 집계됐다.
- [교체 저널 시험](../tests/audit_rotation.py)은 파일 경계를 넘는 하이브리드 요청을 통과시켰다. 일반 그룹 혼용, 알 수 없는 값, 시작 이벤트만 있는 구간, 거부만 있는 구간, 중간 검증값, 응답 재기록 및 서버 로그 불일치는 통과하지 못했다. 실제 고객사 프록시 및 외부 장비는 미검증이다.
- 분기 평가팀 10곳 기준 RICE 추정에서 그룹 집계(2.8)를 완료했다. 실제 KMS·HSM 인수 R 3 × I 3 × C 50% ÷ E 2 = 2.25는 외부 환경이 필요하다. 다음 로컬 과제는 감사 목록 저장 중단 복구 3 × 2 × 60% ÷ 2 = 1.8, Java SDK 하이브리드 전송 검증 3 × 2 × 55% ÷ 2 = 1.65다. 도달과 확신도는 시장 실측값이 아니다.

## 2026-12-16 · 보안 21차 검증

[AWS S3 조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)의 기존 객체 보호 원칙, [restic 로컬 저장 일관성 이슈 #389](https://github.com/restic/restic/issues/389)(2016-01-15), [Linux 파일과 디렉터리 동기화](https://man7.org/linux/man-pages/man2/fsync.2.html)를 검토했다. 감사 목록은 로컬 파일이므로 하드 링크로 기존 이름을 보호하고 파일과 상위 디렉터리를 각각 동기화한다.

- [감사 목록 재시도](security.md#감사-목록-생성-중단-후-복구)를 추가했다. 외부 검증값과 저널 원본을 다시 대조하고 동일한 목록만 재사용한다. 기본 생성은 계속 기존 파일을 거부한다.
- [로컬 격리 시험](../tests/audit_rotation.py)에서 파일 동기화 직후, 하드 링크 생성 직후, 디렉터리 동기화 직후에 각각 프로세스를 강제 종료했다. 디렉터리 동기화 오류도 한 차례 모사했다. 네 경우 중 한 번은 새로 생성하고 세 번은 기존 파일을 유지했다. 모두 원래 목록과 SHA-256이 일치했고 서버 응답 2쌍을 재검증했다. 잘린 파일, 심볼릭 링크, 순서 변경과 키 불일치를 거부했다. 실제 정전, 물리 디스크 고장과 네트워크 파일시스템은 미검증이다.
- 분기 평가팀 10곳 기준 RICE 추정에서 감사 목록 중단 복구(1.8)를 완료했다. 실물 KMS·HSM 인수 R 3 × I 3 × C 50% ÷ E 2 = 2.25는 외부 시험 환경이 필요하다. 다음 로컬 과제는 Java SDK 하이브리드 전송 3 × 2 × 55% ÷ 2 = 1.65, Go SDK 하이브리드 전송 3 × 2 × 50% ÷ 2 = 1.5다. 팀 수와 확신도는 시장 실측값이 아니다.

## 2026-12-16 · 보안 22차 검증

[AWS Java SDK의 기본 CRC32](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/s3-checksums.html), [청크 인코딩 관련 이슈 #5769](https://github.com/aws/aws-sdk-java-v2/issues/5769)(2025-01-03), [JDK 25.0.5 하이브리드 TLS 변경](https://www.oracle.com/java/technologies/javase/25-0-5-relnotes.html)을 확인했다. SDK 기본 전송 동작을 유지하고 서버의 협상 결과와 저장된 체크섬을 확인했다. 이슈에 보고된 Content-Encoding 메타데이터 동작 전체는 검증 범위 밖이다.

- [Java 시험](../tests/java_hybrid.py)을 기존 SDK CI에 추가했다. 로컬 macOS의 Temurin 25.0.5.1과 AWS SDK for Java 2.61.1에서 동기 API 9개를 호출했다. 하이브리드 전용 TLS와 암호화 DB에서 14개 응답 모두 X25519MLKEM768이었다. 32 MiB 기본 CRC32 PUT, 잘못된 체크섬 거부와 기존 본문 보존, SHA256 멀티파트 완료 및 범위 읽기를 확인했다. 의존성을 받은 뒤 Maven 오프라인 모드로도 재실행했다.
- [작업 목록](s3.md)에 Java 열을 추가했다. 호출 수는 전체 호환율이 아니다. 비동기 SDK와 CRT, 구형 JDK 및 실제 고객사 인증서 환경은 미검증이다. Maven과 Java 의존성은 시험 전용이다.
- 분기 평가팀 10곳 기준 RICE 추정에서 Java 하이브리드 전송(1.65)을 완료했다. 실물 KMS·HSM 인수 R 3 × I 3 × C 50% ÷ E 2 = 2.25는 외부 장비와 시험 자격증명이 필요하다. 다음 로컬 과제는 Go SDK 하이브리드 전송 3 × 2 × 50% ÷ 2 = 1.5, Java 비동기 스트림 전송 2 × 2 × 60% ÷ 2 = 1.2다. 도달과 확신도는 추정치다.

## 2026-12-16 · 보안 23차 검증

[AWS Go SDK 기본 CRC32](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/s3-checksums.html), [S3 조건부 완료](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [Go SDK 전송 관리자의 체크섬 이슈 #3469](https://github.com/aws/aws-sdk-go-v2/issues/3469)(2026-07-03)와 [SDK의 합성 체크섬 검증 생략 처리](https://github.com/aws/aws-sdk-go-v2/blob/32a04c6505238a92bfca54d93c8f028d7c14759b/service/internal/checksum/middleware_validate_output.go#L120)를 검토했다.

- [Go SDK 기본 클라이언트 시험](security.md#go-sdk-검증-범위)을 추가했다. 로컬 Go 1.26.12와 S3 모듈 v1.119.1에서 직접 구성한 옵션의 기본 CRC32 확인이 실패했다. 표준 설정 로더로 초기화한 뒤 체크섬 알고리즘을 별도 지정하지 않은 32 MiB PUT에서 CRC32가 일치했다. 멀티파트는 SHA256을 명시했다.
- [작업 목록](s3.md)에 Go 10개 작업을 추가했다. 하이브리드 전용 TLS와 SQLCipher 환경에서 응답 15건 모두 X25519MLKEM768이었다. 잘못된 체크섬으로 인한 400과 오래된 ETag로 인한 412 이후 원본 보존 및 완료 재시도를 확인했다. 모듈 다운로드 후 GOPROXY=off로 재검증했고 공통 서버 시험 환경으로 Java도 재검증했다.
- 분기 평가팀 10곳 기준 RICE 추정에서 Go SDK 전송(1.5)을 완료했다. 실물 KMS·HSM 인수 R 3 × I 3 × C 50% ÷ E 2 = 2.25는 외부 환경이 필요하다. 로컬에서는 초기화별 차이를 확인한 Go 전송 관리자 기본 체크섬 3 × 2 × 65% ÷ 2 = 1.95, Java 비동기 전송 2 × 2 × 60% ÷ 2 = 1.2 순으로 검증한다. 팀 수와 확신도는 시장 실측값이 아니다.

## 2026-12-16 · 보안 24차 검증

[AWS GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html), [파트 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html), [Go 전송 관리자 체크섬 이슈 #3556](https://github.com/aws/aws-sdk-go-v2/issues/3556)(2026-09-11), [기본 다운로드 구현](https://github.com/aws/aws-sdk-go-v2/blob/32a04c6505238a92bfca54d93c8f028d7c14759b/feature/s3/transfermanager/api_op_GetObject.go#L631)을 확인했다.

- d2e17ed에서 Go 전송 관리자 v0.6.8의 기본 CRC32 업로드와 전체 본문 비교는 통과했으나 1번 파트 HEAD의 크기와 파트 수 검사는 실패했다. 서버가 PartNumber를 무시해 전체 객체를 반환했다. [파트 경계와 체크섬](versions.md#완료된-객체의-파트-읽기)을 완료 시 원자적으로 저장하고 같은 DB 스냅샷에서 조회하도록 수정했다.
- 로컬 Go 1.26.12의 비탐색 입력 32 MiB + 3바이트를 5개 파트로 처리했다. 기본 합성 CRC32, 파트별 GET 5건과 원문을 확인했다. 기존 검사를 포함해 Go 응답 30건 모두 X25519MLKEM768이었다. Java 14건과 Python·JavaScript 회귀도 통과했다.
- [boto3 시험](../tests/part_reads.py)에서 불균등 파트의 SHA256, 버전 전환과 삭제 마커 복구, 재기동, 덮어쓰기 및 손상된 경계 거부를 검증했다. 이전 바이너리 d2e17ed로 완료한 객체의 전체 및 Range 읽기를 확인했다. 파트 조회는 501이며 업그레이드 후 재완료한 시험 객체는 정상 조회됐다. 격리한 64 MiB 볼륨에서 디스크 고갈 후 재시도와 암호화 복원본의 2번 파트도 확인했다.
- 분기 평가팀 10곳 기준 RICE 추정에서 Go 전송 관리자(1.95)를 완료했다. 기존 객체에 파트 정보가 없어 기본 파트 다운로드가 실패할 수 있으므로 다음은 구버전 데이터의 Go 범위 다운로드 전환 검증 R 4 × I 3 × C 70% ÷ E 2 = 4.2, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java 비동기 전송 2 × 2 × 60% ÷ 2 = 1.2다. 팀 수와 확신도는 추정치다.

## 2026-12-16 · 보안 25차 검증

[AWS GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [바이트 범위 병렬 읽기 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-guidelines.html), [Go 전송 관리자의 기본 파트 읽기 구현](https://github.com/aws/aws-sdk-go-v2/blob/32a04c6505238a92bfca54d93c8f028d7c14759b/feature/s3/transfermanager/api_op_GetObject.go#L631)을 확인했다. [공개 이슈 #3526](https://github.com/aws/aws-sdk-go-v2/issues/3526)(2026-08-21)은 불균등 파트를 DownloadObject로 받을 때의 문제를 다룬다. 이번 실측 범위는 GetObject다.

- [읽기 전용 점검](versions.md#업그레이드-전-파트-점검)에서 현재 및 이전 버전의 경계 누락, 비연속 번호, 잘못된 오프셋을 구분했다. 삭제 마커 복구와 버전 삭제 전후 집계를 확인했고 구버전 DB 파일의 점검 전후 SHA256이 같았다.
- [Go 시험](../tests/go_hybrid.py)에서 d2e17ed로 5 MiB + 17바이트, 9 MiB, 3 MiB를 완료하고 버전 활성화 후 최신 값을 교체했다. SQLCipher 사본에서 이전 버전 한 건의 경계 누락을 감지했다. 기본 501과 범위 방식 HEAD 및 206 세 건 모두 X25519MLKEM768로 기록됐다. null 버전의 전체 SHA256이 업로드 전 값과 일치했다. 로컬 재현 시 CUTIE_PRE_LAYOUT_BIN에 구버전 경로를 지정한다. CI는 임시 DB에서 파트 테이블을 제거해 재현한다.
- 분기 평가팀 10곳 기준 RICE 추정에서 구버전 범위 다운로드(4.2)를 완료했다. 다음은 불균등 파트 DownloadObject 무결성 R 4 × I 3 × C 60% ÷ E 2 = 3.6, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java 비동기 전송 2 × 2 × 60% ÷ 2 = 1.2다. 도달 팀 수와 확신도는 가정이며 실물 장비와 고객 인증 환경은 미검증이다.

## 2026-12-16 · 보안 26차 검증

[AWS 멀티파트 조립 순서](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html)와 [GetObject 파트 응답](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)을 확인했다. [Go 공개 이슈 #3526](https://github.com/aws/aws-sdk-go-v2/issues/3526)(2026-08-21)의 쓰기 위치 오류는 [v0.4.1 변경 기록](https://github.com/aws/aws-sdk-go-v2/blob/32a04c6505238a92bfca54d93c8f028d7c14759b/feature/s3/transfermanager/CHANGELOG.md#v041-2026-08-28)(2026-08-28)에 수정으로 기록됐다. [v0.6.8 구현](https://github.com/aws/aws-sdk-go-v2/blob/32a04c6505238a92bfca54d93c8f028d7c14759b/feature/s3/transfermanager/api_op_DownloadObject.go#L863)은 응답 Content-Range로 쓰기 위치를 보정한다.

- 로컬 임시 모듈에서 S3 v1.119.1을 유지하고 전송 관리자만 v0.3.15로 교체했다. 기본 DownloadObject는 정상 종료하며 두 번 모두 17,825,809바이트를 보고했다. 실제 파일은 두 번째 파트가 더 크면 14,680,081바이트, 더 작으면 22,020,096바이트였다. 둘 다 SHA256 불일치, Range 방식은 둘 다 일치했다. v0.4.1 자체는 시험하지 않았다.
- [v0.6.8 회귀 시험](../tests/go_hybrid.py)에서 SQLCipher 사본의 이전 버전을 고정하고 두 배치 모두 기본 및 Range 방식으로 임시 파일에 받았다. 실제 파일 길이와 업로드 전 SHA256을 대조했다. 경계 없는 구버전 객체의 기본 다운로드는 501로 거부됐고 Range 복구는 성공했다. Go 전체 응답 51건에서 X25519MLKEM768을 확인했다.
- [점검 명령](versions.md#업그레이드-전-파트-점검)에 선택적 전환 차단 조건을 추가했다. 마지막 파트만 짧은 일반 객체는 통과한다. 기존 파트와 읽기 응답은 유지한다.
- 분기 평가팀 10곳 기준 RICE 가정에서 불균등 파트 다운로드(3.6)를 완료했다. 다음은 병렬 다운로드 중 덮어쓰기 발생 시 버전 혼합 방지 검증 R 4 × I 3 × C 65% ÷ E 2 = 3.9, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java 비동기 전송 2 × 2 × 60% ÷ 2 = 1.2다. 도달 팀 수와 확신도는 실측값이 아니다.

## 2026-12-16 · 보안 27차 검증

[AWS GetObject의 If-Match와 412](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [특정 버전 읽기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/RetrievingObjectVersions.html)를 확인했다. [Go SDK 이슈 #4986](https://github.com/aws/aws-sdk-go/issues/4986)(2023-09-12)과 [s3transfer 이슈 #86](https://github.com/boto/s3transfer/issues/86)(2017-05-16)은 다운로드 도중 원본이 변경되는 운영 사례다. [Go v2 전송 관리자](https://github.com/aws/aws-sdk-go-v2/blob/32a04c6505238a92bfca54d93c8f028d7c14759b/feature/s3/transfermanager/api_op_DownloadObject.go#L790)는 버전 미지정 시 앞서 받은 ETag를 후속 요청에 사용한다.

- [Go 시험](../tests/go/overwrite.go)에서 8 MiB + 4 KiB 객체의 두 번째 GET 직전에 동일 크기의 다른 본문으로 교체했다. 기본 파트와 Range 모두 버전 미지정 시 412, 버전 고정 시 원본 일치였다. 매번 최신 본문도 대조했다. Go 1.26.12와 전송 관리자 v0.6.8로 감사 이벤트 50건 모두 X25519MLKEM768을 확인했다. 로컬 Go 경쟁 상태 검사도 통과했다. 조건을 누락하는 임의의 클라이언트에는 이 결과를 적용할 수 없다.
- [검증 다운로드](versions.md#검증-다운로드)를 반입 패키지에 추가했다. SQLCipher와 하이브리드 전용 HTTPS에서 HEAD 직후 교체 시 412, reader의 과거 버전 접근 시 403, SHA256 불일치 시 파일 미생성, 관리자 원본 복구, 기존 파일 보존, reader의 빈 현재 객체 복구를 확인했다. Go 직접 호출 목록에 PutBucketVersioning을 추가했다.
- 분기 평가팀 10곳 기준 RICE 가정에서 병렬 읽기 중 버전 혼합 검증(3.9)을 완료했다. 다음은 외부 키 재포장 후 암호화 사본과 과거 버전의 통합 복원 시험 R 3 × I 3 × C 70% ÷ E 2 = 3.15, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java 비동기 전송 2 × 2 × 60% ÷ 2 = 1.2다. 팀 수와 확신도는 추정치다. 키 공급자 모의 시험과 실물 장비 인수는 별도로 추적한다.

## 2026-12-16 · 보안 28차 검증

[AWS ReEncrypt 응답](https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html), [다중 리전 키의 공통 ID](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html), [S3 버전별 법적 보존](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)을 확인했다. [Vault 공개 이슈 #6046](https://github.com/hashicorp/vault/issues/6046)(2019-01-15)은 원래 KMS 키에 접근할 수 없게 된 뒤 스냅샷으로 기동하지 못한 사례다.

- [키 교체 도구](security.md#aws-kms-키-발급과-교체)에 선택적 `--require-key-change` 검사를 추가했다. KMS 응답에서 같은 키 ID, 관련 리전 복제 키, 누락되거나 잘못된 ARN을 받으면 새 파일을 만들지 않았다. 명시한 키 ARN과 복호화 응답이 다르면 키 전달을 거부했다.
- [기본 시험](../tests/kms_recovery.py)은 기존 선택 시험에 독립된 SQLCipher 백업과 이전 프로필로의 복귀를 추가했다. 루프백 모의 서비스에서 이전 키 차단, 틀린 컨텍스트, 다른 키에 속한 암호문으로 각각 기동을 거부했고 사본 DB의 SHA256은 유지됐다. 새 키만 허용한 사본에서 현재 및 과거 버전을 읽고 법적 보존 삭제 거부와 미완료 업로드 재개를 확인했다. 원본에서는 이전 프로필로 복귀해 미완료 파트가 그대로 남았음을 확인했다.
- 로컬 Moto 5.2.7로 새 옵션과 서비스 중단 시 기동 거부를 재검증했다. 별도 SoftHSM 2.7.0 시험에서 재기동과 변조 거부를 확인했다. 실제 AWS 권한과 물리 장비는 미검증이다.
- 분기 평가팀 10곳 기준 RICE 가정에서 외부 키 재포장 복원(3.15)을 완료했다. 다음은 PKCS#11 키 교체와 이전 백업 복원 R 3 × I 3 × C 65% ÷ E 2 = 2.925, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java 비동기 전송 2 × 2 × 60% ÷ 2 = 1.2다. 팀 수와 확신도는 시장 실측값이 아니다.

## 2026-12-16 · 보안 29차 검증

[AWS CloudHSM의 AES-GCM IV 규칙](https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html), [S3 법적 보존](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), [python-pkcs11의 키 조회 동작](https://python-pkcs11.readthedocs.io/en/latest/api.html), [공개 이슈 #196](https://github.com/pyauth/python-pkcs11/issues/196)(2025-03-31)을 확인했다. 해당 이슈는 PKCS#11 제공자와 Python 바인딩의 AES-GCM 파라미터 지원 차이를 다룬다.

- [토큰 내 보호 키 교체](security.md#같은-토큰에서-보호-키-교체)를 추가했다. 봉인과 재포장 시 대상 키 속성을 검사하고 새 암호문을 복호화해 원본과 대조한 뒤에만 새 파일을 만든다. [모의 제공자 시험](../tests/pkcs11_publish.py)에서 잘못된 길이, 전부 0인 값, 다른 키 반환 시 파일 생성을 거부했다.
- [SoftHSM 2.7.0 시험](../tests/softhsm.py)에서 기존 평문 키 파일을 제거한 뒤 다른 AES-256 키로 재포장했다. SQLCipher 사본은 새 프로필로, 원본은 이전 프로필로 기동했다. 하이브리드 전용 TLS에서 두 번 모두 현재와 이전 본문을 확인했고 법적 보존 버전의 삭제는 403이었다. 동일·누락·중복 레이블, 128비트 키, 추출 가능 키, 틀린 컨텍스트와 변조된 태그는 거부했다. 물리 HSM과 토큰 간 이전은 미검증이다.
- 분기 평가팀 10곳 기준 RICE 가정에서 같은 토큰 내 키 교체와 복원(2.925)을 완료했다. 실물 KMS·HSM 인수 R 3 × I 3 × C 50% ÷ E 2 = 2.25는 외부 장비와 권한이 필요하다. 다음 로컬 검증은 Java 비동기 전송 2 × 2 × 60% ÷ 2 = 1.2다. 도달 팀 수와 확신도는 시장 실측값이 아니다.

## 2026-12-16 · 보안 30차 검증

[AWS Java 비동기 멀티파트 설정](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/s3-async-client-multipart.html), [CompleteMultipartUpload 조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [Java SDK 체크섬 이슈 #4465](https://github.com/aws/aws-sdk-java-v2/issues/4465)(2023-09-22), [2.61.1 비동기 파트 정리 구현](https://github.com/aws/aws-sdk-java-v2/blob/2.61.1/services/s3/src/main/java/software/amazon/awssdk/services/s3/internal/multipart/GenericMultipartHelper.java#L118)을 확인했다.

- [Java 비동기 시험](security.md#java-sdk-검증-범위)에서 버킷 한 곳의 writer로 길이 미지정 CRC32 업로드, 오래된 If-Match 거부, SHA256 조건부 갱신을 확인했다. 감사 로그에서 파트 전송 15건, 완료 성공 2건과 412 한 건, 자동 및 명시적 취소 각 한 건, 파트 읽기 10건, 삭제 거부 403 한 건을 대조했다. 모든 요청에서 X25519MLKEM768을 확인했다.
- 초기 실험에서 412 직후 목록에 실패한 작업이 한 건 남았고 500ms 뒤 재조회 시 사라졌다. 회귀 시험에서는 같은 키의 다른 UploadId가 유지되는지 대조하며 정리 완료를 기다린다. 암호화 사본을 복원해 성공한 두 버전의 SHA256과 미완료 작업 및 삭제 마커 부재를 확인했다.
- [SDK 직접 호출 목록](s3.md)의 Java 범위가 9개에서 11개로 늘었다. 지난 회차 CI에서 발생한 Maven 429에만 의존성 조회를 한 번 재시도한다. 로컬에서는 캐시를 사용해 오프라인으로 실행했고 모의 429와 일반 오류의 재시도 여부를 구분해 확인했다.
- 분기 평가팀 10곳 기준 RICE 가정에서 Java 비동기 전송(1.2)을 완료했다. 실제 KMS·HSM 인수 R 3 × I 3 × C 50% ÷ E 2 = 2.25는 장비와 계정이 필요하다. 다음 로컬 과제는 CopyObject의 원본 읽기 및 대상 쓰기 권한과 보존 정책 적용 4 × 3 × 65% ÷ 4 = 1.95, Java CRT 전송 2 × 2 × 50% ÷ 2 = 1.0이다. 도달 팀 수와 확신도는 시장 실측값이 아니다.

## 2026-12-16 · 보안 31차 검증

[AWS CopyObject 권한·조건·체크섬](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html), [복사 운영 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/copy-object.html), [boto3의 메타데이터 교체 이슈 #4799](https://github.com/boto/boto3/issues/4799)(2026-06-12)와 [단일 복사와 분할 복사 차이 #1715](https://github.com/boto/boto3/issues/1715)(2018-09-25)를 확인했다.

- [CopyObject](versions.md#서버에서-객체-복사)를 구현했다. 원본 읽기와 대상 쓰기 권한, 양쪽 소유자 ID, 보호 버킷의 최초 생성 조건을 검사한다. 원본과 대상 키는 감사 로그에 각각 SHA256으로 남는다. 복사, 체크섬 대조와 대상의 버전·보존 기록을 한 트랜잭션으로 처리한다.
- [boto3 시험](../tests/copy_object.py)에서 동시 최초 생성 4건 중 1건 성공, 소유자 불일치와 권한 누락 거부, 메타데이터 교체, 삭제 마커 아래의 보존 버전 복구와 대상 COMPLIANCE 정책을 확인했다. SQLCipher 사본의 하이브리드 TLS 복원과 32 MiB + 37바이트 멀티파트 원본의 전체 SHA256 변환을 각각 시험했다. 파트 경계가 없는 이전 객체는 501로 거부한다.
- [장애 시험](../tests/recovery.py)에서 복사 도중 프로세스를 종료하거나 SQLite 페이지를 제한해도 이전 대상과 버전 이력이 유지됐고 재시도에 성공했다. [JavaScript](../tests/js/sdk.test.mjs)로도 조건부 복사와 SHA256을 확인했다. Python과 JavaScript의 직접 호출 목록은 각각 25개다. Java와 Go의 기존 회귀는 통과했고 CopyObject 직접 호출은 미검증이다.
- 분기 평가팀 10곳 기준 RICE 가정에서 조건부 복사(1.95)를 완료했다. 다음은 SDK 고수준 복사를 위한 UploadPartCopy의 범위 처리와 양쪽 버킷 권한·업로드 소유권 검증 R 4 × I 3 × C 65% ÷ E 3 = 2.6, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java CRT 전송 2 × 2 × 50% ÷ 2 = 1.0이다. 도달 팀 수와 확신도는 추정치다.

## 2026-12-16 · 보안 32차 검증

[AWS UploadPartCopy 권한·범위·응답](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html), [boto3 분할 복사 이슈 #4326](https://github.com/boto/boto3/issues/4326)(2024-11-02), [s3transfer 0.19.4의 범위와 ETag 전달](https://github.com/boto/s3transfer/blob/0.19.4/s3transfer/copies.py#L272-L281)을 확인했다. 원본과 대상이 같은 서버에 있는 경우를 검증했다. 다른 엔드포인트 사이의 복사는 지원하지 않는다.

- [UploadPartCopy](versions.md#큰-객체를-여러-파트로-복사하기)에 양쪽 버킷 권한·소유자 ID, 업로드 소유권과 원본 조건 검사를 적용했다. [boto3 시험](../tests/part_copy.py)에서 17 MiB + 19바이트를 자동으로 세 파트에 복사했다. 첫 파트 직후 원본 교체 시 복사가 실패했고 기존 대상과 다른 UploadId가 유지됐다.
- 하이브리드 TLS에서 다른 writer, 읽기 전용 계정과 버킷 한쪽 권한만 있는 계정의 복사를 거부했다. 보호 버킷의 조건부 완료 후 암호화 사본을 복원해 원본 법적 보존, 대상 COMPLIANCE, 전체 본문과 두 번째 파트를 확인했다. 범위 복사 시 원본 전체 해시는 검증하지 않는다.
- [프로세스 종료 및 SQLite 용량 부족](../tests/recovery.py) 후 기존 파트가 유지됐고 재시도에 성공했다. [로컬 용량 시험](../tests/multipart_limit.py)에서 32 MiB씩 8개를 복사하고 마지막 파트를 교체한 뒤 1바이트 초과를 거부하고 전체 SHA256을 대조했다. [SDK 직접 호출](s3.md)은 Python·JavaScript 각각 26개다. Java·Go의 기존 회귀는 통과했고 두 SDK의 UploadPartCopy는 미검증이다.
- 분기 평가팀 10곳 기준 RICE 가정에서 분할 복사(2.6)를 완료했다. 다음은 DeleteObjects의 항목별 보존·권한 검사와 부분 실패 응답 R 4 × I 3 × C 65% ÷ E 3 = 2.6, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java CRT 전송 2 × 2 × 50% ÷ 2 = 1.0이다. 도달 팀 수와 확신도는 추정치다. 장비와 외부 계정이 필요한 인수 시험은 남아 있다.

## 2026-12-16 · 보안 33차 검증

[AWS DeleteObjects](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html)와 [조건부 삭제](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html)를 확인했다. 일반 버킷 사양은 Content-MD5를 요구한다. [s3fs #931](https://github.com/fsspec/s3fs/issues/931)(2025-01-19)의 일괄 삭제 실패 사례와 [botocore 1.45.0 기본 체크섬 선택](https://github.com/boto/botocore/blob/1.45.0/botocore/httpchecksum.py#L328-L381)을 참고해 SDK가 보내는 CRC32 또는 SHA256 헤더도 허용하고 원본 XML과 대조한다.

- [조건부 삭제와 일괄 삭제](versions.md#조건부-삭제와-일괄-삭제)를 구현했다. 단일 요청과 일괄 요청이 같은 버전·보존 검사를 사용한다. 삭제 요청 XML의 SHA256, 커밋한 요청의 전체 항목 수와 실패 수를 감사 로그에 기록한다.
- [boto3 시험](../tests/delete_objects.py)에서 1,000건 성공, 1,001건 거부와 잘못된 체크섬·누락 거부를 확인했다. 하이브리드 TLS에서 writer, 보호 버킷, 소유자 불일치 요청은 각각 403이었다. 5건 중 보존 대상 3건을 거부했고 GOVERNANCE 우회 후에도 법적 보존과 COMPLIANCE가 유지됐다. 암호화 사본 복원 후 마커 제거 결과와 두 버전의 보존 상태를 확인했다.
- [복구 시험](../tests/recovery.py)에서 첫 영구 삭제 후 프로세스를 종료하거나 후속 마커 생성 중 SQLite 페이지 한도에 도달해도 두 버전 모두 남았다. 재시도와 DB 무결성 검사도 통과했다. [JavaScript](../tests/js/sdk.test.mjs)에서는 부분 실패와 Quiet 응답을 확인했다. [직접 호출 수](s3.md)는 Python과 JavaScript 각각 27개다. Java와 Go는 기존 회귀만 확인했고 일괄 삭제는 미검증이다.
- 분기 평가팀 10곳 기준 RICE 가정에서 일괄 삭제(2.6)를 완료했다. 다음은 Go·Java의 하이브리드 TLS 일괄 삭제 및 체크섬 호환성 R 3 × I 2 × C 80% ÷ E 2 = 2.4, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java CRT 전송 2 × 2 × 50% ÷ 2 = 1.0이다. 도달 팀 수와 확신도는 추정치이며 외부 장비와 계정을 이용한 검증은 남아 있다.

## 2026-12-16 · 보안 34차 검증

[AWS DeleteObjects 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html), [SDK 데이터 무결성 설정](https://docs.aws.amazon.com/sdkref/latest/guide/feature-dataintegrity.html), [Java SDK #5805](https://github.com/aws/aws-sdk-java-v2/issues/5805)(2025-01-16)의 기본 체크섬 변경 사례와 [Go S3 v1.119.1의 필수 체크섬 처리](https://github.com/aws/aws-sdk-go-v2/blob/service/s3/v1.119.1/service/s3/api_op_DeleteObjects.go#L456-L461)를 확인했다.

- 변경 전 임시 DB에서 SDK 선언은 SHA256이고 실제 XML 체크섬은 올바른 CRC32인 요청이 수락됐다. 선언과 실제 헤더가 다르면 삭제 전에 BadDigest로 거부하도록 수정했다. [회귀 시험](../tests/delete_objects.py)은 체크섬 누락·중복·오류 및 선언 불일치 7가지 요청을 거부한 뒤 원본 본문을 확인한다.
- 기존 s3s 라이브러리로 일괄 삭제 XML의 CRC32C와 CRC64NVME를 검증하고 응답 감사 이벤트에 알고리즘을 기록한다. 객체 업로드와 다운로드의 체크섬 지원 범위는 그대로다.
- [Go와 Java 시험](security.md#go와-java의-일괄-삭제)에서 두 SDK 기본값은 CRC32였다. 각각 3건 중 2건 거부, CRC32C Quiet 요청 2건 중 1건 거부, Go CRC64NVME와 Java SHA256 버전 삭제 성공, 보호 버킷 403을 확인했다. 하이브리드 TLS 전용 서버의 Go 기본 시험 36건, Java 동기 시험 20건의 감사 이벤트를 대조했다. Java 비동기 writer의 일괄 삭제도 403이었고 암호화 사본 복원 후 이전 버전과 현재 버전의 SHA256이 일치했다. [직접 호출 목록](s3.md)은 Java와 Go 각각 12개로 늘었다.
- 분기 평가팀 10곳 기준 RICE 가정에서 Go·Java 일괄 삭제(2.4)를 완료했다. 다음은 PutObject와 UploadPart의 SDK 체크섬 선언·본문·트레일러 일치 검증 R 4 × I 3 × C 75% ÷ E 3 = 3.0, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, Java CRT 전송 2 × 2 × 50% ÷ 2 = 1.0이다. 도달 팀 수와 확신도는 추정치다. 외부 장비와 고객 환경은 미검증이다.
- [첫 SDK CI](https://github.com/wonjangcloud9/cutie-storage/actions/runs/49780640695)는 Maven Central에서 의존성 플러그인을 받는 단계가 재시도 후에도 HTTP 429로 실패했다. [actions/cache v6.1.0](https://github.com/actions/cache/releases/tag/v6.1.0)을 커밋 SHA로 고정했다. 러너 임시 경로에 Java 시험 전용 저장소를 분리하고 POM과 실행 스크립트가 같은 캐시를 복원하면 Maven을 오프라인으로 실행한다. 임시 경로에서 캐시 사본으로 동기·비동기 시험을 통과했다. 최초 실행과 캐시 만료 시에는 의존성 다운로드가 필요하다.

## 2026-12-16 · 보안 35차와 첨부파일 도입 점검

[AWS CopyObject 서명](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html), [ListObjects 페이지 처리](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjects.html), [GetBucketLocation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketLocation.html), [PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html), [UploadPart](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPart.html), [Go SDK #152](https://github.com/aws/aws-sdk-go/issues/152)(2015-03-27)와 [CLI v1 복사 옵션](https://docs.aws.amazon.com/cli/v1/reference/s3/cp.html)을 대조했다. [도입 점검표](adoption.md)에 시나리오별 확인 범위와 차이를 기록한다.

- s3s 0.17.0의 기존 SigV4 검사에서 서명되지 않은 복사 헤더를 거부하는 설정을 명시했다. [회귀 시험](../tests/attachments.py)에서 서명된 복사는 성공했고 일반 업로드와 파트 업로드 URL에서 서명되지 않은 복사는 각각 403이었다. SDK 체크섬 선언과 실제 알고리즘이 다르면 두 업로드 모두 기존 데이터를 유지하고 BadDigest를 반환했다.
- [연결 시험](../tests/health.py)에서 32 MiB 다운로드 16건을 유지하며 HEAD와 PUT이 성공했다. 같은 포트와 전용 루프백 포트의 상태 확인 총 10회 중 최장 시간은 로컬 전체 시험에서 0.3 ms였다. 추가 GET은 503으로 거부했고 기존 연결 해제 후 다시 성공했다. 현장 처리량과 장기 부하는 미검증이다.
- [300 MiB 전송](../tests/attachment_restore.py)은 쓰기 슬롯 8개에서 첫 시도에 SlowDown이 발생했다. 12개로 조정한 뒤 하이브리드 TLS와 기본 boto3 전송 관리자로 재시도 없이 업로드했다. 암호화 사본에서 과거 버전의 법적 보존과 SHA256을 확인했다. [512 MiB 경계](../tests/multipart_limit.py)에서 업로드와 분할 복사, 1바이트 초과 거부를 검증했다. 본문은 SQLite에 유지한다.
- Python·JavaScript에서 목록 V1과 버킷 위치를 추가해 [직접 호출](s3.md)이 각각 29개다. Java·Go 기존 시험은 통과했고 두 작업은 미검증이다. [CLI 1.46.3](../tests/cli_attachments.py)의 기본 분할 복사에서는 두 응답 헤더가 누락됐고 옵션으로 명시한 뒤 보존됐다. 파트 경계 저장 도입 이전의 사용자 메타데이터도 새 버전에서 읽었다.
- 분기 평가팀 10곳 기준 RICE 가정에서 체크섬 일치 검사(3.0)를 완료했다. 다음은 원본 접근 권한과 브라우저 출처를 분리하는 버킷 CORS R 5 × I 2 × C 80% ÷ E 2 = 4.0, 버전별 객체 태그와 보존 정책 검사 4 × 2 × 75% ÷ 2 = 3.0, 대용량 본문 분리와 복구 설계 시험 5 × 3 × 60% ÷ 4 = 2.25, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25다. 점수는 우선순위 가정이며 고객 도입률은 측정하지 않았다.

## 2026-12-16 · 보안 36차와 브라우저 첨부파일

[AWS PutBucketCors](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketCors.html), [첫 일치 규칙 선택](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cors.html), [허용 출처와 헤더](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManageCorsUsing.html), [JavaScript SDK #6574](https://github.com/aws/aws-sdk-js-v3/issues/6574)(2024-10-17)의 사전 요청 오류와 [Uppy #3021](https://github.com/transloadit/uppy/issues/3021)(2021-07-16)의 ETag 노출 설정 사례를 확인했다.

- **감사 회귀** · 변경 전 8d16421에서 DeleteObjects의 부분 성공 결과를 요청에 추가해 수집기가 요청과 응답의 지문을 다르게 판단했다. [실제 수신 확인 저널 시험](../tests/audit_concurrency.py)에서 대조 실패를 재현했다. 응답 집계 필드를 [result로 분리](security.md#암호화와-감사)한 뒤 16쌍 일치, 불일치 0건을 확인했다. 과거 로그와 지문 검증 로직은 변경하지 않았다.
- [버킷 CORS](security.md#브라우저-첨부파일과-cors) 설정의 체크섬과 규칙을 검증하고 버킷별로 저장한다. [이전 바이너리에서 만든 버킷](../tests/cors.py)의 기존 데이터를 확인했다. 설정 변경 시 writer 권한과 잘못된 소유자 ID에 대한 관리 요청 6건을 거부했다. SQLCipher 사본에서 규칙을 복원했고 버킷을 삭제 후 재생성하면 설정이 사라졌다.
- [Chrome 159.0.8154.59 실험](../tests/browser_cors.py)에서 다른 루프백 출처의 사전 서명 PUT, ETag 읽기, GET이 성공했다. 허용하지 않은 헤더의 요청은 브라우저가 차단했고 원본이 유지됐다. 로컬 HTTP 시험이며 실제 프록시, 다른 브라우저, 브라우저에서의 하이브리드 TLS는 미검증이다.
- Python·JavaScript·Go·Java와 AWS CLI 1.46.3에서 PutBucketCors, GetBucketCors, DeleteBucketCors를 확인했다. [직접 호출 수](s3.md)는 Python·JavaScript 각각 32개, Go·Java 각각 15개다. 하이브리드 TLS 전용 시험에서 Go 기본 39건, Java 동기 23건의 감사 이벤트를 확인했다.
- 분기 평가팀 10곳 기준 RICE 가정에서 버킷 CORS(4.0)를 완료했다. 다음은 버전별 객체 태그와 최소 권한 R 4 × I 2 × C 75% ÷ E 2 = 3.0, 대용량 본문 분리와 복구 설계 시험 5 × 3 × 60% ÷ 4 = 2.25, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25다. 도달 팀 수와 확신도는 가정이다. 외부 장비와 고객 환경의 인수 시험은 남아 있다.

## 2026-12-16 · 보안 37차와 버전별 객체 태그

[AWS 객체 태그 제한](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html), [PutObjectTagging의 VersionId](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectTagging.html), [CopyObject의 태그 지시자](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html), [JavaScript SDK #3496](https://github.com/aws/aws-sdk-js-v3/issues/3496)(2022-03-30)의 사전 서명 PUT 태그 지정 사례를 확인했다.

- [버전별 태그](versions.md#객체-태그)를 본문과 같은 트랜잭션에서 저장한다. [이전 바이너리](../tests/tags.py) 7c044eb에서 만든 객체를 연 뒤 태그를 지정하고 버전 관리를 켰다. null 버전의 태그 유지, 새 버전과의 분리, 과거 버전 복사, 멀티파트 재시작과 삭제 마커 이후의 버전 조회를 확인했다.
- 사전 서명 PUT에서 서명에 포함한 태그 헤더만 허용했다. 보호 버킷, 법적 보존 및 GOVERNANCE·COMPLIANCE 기간 중 기존 태그 변경을 거부했다. SQLCipher 사본에서 태그와 법적 보존 차단을 확인했다. 태그 기반 정책, 자동 삭제와 복제는 남아 있다.
- [SDK 호출 목록](s3.md)에 PutObjectTagging, GetObjectTagging, DeleteObjectTagging을 추가했다. AWS CLI 1.46.3의 단일 복사에서 태그가 유지됐다. 하이브리드 TLS에서 Go 기본 43건과 Java 동기 27건의 감사 이벤트를 확인했다.
- 분기 평가팀 10곳을 가정한 RICE에서 버전별 태그(3.0)를 완료했다. 다음은 대용량 본문 분리와 복구 시험 R 5 × I 3 × C 60% ÷ E 4 = 2.25, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 태그 기반 수명주기 대상 미리보기 3 × 2 × 70% ÷ 2 = 2.1이다. 외부 장비 없이 검증 가능한 본문 분리를 먼저 다룬다. 도달 팀 수와 확신도는 추정치다.

## 2026-12-16 · 보안 38차와 복원 사본의 본문 검사

[AWS 저장 객체의 전체·합성 체크섬 검사](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-at-rest.html), [restic의 저장소 검사와 데이터 읽기](https://restic.readthedocs.io/en/stable/045_working_with_repos.html#checking-integrity-and-consistency), [restic #22105](https://github.com/restic/restic/issues/22105)(2026-10-07)의 병렬 읽기 오탐 보고를 확인했다. 이슈는 미해결 보고다. 이번 구현은 버킷 단위로 한 스냅샷을 순차 검사한다.

- [기동 전 본문 검사](security.md#복원-사본의-본문-검사)는 현재 객체와 삭제 마커 뒤의 과거 버전까지 읽는다. 이전 바이너리 48ce6d6에서 생성한 버킷을 검사하고 새 서버로 열었다. [시험](../tests/check_bodies.py)에서 평문과 SQLCipher 사본의 결과가 일치했고 손상·불일치 사본 7개를 모두 거부했다. 검사 전후 평문 DB 파일의 SHA256은 동일했다.
- [300 MiB 암호화 복원](../tests/attachment_restore.py)에서 기동 전 확인한 이력은 314572811바이트, 현재 행은 11바이트였다. 복원 후 이전 버전의 SHA256·법적 보존과 헤더를 대조했다. AWS CLI 1.46.3 회귀에서 기본 분할 복사의 헤더 누락은 여전하다. 새 S3 작업이나 저장 형식 변경은 없다. 개별 파트 응답값과 외부 목록 대조, 실제 백업 제품 연동은 남아 있다.
- 분기 평가팀 10곳 기준 RICE 가정에서 대용량 본문 분리(2.25)의 선행 검사만 완료했다. 다음은 암호화된 외부 본문의 중단·재시작과 원자적 공개 시험 R 5 × I 3 × C 60% ÷ E 4 = 2.25, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 태그 기반 만료 미리보기 3 × 2 × 70% ÷ 2 = 2.1이다. 실물 장비 없이 가능한 첫 시험을 우선한다. 기존 512 MiB 한계와 단일 노드 구성이 유지된다.

## 2026-12-16 · 보안 39차와 암호화 본문의 저장 순서

[AWS 멀티파트 완료와 동시 요청](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html), [SQLite 원자적 커밋](https://www.sqlite.org/atomiccommit.html), [SQLCipher 설계](https://www.zetetic.net/sqlcipher/sqlcipher-design/), [restic #389](https://github.com/restic/restic/issues/389)(2016-01-15)의 로컬 파일 동기화 논의를 검토했다.

- 운영 명령 [--encrypt-copy](security.md#콜드-백업-전환과-db-키-교체)가 최종 링크와 임시 이름 제거 후 디렉터리를 동기화하지 않던 부분을 보완했다. Unix에서 두 변경을 각각 동기화한다. [파일 동기화 직후와 링크 동기화 직후](../tests/check_bodies.py)에 변환 프로세스를 종료했다. 두 경우 모두 미완료 사본 기동을 거부했고 원본 DB의 SHA256은 유지됐다.
- [외부 본문 실험](adoption.md#외부-본문-저장-실험)에서 참조 커밋 전 5개 중단 지점에서는 이전 버전만 조회됐고 커밋 직후에는 두 버전이 조회됐다. 6개 모두 재시도 후 이력이 유지됐다. 513 MiB 암호화 사본 복원과 SHA256 대조는 로컬 실험 결과다. 운영 데이터 형식, SDK 작업 수와 S3 상한은 그대로다.
- 분기 평가팀 10곳 기준 RICE 가정에서 외부 본문 공개 순서 시험(2.25)을 마쳤다. 다음은 실제 멀티파트 완료와 보존 버전·조건부 쓰기의 동시성 시험 R 5 × I 3 × C 65% ÷ E 4 = 2.44, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 태그 기반 만료 미리보기 3 × 2 × 70% ÷ 2 = 2.1이다. 확신도는 가정이며 고객 도입률은 측정하지 않았다.

## 2026-12-16 · 보안 40차와 멀티파트 완료 무결성

[AWS CompleteMultipartUpload](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html), [Supabase Storage #1635](https://github.com/supabase/storage/issues/1635)(2026-10-30)의 If-None-Match 처리 사례를 확인했다.

- **보존 회귀** · 이전 서버 185086d에서 임시 파트의 CRC32 또는 SHA256 기록만 변경하고 ETag만 지정해 완료하니 성공했다. [수정 후 시험](../tests/part_integrity.py)에서 기존 서버로 시작한 업로드의 체크섬 변경·누락 4건을 거부했다. 이전 보존 버전과 미완료 세션이 유지됐고 정상 기록으로 복구한 뒤 조건부 완료가 성공했다. 운영 서버의 조립 버퍼는 파트 전체에서 256 KiB로 줄였다. 총 프로세스 메모리 상한은 별도다.
- [암호화 외부 사본 실험](adoption.md#외부-본문-저장-실험)에서 IfNoneMatch와 IfMatch 각각 2건 중 1건이 성공했고 상대 요청은 412를 받았다. 두 버전의 태그와 법적 보존, 외부 사본 SHA256, 커밋 직전 중단과 재시도를 확인했다. S3는 여전히 DB에서 읽는다. 운영 저장 형식과 SDK 작업 수는 동일하다. 실제 S3 512 MiB 복원 해시와 1바이트 초과 거부도 확인했다.
- [300 MiB 암호화 복원](../tests/attachment_restore.py)과 회귀 시험을 병행했을 때 완료 응답이 15초를 넘어 1회 실패했다. 단독 실행에서는 같은 제한으로 수정본 2회 모두 11.15초, 직전 버전 1회 14.58초로 완료됐고 복원 SHA256도 일치했다. 로컬 소표본으로 병행 시 지연 원인과 운영 성능은 확정할 수 없다. AWS CLI 1.46.3에서 분할 복사 기본 헤더 누락은 유지됐다.
- 분기 평가팀 10곳 기준 RICE 가정에서 조건부 완료와 버전 동시성 시험(2.44)을 마쳤다. 다음은 미참조 파일과 유실된 참조를 구분하는 읽기 전용 검사 R 5 × I 3 × C 70% ÷ E 4 = 2.63, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 태그 기반 만료 미리보기 3 × 2 × 70% ÷ 2 = 2.1이다. 파일 삭제 전에는 진행 중인 쓰기·읽기와 보존 버전을 구분해야 한다.

## 2026-12-16 · 보안 41차와 미완료 파트 복원 검사

[AWS 미완료 멀티파트 수명주기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpu-abort-incomplete-mpu-lifecycle-config.html), [restic의 전체 데이터 검사](https://restic.readthedocs.io/en/stable/045_working_with_repos.html#checking-integrity-and-consistency), [restic #21890](https://github.com/restic/restic/issues/21890)(2026-06-15)의 정리 중 읽기 오류 사례를 검토했다.

- 운영용 [--check-bodies](security.md#복원-사본의-본문-검사)가 미완료 세션과 저장된 파트를 버킷별로 검사한다. 평문과 SQLCipher 사본에서 빈 세션을 포함해 2개 세션, 1개 파트, 7바이트가 일치했다. [직전 서버 9ce9255의 업로드](../tests/part_integrity.py)에서 CRC32·SHA256의 변경 및 누락 4건을 거부했다. 검사 전후 DB 파일 해시는 같았다. 기존 S3 API와 저장 형식은 그대로다.
- [외부 사본 대조 시험](../tests/multipart_mirror.py)에서 보존 버전 2개, 사라진 파일, 바꿔치기, 심볼릭 링크, 미완성 파일과 잘못된 이름을 확인했다. 중단 후 재시도 중 참조가 보이지 않는 파일 2개 중 하나는 커밋 후 정상 버전에 연결됐다. 이 검사는 시험용 서버에서만 실행하며 파일을 지우지 않는다.
- 300 MiB 암호화 시험에서 다른 시험을 순차 실행해도 완료 응답이 15초를 넘어 1회 실패했다. 같은 제한으로 단독 재실행 시 14.60초에 완료하고 복원 후 SHA256이 일치했다. 병행 실행만으로 원인을 설명하기 어렵다. 기본 SDK 4종은 통과했고 CLI 1.46.3의 분할 복사 기본 헤더 누락은 남아 있다.
- 분기 평가팀 10곳 기준 RICE 가정에서 미참조 파일과 유실된 참조 검사(2.63)를 마쳤다. 다음은 암호화 완료 단계별 지연 측정과 시간 초과 후 커밋 확인 R 5 × I 3 × C 75% ÷ E 3 = 3.75, 외부 암호화 사본의 버전별 Range 읽기와 동시 덮어쓰기 시험 5 × 3 × 65% ÷ 4 = 2.44, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25, 태그 기반 만료 미리보기 3 × 2 × 70% ÷ 2 = 2.1이다. 운영 S3 상한은 512 MiB다.

## 2026-12-16 · 보안 42차와 멀티파트 완료 지연

[AWS CompleteMultipartUpload의 처리 시간과 오류 응답](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [SQLite 증분 BLOB 쓰기](https://sqlite.org/c3ref/blob_open.html), [iRODS #110](https://github.com/irods/irods_client_s3_api/issues/110)(2024-03-07)의 클라이언트 시간 초과 사례를 확인했다. 응답 초반에 공백을 흘려 연결을 유지하는 AWS 동작은 구현하지 않았다.

- [성공 응답 감사 이벤트](security.md#멀티파트-완료-지연과-재시도)에 8개 구간의 소요 시간과 합계를 추가했다. 파트별 MD5에서 합성 ETag를 미리 계산해 BLOB 할당과 함께 기록한다. 조립 중 실제 바이트와 각 ETag·체크섬을 다시 비교하고 불일치 시 롤백한다. 완료 후 ETag만 바꾸던 행 갱신을 없앴다. 저장 형식과 SDK 작업 수는 동일하다.
- [300 MiB 암호화 복원 시험](../tests/attachment_restore.py)에서 단계 측정만 추가한 6bb01c2 기반 바이너리와 변경본을 번갈아 실행했다. 로컬 boto3 완료 호출은 변경 전 11.09초, 10.57초, 15초 시간 초과, 변경 후 7.16초, 11.35초, 15초 시간 초과였다. 각 2회 성공했고 복원 SHA256과 법적 보존이 일치했다. 성공한 요청의 ETag·체크섬·경계 기록 구간은 변경 전 2691·2681 ms에서 변경 후 두 번 모두 1 ms 미만이었다. 전체 응답 시간의 편차와 긴 지연은 남아 있다.
- [시간 초과 후 커밋 시험](../tests/completion_timeout.py)에서 재시도를 끈 클라이언트의 대기가 끝난 뒤 한 버전이 커밋됐다. 기존 UploadId로 다시 완료하면 NoSuchUpload였고 재시작 후 두 보존 버전이 유지됐다. 300 MiB 시간 초과 건의 커밋 여부는 이 별도 시험으로 판정할 수 없다.
- 추가로 300 MiB 시험이 시간 초과 후에도 식별자와 길이를 확인하고 복원한 SHA256을 대조하도록 개선했다. 변경본의 별도 실행은 9.85초에 성공했다. 로컬 시험에서만 읽기 제한을 4초로 줄이자 4.01초에 시간 초과가 발생했지만 해당 요청의 버전과 법적 보존 및 복원 SHA256이 일치했다. 이 경우 응답 시험은 계속 실패로 처리한다. 앞선 15초 초과 건의 결과는 미확인이다.
- 분기 평가팀 10곳 기준 RICE 가정에서 완료 지연 측정과 시간 초과 후 확인(3.75)을 마쳤다. 다음은 암호화 대용량 완료의 지연 분포와 디스크 쓰기량 측정 R 5 × I 3 × C 70% ÷ E 3 = 3.5, 외부 암호화 사본의 버전별 Range 읽기 5 × 3 × 65% ÷ 4 = 2.44, 실물 KMS·HSM 인수 3 × 3 × 50% ÷ 2 = 2.25다.

## 2026-12-16 · 보안 43차와 백업 제품 인수 시험

[GetObjectAttributes](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectAttributes.html), [Go SDK의 헤더 직렬화 사례 #1620](https://github.com/aws/aws-sdk-go-v2/issues/1620), [정책 작업과 권한](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html), [미완료 업로드 정리](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpu-abort-incomplete-mpu-lifecycle-config.html)와 [restic 저장소 검사](https://restic.readthedocs.io/en/stable/045_working_with_repos.html#checking-integrity-and-consistency)를 참고했다.

- [SDK 목록](s3.md)의 Python 직접 호출이 35개에서 62개로 늘었다. [검사기](../tests/sdk_observer.py)는 임시 서버에서 각 작업의 2xx 응답을 확인한다. 부분 실패가 있는 일괄 요청은 성공으로 세지 않는다. 비활성 상태 조회와 구형 API를 포함하므로 전체 호환성 비율로 해석할 수 없다.
- [버킷 관리](bucket-controls.md)는 소유자 전용 접근, 관리자 설정과 거부 정책부터 지원한다. 멀티파트 시작 후 정책이 바뀌면 완료 시 다시 검사한다. 복사 원본의 읽기 거부, 대상의 쓰기 거부, 개별 삭제 결과, 이전 DB와 암호화 사본을 시험했다.
- [restic 인수 시험](adoption.md#restic-백업과-복원)에서 전용 역할로 백업과 복원, 정리를 확인했다. 두 번째 스냅샷의 부모가 첫 스냅샷이고 추가한 데이터가 1 MiB보다 작았다. 300 MiB 전송의 간헐적 완료 시간 초과는 별도 과제로 남아 있다.
- 분기 평가팀 10곳을 가정한 RICE에서 버킷 관리와 권한 검사 8 × 3 × 80% ÷ 4 = 4.8, 백업 도구 복원 4 × 3 × 75% ÷ 2 = 4.5를 진행했다. 다음 후보는 300 MiB 완료 지연 5 × 3 × 70% ÷ 3 = 3.5, 객체별 암호화 요청 6 × 3 × 60% ÷ 4 = 2.7, 독립 서버 복원과 복제 7 × 3 × 60% ÷ 6 = 2.1이다. 도달 팀 수와 확신도는 추정치다.

## 2026-12-16 · 44차 분석 도구 인수 시험

- [DuckDB httpfs](https://duckdb.org/docs/stable/core_extensions/httpfs/s3api.html)와 [PyIceberg 설정](https://py.iceberg.apache.org/configuration/)을 참고해 [암호화 사본 복원 시험](adoption.md#duckdb와-pyiceberg)을 진행했다. 두 도구 모두 인증서 확인과 하이브리드 전용 연결에서 실행했다.
- PyIceberg 0.12.0의 이전 상태를 가진 테이블에서 행을 추가하자 클라이언트가 충돌을 감지하고 재시도했다. writer로는 재시도 후 매니페스트 정리가 거부됐다. 전용 object_manager 역할을 추가하고 일괄 삭제 오류 수가 0인지 확인했다. 기존 writer와 backup의 권한은 유지했다. 버전 지정이 섞인 요청과 보호 버킷은 전체 거부하고 키별 정책 위반은 항목 단위로 거부했다.
- 분기 평가팀 10곳을 가정한 RICE에서 데이터레이크 도구와 복구 시험은 3 × 3 × 70% ÷ 1.5 = 4.2로 추정했다. 실제 분산 처리와 장기 부하 시험은 남아 있다. 712932b의 300 MiB 암호화 시험은 한 번의 실행에서 완료 단계 8.811초와 복원 해시 일치를 확인했다. 장시간 응답 지연이 해소됐다고 판단하기에는 표본이 부족하다.

## 2026-12-16 · 45차 키 교체, 보존 상태와 파트 검증

- [SQLCipher 내보내기](https://www.zetetic.net/sqlcipher/sqlcipher-api/), [SQLCipher #609](https://github.com/sqlcipher/sqlcipher/issues/609)(2026-08-18, 인용한 대상 스키마 이름에서 일부만 전환된 사례), [SQLite BLOB 읽기](https://www.sqlite.org/c3ref/blob_open.html)를 확인했다. 해당 이슈와 다른 고정 스키마 이름을 사용한다. 기존 검사는 원본과 사본 사이에서 현재 객체 수만 직접 비교했다. 같은 수의 객체가 있어도 과거 버전의 법적 보존이나 버킷 정책은 달라질 수 있어 키 교체 전수 대조를 먼저 진행했다.
- [AWS 합성 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)과 [GetObjectAttributes](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectAttributes.html)를 참고했다. 이전에는 본문을 다시 읽어 합성값이 맞아도 개별 파트 응답용 체크섬의 변조를 놓칠 수 있었다. 복원 검사와 전체 원본 복사에서 개별 CRC32·SHA256도 대조한다. 부분 범위 복사로 전체 객체를 검증하지는 않는다.
- [AWS SSE-S3의 객체별 키](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html)와 [Go SDK #3490](https://github.com/aws/aws-sdk-go-v2/issues/3490)(2026-07-22, 전송 관리자에서 SSE-C 옵션 누락)을 확인했다. DB 암호화와 객체별 키의 차이를 문서화하고, 불완전한 SSE 옵션을 포함한 요청의 거부와 기존 데이터 보존을 [별도 시험](../tests/rotation_integrity.py)했다. 클라이언트가 아예 전송하지 않은 옵션은 감지할 수 없다. 암호화 API는 성공 집계에 추가하지 않았다.
- 로컬 임시 데이터에서 510343b로 생성한 저장소를 새 바이너리로 열어 암호화와 재키잉을 수행했다. [대조 시험](../tests/rotation_integrity.py)에서 불일치 사본 11개와 검증 불가한 테이블의 최종 파일 생성을 거부했다. [루프백 KMS](../tests/kms_recovery.py)에서는 이전 키와 새 키로 각각 열어 대조한 뒤 이전 키를 비활성화한 상태에서 사본 전체를 검사했다. 실물 장비와 외부 KMS 계정은 검증하지 않았다.
- [300 MiB 시험](../tests/attachment_restore.py) 한 번에서 멀티파트 완료 8.219초, 정지한 SQLCipher 원본과 사본 대조 2.05초, 전체 본문 검사 2.79초를 기록했다. [네트워크를 끈 Linux ARM64 컨테이너](../tests/offline.py)의 1 MiB 복원은 대조·전체 검사·기동·읽기를 포함해 2.44초였다. 실서비스 복구 시간이나 지연 상한으로 일반화하지 않는다.
- 분기 평가팀 10곳을 가정한 RICE에서 키 교체 시 보존 상태와 사본 검증은 7 × 3 × 85% ÷ 2 = 8.925, 암호화 요청 오인 방지는 5 × 3 × 80% ÷ 1 = 12로 추정했다. 다음은 대용량 완료 지연 3.5, 실제 객체별 키와 복구 설계 2.7, 독립 서버 복원과 복제 2.1이다. 현장 수요와 확신도는 실측하지 않았다.

## 2026-12-17 · 46차 멀티파트 완료 후 WAL 처리

- [S3 완료 API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [SQLite WAL](https://www.sqlite.org/wal.html), [PASSIVE 동작](https://www.sqlite.org/c3ref/wal_checkpoint_v2.html)을 확인했다. [rusqlite #1708](https://github.com/rusqlite/rusqlite/issues/1708)(2025-06-11)은 iOS 프로세스 종료와 잠금 때문에 체크포인트 시점을 제어하려 한 사례다. 서버 성능의 근거로 쓰지 않았다.
- 32 MiB 이상 완료 시 FULL 커밋을 확인한 뒤 응답 처리와 체크포인트를 분리했다. [종료 복구 시험](../tests/checkpoint_recovery.py)은 암호화 저장소에서 200을 받은 뒤 체크포인트 전에 프로세스를 강제 종료하고 WAL을 포함한 복원본에서 보존 중인 두 버전을 대조한다. 디스크 손실과 정전 시험은 남았다.
- [300 MiB 시험](../tests/attachment_restore.py)으로 da73825와 체크포인트 변경만 적용한 빌드를 로컬에서 각각 3회 실행했다. 클라이언트 완료 시간 중앙값은 7.439초에서 5.676초로 줄었고 바로 다음 PUT은 1.393초에서 1.748초로 늘었다. PASSIVE는 각 1045·705·720 ms, 모두 235249 프레임을 반영했다. 여섯 번 모두 복원에 성공했다. 다음 쓰기로 옮겨간 비용이 있고 이전 15초 타임아웃의 재발 가능성은 남아 있다.

## 2026-12-17 · 47차 버전별 주석과 복구

- [주석 이름과 제한](https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html), [PutObjectAnnotation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectAnnotation.html), [CopyObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html)를 검토했다. 네 SDK에서 주석 생성·조회·목록·삭제를 시험하고 [Python 시험](../tests/annotations.py)에서 권한, 보존, 원본 손상 시 복사 중단, 1000건 경계, da73825 저장소 전환과 키 교체를 확인했다. 전용 IAM 동작과 객체별 암호화는 남았다.
- 분기 평가팀 10곳을 가정한 RICE는 도달 팀 수 × 영향 × 확신 ÷ 개발 인주로 계산했다. 완료 지연은 5 × 3 × 70% ÷ 3 = 3.5, 주석은 4 × 2 × 70% ÷ 2 = 2.8이다. 수요와 노력은 추정이다. 다음은 동시 쓰기 중 완료 및 후속 쓰기 지연 분포, 객체별 키와 복구(2.7), 독립 서버 복원 및 복제(2.1)다.
- 두 변경을 합친 릴리스 빌드에서 300 MiB 완료 6.064초, 후속 PUT 1.829초를 한 번 관측했다. 512 MiB SHA256 대조와 1바이트 초과 거부, restic 복원, DuckDB 100만 행과 Iceberg 스냅샷 세 개의 복원도 통과했다. 기존 CLI 기본 멀티파트 복사의 헤더 두 개 동시 보존 실패는 재현됐다. [직접 호출 목록](s3.md)에서 Python 66개에 오류 없는 성공 응답을 확인했다. 기준 119개 중 53개는 Python 성공 기록이 없고 호출된 작업도 세부 호환 검증이 남아 있다.

## 2026-12-17 · 48차 온라인 백업과 대기 서버 복구

- [SQLite의 WAL 격리](https://www.sqlite.org/isolation.html), [SQLCipher 내보내기](https://www.zetetic.net/sqlcipher/sqlcipher-api/), [SQLCipher #609](https://github.com/sqlcipher/sqlcipher/issues/609)(2026-08-18)의 부분 내보내기 사례를 검토했다. 고정 스키마와 읽기 전용 원본을 사용하고 같은 트랜잭션에서 원본 대조를 마친 뒤, 새 키로 다시 열어 본문을 검사한다. [Litestream의 WAL 처리](https://litestream.io/how-it-works/)와 [S3 복제 대상 및 보존 정보](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)도 비교했다. 이번 [대기 서버 절차](standby.md)는 독립 복구용 전체 세대 전송이다. 증분 전송과 S3 복제 규칙은 남아 있다.
- 분기 평가팀 10곳을 놓고 운영 중 전체 사본과 독립 복구 도달 7팀 × 영향 3 × 확신 75% ÷ 4인주 = 3.9375로 가정했다. 이전의 복제·복구 종합 추정 2.1에서 합의와 자동 전환을 분리했다. 실제 고객 수와 장애 복구 시간은 측정하지 않았다.
- [두 세대 시험](../tests/snapshot.py)에서 2c82c2d의 암호화 DB 읽기 시점을 고정한 채 원본에 새 쓰기와 미완료 업로드 취소를 커밋했다. 이전 시점의 파트 재개와 다음 세대의 취소를 각각 확인했다. 원본과 운영 키가 사라진 조건에서 보존 버전의 본문과 삭제 거부, 주석, 태그를 검사했다. 전송 키 오류, 인증 목록과 본문 변조, 순서 역전, 마지막 세대 누락은 거부했다. 외부 보관한 번호·해시가 필요하다. 실제 서버 간 전송, 정전과 자동 전환은 미검증이다.
- 네트워크를 끈 Linux ARM64 컨테이너의 1 MiB 시험에서 암호화 사본 생성부터 전송, 원본 종료와 별도 볼륨 복구 검사까지 두 번에 걸쳐 0.58초와 0.64초를 관측했다. 이 구간은 인증된 전송 도구와 실제 트래픽 전환 시간을 포함하지 않는다. 실제 장비와 독립 디스크에서 다시 측정한다.
- [동시 쓰기 시험](../tests/completion_latency.py)은 암호화 저장소에서 32 MiB 완료 20회, 각 완료 시작 약 50 ms 뒤 1바이트 쓰기 3개, 응답 직후 쓰기 1개를 수행한다. da73825와 48차 빌드의 로컬 p95는 완료 737→615 ms, 동시 쓰기 687→646 ms, 후속 쓰기 5→95 ms였다. SHA256과 법적 보존을 매번 대조했다. 클라이언트 지연이 다른 쓰기로 옮겨갈 수 있으므로 혼합 부하와 장기 WAL 증가를 계속 확인한다.

## 2026-12-17 · 49차 객체 소유권과 SDK별 오류 검증

- [S3 소유권과 ACL](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html), [AWS CLI #2681](https://github.com/aws/aws-cli/issues/2681)(2017-06-26, 패키지 업로드에 소유자 권한 인자가 필요한 사례), [ListBuckets](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html)를 확인했다. 기존 업로드 도구의 소유자 전용 ACL 처리와 버킷 페이지 조회는 5 × 2 × 80% ÷ 2 = 4, [범위 밖의 키와 오류 회귀](../tests/scope_denials.py)는 8 × 3 × 85% ÷ 2 = 10.2로 추정했다. 저장 데이터와 접근 경계 검사를 우선했다.
- Python, JavaScript, Java와 Go에서 bucket-owner-full-control로 단일·멀티파트 쓰기, Python과 JavaScript에서 복사와 목록 페이지 이동을 시험했다. AWS CLI의 sync와 cp도 같은 ACL로 검증했다. 기존 CLI 기본 멀티파트 복사에서 응답 헤더 두 개를 함께 보존하지 못한 현상은 남았다. 범용 ACL 설정, 다중 소유자와 다중 리전은 미지원이다.
- [119개 작업 목록](s3.md)에서 Python 직접 호출 66개 모두 오류 항목 없는 2xx, 허용되지 않은 범위의 유효한 키에 대한 403 및 감사 기록, 관리자 요청의 별도 4xx를 확인했다. 수명주기·알림의 이전 명칭 세 개가 같은 서버 경로를 써서 감사 작업명은 63개다. 추가 개별 4xx를 33개 작업에서 관찰했다. 직접 호출 수는 그대로이며 미검증 53개, 다른 SDK별 거부와 세부 옵션 검사가 남는다. 다음은 복구 세대별 WAL 공간과 지연 측정, 객체별 키 복구(2.7), 별도 노드의 증분 복제와 쓰기 차단 검증이다.

## 2026-12-17 · 50차 증분 전송과 읽기 전용 복구

- [SQLite 백업 중 일관성](https://www.sqlite.org/howtocorrupt.html), [WAL과 체크포인트](https://www.sqlite.org/wal.html), [SQLCipher의 페이지 암호화](https://www.zetetic.net/sqlcipher/design/), [Litestream #1332](https://github.com/benbjohnson/litestream/issues/1332)(2026-07-02, 전체 인코딩 중 쓰기 잠금 지연), [S3 복제 대상과 잠금](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)을 검토했다. 원본을 읽기 전용으로 고정하고 이전 복구 사본의 복사본만 수정해 바뀌지 않은 페이지의 암호문을 유지했다. 양쪽 모두 매 세대 전체 DB와 이전 해시를 대조한다.
- [두 세대 시험](../tests/snapshot.py)에서 16 MiB 보존 본문을 유지한 채 작은 객체, 주석, 태그, 삭제 마커와 파트를 변경했다. 현재 버전의 전체 전송은 17309848바이트, 증분은 197025바이트였다. fa1dbf9 원본 시험에서는 각각 17301656바이트와 197024바이트였다. 한정된 자료에서 관측한 전송 크기다. 모든 페이지를 훑고 독립된 전체 DB를 저장하는 비용은 남는다.
- 같은 시험에서 WAL 제한 초과 전후의 사본 공개 거부, 원본 쓰기 유지, 다른 설치와 스키마 혼용 거부, 이전 해시 불일치, 변조, 재전송, 이력 순번과 종료 후 대조를 확인했다. 읽기 전용 S3에서 관리자도 보존 해제·덮어쓰기·삭제를 할 수 없었고 감사 이벤트의 세대 해시와 종료 후 파일 해시가 일치했다. [KMS 루프백 시험](../tests/kms_recovery.py)은 재포장 후 이전 키가 꺼진 상태에서 증분 사본의 보존 버전과 미완료 파트를 읽었다. 실물 장비와 원격 KMS 권한은 미검증이다.
- [Linux 격리 시험](../tests/offline.py)에서 네트워크가 없는 ARM64 컨테이너의 1 MiB 전체·무변경 증분 사본, 전달, 종료 및 별도 볼륨 검사가 한 차례 0.92초 걸렸다. 읽기 전용 마운트에서 리스너 기동도 확인했다. 물리 노드 장애 전환 시간으로 일반화하지 않는다.
- 분기 평가팀 10곳에 대한 RICE 가정은 읽기 전용 복구와 쓰기 차단 7 × 3 × 80% ÷ 3 = 5.6, WAL 감시와 변경분 전송 6 × 3 × 75% ÷ 4 = 3.375다. 자동 전환, 외부 쓰기 차단 장치와 실서버 간 증분 전송은 남는다.

## 2026-12-17 · 51차 버킷 접근 로그

- [PutBucketLogging](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLogging.html), [서버 접근 로그](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html), [로그 형식](https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html), [Terraform AWS Provider #31139](https://github.com/hashicorp/terraform-provider-aws/issues/31139)(2023-05-03, 로그 설정 조회에서 간헐적으로 빈 결과를 받은 사례)를 확인했다. 설정을 읽어 본 뒤 실제 대상 버킷에서 기록이 생성되는지도 시험했다. Terraform 자체는 미검증이다.
- [Python](../tests/access_logging.py), JavaScript, Java, Go와 AWS CLI에서 활성화, 설정 조회, 기록 생성과 해제를 확인했다. Python에서는 별도 버킷 권한, 전송 거부 정책, 버전 이력, 설정 복원, 키 원문 제외도 확인했다. 요청마다 한 객체를 쓰는 방식이다. 내구성 있는 큐, 전체 AWS 필드, 대량 로그의 처리량은 미검증 또는 미지원이다.
- [119개 작업](s3.md) 중 Python 67개에서 성공과 범위 밖 403, 별도 관리자 오류를 확인했다. 감사 작업은 64종이고 개별 4xx 상태를 추가 대조한 작업은 34개다. 나머지 52개의 성공과 다른 SDK별 오류 검증이 남는다. CLI 기본 멀티파트 복사의 두 응답 헤더 동시 보존 문제도 재현됐다.
- 접근 로그의 RICE는 6 × 2 × 75% ÷ 2 = 4.5로 추정했다. 다음은 객체별 키와 복구(2.7), 실제 독립 노드 전환 시 쓰기 차단과 로그 손실 관측이다. 수요와 노력은 현장 실측이 필요하다.

## 2026-12-17 · 52차 Python 병렬 TLS

[CPython #141012](https://github.com/python/cpython/issues/141012)와 [병렬 시험 결과](security.md#python-병렬-tls-연결)를 대조했다. RICE 가정은 Python 도입 후보 10팀 중 5팀, 영향 2, 확신 0.8, 노력 0.5인주로 16점이다. 실측은 공유 클라이언트의 간헐적 연결 실패와 독립 세션의 성공에 한정한다. 감사 수집기 동시성 시험에도 독립 세션을 적용했다. 공유 모드 재검증과 다른 TLS 구현 교차 시험을 남기고 SDK 작업 수는 그대로 유지한다.

## 2026-12-17 · 53차 객체 생성과 삭제 알림

- [AWS 알림 구성 교체](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketNotificationConfiguration.html), [이벤트 본문](https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-content-structure.html), [키 필터](https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html)를 확인했다. [Terraform AWS #25616](https://github.com/hashicorp/terraform-provider-aws/issues/25616)은 대상 검증 오류 사례다. [Ceph RGW 영속 알림](https://docs.ceph.com/en/latest/radosgw/notifications/)의 대기열 포화 시 동작도 검토했다.
- [구현 범위](bucket-controls.md#객체-알림)는 별도 버킷에 실제 JSON을 쓰는 로컬 큐다. 설정과 테스트 메시지, 원본 변경과 해당 이벤트를 각각 같은 트랜잭션에 기록한다. 실패한 교체, 필터 오타, 대상 정책 거부에 따른 일괄 삭제 롤백, 법적 보존, 재시작, 복원과 전송 중지를 [확인했다](../tests/notifications.py). 설정 1개, 대상 1개만 지원한다. AWS 대상과 동일한 ARN이나 전체 레코드 필드, 외부 전송과 여러 소비자 간 배타 처리는 미지원이다.
- [작업별 목록](s3.md)의 Python 69/119개는 2xx, 범위 밖 인증 키 403과 감사 기록, 관리자 오류를 확인했다. 실제 서버 작업은 65종이고 추가 4xx 고정은 36개다. 구형과 현행 PUT이 같은 서버 경로를 사용한다. 기존 GET 두 경로도 활성 설정을 읽었다. 나머지 50개의 성공 검증이 남았다. JavaScript 62개, Java·Go 각 39개는 직접 호출 수다. 세 SDK와 AWS CLI 1.46.3에서 설정·조회·발행·해제를 확인했다. CLI 기본 분할 복사의 헤더 누락은 남아 있다.
- 별도 macOS ARM64 부하 시험에서 하이브리드 TLS 세션 8개로 4 KiB 객체를 1,024회 덮어쓴 직후 프로세스를 강제 종료했다. 재기동 후 두 페이지에 걸쳐 시험 메시지 포함 1,025개의 연속 순번과 전체 본문 검사를 확인했다. 한 호스트에서 실행한 결과로 처리량 보장이나 장애 전환 근거로 사용하지 않는다.

## 2026-12-17 · 54차 수신 권한과 복구

- [AWS 조건부 삭제](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html)에 따라 특정 ETag로 삭제할 때 단건·일괄 모두 현재 객체 읽기 거부 정책을 먼저 적용한다. 알림 수신자는 서버가 발행한 현재 객체만 볼 수 있고 ETag 일치 시에만 한 건씩 확인 삭제한다. 같은 이름으로 재작성한 일반 객체, 과거 버전, 와일드카드, 일괄 삭제를 거부한다. 활성 전송 대상의 Object Lock 전환도 차단한다.
- [오프라인 수신 도구](../tools/receive_events.py)의 저장·재실행, 심볼릭 링크와 파일 충돌 시 원격 보존, SHA256 검사와 확인 삭제를 시험했다. Linux ARM64 네트워크 격리 환경에서 재기동 후 메시지 두 건을 읽었다. [이전 커밋](https://github.com/wonjangcloud9/cutie-storage/commit/614b9019d9346d2e6a523db2901ca9fc8a7a626d)의 암호화 저장소와 보존 버전, 진행 중인 업로드를 복구했다. 새 스키마에서는 증분 사본과 읽기 전용 대기 서버에서 알림을 읽고 순번·경로·연결·체크섬 이상 사본 네 종류를 거부했다. [로컬 KMS 시험](../tests/kms_recovery.py)은 이전 키를 끈 뒤 메시지와 법적 보존, 미완료 파트를 확인했다. 실물 장비 및 원격 장애 전환은 미검증이다.
- RICE는 도입 후보 10팀 기준으로 도달 팀 수 × 영향 × 확신 ÷ 인주를 가정했다. 조건부 삭제 권한은 8 × 3 × 0.9 ÷ 1 = 21.6, 로컬 알림은 6 × 2 × 0.8 ÷ 2 = 4.8, 전용 수신과 복구는 5 × 2 × 0.8 ÷ 2 = 4다. 다음은 키 분리와 이전 키 복구 9 × 3 × 0.6 ÷ 6 = 2.7, 독립 노드 쓰기 차단 6 × 3 × 0.6 ÷ 5 = 2.16, 외부 전송 4 × 1 × 0.6 ÷ 3 = 0.8 순으로 본다. 현장 수요와 개발 기간의 실측치는 없다.

## 2026-12-17 · 55차 실제 애플리케이션의 알림 대조와 CLI 전환

- [AWS CLI 기본 무결성 변경 #9214](https://github.com/aws/aws-cli/issues/9214), [전송 클라이언트 선택](https://docs.aws.amazon.com/cli/latest/topic/s3-config.html#preferred-transfer-client), [cp 속성 복사](https://docs.aws.amazon.com/cli/latest/reference/s3/cp.html), [AWS 전체 객체와 합성 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)을 검토했다.
- CLI 2.44.1의 기본 CRC64NVME 업로드 실패를 확인했다. [호환 설정](adoption.md#aws-cli-v2-전환-시-확인할-설정)에서는 하이브리드 TLS 감사 이벤트 76건과 40 MiB 복사의 두 헤더를 확인했다. 1.46.3은 여전히 명시적 헤더 지정이 필요했다. SDK 작업 수는 그대로 유지한다.
- [복원된 알림 재생](adoption.md#복원-후-알림-대조)이 세 애플리케이션의 최종 목록과 일치했다. 별도 시험에서 Moto 5.2.7의 KMS 중단 시 기동 거부, SoftHSM 2.7.0 키 재포장과 보존 버전 복원, Linux ARM64 반입 패키지 체크섬과 격리 재기동도 확인했다. 실물 HSM과 고객 계정은 미검증이다.
- 분기 후보 10팀 중 8팀이 최신 CLI를 쓴다는 가정에서 기본 CRC64NVME 업로드의 RICE는 8 × 3 × 0.85 ÷ 4 = 5.1이다. 직접 쓰기와 멀티파트의 전체 본문 검증, 복사, 버전별 조회, 복원 검사를 함께 우선한다. 도달과 노력은 추정치이며 현장 사용률은 미상이다.

## 2026-12-17 · 56차 전체 객체와 파트 체크섬

- [AWS 무결성 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html), [완료 요청](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [CLI 공개 이슈 #9214](https://github.com/aws/aws-cli/issues/9214), [AWS CRT Python 구현](https://github.com/awslabs/aws-crt-python/blob/main/awscrt/checksums.py)을 확인했다. SDK가 보내는 기본 체크섬이 달라지면 기존 전송이 중단될 수 있다. 55차에서 RICE 5.1로 추정한 CRC64NVME를 우선하고 같은 검증 경로에 CRC32C와 CRC32 FULL_OBJECT를 포함했다.
- [임시 DB 전환과 손상 검사](adoption.md#체크섬-형식과-업그레이드)에서 f55bdb7의 법적 보존과 진행 중이던 업로드를 유지했다. 잘못된 트레일러, 파트 및 전체 체크섬을 거부하고 기존 객체를 보전했다. CRC64NVME는 전체 본문을, CRC32·CRC32C는 전체와 합성 두 방식을 검증했다. 보존 버전과 세션을 키 교체 후 다시 읽었다.
- AWS CLI 2.44.1의 기본 체크섬으로 루프백 HTTP와 하이브리드 전용 TLS의 classic 전송이 통과했다. 후자는 감사 이벤트 77건을 확인했다. 자동 전송의 TLS 협상 실패는 별도 테스트 CA가 발급한 서버 인증서로 IP와 localhost 양쪽에서 재현했다. [프로필 설정과 한계](adoption.md#aws-cli-v2-전환-시-확인할-설정)를 기록했다.

## 2026-12-17 · 57차 SDK 복사와 복구 인수 시험

- 같은 임시 객체로 Java와 Go에서 CRC64NVME 업로드, CRC32C 변환 복사, 파트 복사·목록·취소와 기존 본문 유지를 확인했다. JavaScript는 두 CRC의 스트리밍 전송, Python은 주석의 체크섬과 복사 후 재기동을 검증했다. [119개 작업 중 직접 호출](s3.md)은 Python 69, JavaScript 62, Java 42, Go 42다. Python의 69개에 대해 성공 응답과 권한 거부 및 기본 오류를 확인했고 이 중 36개는 추가 오류 상태도 고정했다. 전체 호환율로 환산하지 않는다.
- Linux ARM64의 네트워크 격리 환경에서 재기동 후 체크섬을 읽고 암호화된 대기 사본을 복구했다. 로컬 restic 전체·증분 복원, DuckDB 100만 행 대조, PyIceberg 세 스냅샷 복구를 다시 실행했다. [다섯 도입 환경](adoption.md)의 별도 호스트 장애 전환, 실제 장비, 대규모 장기 부하와 외부 클라이언트 검증은 남아 있다.
- 다음 RICE는 가상 10팀 기준으로 자동 전송 TLS 진단 5 × 3 × 0.6 ÷ 2 = 4.5, 대용량 암호화 본문의 복구 검증 7 × 3 × 0.8 ÷ 5 = 3.36, 외부 쓰기 차단을 포함한 장애 전환 훈련 6 × 3 × 0.7 ÷ 5 = 2.52로 추정한다. 고객 사용 빈도와 소요 인일은 미측정이다. 보존 및 권한 회귀는 점수와 관계없이 먼저 해결한다.

## 2026-12-17 · 58차 TLS 연결 실패 진단과 59차 Linux CLI 인수

- [AWS CLI 전송 방식](https://docs.aws.amazon.com/cli/latest/topic/s3-config.html#preferred-transfer-client), [공식 CLI 컨테이너](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-docker.html), [AWS 기본 체크섬 동작](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html) 및 [CLI 사용자 보고 #9214](https://github.com/aws/aws-cli/issues/9214)를 참고했다. 이슈는 SDK 기본값 변경의 근거다. TLS 원인은 별도 로컬 시험으로 구분했다.
- 57차 RICE 4.5로 추정한 [TLS 진단](security.md#tls-연결-실패-진단)을 구현했다. macOS ARM64 CLI 2.44.1 자동 전송 실패에서 서버가 공통 TLS 버전을 선택하지 못한 연결 6건을 확인했다. 같은 임시 인증서 구성에서 classic 모드는 협상 오류 없이 통과했다. TLS 1.3과 하이브리드 전용 정책을 유지했다.
- [Linux ARM64 CLI 격리 시험](adoption.md#오프라인-linux-cli-시험)에서 17 MiB 분할 복사 후 본문은 일치했으나 원래 객체에 있던 전체 체크섬이 복사본에는 없었다. 알고리즘과 개별 체크섬을 모두 생략한 멀티파트 완료 시 서버가 전체와 개별 CRC64NVME를 계산하도록 변경했다. 단일 PUT과 체크섬 없는 원본 복사에도 기본값을 적용했다. 일부 파트에만 체크섬을 보낸 혼합 세션은 전체 값 자동 생성을 지원하지 않는다.
- Linux 자동 전송과 classic 양쪽에서 작은 파일과 큰 파일, 복사본을 바이트 단위로 비교하고 전체 체크섬을 대조했다. 각각 하이브리드 감사 이벤트 26개, TLS 실패 0건이었다. Linux 격리 복구, 로컬 KMS 장애 시 기동 거부, SoftHSM 재포장과 보존 버전 복원, restic·DuckDB·PyIceberg 복원도 통과했다. 실물 장비 및 별도 호스트의 장애 전환은 미검증이다.
- 계획상 기본 체크섬 누락의 RICE는 7 × 2 × 0.9 ÷ 2 = 6.3이다. 현장 도달은 가정이며 직접 확인한 누락 사례는 위 CLI 조합 한 건이다. 이후 대용량 암호화 본문의 복구 검증(3.36), 외부 쓰기 차단과 장애 전환 훈련(2.52)을 우선한다. 직접 호출 작업 수는 그대로다.

## 2026-12-17 · 60차 보존 정보 검사와 61차 외부 본문 키 교체

- 2026-12-17 확인한 [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), [기본 보존 기간](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DefaultRetention.html), [restic 공개 이슈 #4992](https://github.com/restic/restic/issues/4992)를 바탕으로 보존 중인 버전과 백업 도구의 정리 작업을 분리해 검사했다. restic 자체의 Object Lock 연동은 미검증이다.
- P0 실측으로 dfec629의 전체 검사가 COMPLIANCE 기한이 사라진 사본을 통과시켰다. [보존 정보 손상 시험](../tests/lock_integrity.py)에서 SQLite 무결성과 본문이 정상인 16가지 사본 모두 새 서버 기동, 전체 검사와 암호화 사본 생성에 실패했다. 정상적으로 만료된 기록은 허용했다. 데이터 보존 결함은 점수와 무관하게 우선한다.
- [외부 본문 실험](adoption.md#외부-본문-저장-실험)에서 513 MiB 재암호화 후 SHA256 일치, 네 단계의 중단과 과거 버전 해시 불일치 거부를 확인했다. 운영 API는 512 MiB와 한 바이트 초과 거부, 300 MiB 암호화 복원 및 보존 버전 검사를 통과했다. 다음 단계는 운영 읽기와 충돌하지 않는 파일 보존, 이전 DB 이관, 증분 복구다.

## 2026-12-17 · 62차 쓰기 권한 이전과 63차 GetPart

- 2026-12-17 확인한 [복구 전략](https://docs.aws.amazon.com/whitepapers/latest/disaster-recovery-workloads-on-aws/disaster-recovery-options-in-the-cloud.html), [flock](https://man7.org/linux/man-pages/man2/flock.2.html), [SQLite 파일 보호 지침](https://www.sqlite.org/howtocorrupt.html)을 참고했다. [로컬 전환 시험](../tests/writer_guard.py)에서 기존 서버 강제 종료, 동시 이전 요청 두 건 중 한 건 성공, 과거 세대 재기동 거부, 보존 버전 보호와 미완료 세션 재개, 3세대 복귀를 확인했다. 별도 호스트의 쓰기 차단과 자동 승격은 남아 있다.
- 2026-12-17 확인한 [AWS GetPart](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html)와 [s3s 작업 목록](https://docs.rs/s3s/latest/s3s/trait.S3.html)을 기준으로 서명 검증 후 진행 중·완료 파트를 읽는 경로를 추가했다. [이전 버전 이관 범위](versions.md#getpart)에 따라 dfec629에서 시작한 세션의 완료와 기존 완료 ID 부재를 확인했다.
- Python, JavaScript, Go, Java에서 진행 중 본문과 체크섬, 완료 후 범위 읽기, 정책 거부, 누락된 업로드 또는 파트 오류를 확인했다. Go·Java는 정책 저장, 조회, 공개 여부, 삭제 뒤 오류도 검사했다. [직접 호출 수](s3.md)는 119개 중 각각 70, 63, 47, 47이다. Python에서 서버 작업 66종을 거쳐 정상 응답과 권한 거부 및 기본 오류를 검사하고, 37개 작업의 추가 오류를 고정했다. SDK별 전체 옵션 검증은 남아 있다.
- 임시 데이터로 restic 전체·증분 복원과 정리, DuckDB 100만 행, PyIceberg 충돌 재시도와 복구, SoftHSM과 로컬 KMS, Linux ARM64 오프라인 CLI 및 macOS ARM64 classic 하이브리드 전송을 확인했다. 실물 장비는 미검증이며 macOS 자동 전송의 하이브리드 협상 실패는 남아 있다.

계획용 RICE는 도달 × 영향 × 확신 ÷ 노력 순서다. 외부 본문 복구 7 × 3 × 0.8 ÷ 5 = 3.36, GetPart 5 × 2 × 0.8 ÷ 3 = 2.67, 단일 호스트 이전 6 × 3 × 0.7 ÷ 5 = 2.52로 추정했다. 실제 고객 수와 공수는 측정하지 않았다. 다음 우선순위는 대용량 복구와 외부 쓰기 차단이며 운영 환경에서 검증되기 전까지 [다섯 시나리오](adoption.md)를 계속 추적한다.

## 2026-12-17 · 64차 GetPart 메모리와 65차 도메인 전환

- 2026-12-17 확인한 [AWS GetPart](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html), [SQLite WAL과 체크포인트](https://sqlite.org/wal.html), [Tokio 제한 채널](https://docs.rs/tokio/latest/tokio/sync/mpsc/fn.channel.html)을 기준으로 검증 후 동일 트랜잭션에서 256 KiB씩 전송한다. [Go SDK 메모리 이슈 #2694](https://github.com/aws/aws-sdk-go-v2/issues/2694)는 업로드 클라이언트 사례로 참고했다.
- [동시 읽기 시험](../tests/health.py)에서 macOS ARM64 로컬 서버에 32 MiB 파트 읽기 16건을 열고 한 바이트씩 읽은 뒤 멈췄다. 직전 커밋 9ce972f의 RSS는 168→615 MiB, 변경 후 168→191 MiB였다. `CUTIE_MEASURE_RSS=1` 단일 실행의 표본이며 최대 메모리 보장은 없다. 변경 후 두 포트의 헬스체크 10번 중 최대 0.5 ms, 추가 읽기 503, 전송 중 교체와 기존 본문 보존을 확인했다. 검증과 전송으로 두 번 읽는 비용과 장시간 WAL 증가량은 운영 부하에서 확인해야 한다.
- [AWS 가상 호스팅](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html), [s3s #643](https://github.com/s3s-project/s3s/issues/643)과 [호스트 처리](https://docs.rs/s3s/latest/s3s/host/index.html)를 조사했다. 명시한 도메인에서 기본 이름과 버킷 하위 도메인을 구분한다. 네 SDK에서 임시 DNS와 인증서로 하이브리드 TLS 요청을 검사했다. [실제 설치 조건](security.md#버킷-하위-도메인)에 따라 와일드카드 인증서, 포트와 프록시 구성을 확인해야 한다.

## 2026-12-17 · 66차 보존 변경 검증과 67차 명시적 거부

- 2026-12-17 확인한 AWS [기본 설정](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLockConfiguration.html), [기한](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectRetention.html), [법적 보존](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLegalHold.html), [보존 권한과 우회](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)를 적용했다. 9ce972f에서 본문과 다른 Content-MD5를 넣은 세 요청이 모두 HTTP 200이었고 시험 객체의 법적 보존이 OFF로 바뀌었다. 같은 요청에서 이제 모두 BadDigest를 받고 보존은 ON이다. 인증된 요청으로 재현했다.
- [보존 정책 시험](../tests/lock_policy.py)은 체크섬·중복 XML 거부, GET·HEAD 보존 정보 제한, 우회 플래그와 일괄 삭제, 명시적 보존을 설정하는 복사와 완료 시점의 재검사를 포함한다. [독립 키 3개 시험](../tests/part_recovery.py)에서 96 MiB 보존 이력과 32 MiB 진행 중 파트를 재암호화하고 실행 중 스냅샷에서 복원해 하이브리드 GetPart 다섯 건과 두 버전의 삭제 거부를 확인했다.

## 2026-12-17 · 68차 객체 인벤토리와 배달 복구

- [AWS 구성](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketInventoryConfiguration.html), [조회와 페이지](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBucketInventoryConfigurations.html), [열과 키 인코딩](https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-inventory.html), [파일 위치와 매니페스트](https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-inventory-location.html)를 2026-12-17 확인했다. 같은 설치의 관리자 전용 버킷에 목록을 실제 배달한다. [제한과 사용 예](bucket-controls.md#객체-인벤토리)에 설정, 주기와 상한을 기록했다.
- [인수 시험](../tests/inventory.py)에서 9ce972f 자료 이관, 이전 버전과 삭제 마커, 101개 설정 페이지, 마지막 파일 거부 시 전체 롤백, 암호화 사본 재기동과 COMPLIANCE 적용, 손상된 설정 거부를 확인했다. 임시 DB에서 기한을 앞당겨 재시도했다. 실제 7일 연속 운영, 대규모 분할 보고서와 외부 분석 서비스는 미검증이다.
- [직접 호출](s3.md)은 119개 중 Python 74개, JavaScript 67개, Go와 Java 각각 51개다. Python은 서버 작업 70종에서 범위 밖 키와 별도 오류를 확인했고 추가 오류 고정은 41개다. 네 SDK에서 인벤토리 설정 생성·조회·목록·삭제와 실제 gzip 내용까지 확인했다. 나머지 작업과 옵션별 권한 조합은 계속 검증한다.

RICE는 평가 팀 10곳을 가정해 도달 × 영향 × 확신 ÷ 노력으로 추정했다. 보존 결함은 P0로 먼저 수정한다. GetPart 메모리 7 × 3 × 0.9 ÷ 2 = 9.45, 하위 도메인 7 × 2 × 0.8 ÷ 3 = 3.73, 보존 정책 6 × 3 × 0.8 ÷ 4 = 3.6, 인벤토리 5 × 2 × 0.7 ÷ 5 = 1.4다. 인벤토리는 동일한 버전·보존·재시도 시험을 공유해 함께 구현했다. 다음 우선 과제는 512 MiB를 넘는 본문의 실제 전송·보존·복구, 다중 호스트 쓰기 차단이다.

## 2026-12-17 · 69~70차 대용량 멀티파트와 보존 버전 복구

- 2026-12-17에 [AWS 완료 응답](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [SQLite 증분 BLOB](https://www.sqlite.org/c3ref/blob_open.html), [rclone 동시 멀티파트 메모리 제보](https://github.com/rclone/rclone/issues/9616)를 확인했다. 외부 제보의 원인은 이 서버에서 입증되지 않았다. 기존 48fba49와 새 버전에서 같은 300 MiB 암호화·법적 보존 시나리오를 각각 한 번 측정했다. macOS ARM64의 250 ms 표본에서 최고 RSS는 2,249 → 963 MiB, 완료 시간은 7.57 → 9.39초였다. 실행 중 다른 시험 부하가 달라 처리량 비교로 쓰지 않는다.
- 큰 객체의 버전 복사와 버전 관리 최초 활성화에 증분 쓰기를 적용했다. [보존 이력 복사 도중 종료](../tests/multipart_capacity.py), [버전 관리 활성화 중단](../tests/version_capacity.py), SQLCipher 재기동, 초과 파트 거부와 재시도를 검증했다. [용량 설정과 실측](adoption.md#멀티파트-용량-설정)에 768 MiB를 선택한 경우의 메모리와 응답 지연을 기록했다. 512 MiB 기본값을 유지한다. 더 큰 객체, 대량 동시 완료와 실제 전원 장애는 미검증이다.

## 2026-12-17 · 71차 요청 지표와 운영 가시성

- 2026-12-17에 [AWS 요청 지표 설정](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketMetricsConfiguration.html), [목록 페이지](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBucketMetricsConfigurations.html), [Prometheus 레이블 지침](https://prometheus.io/docs/practices/naming/)을 확인했다. [요청 지표](bucket-controls.md#요청-지표)는 객체 이름 대신 설정 ID와 응답 상태 등급을 사용한다. 시간에 따른 집계는 외부 수집기가 담당한다.
- [실제 집계 시험](../tests/metrics.py)에서 동시 요청, 다른 접두사 제외, 관리자 인증, 설정 교체, 101건 페이지, 암호화 이관과 손상 거부를 확인했다. Python, JavaScript, Go, Java 및 AWS CLI 2.44.1에서 설정과 조회·목록·삭제를 확인했다. 실제 Prometheus 장기 수집과 전용 권한은 미검증이다.
- [119개 작업](s3.md) 중 Python 78개에서 정상 응답·범위 밖 접근 거절·기본 오류를 확인했다. 서버 작업은 74종이고 추가 오류 상태를 기록한 작업은 45개다. JavaScript 71개, Go·Java 각각 55개는 직접 호출 건수다. 5개 [도입 시나리오](adoption.md)에 모두 남은 항목이 있다.
- RICE 가정은 분기 평가 팀 10곳 기준으로 보존 버전 메모리와 중단 복구 8 × 3 × 0.9 ÷ 2 = 10.8, 멀티파트 상한 조정 7 × 3 × 0.8 ÷ 2 = 8.4, 버킷 지표 6 × 2 × 0.8 ÷ 2 = 4.8이다. 고객 조사나 실측 점수가 아니다. 다음은 보존 중인 외부 본문과 백업 세대의 안전한 회수, 다중 호스트 쓰기 차단, 지표 전용 읽기 권한을 검증한다.

## 2026-12-17 · 72차 인벤토리 배달 감사와 지표 전용 인증

- [AWS 인벤토리](https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-inventory.html)의 예약 보고서와 외부 요청을 함께 실행했다. 기존 감사 도구가 서버 내부의 InventoryDelivery까지 TLS 그룹이 누락된 외부 응답으로 집계해 하이브리드 전용 시험이 실패했다. [동일 시험](../tests/metrics_security.py)에서 수정 후 배달 1건을 분리하고 네트워크의 인증된 S3 성공 5건과 서버 응답 로그를 대조했다. [변조 시험](../tests/audit_rotation.py)은 누락 필드, 잘못된 작업자·접속 정보와 내부 작업만 있는 저널을 거부한다.
- 2026-12-17에 [Prometheus 인증 설정](https://prometheus.io/docs/prometheus/latest/configuration/configuration/), [Bearer 토큰 전송](https://www.rfc-editor.org/rfc/rfc6750), [Prometheus 3.17.0 배포본](https://github.com/prometheus/prometheus/releases/tag/v3.17.0)을 확인했다. [지표 전용 토큰](security.md#지표-수집-전용-토큰)을 적용해 관리자 자격증명 제공 없이 루프백 수집기에서 2xx와 4xx를 조회했다. 실제 하이브리드 TLS 수집은 짧은 단일 호스트 시험이며 다중 사이트와 장기 운영은 미검증이다.
- RICE 가정은 감사 오판 수정 7 × 3 × 0.95 ÷ 1 = 19.95, 지표 전용 인증과 교체 6 × 2 × 0.9 ÷ 1.5 = 7.2다. 운영 수요는 추정이다. 이번 차수는 SDK 작업 수를 늘리지 않았다. 다음은 보존 본문 회수와 복구 세대 검증, 다중 호스트 쓰기 차단이다.

## 2026-12-17 · 73차 서버 복사와 중단 복구

- [AWS CopyObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html)와 [SQLite WAL 격리](https://www.sqlite.org/isolation.html)를 확인했다. c4084d9에서 rclone 1.76.1로 201 MiB를 올리고 같은 버킷의 다른 키로 복사할 때 시험 도구의 80초 제한을 넘겼다. 완료 여부는 불명확했다. 1초 표본에서 SQLite 오버플로 페이지 접근과 SQLCipher 검증을 관찰했다.
- 현재 객체 테이블의 256 KiB 초과 원본을 다른 키로 복사할 때 쓰기 잠금 안에서 읽기 전용 연결의 소유자·원본 행·크기·ETag를 대조한다. 대상의 ETag를 먼저 정하고 전송 도중 다시 계산한다. 검증 실패 시 롤백한다. 같은 키의 메타데이터 교체와 과거 버전은 기존 연결을 사용한다. [중단 시험](../tests/large_put.py)에서 보존된 이전 대상과 재시도 후 버전을 확인했다.
- 같은 호스트에서 변경 후 201 MiB copyto 한 번에 3.97초가 걸렸고 복사본 SHA256이 일치했다. 단일 관측으로 처리량이나 개선 비율을 보장하지 않는다. 분기 10팀 가정의 RICE는 도달 8 × 영향 3 × 확신 0.9 ÷ 2인일 = 10.8이다.

## 2026-12-17 · 74차 단일 PUT과 백업 도구

- [AWS PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html), [rclone S3 전송 설정](https://rclone.org/s3/)과 [동시 멀티파트 메모리 제보](https://github.com/rclone/rclone/issues/9616)를 확인했다. 제보는 외부 도구의 사례다. c4084d9에서 기본 전송의 40 MiB가 EntityTooLarge로 실패하고 전환 기준을 32 MiB로 낮추면 통과했다.
- 서버에만 200 MiB를 설정해 [기본 전송과 복구](adoption.md#단일-put-용량과-rclone-복구)를 검증했다. 40·199·200·201 MiB에서 하이브리드 TLS 요청은 각각 35·35·77·78건이다. 별도 256 MiB 버전 전환과 544 MiB 보존 사본의 세 키 복구도 통과했다. AWS 단일 복사와 PUT의 5 GB 범위, 디스크를 통한 스트리밍 쓰기와 실물 백업 장비는 남아 있다.
- RICE 가정은 단일 PUT과 복원 8 × 3 × 0.85 ÷ 2.5 = 8.16, 보존 사본 대기 서버 검증 6 × 3 × 0.9 ÷ 1.5 = 10.8이다. 도입 팀 수와 노력은 추정이다.

## 2026-12-17 · 75차 SDK 간 보존 회귀

- [AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), [보존 변경](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectRetention.html), [미완료 업로드 목록](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html)을 확인했다. [Go와 Java 보존 시험](security.md#sdk-간-보존-검증), V1과 버전 목록, 수명주기 설정과 삭제 후 오류를 추가했다. Go는 업로드 취소 전후 목록과 ID를 대조한다. JavaScript는 ABAC 비활성, 소유자 지불, 가속 미설정과 없는 버킷·범위 밖 오류를 검사한다.
- [직접 호출](s3.md)은 Python 78, JavaScript·Java·Go 각각 74다. 기준은 119개다. Python의 구형 수명주기·알림 네 호출은 기존 경로와 겹친다. 다른 SDK의 전 작업별 권한과 오류, 실행 효과는 추가 검증이 필요하다. RICE 가정은 7 × 3 × 0.9 ÷ 2 = 9.45다. 다음은 보존된 외부 본문 회수, 복구 세대 검증과 다중 호스트 쓰기 차단이다.

## 2026-12-17 · 76차 네 SDK의 성공·권한·오류 대조

- [AWS 일괄 삭제의 혼합 응답](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html)과 [HEAD 오류의 한계](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html)를 확인했다. 성공·오류 요청을 분리하고, 성공 목록에서 일부 항목만 삭제한 응답을 제외한다. HEAD는 HTTP 상태를 비교한다.
- c882b2d의 개별 SDK 시험에서 공통 74개 작업의 성공을 관찰했다. 당시 계측한 JavaScript 기본·가상 호스트 시험과 Go·Java 하이브리드 시험에서 403과 별도 4xx까지 같은 작업에 모두 나타난 사례는 언어별 한 작업이었다. 이 표본에는 다른 권한 전용 시험이 포함되지 않는다.
- [확장 검사](../CONTRIBUTING.md#sdk별-응답과-권한-대조)는 네 SDK의 공통 74개 작업에 각각 범위 밖 키와 관리자 요청을 보낸다. Python은 구형 호출 네 개도 검사한다. 총 300개 SDK·작업 조합에 대해 오류 요청 600건의 HTTP 상태와 키별 감사 기록을 대조하고 기존 본문·주석·버전·미완료 파트를 확인한다. 직접 호출 분모는 119개로 유지한다. 전체 필드와 모든 권한 조합의 호환성은 미검증이다.
- 분기 10팀을 가정한 RICE는 공통 권한 회귀 9 × 3 × 0.9 ÷ 2 = 12.15다. 고객 도달과 노력은 추정이며 새 서버 API를 추가하지 않았다. 다음은 암호화 사본의 보존과 복구 세대 대조, 이중 쓰기 방지다.
- [같은 호스트의 쓰기 전환](standby.md#전환-중-모니터링-자격증명) 중 3개 프로필의 지표 토큰을 분리했다. 승인 이전 16회 중 한 건이 성공했다. 스냅샷과 복귀 서버의 외부 토큰 거부, 보존 버전과 미완료 업로드 복구를 확인했다. 전환 시 권한 회귀 시험의 RICE 가정은 6 × 3 × 0.9 ÷ 1.5 = 10.8이다.

## 2026-12-17 · 77차 지정된 버킷 내 최소 권한

- [AWS S3 작업별 정책 권한](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)을 참고해 범위 밖 버킷 검사에 [버킷 내부 역할 검사](security.md#버킷이-지정된-사용자의-역할-검사)를 추가했다. 로컬 역할 모델은 AWS IAM 정책 전체를 구현하지 않는다.
- 임시 서버에서 Python 286건, JavaScript·Go·Java 각각 266건으로 총 1,084개 역할·SDK·작업 조합에서 403과 별도 관리자 오류를 확인했다. 감사 기록과 데이터 보존을 대조했다. Java 시험은 역할마다 고유 인증서 저장소를 사용한다. SDK 직접 호출 작업 수에는 변화가 없다.
- 분기 10팀을 기준으로 추정한 RICE는 도달 9 × 영향 3 × 확신 0.9 ÷ 노력 2인일 = 12.15다. 오류 재현 횟수는 실측이며 도입 팀 수와 노력은 가정이다.

## 2026-12-17 · 78차 복원 시점 고정과 전송 키 교체

- [restic 검사 문서](https://restic.readthedocs.io/en/stable/045_working_with_repos.html)와 [손상 검출 후 운영 절차 이슈](https://github.com/restic/restic/issues/4801)를 확인했다. [AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)과 [KMS 키 교체](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)를 함께 검토했다. 보관소 전송 HMAC, DB 키와 보존 상태를 구분해 확인한다.
- [전수 검사와 복원](standby.md#3-전수-검사와-전환)을 같은 잠금에서 수행한다. [회귀 시험](../tests/snapshot.py)은 이전 세대 손상, 최신 세대 누락, 잘못된 해시·키, 불필요한 파일, 수신 잠금 경합, 기존 목적지, 키 교체 도중 파일 크기 제한에 따른 실패를 확인했다. 새 전송 키로 2세대를 복원한 뒤 3세대 변경분을 수신했다. 이전 시점으로의 복원을 거절하고 최신 쓰기와 보존 버전을 대조했다.
- [로컬 키 공급자](security.md#전송-키와-db-키의-복구-검증) 두 종에서 복원과 오류를 재현했다. 물리 장비 및 다중 호스트 쓰기 차단은 미검증이다. RICE 가정은 복원 시점 고정 8 × 3 × 0.9 ÷ 2 = 10.8, 전송 키 교체 6 × 3 × 0.85 ÷ 2 = 7.65다.

## 2026-12-17 · 79차 Linux 용량 경계와 보존 복원

- [AWS PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html)와 [CopyObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html)의 체크섬과 조건을 기준으로 [격리 시험](../tests/offline_cli.py)을 추가했다. Linux ARM64와 AWS CLI 2.44.1에서 256 MiB PUT과 조건부 복사 후 두 법적 보존 및 SHA256을 대조했다.
- 전용 tmpfs에 약 20 MiB만 남겼을 때 36 MiB PUT과 CopyObject가 각각 500을 반환했다. 두 번 모두 기존 보존 버전 한 개만 남았다. 공간 확보 후 복사 재시도와 두 본문·보존 상태 대조에 성공했다. 실제 디스크 고장과 정전 시험은 남아 있다. RICE 가정은 8 × 3 × 0.9 ÷ 2 = 10.8이다. 다음은 외부 본문 보존과 복구 시점별 회수 기준, 다중 호스트 쓰기 차단이다.

## 2026-12-17 · 80차 서명한 첨부파일 HEAD 응답

- [AWS HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html)와 [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)의 응답 헤더 지정 방식을 확인했다. d9c775b에서 같은 서명 옵션을 보냈을 때 전체 GET은 여섯 값을 반환했지만 HEAD는 저장된 값만 반환했다.
- HEAD에서 요청별로 Content-Disposition, Content-Type, Content-Encoding, Content-Language, Cache-Control, Expires를 반영한다. [버전별 회귀](../tests/attachments.py)는 원래 헤더·메타데이터와 ETag 유지, 서명 URL의 쿼리 변경 거부, 개행 문자를 포함한 값의 400을 검사한다. JavaScript·Java·Go에서도 헤더 지정을 확인했다. Range GET 206에서도 지정한 값이 적용되는 차이는 남아 있다.
- RICE 가정은 8 × 2 × 0.9 ÷ 1.5 = 9.6이다. 기존 HeadObject의 동작 범위를 확장했다. 검증 목록의 전체 작업 수는 그대로다.
- c4084d9가 만든 임시 저장소를 현재 빌드에서 열어 첨부파일, 서명 응답, 증분 보관소와 보존 버전 복구를 확인했다. DB 스키마 변경은 없다. AWS CLI 2.44.1 classic, rclone 1.76.1, restic 0.20.0과 DuckDB·Iceberg 복구 시험도 통과했다.

## 2026-12-17 · 81차 기본 블록 크기와 대형 파트 복구

- [AWS 멀티파트 한도](https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html), [s3fs 전송 경계 논의](https://github.com/fsspec/s3fs/issues/292), [구현](https://github.com/fsspec/s3fs/blob/main/s3fs/core.py)을 확인했다. AWS의 파트당 최대 5 GiB와 차이가 있다.
- 실측에서 b60cff7에 s3fs 2026.9.0 기본 블록으로 51 MiB를 스트리밍하면 EntityTooLarge가 발생했다. 16 MiB 블록으로는 51·101 MiB가 성공했다. [서버 설정과 검증 절차](adoption.md#duckdb와-pyiceberg)로 클라이언트의 기본 블록을 유지할 수 있다.
- [대형 쓰기 회귀](../tests/large_put.py)에서 33 MiB 파트 전송 중 다른 대형 PUT을 503으로 거부했다. 33 MiB 복사 파트를 교체하다 첫 256 KiB 기록 후 프로세스를 종료하고 재기동해 이전 바이트를 대조했다. 64 MiB 경계에서 별도 키로 복원한 보존 버전과 진행 중인 파트도 확인했다.
- RICE 가정은 도달 7 × 영향 3 × 확신 0.8 ÷ 노력 3 = 5.6이다. 기존 데이터 보호와 복구를 전제로 대규모 형식 변경보다 기본 SDK 전송의 실패를 먼저 줄인다.

## 2026-12-17 · 82차 조건부 생성 오류와 클라이언트 재시도

- [AWS 조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)와 [s3fs 오류 변환](https://github.com/fsspec/s3fs/blob/main/s3fs/errors.py)을 확인했다. 기존 412는 s3fs에서 잘못된 인자를 뜻하는 errno 22가 됐다. 대상의 조건부 생성 충돌에서만 XML에 Condition을 추가했다. 복사 원본 조건 실패와 구분한다.
- [통합 시험](../tests/analytics_s3fs.py)에서 대형 파트 503 세 건이 기본 재시도로 복구됐다. 횟수는 스케줄에 따라 달라진다. 성공한 파트 아홉 건, 완료 두 건, 중복 생성 412 두 건, 미완료 세션 중단 한 건과 복구 후 바이트를 확인했다. [복사 경쟁](../tests/copy_object.py)과 [완료 경쟁](../tests/multipart_race.py)도 조건을 대조한다.
- RICE 가정은 도달 6 × 영향 2 × 확신 0.9 ÷ 노력 1 = 10.8이다. 두 차수는 기존 작업의 데이터·오류 검증을 확장했다. 119개 작업 중 직접 호출 수는 그대로다.

## 2026-12-17 · 83차 부분 복사 시 원본 손상 전파 방지

- [AWS UploadPartCopy](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html)의 범위 지정과 원본 조건을 확인했다. 범위 복사 전 원본 전체 재검증은 이 제품의 보존 정책이다.
- fb786f0의 격리된 SQLite에서 서버가 정지한 동안 80 MiB 본문의 첫 바이트를 변경했다. 첫 8 MiB를 다시 복사하자 이전 파트가 교체됐다. 변경 후에는 BadDigest로 거부되고 이전 파트가 유지됐다. [회귀 시험](../tests/rotation_integrity.py)은 현재 객체와 법적 보존 중인 과거 버전 각각에서 이전 파트의 ETag와 본문, 보존 상태를 대조한다.
- macOS ARM64 로컬에서 80 MiB 단일 PUT 원본을 8 MiB씩 순서대로 10회 복사했다. 한 번씩 관측한 소요 시간은 변경 전 0.73초, 변경 후 3.22초다. [원본 반복 검증 비용](versions.md#큰-객체를-여러-파트로-복사하기)을 줄이기 위한 파트별 검증과 대규모 쓰기 경합 시험이 남아 있다.
- RICE 가정은 도달 7 × 영향 3 × 확신 0.9 ÷ 노력 2 = 9.45다. 손상 전파를 막는 일을 전송 속도 최적화보다 먼저 처리했다.

## 2026-12-17 · 84차 사용자 키와 수집 토큰의 만료

- [AWS 키 교체 절차](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html), [서명 URL 기한](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html), [boto3 #2392](https://github.com/boto/boto3/issues/2392), [Prometheus 인증 파일](https://prometheus.io/docs/prometheus/latest/configuration/configuration/)을 확인했다.
- [프로필 기한](security.md#사용자-키와-지표-토큰의-만료-예약)을 사용해 옛 키의 GET·GetPart·복사·업로드·취소와 1시간짜리 서명 URL을 403으로 거부했다. 같은 사용자의 새 키로 기존 파트를 확인하고 완료했다. 중첩된 이전 수집 토큰만 401이 되고 재기동 후 현재 토큰 기한도 확인했다. STS 발급이나 실시간 프로필 다시 읽기는 남아 있다.
- RICE 가정은 도달 8 × 영향 3 × 확신 0.9 ÷ 노력 2 = 10.8이다. 권한 회수 누락을 우선 줄인다.

## 2026-12-17 · 85차 서버 내부 파트 복사

- [AWS 복사 범위](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html), [파트 크기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html), [SQLite 증분 BLOB 입출력](https://www.sqlite.org/c3ref/blob_open.html), [s3fs의 추가 처리](https://github.com/fsspec/s3fs/blob/main/s3fs/core.py)를 참고했다.
- 원본 전체를 검증하며 선택 범위의 체크섬을 계산하고 같은 트랜잭션에서 256 KiB씩 기록한다. [복구 시험](../tests/recovery.py)은 첫 청크와 커밋 직전 종료 시 기존 파트를 확인한다. 65 MiB 보존 버전을 단일 파트로 복사해 키 교체 후 재개했고 128 MiB 설정으로 s3fs의 101 MiB 파일 추가와 복원을 확인했다. AWS의 5 GiB 파트와 차이가 있다.
- 같은 로컬 환경에서 매회 새 80 MiB 원본을 8 MiB씩 나눠 복사한 두 회의 소요 시간은 변경 전 2.82~2.84초, 변경 후 2.96~2.97초였다. 전후 모두 손상된 원본을 거부했다. 대형 버퍼를 없앴지만 반복 스캔 비용은 남아 있다. RICE 가정은 도달 7 × 영향 2 × 확신 0.8 ÷ 노력 3 ≈ 3.73이다.

## 2026-12-17 · 86차 기본 스토리지 클래스 조회

- [AWS 기본 클래스 조회](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketDefaultStorageClass.html)는 별도 지정이 없을 때 STANDARD를 반환한다. 네 SDK에서 해당 값, 없는 버킷, 역할 거부와 감사를 검사했다. Python에서 목록 V1·V2, 객체 속성, 지원하지 않는 계층 요청의 기존 데이터 보존, 가상 호스트의 서명 URL도 확인했다. 클래스 변경은 501이며 완료 수에서 제외한다.
- RICE 가정은 도달 6 × 영향 2 × 확신 0.9 ÷ 노력 1.5 = 7.2다. [119개 작업 목록](s3.md)에서 직접 성공 응답을 관측한 작업은 Python 79개, 나머지 세 SDK는 각각 75개다.

## 2026-12-17 · 87~88차 태그 권한과 조건부 읽기

- [AWS 작업별 권한](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html), [태그 정책](https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-and-policies.html), [조건의 대소문자](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html), [CLI 복사 이슈 #5375](https://github.com/aws/aws-cli/issues/5375)를 확인했다.
- [태그 정책 시험](../tests/tag_policy.py)에서 현재·버전별 태그 작업 여섯 가지와 태그 수 노출, 복사, 멀티파트 생성 이후 정책 변경, 완료 거부 후 재시도, 이전 서명 URL과 암호화 재기동을 대조했다. 네 SDK에서 태그 변경 전후의 읽기 판단도 확인했다. 태그를 바꿀 수 있는 주체는 별도 통제한다.
- RICE 가정은 태그 권한 8 × 3 × 0.9 ÷ 2 = 10.8, 읽기 조건 7 × 3 × 0.8 ÷ 3 = 5.6이다. 실제 고객 수·구매 의향은 미측정이다. 사용자별 허용문, 복합 조건, STS와 외부 장비 시험은 남아 있다.

## 2026-12-17 · 89차 반입 이미지 빌드와 격리 복사 시험

- [Linux 반입 CI](https://github.com/wonjangcloud9/cutie-storage/actions/runs/49897784325)가 Docker Hub 토큰 요청에서 두 번 HTTP 429로 중단됐다. [Docker 오류 안내](https://docs.docker.com/docker-hub/troubleshoot/), [기반 이미지 고정](https://docs.docker.com/build/building/best-practices/#pin-base-image-versions), [ECR Public](https://docs.aws.amazon.com/AmazonECR/latest/public/public-images.html)을 확인했다. 두 레지스트리의 Rust와 Debian 인덱스가 각각 일치하는지 확인하고 다이제스트를 고정했다. CI에서만 기본 경로를 변경했다. 대체 레지스트리의 가용성도 보장하지 않는다.
- Linux ARM64에서 대체 경로로 빌드하고 격리 복구를 실행했다. [오프라인 CLI 시험](adoption.md)에서 AWS CLI 2.44.1 classic으로 101 MiB 파트 복사 거부와 재시도, 양쪽 GetPart를 확인했다. 감사 요청 42건 모두 하이브리드 TLS였다. 추가 SDK 작업으로 집계하지 않는다.
- RICE 가정은 도달 8 × 영향 2 × 확신 0.9 ÷ 노력 1 = 14.4다. 실제 사내 미러와 다른 CPU에서의 CLI 시험은 남아 있다.

## 2026-12-17 · 90차 요청 태그와 복합 조건

- [S3 태그 정책](https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-and-policies.html), [IAM의 여러 키와 값](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html), [집합 연산자](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html)를 확인했다. [Terraform AWS Provider #41747](https://github.com/hashicorp/terraform-provider-aws/issues/41747)은 최초 생성 뒤 기존 객체 태그 갱신에서 발생한 문제다. 생성과 교체를 각각 시험했다. Terraform 자체는 이번 검증에 포함하지 않았다.
- [정책 시험](../tests/tag_policy.py)은 필수 태그, 키 제한, 과거 버전, COPY·REPLACE, 중간 정책 변경 시 파트 보존, 암호화 재시작과 잘못된 정책 거부를 확인했다. 네 SDK에서 여러 후보 값과 Null 조합, 태그 쓰기 거부와 허용을 검사했다. 집합 연산자 네 가지는 Python에서만 검증했다. 사용자별 Allow와 전체 IAM은 남아 있다.
- RICE 가정은 도달 8 × 영향 3 × 확신 0.85 ÷ 노력 3 = 6.8이다. 신규 API로 합산하지 않았다.

## 2026-12-17 · 91차 감사 저널 자동 순환과 보관 목록

- [Linux auditd의 keep_logs 운영 방식](https://man7.org/linux/man-pages/man5/auditd.conf.5.html)을 참고했다. [수집기](security.md#크기-기준-감사-저널-순환)는 파일별 크기 한도와 수신 확인을 함께 사용하며 기존 세대에 덮어쓰거나 보관본을 자동 삭제하지 않는다.
- [1 MiB 경계 시험](../tests/audit_segments.py)에서 16번째 기록으로 파일을 채우고 17번째 응답을 새 저널에 저장했다. 외부 출력 대조, 목록 재생성, 후속 파일 충돌 시 수신 확인 중단을 검증했다. [동시 요청 시험](../tests/audit_concurrency.py)은 HTTPS 연결 4개에서 요청·응답 1,400쌍을 두 저널과 서버 로그에 대조했다. 운영 장기 보관 용량과 외부 보관 서비스는 미검증이다.
- RICE 가정은 도달 8 × 영향 3 × 확신 0.9 ÷ 노력 2 = 10.8이다. 파일을 닫아 이전할 수 있어도 디스크 전체 한도와 별도 보관 책임은 유지된다.

## 2026-12-17 · 92차 독립 검증값으로 이전 세대 복원

- [AWS Backup의 S3 복원](https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-s3.html)과 [정기 복원 시험](https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing.html)을 확인했다. 잘못된 갱신이 최신 사본에 포함된 경우를 위해 [기존 세대 격리 복원](standby.md#이전-세대-격리-복원)을 추가했다. 복원 단위는 암호화 DB 전체다.
- [보관소 시험](../tests/snapshot.py)에서 최신 검증값을 유지한 채 이전 세대를 선택했다. 전송 키 교체, 과거 버전·주석·태그, 삭제 차단, 미완료 파트 재개, 이후 세대 누락과 잘못된 검증값 거부를 확인했다. [외부 키 공급자 시험](../tests/provider_archive.py)은 루프백 KMS와 SoftHSM에서 키 재포장 후 두 시점을 구별했다. 상용 장비와 별도 호스트 전환은 남아 있다.
- Linux ARM64 격리 CLI로 남은 공간 20 MiB에서 36 MiB PUT·복사·파트 교체 실패 후 기존 파트와 보존 버전을 확인했다. 별도 업그레이드 시험에서 b60cff7로 시작한 세션을 이어 65 MiB와 128 MiB 복사 파트를 각각 세 키로 복원했다.
- RICE 가정은 도달 7 × 영향 3 × 확신 0.9 ÷ 노력 1.5 = 12.6이다. 점수는 고객 수나 실제 장애 발생률을 측정한 결과가 아니다. 다음 우선순위는 독립 호스트 간 전송과 복원 훈련, 객체별 암호화와 STS다. 119개 SDK 작업과 다섯 도입 시나리오의 분모는 유지한다.

## 2026-12-17 · 93차 반입 서버 교체 인수

- [AWS의 기존 객체 태그와 요청 태그 구분](https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-and-policies.html)을 기준으로 [이전 이미지에서 시작한 업로드](adoption.md#이전-서버-이미지에서-업그레이드)를 시험했다. Linux ARM64에서 이전 서버 25abb73을 중지한 뒤 같은 임시 볼륨에 새 서버를 연결했다. 기존 정책·보존·재개와 새 요청 태그 검사를 확인했다. 새 서버 감사 이벤트 41건은 모두 하이브리드 TLS였다.
- RICE 가정은 도달 8 × 영향 3 × 확신 0.85 ÷ 노력 1.5 = 13.6이다. 별도 CPU, 현장 프록시와 실제 장기 운영본은 미검증이다.

## 2026-12-17 · 94차 별도 프로세스의 카탈로그 커밋과 OS 간 복원

- [Iceberg의 동시 쓰기](https://iceberg.apache.org/docs/latest/reliability/)와 [PyIceberg #1084](https://github.com/apache/iceberg-python/issues/1084)의 경쟁 사례를 확인했다. [동시 추가 시험](adoption.md#duckdb와-pyiceberg)은 기존 테이블의 같은 스냅샷을 두 프로세스에서 읽고 시작한다. 세 차례 모두 커밋 재시도 후 복원한 스냅샷 세 개를 확인했다. 마지막에는 중복·유실 없이 10,579행이었다. 빈 테이블의 최초 브랜치 생성과 분산 카탈로그는 별도 시험이 필요하다.
- [두 세대 중 첫 시점 복원](adoption.md#호스트에서-linux로-이전-세대-복구)은 macOS에서 전체·증분 전송과 해시 확인 후 Linux의 격리 볼륨에서 새 자격증명으로 수행했다. CLI 2.44.1에서 보존 객체 삭제와 필수 태그 없는 교체는 403, 이전 업로드 재개와 본문 조회는 200이었다. 서버 감사 이벤트 37건에 일반 동기화 회귀도 포함된다. 별도 물리 호스트 전송은 남아 있다.
- RICE 가정은 동시 커밋 검증 5 × 2 × 0.8 ÷ 1 = 8, OS 간 복구 7 × 3 × 0.85 ÷ 1.5 = 11.9다. 실제 고객 수와 운영 장애율은 미측정이다. 기존 S3 작업을 조합한 시험이므로 직접 호출 작업 수를 늘리지 않았다.

## 2026-12-17 · 95~97차 단기 자격 증명과 오프라인 반입

[GetSessionToken](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html), [GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html), [임시 키 사용](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_use-resources.html)을 확인했다. 장기 키를 각 작업에 배포하는 부담을 줄이면서 기존 버킷·복사 원본·멀티파트 소유권 검사를 그대로 적용하는 일을 먼저 선택했다. [AWS CLI #10004](https://github.com/aws/aws-cli/issues/10004)는 한 프로필에 여러 공급자를 섞었을 때의 사례다. [CLI 외부 프로세스 규약](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html)에 따라 전용 프로필로 시험했고 호출 간 캐시를 가정하지 않았다.

| 우선순위 가정 | 도달 | 영향 | 확신 | 노력 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 발급·만료·감사와 버킷 격리 | 8 | 3 | 0.85 | 2 | 10.2 |
| 오프라인 반입과 CLI 프로필 | 6 | 2 | 0.8 | 1 | 9.6 |
| 네 SDK의 서명 URL과 신원 대조 | 7 | 2 | 0.9 | 1.5 | 8.4 |
| 객체 단위 암호화와 이전 사본 복구 | 8 | 3 | 0.75 | 5 | 3.6 |

실측은 [SDK별 결과](adoption.md#임시-키로-첨부파일-전송)와 [발급 제한 시험](../tests/session_tokens.py)에 기록했다. 활성 64개 뒤 같은 발급 키의 다음 요청은 503이었고 기존 키는 계속 동작했다. 4096개 전체 한도는 98차에서 별도로 검증했다. Linux ARM64에서 외부 네트워크 없이 CLI 2.44.1로 직접 발급하고 읽기 전용 키의 삭제를 거부했다. 감사 35건의 하이브리드 그룹과 발급 지문을 확인했다. 반입본에서 이전 세대 복원에 필요한 두 Python 모듈도 함께 배포한다. 로컬 KMS와 SoftHSM의 재래핑 및 이전 세대 복원은 통과했고 실물 장비는 미검증이다.

STS는 S3 작업 수에 합산하지 않는다. 119개 중 직접 성공은 Python 79개, JS·Go·Java 각 75개다. 다섯 시나리오 모두 미검증 항목이 남았다. 다음 우선순위는 객체 단위 암호화의 키 교체·복구, 역할 위임, 별도 호스트 간 복구와 장애 전환이다. 고객 수와 운영 장애율은 미측정이다.

## 2026-12-17 · 98차 임시 키의 역할과 백업·분석 인수

[AWS 임시 자격 증명의 토큰 전달](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_use-resources.html)을 기준으로 같은 장기 키가 대신 쓰인 경우를 걸러내도록 감사 지문을 대조했다. RICE 가정은 역할과 한도 회귀 8 × 3 × 0.9 ÷ 1.5 = 14.4, 실제 클라이언트 복구 6 × 3 × 0.85 ÷ 1.5 = 10.2다.

- [네 SDK 검사](security.md#버킷이-지정된-사용자의-역할-검사)에서 장기 키와 임시 키 각각 역할 거부 1,104건과 범위 밖 거부 304건을 확인했다. 관리자 오류와 기존 데이터도 대조했다. 서버 전체 4,096개와 발급 키별 64개 한도에서 동시 요청을 검증했다.
- [실제 클라이언트](adoption.md#백업과-분석-클라이언트의-임시-키)로 두 백업 도구와 두 분석 도구의 재기동 후 복구를 확인했다. 임시 키는 시험 도우미가 새로 발급한다. 사용 중 클라이언트의 자동 갱신과 외부 신원 제공자 연동은 미검증이다. 새 S3 작업으로 집계하지 않는다.

## 2026-12-17 · 99차 발급 전용 키와 역할 위임

[AWS AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html), [ExternalId의 목적](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html), [역할 공급자](https://docs.aws.amazon.com/sdkref/latest/guide/feature-assume-role-credentials.html)를 확인했다. [AWS CLI #4463](https://github.com/aws/aws-cli/issues/4463)의 STS 경로 사례를 반영해 [서비스별 주소](https://docs.aws.amazon.com/sdkref/latest/guide/feature-ss-endpoints.html)를 분리하고 로컬 발급 지문과 실제 S3 요청을 대조했다.

| RICE 가정 | 도달 | 영향 | 확신 | 노력 인일 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 발급자 직접 접근 차단과 역할 위임 | 8 | 3 | 0.85 | 2 | 10.2 |
| 실제 클라이언트와 복구 시 소유권 회귀 | 7 | 3 | 0.85 | 2 | 8.9 |
| 본문별 키 분리와 구형 사본 교체 시험 | 8 | 3 | 0.8 | 3 | 6.4 |
| 운영 서버의 객체 암호화와 범위 읽기 | 8 | 3 | 0.7 | 6 | 2.8 |

실측은 네 SDK에서 장기 키·GetSessionToken·AssumeRole 각각 역할 거부 1,104건과 범위 밖 거부 304건이다. 전체 4,224건은 반복한 권한 시나리오 수다. [발급·신원·권한 검사](security.md#발급-전용-키와-assumerole), [복구 인수](adoption.md#백업과-분석-클라이언트의-임시-키)에서 거부 후 데이터 보존, 서명 URL, 별도 역할과 발급자의 파트 격리, 만료와 발급 키 교체를 확인했다. AWS CLI 2.44.1과 boto3는 기본 역할 프로필과 credential_process 양쪽을 확인했다. 임시 키 발급과 별개로 S3 직접 성공은 119개 중 Python 79개, JavaScript·Go·Java 각 75개다.

## 2026-12-17 · 100차 외부 본문 파일의 키 분리와 구형 사본 복구

[AWS의 객체별 키 사용](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html), [RFC 5869의 salt와 info](https://www.rfc-editor.org/rfc/rfc5869.html), [SQLCipher 키 형식](https://www.zetetic.net/sqlcipher/sqlcipher-api/)을 참고했다. 시험용 외부 사본에만 파일별 HKDF-SHA256 키를 적용했다. 카탈로그 키와 파일 식별자에서 복구하며 별도 키를 평문으로 저장하지 않는다. 이미 사용 중인 AWS-LC 패키지를 시험 의존성으로 명시했고 재생성한 제3자 고지와 기존 파일이 일치했다.

- 같은 평문의 암호문 교체를 탐지하고 대상 세대 공개를 거부했다. 이전 e5cc844 시험 바이너리로 만든 [혼합 세대와 멀티파트 사본](adoption.md#외부-본문-저장-실험)에서 빈 본문, 태그, 법적 보존, 이전 버전, 키 교체와 중단 후 복원을 확인했다.
- 기존 운영 DB와 S3 암호화 응답에는 변경이 없다. 운영 본문의 별도 키 관리, 부분 읽기 검증, 삭제 중 파일 회수, 외부 장비와 실제 전원 차단, 별도 호스트의 자동 장애 전환은 남았다. 실험 결과를 SSE-S3 지원이나 다섯 시나리오 완료로 집계하지 않는다.

## 2026-12-17 · 임시 키 발급 프로세스의 프로필 상속

[AWS 프로세스 자격 증명 공급자](https://docs.aws.amazon.com/sdkref/latest/guide/feature-process-credentials.html)를 기준으로 환경 변수로 프로필을 지정하는 경로를 추가 검사했다. RICE 가정은 한 분기 연동 4건 × 영향 2 × 확신 0.9 ÷ 0.25인월 = 28.8이다. 실제 사용자 수는 모른다. 직접 재현한 로그인 실패라 우선 수정했다.

실측으로 이전 도구에서 Python의 두 발급 경로와 Node.js의 역할 발급이 실패했다. 상위 프로필 이름이 빈 설정만 읽는 도구로 넘어갔다. 수정 후 Python과 AWS CLI에서 두 발급 경로가 통과했다. Node.js 22.24.0에서 source_profile과 credential_process로 하이브리드 TLS에 연결해 재기동 후 재발급과 원본 읽기, 범위 밖 읽기 거부와 보호 객체 삭제 거부를 확인했다. Java와 Go에서 환경 변수로 선택한 프로필의 자동 발급은 아직 검증하지 않았다. S3 작업 수에 더하지 않는다.

## 2026-12-17 · 101차 볼륨 여유 공간과 복구 계획

직전 Linux 반입 시험에서 256 MiB 파일을 복사하던 중 Docker 저장 공간이 소진됐다. 호스트 여유 공간과 컨테이너의 DB 볼륨을 따로 확인해야 한다. 데이터 보존을 우선해 아래 순서로 진행했다. 도달은 한 분기에 영향을 받는 가상 설치 수이며 실제 고객 수는 모른다. 점수는 도달 × 영향 × 확신 ÷ 인일이다.

| 과제 | 도달 | 영향 | 확신 | 노력 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 쓰기 전 공간 확인과 보존 데이터 재검증 | 8 | 3 | 0.9 | 2 | 10.8 |
| SDK 프로필 재발급과 오류 응답 검증 | 6 | 2 | 0.8 | 1 | 9.6 |
| 대기 서버의 세대 수신·복원·키 교체 공간 점검 | 4 | 3 | 0.8 | 1.5 | 6.4 |
| 외부 본문의 검증 가능한 부분 읽기 | 6 | 3 | 0.6 | 4 | 2.7 |

- [공개 이슈 10255](https://github.com/seaweedfs/seaweedfs/issues/10255)에서 쓰기 가능한 볼륨 부족이 시간 초과로 보인 사례와 [Ceph OSD_FULL](https://docs.ceph.com/en/latest/rados/operations/health-checks/#osd-full)의 쓰기 차단을 검토했다. [SQLite WAL](https://www.sqlite.org/wal.html)의 체크포인트 비용을 반영했다. 25% 여유율은 이 프로젝트의 추정치다.
- [AWS SDK 재시도 동작](https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html)과 [멀티파트 수명](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html)을 참고했다. 여유 공간 부족 시 503은 로컬 운영 규칙이다. 서버가 기존 파트를 유지하더라도 클라이언트가 자동으로 중단할 수 있다. [AWS 프로세스 공급자](https://docs.aws.amazon.com/sdkref/latest/guide/feature-process-credentials.html)와 기본 역할 프로필 모두 재기동 후 새 키의 지문을 대조했다.
- 실측으로 격리한 64 MiB 볼륨에서 평문과 SQLCipher 각각 큰 쓰기를 WAL 증가 전에 거절하고 작은 쓰기를 허용했다. 공간 회수 후 재기동 없이 재시도가 성공했다. 실제 고갈 도중 중단과 복원도 통과했다. 이전 151def1에서 만든 보존 버전과 미완료 파트를 새 서버에서 확인했다.
- [SDK 인수 표](s3.md)는 오류만 확인한 Python 40개, JavaScript 39개, Java 37개, Go 38개를 별도 표기한다. 성공한 작업 수는 그대로다. 실제 클라우드 자원, 별도 호스트의 쓰기 차단과 자동 승격, 운영 객체별 키와 외부 본문 회수는 남았다.

## 2026-12-17 · 102차 구간 복구와 외부 본문 검증

아래 수치는 한 분기의 가상 설치 수와 구현 비용 가정이다. 실측 고객 수나 호환율로 해석하지 않는다. RICE는 도달 × 영향 × 확신 ÷ 인일로 계산했다.

| 과제 | 도달 | 영향 | 확신 | 노력 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 복구 중 버전 교체 탐지와 구간 재시도 | 7 | 3 | 0.9 | 1.5 | 12.6 |
| 범위를 벗어난 요청의 오류 처리와 SDK 회귀 | 8 | 2 | 0.9 | 1.5 | 9.6 |
| 암호화 외부 파일의 구간 검증과 키 교체 | 6 | 3 | 0.7 | 3 | 4.2 |
| 읽는 중인 버전의 삭제·복원과 파일 회수 | 6 | 3 | 0.6 | 4 | 2.7 |

2026-12-17에 [AWS GetObject 조건부 요청](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [HeadObject 범위 오류](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html), [구간별 재시도 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-guidelines.html)을 확인했다. [RFC 9110의 416](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.17)에 따라 허용된 조회에서만 만족할 수 없는 바이트 범위에 전체 길이를 실었다. [Boto3 공개 이슈 4512](https://github.com/boto/boto3/issues/4512)에서 전체 CRC32가 부분 다운로드 검증에 쓰여 실패한 사례와 [s3transfer의 본문 재시도](https://github.com/boto/s3transfer/blob/develop/s3transfer/manager.py)를 검토했다.

- 실측에서 임시 reader의 기본 Boto3 다운로드가 9 MiB + 17바이트 파일을 206 두 건으로 재조립했다. 이전 버전 권한이 없는 요청은 전체 길이 없이 403을 받았다. 네 SDK가 파일 끝부터 시작하는 GET의 416과 길이를 확인했다. [인수 표](s3.md)의 성공한 작업 수는 그대로다.
- [검증 다운로드](versions.md#검증-다운로드)에서 두 번째 응답을 3바이트 읽고 예외를 주입하자 두 번째 구간만 다시 받았다. 연속 실패, 잘못된 구간, ETag가 동일한 버전 교체와 전체 SHA256 불일치 때는 결과 파일을 만들지 않았다.
- [외부 본문 실험](adoption.md#외부-본문-저장-실험)에서 1,025 MiB의 암호화 원본과 키를 교체한 사본을 검증했다. cc287f2의 기존 파일은 전체 검증 후 읽었고 키 교체 뒤에는 새 인덱스를 사용했다. 운영 상한은 768 MiB다. 외부 파일 회수, 운영 스트리밍, 실물 키 관리 장비, 별도 호스트 장애 전환과 다섯 도입 시나리오의 전체 인수는 남았다.

### 102차 추가 인수 시험

- s3fs의 AssumeRole 시험에서 첫 PUT이 403으로 실패했다. 시험 코드가 발급 전용 키로 직접 S3를 호출한 것이 원인이다. [s3fs 시험](../tests/analytics_s3fs.py)에 공통 자격증명 공급자를 적용했다. 정적 키, GetSessionToken, AssumeRole에서 101 MiB 파일의 복사·추가 쓰기와 복원 후 읽기를 대조했다. 두 임시 키 방식 모두 재기동 전 세션을 거부했고 새 reader의 덮어쓰기도 차단했다. 각 방식에서 발급 2건과 인증된 요청 52건을 대조했다. 재시도에 따라 요청 수는 달라진다.
- 로컬에서 암호화된 768 MiB 원본을 재기동 후 8 MiB씩 읽어 독립 SHA256까지 대조하는 데 약 93초가 걸렸다. 다른 부하 시험을 함께 실행한 단일 관측이다. 다음 성능 과제는 구간 크기와 시작 위치에 따른 읽기 비용 분리다. 분기 도달 6, 영향 2, 확신 0.7, 노력 2인일을 가정하면 RICE는 4.2다.
- [Linux 반입 시험](https://github.com/wonjangcloud9/cutie-storage/actions/runs/49931426072)에서 재기동 후와 별도 볼륨 복원 후 각각 조건부 구간 조립, 전체 해시와 416을 확인했다.

### 102차 구간 읽기 성능 확인

[SQLite의 BLOB 읽기](https://sqlite.org/c3ref/blob_read.html)와 [오버플로 페이지 구조](https://sqlite.org/fileformat2.html#cell_payload_overflow_pages)를 2026-12-17 확인했다. 기존 코드는 첫 256 KiB를 읽고 스트리밍 작업에서 같은 BLOB을 다시 열었다. 이제 큰 범위는 같은 읽기 트랜잭션에서 한 핸들로 전송하며 첫 청크를 받기 전에는 성공 응답을 시작하지 않는다. GetPart의 사전 무결성 검사는 유지한다.

[768 MiB 시험](versions.md#다운로드-크기-선택)에서 8 MiB씩 복구할 때 88.53초에서 43.91초로 줄었다. 임의 접근 비용은 남았다. 다음 후보는 외부 본문의 구간 검증을 실제 HTTP 읽기와 연결하는 격리 시험이다. 분기 도달 6, 영향 3, 확신 0.7, 노력 4인일을 가정한 RICE는 3.15다. 운영 데이터 형식 이전은 보존 중 파일 회수와 복원 호환성을 검증한 뒤 결정한다.

추가로 [장시간 읽기 시험](../tests/downloads.py)을 `CUTIE_WAL_SOAK=1`로 실행했다. 64 MiB GET 네 건을 보류한 상태에서 한 건을 연결 해제하고 1 MiB 덮어쓰기를 120회 진행했다. 나머지 세 건의 기존 SHA256이 일치했고 WAL은 123.1 MiB까지 증가한 후 작은 쓰기 두 건 뒤 16 MiB가 됐다. 첫 읽기 실패가 성공 응답으로 이어지지 않고 전송 도중 오류가 정상 종료로 처리되지 않는지도 별도로 확인했다.

## 2026-12-17 · 103차 대형 버전 쓰기와 삭제 복구

분기 도입 후보 설치 수, 영향, 확신, 인일은 우선순위를 위한 가정이다. RICE는 앞 세 값의 곱을 인일로 나눈 값이다. 실제 도입 수나 호환율을 뜻하지 않는다.

| 과제 | 도달 | 영향 | 확신 | 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 멀티파트 완료와 이전 버전 복구의 메모리 사용 개선 | 8 | 3 | 0.9 | 2 | 10.8 |
| 기존 이력 배열 전환, 키 교체와 중단 복구 | 6 | 3 | 0.8 | 2 | 7.2 |
| 동시 업로드 재시도와 메모리 예산 시험 | 7 | 2 | 0.8 | 2 | 5.6 |
| 외부 본문 회수와 읽기 경합 | 6 | 3 | 0.6 | 4 | 2.7 |

2026-12-17 확인한 [AWS 멀티파트 완료](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html), [삭제 마커 제거](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManagingDelMarkers.html), [Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)을 기준으로 완료한 버전의 본문, 마커를 제거할 때 드러나는 버전과 그 버전의 보존 정보를 확인했다. [rclone 공개 제보 9616](https://github.com/rclone/rclone/issues/9616)은 동시 전송과 재시도 중 메모리 부족 사례다. 이 프로젝트에서 같은 원인이라고 판단할 근거는 없다. [SQLite zeroblob](https://sqlite.org/c3ref/bind_blob.html)과 [증분 BLOB 입출력](https://sqlite.org/c3ref/blob_open.html)을 참고해 대형 값이 트리거와 이력 행 조립 과정에서 실제 메모리에 펼쳐지지 않도록 했다.

- macOS ARM64의 임시 SQLCipher DB에서 Boto3로 무작위 파일을 법적 보존 상태로 업로드했다. 0.25초마다 ps로 확인한 300 MiB 업로드 서버 RSS 최대 표본은 d70688d에서 963~964 MiB, 새 DB에서 113 MiB였다. 새 DB의 300 MiB 완료 요청은 8.101초, 768 MiB는 25.188초였다. 768 MiB 업로드 최대 표본도 113 MiB였다. 재기동한 복원 사본에서 최신 버전을 삭제한 뒤 이전 버전을 다시 읽을 때 각각 19 MiB와 21 MiB를 관측했다. 전체 SHA256과 보존 상태, 오프라인 검사를 통과했다. [재현 명령](versions.md#대형-버전의-메모리와-기존-db-전환)의 256 MiB 기준은 이 시험에만 적용한다. 순간 최대치와 동시 부하, 오프라인 변환 메모리를 보장하지 않는다.
- [전환 시험](../tests/history_layout.py)에서 d70688d가 만든 이력의 키를 바꾸고 삭제 마커, 시퀀스 공백, 진행 중 파트와 보존 버전을 비교했다. 이전 실행 파일로 새 사본을 읽었다. 이력 복사 중 종료하면 미완료 사본의 기동을 거부했다. 마커 제거 중 종료하면 이전 상태를 유지하고 재시도 후 태그, 메타데이터, 파트와 법적 보존을 복원했다. 잘못된 키와 사용자 정의 이력 인덱스, 손상된 본문은 새 DB로 게시하지 않았다.
- [SDK 인수 표](s3.md)에서 성공 작업 추가는 없다. 온프레미스 5개 시나리오는 모두 추가 검증이 필요하다. 운영 멀티파트 상한은 768 MiB다. 다중 클라이언트의 재시도, 대형 버전의 보존 메타데이터 갱신과 외부 본문 회수, 운영용 객체별 암호화, 실물 HSM과 별도 호스트 장애 전환은 남았다.
- [네 클라이언트의 중복 파트와 동시 완료](adoption.md#동시-멀티파트-재시도)에서 128 MiB 두 건을 각각 한 버전으로 확정하고 재기동 후 SHA256을 확인했다. 같은 실행 파일로 로컬 64 MiB HFS+의 WAL 공간 소진, 이전 바이너리의 256 MiB 읽기, SoftHSM과 로컬 KMS 대체 시험, AWS CLI classic 하이브리드 연결, AssumeRole 기반 restic, rclone, DuckDB, PyIceberg와 s3fs 복원을 확인했다. CLI 자동 전송 모드와 장비 실측은 이 결과에 포함하지 않는다.

### 103차 추가 검증 · 대형 객체의 보존 기한 변경

2026-12-17 [AWS PutObjectLegalHold](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLegalHold.html)와 [PutObjectRetention](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectRetention.html)을 기준으로 대형 버전의 보존 설정 변경을 추가로 점검했다. 분기 도달 6, 영향 3, 확신 0.9, 노력 1.5인일을 가정하면 RICE는 10.8이다. 같은 날 실측한 메모리 증가 때문에 우선순위를 높였다.

- 같은 크기의 새 SQLCipher DB 객체에 법적 보존을 OFF에서 ON으로 변경했다. 256 MiB 객체 한 건에 대해 약 0.08초 간격으로 확인한 서버 RSS 최대 표본이 a7fc63d의 526.8 MiB에서 17.9 MiB로 줄었다. 요청 시간은 0.709초에서 3.366초로 늘었다. 복사한 객체를 포함해 둘 다 재기동 후 SHA256과 보존 상태를 확인했다. 서로 다른 임시 DB의 단일 실행이며 동시 부하에 따라 달라진다.
- [보존 변경](security.md#보존-설정-변경)은 동일한 요청도 권한을 검사한다. [이력 시험](../tests/history_layout.py)에서 실제 변경 도중 프로세스를 종료하고 암호화 원본과 대조했다. 재시도 후 COMPLIANCE 기한 연장, 단축 거부, 법적 보존 변경, 파트별 조회와 태그 보존을 확인했다. [대용량 시험](../tests/attachment_restore.py)은 업로드와 이전 버전 복구 사이에 보존 기한을 설정하고 그 구간의 RSS도 별도 측정한다.
- 256 MiB 단일 PUT은 새 DB에서도 수신 버퍼를 포함해 273.7 MiB를 관측했다. 본문을 분할 수신하는 경로, 대형 보존 기한 변경 중 쓰기 대기와 WAL 증가, 여러 호스트의 장애 복구 시험이 남았다.
- 새 DB를 사용한 추가 시험에서 300 MiB의 업로드·보존 기한 변경·이전 버전 복구와 GET의 최대 표본은 각각 112.8, 20.2, 20.8 MiB였다. 768 MiB에서는 각각 110.8, 23.5, 25.5 MiB였다. 768 MiB 완료 요청에 26.792초가 걸렸으며 클라이언트 읽기 시간 제한을 60초로 설정했다. 기존 15초 설정에서는 응답을 받기 전에 시간 초과가 발생할 수 있다.

## 2026-12-17 · 104차 단일 PUT과 대형 파트 수신

분기 도입 후보 설치 수, 영향, 확신과 인일은 가정이다. 앞 세 값의 곱을 인일로 나눴다. 실측은 아래에 구분했다.

| 과제 | 도달 | 영향 | 확신 | 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 수신 버퍼 제한과 기존 스토리지 형식의 업로드 확대 | 8 | 3 | 0.9 | 3 | 7.2 |
| 부분 수신·보존 변경 중 디스크 고갈과 재시작 | 6 | 3 | 0.9 | 1.5 | 10.8 |
| SDK별 청크 경계와 체크섬 오류 | 7 | 2 | 0.9 | 1.5 | 8.4 |
| 외부 파일 수명 관리와 대형 본문 복구 | 6 | 3 | 0.6 | 4 | 2.7 |

2026-12-17에 [AWS PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html), [UploadPart](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPart.html), [수신 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)을 확인했다. [JS SDK 공개 이슈 7509](https://github.com/aws/aws-sdk-js-v3/issues/7509)의 프레임 경계와 [rclone 이슈 9616](https://github.com/rclone/rclone/issues/9616)의 동시 전송 메모리 사례를 시험 선정에 활용했다. 각 제보의 원인을 이 서버에 그대로 적용하지 않았다. [Linux unlink](https://www.man7.org/linux/man-pages/man2/unlink.2.html)의 열린 파일 수명과 [AWS-LC의 AEAD 인터페이스](https://docs.rs/aws-lc-rs/1.20.0/aws_lc_rs/aead/index.html)를 참고했다.

- [저장 공간 시험](../tests/filesystem_full.py)에서 별도 64 MiB HFS+ 볼륨에 수신을 허용한 뒤 여유 공간을 소진했다. 503 이후 기존 법적 보존 객체를 읽고 작은 쓰기를 재시도했다. 보존 변경 중 WAL 공간이 소진된 뒤 강제 종료해도 원문과 COMPLIANCE 기한이 유지됐다. 임시 파일 구간 교체, 다른 키와 길이 변경, 중간 종료, 두 번째 인증 태그 검증 실패 시 기존 객체와 파트 유지를 별도 검사했다.
- macOS ARM64에서 256 MiB 단일 PUT 서버 RSS 최대 표본이 bd8891c의 273.7 MiB에서 17.9 MiB로 줄었다. [대형 요청 시험](adoption.md#대형-요청의-수신과-복원)의 768 MiB 단일 PUT과 768 MiB 파트 수신에서 약 0.1초 간격으로 관측한 최대 표본은 각각 21.4 MiB와 18.2 MiB였다. 각각 첫 실행 한 건의 결과이며 클라이언트와 파일 캐시는 별도다. DB와 WAL 외에 암호화 임시 공간이 필요하다.
- JavaScript의 96 MiB PUT이 8 KiB 청크에서 IncompleteBody로 실패했다. 본문 외 프레임 허용량을 전송 한도에 맞게 늘리자 정상 크기와 1바이트 초과 거부가 모두 통과했다. Java와 Go의 33 MiB 직접 PUT과 파트도 확인했다. SDK 119개 작업의 성공 수에는 변화가 없다. 기존 5개 도입 시나리오의 추가 검증이 필요하다.
- 임시 파일 암호화와 운영용 객체별 키 관리는 별개다. 장기 보관용 외부 본문의 파일 회수, 대용량 복원, 다중 호스트 장애 전환, 실물 HSM과 버킷별 암호화 API가 남아 있다.
- 추가 768 MiB 파트 시험에서 완료 응답 직후 프로세스가 시험용 12초 안에 종료되지 않아 해당 실행은 중단됐다. 서비스의 종료 동작은 유지했다. 대형 시험은 정상 종료 코드와 체크포인트 시간을 따로 관찰하며 60초를 넘으면 실패한다. 재실행에서 체크포인트 5.009초, 종료 5.86초를 기록했다. 종료에 필요한 시간은 운영 디스크에서 다시 측정해야 한다.
- 수신 중 버킷 정책을 변경하면 403으로 거절하고 기존 법적 보존 객체를 유지했다. 다른 writer의 파트 교체는 본문 요청 전에 404로 거부했고, 원 소유자가 업로드를 중간에 취소해도 수신 중이던 파트가 다시 생기지 않았다. 별도 로컬 시험으로 AWS CLI classic 256 MiB 쓰기와 복원, SoftHSM·로컬 KMS 복구, AssumeRole 기반 restic·rclone·DuckDB·PyIceberg·s3fs 복원을 확인했다. 운영 장비 인증이나 상용 백업 호환을 의미하지 않는다.

## 2026-12-17 · 105차 대형 업로드 동시 수신과 공간 보호

[조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html), [S3 병렬 연결 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-guidelines.html), [AWS CLI 전송 설정](https://docs.aws.amazon.com/cli/latest/topic/s3-config.html), [rclone 전송 옵션](https://rclone.org/s3/)과 [동시 전송 중 메모리 압박 및 재시도 사례](https://github.com/rclone/rclone/issues/9616)를 2026-12-17에 확인했다. CLI는 동시에 여러 요청을 보낼 수 있다. 공개 사례의 메모리 문제를 이 서버에 그대로 가정하지 않고 실제 경쟁 요청과 복원을 측정했다.

분기 도입 후보 설치 수, 영향, 확신, 인일은 추정치다. RICE는 도달 × 영향 × 확신 ÷ 인일이다.

| 과제 | 도달 | 영향 | 확신 | 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 동시 수신의 여유 공간 합산과 보존 회귀 | 7 | 3 | 0.9 | 2 | 9.45 |
| 전송 관리자 대형 파트 병렬 수신 | 8 | 2 | 0.9 | 2 | 7.2 |
| 슬롯 포화와 공간 부족 구분, 사전 점검 | 6 | 2 | 0.9 | 1.5 | 7.2 |
| 버킷 기본 암호화와 객체 키 수명 관리 | 8 | 3 | 0.7 | 6 | 2.8 |
| 외부 본문 회수와 대용량 복원 | 6 | 3 | 0.6 | 4 | 2.7 |

- [병렬 수신과 복원](adoption.md#대형-업로드-병렬-수신)을 구현했다. 기본값 한 건을 유지했다. [여유 공간 계산](security.md#쓰기-전-여유-공간-점검)에 다른 요청의 예약액을 합산하고 조건, 정책, 소유권과 용량은 DB 반영 전에 재검사한다.
- macOS ARM64에서 기존 ba82d10에 동일 ETag로 64 MiB 조건부 PUT을 네 건 동시에 보냈다. 한 건 성공, 세 건 SlowDown이었다. 새 버전에서 네 슬롯을 설정하자 한 건 성공, 세 건 412였다. 각각 0.1초 간격의 서버 RSS 최대 표본은 17.0 MiB, 20.7 MiB였다. 각 한 번의 관측이다. 전송량이 달라 처리량 비교에는 사용하지 않는다.
- 시험 볼륨의 여유 공간 설정을 조정해 슬롯이 남아 있어도 두 번째 요청이 503 ServiceUnavailable로 거절되고 연결 종료 후 재시도가 가능함을 확인했다. 별도의 64 MiB HFS+ 시험 볼륨에서 임시 파일과 WAL 저장 공간이 소진된 경우도 복구했다.
- 로컬 추가 복구 시험에서 네 파트의 본문이 도착하기 전에 전체 스냅샷을 만들고 네 건 반영 후 증분 스냅샷을 만들었다. 이전 세대는 기존 7바이트 파트 하나, 최신 세대는 33 MiB 파트 네 개로 복원됐다. 세 번째 키로 다시 암호화한 뒤 업로드 완료, 이전 버전, 법적 보존과 SHA256을 확인했다.
- SDK 119개 작업 중 성공 확인 건수는 그대로다. 병렬 수신은 DB 쓰기 직렬화와 768 MiB 상한을 유지한다. 장시간 부하와 다중 호스트 HA, 실물 HSM 및 다섯 도입 시나리오의 전체 검증이 남아 있다.

### 105차 추가 검증 · 2026-12-17

- Linux ARM64에서 격리한 [오프라인 CLI 시험](adoption.md#용량-경계와-쓰기-실패)이 36 MiB PUT의 응답을 무조건 500으로 가정하고 있었다. 암호화 임시 공간이 부족할 때 실제 응답은 503이었다. 수신 전 거부와 DB 쓰기 도중 실패를 나눠 검사한다. 384 MiB tmpfs에서 20 MiB만 남기고 36 MiB 수신 거부 한 건, 32 MiB PUT과 두 복사 경로의 WAL 고갈 세 건을 재현했다. 기존 보존 버전과 미완료 파트가 유지됐고 공간을 반환한 뒤 재시도가 통과했다.
- AWS CLI 2.44.1 classic으로 Linux 컨테이너 안에서 256 MiB 단일 PUT과 복사, 64 MiB 네 파트, 법적 보존과 SHA256을 확인했다. SoftHSM과 루프백 KMS에서 키 재포장과 복원, 로컬 AssumeRole 환경에서 restic 전체·증분 복원, DuckDB 100만 행, PyIceberg 두 프로세스의 재시도와 복원도 통과했다.
- 같은 실행 파일과 128 MiB 여유 공간 설정에서 s3fs 전송·복원 시험의 UploadPart 503은 슬롯 한 개에서 7건, 네 개에서 0건이었다. 각 한 번의 관측이다. 두 설정 모두 최종 SHA256을 검증했다. 별도 네 클라이언트 경쟁 시험에서 40 MiB씩 4개 파트를 중복 전송한 두 객체는 재기동 후 각각 한 개의 보존 버전만 남았다.

## 2026-12-17 · 106차 복구 공간과 복구 계정 분리

[Amazon S3 Object Lock과 복제](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)는 복제 시 보존 정보도 옮긴다. 여기서는 운영자가 전송하는 DB 세대를 복구한 뒤에도 이전 버전의 법적 보존이 적용되는지 확인한다. 버킷 간 자동 복제와 장애 전환은 남아 있다.

[SQLite WAL](https://www.sqlite.org/wal.html)의 장기 읽기와 체크포인트 제약, [롤백 저널](https://www.sqlite.org/tempfiles.html)의 페이지 사본 때문에 원본과 복구 대상의 여유 공간을 따로 확인해야 한다. [restic 공개 사례 5766](https://github.com/restic/restic/issues/5766)에서는 저장소가 가득 차 정리 작업도 막혔다고 사용자가 보고했다. 이를 운영 위험의 예로 사용했다. 해당 제품의 결함이나 발생 빈도를 입증하는 자료로 사용하지 않았다. 네 출처 모두 2026-12-17 확인했다.

분기 내 예상 적용처 수 × 영향 × 확신 ÷ 인일이다. 모든 입력은 우선순위 가정이다.

| 과제 | 도달 | 영향 | 확신 | 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 복구 전 용량 추정과 진행 중 여유 공간 감시 | 7 | 3 | 0.9 | 2 | 9.45 |
| 복구 전용 키 설정과 서비스 자격증명 분리 | 6 | 3 | 0.9 | 2 | 8.1 |
| 세대 수신·전송 키 교체·복원의 여유 공간 통일 | 6 | 2 | 0.85 | 1.5 | 6.8 |
| 버킷 기본 암호화와 객체 키 수명 관리 | 8 | 3 | 0.7 | 6 | 2.8 |
| 외부 본문 회수와 대용량 복원 | 6 | 3 | 0.6 | 4 | 2.7 |

실측은 [복구 계정과 공간 부족 시험](adoption.md#복구-계정과-공간-부족)에 기록했다. 25% 가산과 4 MiB 고정 비용은 초기 추정 규칙이다. 후속 검증에서는 실제 납품 대상 볼륨에서 세대별 최대 할당량과 복원 시간을 측정하고, 중복 쓰기 차단과 별도 호스트 인계를 확인한다.

## 2026-12-17 · 107차 지정 버전의 암호화 내보내기와 키 교체

[AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)은 버전별로 적용되며 덮어쓰기나 삭제 마커 추가 후에도 보존 버전이 존재할 수 있다. [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)와 [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html)에서 명시적으로 지정한 삭제 마커의 405와 수정 시각을 회귀 시험에 포함했다. [AWS SSE-S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html)는 객체별 고유 키를 사용한다. 이번 구현은 복구 파일마다 키를 분리한다. 운영 S3 쓰기의 객체별 키와 버킷 기본 암호화는 별도 과제다.

[restic 공개 논의 4817](https://github.com/restic/restic/issues/4817)은 기존 파일을 덮어쓸 때의 선택지를 다뤘다. [복구 오류 보고 3439](https://github.com/restic/restic/issues/3439)는 파일 복구 도중 예기치 않은 EOF를 보고했다. 두 사례를 근거로 격리된 새 경로, 중단 후 원본 유지, 최종 파일 공개 전 재검증을 인수 조건으로 정했다. 현재 버전의 결함률을 추정하지 않았다. [SQLCipher 키 설정](https://www.zetetic.net/sqlcipher/sqlcipher-api/)과 [SQLite 증분 BLOB 입출력](https://www.sqlite.org/c3ref/blob_open.html)을 참고했다. 모두 2026-12-17에 확인했다.

분기 예상 적용처 수 × 영향 × 확신 ÷ 인일이다. 값은 우선순위 가정이며 실제 수요나 개발 시간 측정치가 아니다.

| 과제 | 도달 | 영향 | 확신 | 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 보존 버전 선택과 독립 키로 격리 복구 | 7 | 3 | 0.9 | 2 | 9.45 |
| 묶음 사전 점검, 매니페스트 대조와 중단 복구 | 6 | 3 | 0.85 | 2 | 7.65 |
| 파일별 키 교체와 두 공급자의 복구 시험 | 6 | 3 | 0.8 | 2 | 7.2 |
| 버킷 기본 암호화와 운영 객체의 키 수명 관리 | 8 | 3 | 0.7 | 6 | 2.8 |
| 외부 본문 회수와 대용량 복원 | 6 | 3 | 0.6 | 4 | 2.7 |

[실측 결과](adoption.md#지정-버전의-분리-복구)와 [운영 절차](sealed-versions.md)를 분리했다. 다음 검증은 대형 본문의 범위 읽기, 교체 중 보존 이력·파트 일관성과 별도 장치의 장기 복구다. 새로운 보관 파일은 운영 DB 크기와 단일 노드 한도를 바꾸지 않는다.

## 2026-12-17 · 108차 버킷 태그에 따른 객체 접근 제한과 복구

[AWS PutBucketAbac](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAbac.html)와 [일반 버킷 ABAC 전환 절차](https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging-enable-abac.html)를 기준으로 활성화 후 GetBucketTagging은 유지하고 기존 태그 교체·삭제를 거부한다. [버킷 태그 조건](https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging.html) 중 객체 작업에 쓰는 s3:BucketTag를 기존 명시적 거부 정책에 적용했다. [TagResource](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_TagResource.html), [UntagResource](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_UntagResource.html), [ListTagsForResource](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_ListTagsForResource.html)는 별도 S3 Control API다.

[AWS Emulator 이슈 56](https://github.com/aws/aws-emulator/issues/56)은 Terraform AWS 공급자 6.23.0 이후 계정 번호가 붙은 호스트를 해석하지 못한 사례다. [이슈 318](https://github.com/aws/aws-emulator/issues/318)은 별도 Resource Groups Tagging API에서 성공 응답 후 원래 서비스의 태그 변화가 보이지 않았다는 보고다. 이 두 사례를 참고해 실제 계정 하위 도메인 요청, S3와 S3 Control의 교차 조회, 태그 변경 직후 요청의 허용·거부를 시험했다. Terraform 공급자 자체와 Resource Groups Tagging API는 검증하지 않았다.

가정은 분기 평가 팀 10곳 중 예상 적용처 수 × 영향 × 확신 ÷ 인일이다. 고객 수요와 실제 인일은 측정하지 않았다.

| 과제 | 도달 | 영향 | 확신 | 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 태그 조건의 실제 집행과 불일치 사본 차단 | 7 | 3 | 0.90 | 2 | 9.45 |
| S3 Control의 서명된 계정과 태그 변경 | 6 | 3 | 0.85 | 2 | 7.65 |
| SDK 네 종의 권한·오류 및 CLI 복구 검증 | 8 | 2 | 0.90 | 2 | 7.20 |
| 운영 객체별 키, 버킷 기본 암호화와 교체 | 8 | 3 | 0.70 | 6 | 2.80 |
| 외부 본문 회수와 대용량 복원 | 6 | 3 | 0.60 | 4 | 2.70 |

[인수 결과](adoption.md#버킷-태그-정책과-복구)와 [운영 절차](bucket-controls.md#버킷-태그로-객체-접근-제한)를 함께 관리한다. 다음 우선순위는 운영 객체별 키와 대형 본문의 구간 복구다. 두 작업 모두 기존 버전·법적 보존·미완료 파트와 교체 도중 중단된 DB를 포함해 시험한다.

## 2026-12-17 · 109차 조건부 변경 정책과 보존 버전 구간 복구

[AWS 조건부 쓰기 정책](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html)은 멀티파트 준비 단계와 실제 객체 생성 단계를 구분한다. [조건부 삭제 정책](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-delete-enforce.html)과 [조건부 삭제 요청](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html)은 현재 객체의 존재와 구체적인 ETag 비교를 구분한다. [Overcast 이슈 1636](https://github.com/overcast-sh/overcast/issues/1636)은 조건이 있는 PUT이 기존 키를 교체했다고 보고한 사례다. 요청 성공 여부 외에 경쟁 요청에서 저장된 바이트, 실패 후 재시도, 이전 버전의 내용까지 확인했다.

복사의 경우 위 정책 문서는 조건 헤더를 사용한 복사에 501을 설명하지만 [조건부 쓰기 가이드](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)는 CopyObject를 지원 작업에 포함한다. 기존 대상 조건을 유지하고 복사 원본 조건과 분리해 검사했다. 실제 AWS에서 같은 정책과 복사 요청을 대조하지 않았다.

[GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)와 [AWS 성능 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-guidelines.html)을 참고해 같은 버전의 단일 구간 응답과 오프라인 복구 결과를 대조했다. [restic 복원 지침](https://github.com/restic/restic/blob/master/doc/050_restore.rst)과 [복원 중 예기치 않은 EOF 사례](https://github.com/restic/restic/issues/3439)를 근거로 정전 뒤 임시 파일의 재검사와 손상된 조각의 결합 거부를 시험했다. 복구 명령은 원본 전체를 인증하므로 읽기 성능 개선은 별도 과제다.

분기 평가 팀 10곳 중 예상 적용처 수 × 영향 × 확신 ÷ 인일이다. 아래 수치는 계획 가정이다. 데이터 유실 방지와 접근 통제를 먼저 반영했다.

| 과제 | 도달 | 영향 | 확신 | 인일 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 쓰기·삭제 조건 강제와 잘못된 일괄 삭제 거부 | 8 | 3 | 0.90 | 2 | 10.80 |
| 보존 버전 부분 복구와 중단 후 재개 | 6 | 3 | 0.85 | 2 | 7.65 |
| 별도 키로 구간 발급과 분할 운송·검증 | 5 | 3 | 0.80 | 2 | 6.00 |
| 운영 객체별 암호화와 버킷 기본 키 적용 | 8 | 3 | 0.70 | 6 | 2.80 |
| 외부 본문 회수와 별도 장치 복구 | 6 | 3 | 0.60 | 4 | 2.70 |

[실측과 남은 차이](adoption.md#조건부-변경과-구간-복구)를 기준으로 다음에는 운영 본문에 객체별 키를 적용하는 경로와 버전·복사·멀티파트·복구 시의 키 수명을 검증한다. 복구 파일 암호화는 S3 버킷 기본 암호화 API 성공 개수에 포함하지 않는다.

## 2026-12-17 · 110차 DB 키 교체와 복구 권한 정보 대조

[AWS KMS 키 교체 지침](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)에 따르면 보호 키 교체 뒤에도 이미 발급된 데이터 키와 암호문이 남는다. 로컬의 키 재포장 시험에서도 서로 다른 보호 키 식별자가 같은 DB 키를 반환했다. DB 키 자체를 바꾸는 절차에 키 재료 대조와 복원 검증을 추가했다.

[AWS 태그 제약](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html), [기존 태그 조건](https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-and-policies.html), [GetPart의 업로드 식별자](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html)를 확인했다. [AWS CLI 공개 이슈 5375](https://github.com/aws/aws-cli/issues/5375)의 복사 추적에도 GetObjectTagging이 등장한다. 이 사례는 클라이언트가 태그에 의존하는 경로를 보여 준다. 로컬 복구 결함의 재현 근거는 [격리 시험](../tests/lock_integrity.py)이다. SQLite의 [integrity_check](https://www.sqlite.org/pragma.html#pragma_integrity_check)와 외래 키 점검이 모두 성공하는 사본에서도 잘못된 태그와 업로드 참조를 재현했다.

아래 RICE 값은 분기당 평가 팀 10곳을 가정한 추정치다. 데이터 보존과 접근 제어 결함을 먼저 처리했다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 태그와 업로드 참조 복구 검증 | 7 | 3 | 0.90 | 1 | 18.90 |
| DB 키 교체와 독립 복원 확인 | 8 | 3 | 0.90 | 1.5 | 14.40 |
| 운영 객체별 데이터 키와 버킷 기본 암호화 | 8 | 3 | 0.70 | 6 | 2.80 |
| 별도 장치의 본문 파일 복구 | 6 | 3 | 0.60 | 4 | 2.70 |

[실측](adoption.md#db-키-교체와-권한-정보-복구)을 바탕으로 다음에는 운영 본문의 객체별 키 수명을 검증한다. 복사 대상 키 분리, 이전 버전의 범위 읽기, 미완료 파트 재개, 키 교체 도중 강제 종료와 복원까지 검증하기 전에는 객체별 SSE 성공으로 집계하지 않는다.

## 2026-12-17 · 111차 서명 URL의 보존 조건과 암호화 사본 발행

[AWS 서명 URL 안내](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)는 발급자의 권한 범위와 업로드 체크섬을 설명한다. [AWS JavaScript SDK 서명 코드](https://github.com/aws/aws-sdk-js-v3/blob/main/packages/s3-request-presigner/src/presigner.ts)는 헤더를 쿼리로 옮길 수 있으며 SSE 헤더는 기본적으로 옮기지 않는다. [공개 이슈 2643](https://github.com/faiscadev/fakecloud/issues/2643)은 쿼리에만 있는 메타데이터 등이 사라지는 사례다. [AWS Object Lock 운영 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)에 따라 보존 상태는 기록 이후 해당 버전에서 확인했다.

로컬에서 이전 커밋 `e2f46c3`을 실행한 결과, 쿼리로 지정한 SHA256과 다른 본문을 200으로 받았고 해당 버전의 법적 보존은 OFF였다. 별도 시험에서 이미 손상된 이력을 암호화 사본으로 발행했다. 두 재현 모두 보존 결함으로 판단해 객체별 암호화에 앞서 수정했다. [AWS 멀티파트 체크섬 안내](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)를 참고해 파트 경계를 모르는 사본은 정상 검증 결과에서 제외했다.

분기당 평가 팀 10곳을 가정한 RICE 추정치다. 재현 횟수는 고객 비율을 의미하지 않는다.

| 과제 | R | I | C | E | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 서명된 쓰기 조건과 보존 검사 | 8 | 3 | 0.95 | 1.5 | 15.20 |
| 손상 사본 발행 거부와 구형 변환 분리 | 6 | 3 | 0.90 | 1.5 | 10.80 |
| 운영 본문의 객체별 암호화 키 분리 | 8 | 3 | 0.70 | 6 | 2.80 |
| 별도 장치의 본문 파일 복구 | 6 | 3 | 0.60 | 4 | 2.70 |

[검증 결과와 이전 버전 주의사항](adoption.md#서명-url과-암호화-변환)을 참고한다. 다음은 운영 본문의 키 수명, 복사 대상과 원본의 키 분리, 이전 버전 읽기와 미완료 파트 복원이다. SSE 옵션의 명시적 거부는 지원으로 집계하지 않는다.

## 2026-12-17 · 112차 버킷 보존 이력 대조와 목록 호환성

2026-12-17에 [AWS 버전 목록](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html), [삭제 마커 관리](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManagingDelMarkers.html), [객체 목록 V2](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html), [진행 중인 업로드 목록](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html), [파트 목록](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListParts.html)을 확인했다. [rclone S3 운영 문서](https://rclone.org/s3/)와 [공개 이슈 9948](https://github.com/rclone/rclone/issues/9948)에서 URL 인코딩과 삭제 마커를 함께 처리할 때 삭제된 파일이 살아 있는 것으로 표시된 사례를 검토했다. 이 사례를 바탕으로 인코딩된 키의 마커와 이력을 서로 다른 페이지에서 확인하고, 오프라인 복구는 고정한 사본의 이력과 직접 대조했다. 해당 클라이언트의 결함을 이 서버에서 재현했다는 의미는 아니다.

분기당 평가 팀 10곳, 영향도 최대 3, 노력은 인주로 가정한 RICE 추정이다. 실측은 [도입 시험](adoption.md#버킷-보존-이력과-목록-호환성)에 구분해 기록한다.

| 작업 | 도달 | 영향 | 확신 | 노력 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 버킷 본문 누락 탐지와 교체 키 복구 | 7 | 3 | 0.90 | 1.5 | 12.60 |
| 미완료 업로드 그룹 권한과 페이지 경계 | 8 | 2 | 0.90 | 1.25 | 11.52 |
| 소유자와 인코딩 응답 일관성 | 6 | 1 | 0.90 | 0.5 | 10.80 |
| 운영 본문 키 분리와 복사·업그레이드 | 8 | 3 | 0.70 | 6 | 2.80 |
| 1,000건을 넘는 버킷의 다중 묶음 대조 | 5 | 2 | 0.65 | 3 | 2.17 |

다음 보안 과제는 운영 경로에서 키가 다른 파트의 검증과 완료, 이전 사본 복원, 복사 대상의 독립 키 발급이다. 별도 백업 파일의 키 분리는 S3 서버 측 암호화 지원 수에 더하지 않는다.

## 2026-12-17 · 113차 미완료 멀티파트의 키 수명

2026-12-17에 [AWS UploadPart](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPart.html), [UploadPartCopy](https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html), [멀티파트 운영 안내](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html)와 [rclone의 체크섬 실패 사례 5956](https://github.com/rclone/rclone/issues/5956)을 확인했다. 같은 번호의 파트를 재시도하거나 복사하더라도 클라이언트가 확인할 ETag와 체크섬은 원래 내용에 대응해야 한다. 재시도 때마다 저장용 키를 새로 만들고, 복호화한 원문으로 체크섬과 복구 결과를 대조했다.

[NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)의 GCM 사용 조건과 [SQLCipher 내보내기·키 교체 문서](https://www.zetetic.net/sqlcipher/sqlcipher-api/)를 확인했다. DB 키만 바뀌는 경우와 파트 키도 바뀌는 경우를 별도로 시험했다. [AWS SSE-S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html)는 저장 객체에 대한 동작이므로 이번 미완료 파트 변경을 API 신규 통과 건수에 넣지 않는다.

RICE는 분기당 평가 팀 10곳과 인주 단위 노력을 가정한 우선순위다. [임시 데이터 실측](adoption.md#미완료-파트의-키-수명)과 구분한다.

| 작업 | 도달 | 영향 | 확신 | 노력 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 미완료 파트 인증과 교체 실패 복구 | 7 | 3 | 0.85 | 2 | 8.93 |
| 구형 파트 전환과 DB·파트 키 교체 대조 | 6 | 3 | 0.85 | 2 | 7.65 |
| 완료 객체와 버전의 독립 키 및 복사 | 8 | 3 | 0.70 | 6 | 2.80 |
| 1,000건 초과 보존 이력의 다중 묶음 대조 | 5 | 2 | 0.65 | 3 | 2.17 |

다음은 완성 객체·이력의 키 분리와 복사 대상 키 재발급이다. 버전 사이의 독립성, Range 읽기, 기존 이력 복구, 키 교체와 Object Lock을 함께 검증한다. 운영 DB 키를 가진 주체에 대한 별도 접근 통제와 독립 호스트 장애 전환은 남아 있다.

## 2026-12-17 · 114차 보존 버전의 목록 조회와 키 교체 대조

[AWS ListObjectVersions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html)의 두 마커와 [ObjectVersion 응답](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ObjectVersion.html)의 체크섬 필드를 확인했다. [Amplify JS 이슈 14924](https://github.com/aws-amplify/amplify-js/issues/14924)는 삭제 마커와 과거 버전 ID에 접근하기 어렵다는 사례다. 특정 라이브러리의 사례로, 전체 시장 수요를 뜻하지 않는다. [restic의 저장소 검사](https://restic.readthedocs.io/en/stable/045_working_with_repos.html#checking-integrity-and-consistency)는 구조 검사와 실제 데이터 읽기를 구분한다. 이번 교체 검증은 모든 파일을 양쪽에서 읽는다.

아래는 분기당 평가 팀 10곳, 노력은 인주로 가정한 RICE다. 오프라인 도구에서 한 묶음의 목록을 여러 페이지로 나누고 기존 파일 검증을 재사용할 수 있어 노력 추정을 낮췄다. [시험 결과](adoption.md#보존-버전의-다중-페이지-검증)와 구분한다.

| 작업 | 도달 | 영향 | 확신 | 노력 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 세 가지 목록의 체크섬과 삭제 마커 이후 조회 | 8 | 2 | 0.85 | 1 | 13.60 |
| 1,000건 초과 버킷 대조와 교체 전후 전수 검증 | 5 | 3 | 0.85 | 1.5 | 8.50 |
| 전달 키 교체 시 공급자 장애와 다른 OS에서의 복구 | 4 | 3 | 0.75 | 1.5 | 6.00 |
| 운영 객체와 이력의 독립 키 및 복사 | 8 | 3 | 0.70 | 6 | 2.80 |

서비스 DB 형식은 유지했다. 새 페이지 형식은 구형 도구에서 거부된다. 목록 응답 확장과 오프라인 검증을 S3 작업 성공 수에 더하지 않는다. 다음은 활성 객체와 과거 버전의 독립 키, 복사 시 새 키 발급, 이전 DB 이관과 읽기 전용 대기 서버의 복구다. 운영 객체의 SSE, 고객 장비, 독립 서버의 자동 장애 전환은 남아 있다.

## 2026-12-17 · 115차 완료 객체와 버전의 암호화

**조사**　2026-12-17에 [AWS SSE-S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html), [CopyObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html), [GetBucketEncryption](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketEncryption.html)을 확인했다. 기본 암호화 응답과 실제 대상 본문의 보호를 함께 검사한다. [AWS CLI 이슈 652](https://github.com/aws/aws-cli/issues/652)의 기존 객체 메타데이터 변경 사례를 자기 복사 회귀 시험에 반영했다. 이슈 하나로 수요를 추정하지 않았다. [SQLite BLOB 핸들 수명](https://www.sqlite.org/c3ref/blob_open.html)을 고려해 변경 전 읽기 시점을 고정하고 [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)에 따라 새 키마다 프레임 순번을 한 번씩 쓴다.

**우선순위 가정**　분기 평가팀 10곳 중 예상 도달 팀 수 × 영향 × 확신 ÷ 인주다. 영업 실적이나 실측 개발 기간은 없다.

| 후보 | 도달 | 영향 | 확신 | 인주 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 본문·버전 키 분리, 교체와 복구, AES256 전환 | 8 | 3 | 0.85 | 3 | 6.8 |
| P1 버킷별 기본 암호화 변경과 기존 이력 공존 | 6 | 2 | 0.70 | 2 | 4.2 |
| P1 독립 호스트 쓰기 차단과 장애 전환 실증 | 7 | 3 | 0.60 | 4 | 3.15 |
| P2 고객 KMS·HSM 장비의 키 수명 시험 | 4 | 3 | 0.60 | 3 | 2.4 |

**실측**　[본문별 암호화 인수](adoption.md#본문별-암호화-인수)에서 이전 DB 변환과 복구, SDK·CLI의 실제 바이트를 확인했다. 암호화된 알림을 검증할 때 암호문을 JSON으로 해석해 백업이 거부되는 문제를 재현하고 인증된 읽기 경로로 수정했다. [119개 작업](s3.md) 중 네 SDK 공통 검증은 77개, Python은 81개다. GetBucketEncryption 한 작업이 늘었다. 나머지 공통 42개와 지원 작업의 미검증 옵션은 남아 있다.

**다음**　버킷 설정을 변경해도 기존 버전과 진행 중 업로드가 계속 읽히고 보호가 약해지지 않는지 먼저 시험한다. 실제 쓰기 경로와 복원까지 검증하기 전에는 설정 변경 API를 지원으로 표시하지 않는다. 실물 공급자와 별도 호스트의 장애 전환 검증도 계속 추적한다.

## 2026-12-17 · 116차 버킷 암호화와 업로드 전환

**조사**　2026-12-17에 AWS [PutBucketEncryption](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketEncryption.html), [DeleteBucketEncryption](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucketEncryption.html), [SSE-C 차단](https://docs.aws.amazon.com/AmazonS3/latest/userguide/blocking-unblocking-s3-c-encryption-gpb.html), [SSE-S3 조건 키](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html)를 확인했다. 암호화 규칙 삭제 후에도 SSE-S3가 기본값이다. 요청에 암호화 헤더를 강제하는 정책은 자동 암호화와 별도로 평가한다.

[Terraform AWS 제공자 이슈 28701](https://github.com/hashicorp/terraform-provider-aws/issues/28701)과 [운영 문서](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/r/s3_bucket_server_side_encryption_configuration.html.markdown)는 기본 암호화 도입이 기존 설정 관리에 미치는 영향을 보여준다. 설정을 제거한 뒤 재조회하는 SDK 시험에 반영했다. Terraform 자체와 고객 계정은 시험하지 않았다.

**RICE 가정**　분기 평가팀 10곳 중 예상 도달 팀 수 × 영향 × 확신 ÷ 인주다. 115차의 설정 변경 범위를 AES256으로 한정하고, 기존 업로드의 소유권·복구·정책 검사와 표준 CLI의 전환까지 묶어 다시 추정했다. 실제 도입팀 수와 전환 비용은 측정하지 않았다.

| 작업 | 도달 | 영향 | 확신 | 인주 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 기존 업로드 보존과 버킷 AES256 전환 | 7 | 3 | 0.80 | 2 | 8.4 |
| P1 대기 서버에서 암호화 정책·미완료 업로드의 전환 전후 대조 | 6 | 3 | 0.75 | 2 | 6.75 |
| P1 독립 호스트의 쓰기 차단과 장애 전환 실증 | 7 | 3 | 0.60 | 4 | 3.15 |
| P2 고객 KMS·HSM 장비에서의 키 교체 | 4 | 3 | 0.60 | 3 | 2.4 |

**확인한 결과**　[인수 시험](adoption.md#암호화-정책-전환-시험)에서 명시적 설정을 적용한 쓰기는 커밋 전 인증 태그 손상 시 취소됐다. [119개 작업](s3.md) 중 네 SDK 공통 79개, Python 83개에서 성공·권한·오류를 확인했다. 공통 검증이 남은 40개에는 SDK별 미제공 작업도 들어간다. 설정 삭제 후에도 본문 보호를 유지한다. 기존 바이너리에서는 새 정책 조건을 사용할 수 없다.

**복구 시험**　같은 회차에서 전체·증분 사본의 설정 차이를 대조했다. 별도 단일 호스트 시험에서 쓰기 권한을 두 번 이전하면서 보존 버전, 멀티파트 재개와 정책 적용을 확인했다.

**다음**　호스트가 분리되면 로컬 파일 잠금을 공유할 수 없다. 외부 쓰기 차단이 확인되지 않거나 세대가 뒤처졌을 때 대기 서버의 쓰기 승격을 거부하는 시험부터 진행한다. SSE-KMS, SSE-C 사용, 실제 외부 장비와 다중 호스트 자동 전환은 미완료다.

## 2026-12-17 · 117차 외부 승인과 쓰기 권한 복귀

**조사**　2026-12-17에 AWS [객체별 복제 상태](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-status.html)와 [장애 전환 라우팅](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingFailover.html)을 확인했다. 요청 경로를 바꾸는 것만으로 모든 객체의 복제 완료를 증명할 수 없다. [Patroni 공개 이슈 239](https://github.com/patroni/patroni/issues/239)와 [watchdog 운영 지침](https://patroni.readthedocs.io/en/latest/watchdog.html)은 제어 프로세스가 쓰기를 중단시키지 못하는 경우와 필수 차단 수단이 준비되지 않았을 때 승격을 거부하는 사례를 설명한다. 이 제품에서는 사본 검증과 외부 차단 확인을 각각 요구한다.

**우선순위 가정**　분기별 도입 검토 10곳 중 해당 환경 수를 도달로 가정했다. 도달 × 영향 × 확신 ÷ 인주로 계산했다. 수요 조사나 운영 성능 측정치는 아니다. 동시 쓰기로 보존 이력이 갈릴 수 있는 경로를 먼저 검증했다.

| 작업 | 도달 | 영향 | 확신 | 인주 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 외부 차단 확인 및 최신 복구 세대와 승인 기록 대조 | 7 | 3 | 0.80 | 2 | 8.4 |
| P0 승인 직후 중단 및 재기동에서 이전 권한 재사용 방지 | 7 | 3 | 0.75 | 2 | 7.875 |
| P1 별도 호스트·차단 장치에서 분할과 복귀 실증 | 7 | 3 | 0.60 | 4 | 3.15 |
| P2 고객 KMS·HSM에서 충돌 없는 키 교체와 복구 | 4 | 3 | 0.60 | 3 | 2.4 |

**실측**　[원본·대기·복귀 시험](adoption.md#외부-서명과-복귀-시험)에서 다섯 전송 세대와 네 승인 기록을 대조했다. 세 차례 쓰기 전환에 성공했다. 응답이 유실된 4세대 허가를 재사용할 수 없었고 후보 차단과 키 교체 후 5세대에서 쓰기를 재개했다. 동일 세대의 두 후보 중 하나만 쓰기 기동에 성공했다. AWS CLI와 SDK 회귀 외에 임시 역할로 restic 복원, rclone 201 MiB, DuckDB 100만 행, Iceberg 충돌 재시도를 확인했다. [기준 119개](s3.md)에서 Python은 83개, JavaScript·Java·Go는 각각 79개의 성공과 권한·오류를 확인했다. 오류만 확인한 수는 순서대로 36·35·33·34개다. 네 SDK 공통 검증은 79개이며 미검증과 부분 지원은 기존 표에 남긴다. 이번 시험은 S3 버킷 복제 API의 성공으로 집계하지 않는다.

**다음**　승인 원장의 동기화 중단과 별도 호스트 사이의 통신 단절을 재현하고, 외부 기록과 대조하기 전까지 추가 승인을 거부하는지 검증한다. 현재 승인은 새 복원본의 기동 한 번에 한정한다. 실제 호스트 차단, 자동 전환과 고객 장비에서의 검증은 남아 있다.

## 2026-12-17 · 118차 승인 원장 복구와 첨부파일 전송

**조사**　2026-12-17에 [etcd 이슈 6368](https://github.com/etcd-io/etcd/issues/6368)과 [SQLite의 원자적 커밋](https://sqlite.org/atomiccommit.html)을 검토했다. 새 영수증의 파일 내용과 디렉터리 항목을 모두 동기화하고, 한쪽만 기록됐을 때 과거 권한을 재발급하지 않도록 했다.

AWS [객체 메타데이터](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingMetadata.html), [멀티파트 시작](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateMultipartUpload.html), [복사](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html), [SigV4 정규화](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html), [청크 서명](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-streaming.html)도 확인했다. [Java SDK 이슈 4746](https://github.com/aws/aws-sdk-java-v2/issues/4746)과 [오픈소스 서버 이슈 1857](https://github.com/rustfs/rustfs/issues/1857)은 전송용 인코딩이 실제 객체의 인코딩과 혼동되는 사례다. 기존 서버에서 헤더 누락과 거부를 확인하고 두 종류의 인코딩을 분리했다.

**RICE 가정**　분기별 검토 10곳 중 예상 도달 수에 영향과 확신을 곱한 뒤 인주로 나눴다. 현장의 장애 빈도나 도입 의사를 측정한 값은 아니다. 이중 쓰기의 피해를 고려해 승인 원장 복구를 먼저 진행했다.

| 작업 | 도달 | 영향 | 확신 | 인주 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 원장 동기화 중단과 과거 승인 재사용 차단 | 7 | 3 | 0.85 | 1.5 | 11.9 |
| P0 응답 헤더 보존과 서명 스트림 종료 검사 | 8 | 3 | 0.90 | 2 | 10.8 |
| P1 길이 미상 입력의 용량 제한과 체크섬 검증 | 6 | 2 | 0.70 | 2 | 4.2 |
| P1 실제 호스트·장치의 차단과 복귀 검증 | 7 | 3 | 0.60 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.60 | 3 | 2.4 |

**실측**　[승인 중단 시험](adoption.md#두-승인-원장의-중단-시험)에서 네 동기화 지점에 오류와 프로세스 종료를 주입했다. 여덟 경우 모두 서명을 전달하지 않았다. [첨부파일 시험](adoption.md#첨부파일-헤더와-서명된-스트림)에서는 Go와 Java의 중복 Content-Encoding 400 오류를 해결했다. 개발 중 서명된 마지막 청크가 빠져도 본문 길이가 맞으면 저장되는 경우를 발견해 별도로 차단했다. 네 SDK에서 이미 확인한 작업의 동작 범위를 넓혔다. [작업별 표](s3.md)의 119개 중 성공·권한·오류 확인은 Python 83개, JavaScript·Java·Go 각각 79개다. 오류만 확인한 작업은 차례로 36·35·33·34개이고 공통 검증이 남은 작업은 40개다.

**호환성과 다음 과제**　구형 서버는 확장 메타데이터를 읽지 못한다. 이전 원장을 유지하려면 별도 사본을 준비해야 한다. [DB 점검](versions.md#응답-헤더와-이전-버전-호환성)과 [원장 이전 절차](standby.md#승인-원장-이전과-불일치-복구)를 제공한다. 다음은 길이를 사전에 알 수 없는 입력의 안전한 수신과 복원이다. 실제 장치 차단, 호스트 간 분할, 상용 백업 장비와 분산 작업의 검증은 남아 있다.

## 2026-12-17 · 119차 길이 미상 HTTPS 입력과 암호화 복구

**조사**　2026-12-17에 AWS의 [서명된 스트림](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-streaming.html), [후행 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)과 [Java 비동기 멀티파트 권장 방식](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/best-practices-s3-uploads.html)을 확인했다. [botocore 이슈 3651](https://github.com/boto/botocore/issues/3651)과 [JavaScript SDK 이슈 7434](https://github.com/aws/aws-sdk-js-v3/issues/7434)는 길이를 알 수 없는 입력에서 SDK 구현에 따라 실패 위치가 달라지는 사례다. 청크별 서명에는 계속 원래 길이를 요구한다.

**RICE 가정**　분기 중 도입을 검토하는 10곳을 가정했다. 예상 도달 수와 영향, 확신의 곱을 인주로 나눴다. 현장 통계는 없다.

| 우선 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 길이 미상 요청의 메모리 제한, 체크섬과 권한 거부 | 6 | 3 | 0.9 | 2 | 8.1 |
| P1 표준 입력과 임시 자격증명 읽기 시험 | 5 | 2 | 0.85 | 1.5 | 5.67 |
| P1 단방향 사본의 전송 중단과 재개 검증 | 7 | 3 | 0.75 | 3 | 5.25 |
| P1 실제 호스트와 장치 차단 및 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 외부 KMS와 HSM 실물 시험 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[직접 업로드와 SDK 분할 전송](adoption.md#길이-미상-입력)을 구분했다. boto3에서 91364f1의 MissingContentLength를 재현했다. 새 서버에서는 32 MiB PUT과 파트를 각각 보존하고 복원했다. 1바이트 초과 PUT은 기존 버전을 유지했다. 두 수신 슬롯이 찬 동안 세 번째 요청은 503으로 거부했고 HEAD와 헬스체크는 응답했다. SDK의 전체 119개 작업 중 새로 성공 처리한 작업은 없다.

**다음 과제**　단방향 사본 전송이 끊겼을 때 검증된 마지막 세대를 유지하고 재개한 뒤 원본과 사본의 보존 버전과 미완료 파트를 대조한다. 호스트 간 분할, 실제 차단 장치, 외부 키 장비와 상용 백업 제품은 미검증이다.

## 2026-12-17 · 120차 암호화 사본 전송 재개와 미완료 상태의 승인 차단

**조사**　2026-12-17에 [AWS의 복제 대상](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)에서 버전 및 Object Lock 보존 정보의 범위를 확인했다. [OpenZFS 수신 절차](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-receive.8.html)와 [수신 중 다른 스냅샷 작업이 개입한 공개 이슈](https://github.com/openzfs/zfs/issues/17555)를 검토했다. 수신이 끝나기 전에 다음 세대를 추가하거나 쓰기 권한을 넘기는 경합을 차단했다. 이 제품에서 재개하는 단위는 암호화 DB 사본이다. S3 버킷 복제 규칙 API는 미지원이다.

**RICE 가정**　분기 중 검토 기업 10곳을 가정하고 도달 수 × 영향 × 확신 ÷ 인주로 계산했다. 도입 의사와 장애 발생률을 실측하지 않았다.

| 우선 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 미완료 세대의 쓰기 승인 및 전송 키 교체 차단 | 7 | 3 | 0.90 | 1.5 | 12.6 |
| P1 전체·증분 재개와 보존 이력·미완료 파트 복원 | 7 | 3 | 0.85 | 3 | 5.95 |
| P1 수신 완료 영수증 대조와 세대 차이 감지 | 7 | 2 | 0.75 | 2 | 5.25 |
| P1 실제 호스트 간 단절과 차단 장치 복귀 | 7 | 3 | 0.60 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.60 | 3 | 2.4 |

**실측**　[임시 사본 시험](adoption.md#전체와-증분-사본-전송-재개)에서 수신 프로세스를 강제 종료하고 재개했다. 전체 전송을 두 번 중단한 후 마지막 데이터 전송에 4,583,664바이트가 필요했다. 원래 전송은 6,680,728바이트였다. 잘못된 복구 키로 검증이 실패했을 때 세대는 공개되지 않았다. 올바른 키로 다시 확인할 때 61,680바이트를 보냈다. 이 수치는 개별 전송 길이이며 전체 재시도 비용이나 운영망 처리량은 아니다.

[AWS 복제 지표](https://docs.aws.amazon.com/AmazonS3/latest/userguide/repl-metrics.html)에서 전송 대기와 시간 지연을 구분하는 방법을 2026-12-17에 확인했다. [수신 영수증](standby.md#수신-영수증과-세대-차이)은 원본의 기준 세대와 해시에 대해 일치, 진행 중, 앞섬, 뒤처짐과 동일 세대 불일치를 구분한다. 시간 단위 복구 지연은 측정하지 않는다.

**다음 과제**　마지막 복원 시험 시각과 전송 완료 기록을 연결하고 오래된 사본을 탐지한다. 호스트 간 자동 전환은 실제 차단 장치와 네트워크 분할 시험이 남아 있다.

## 2026-12-17 · 121차 복원 시험 경과 시간과 쓰기 승인

**조사**　2026-12-17에 [AWS Backup 복원 시험과 검증](https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing.html), [restic의 전체 데이터 검사](https://restic.readthedocs.io/en/stable/045_working_with_repos.html), [읽을 수 없는 입력에도 성공 상태가 반환된 공개 이슈](https://github.com/restic/restic/issues/4467)를 검토했다. 복원 후 네이티브 검사 결과와 사본의 바이트 수·SHA256을 별도로 확인한다. [Prometheus 배치 작업 지침](https://prometheus.io/docs/practices/instrumentation/#batch-jobs)에 따라 마지막 점검과 복원 시험 시각을 함께 제공한다.

**RICE 가정**　분기에 도입을 검토하는 기업 10곳을 가정해 도달 수 × 영향 × 확신 ÷ 인주로 계산했다. 고객별 복구 목표와 실제 장애율은 조사되지 않았다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 오래되거나 서로 다른 복원 기록으로 쓰기 승인 차단 | 7 | 3 | 0.85 | 1.5 | 11.9 |
| P1 실제 복원과 원본 시점 대조, 모니터링 | 8 | 3 | 0.8 | 2 | 9.6 |
| P1 전송 지연 중 원본의 변경량과 복구 가능 범위 대조 | 7 | 2 | 0.7 | 2 | 4.9 |
| P1 물리적 차단과 호스트 간 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[복원 시험 시간 검증](adoption.md#복원-시험-시간-검증)에서 실제 복원 직전 1.1초 대기를 넣고 1초 소요 시간 한도 초과를 확인했다. 파일 시각을 현재로 바꿔도 오래된 사본과 복원 시험 경보를 유지했다. 외부 차단 확인 중 시험 기록을 훼손한 경우 두 승인 원장이 모두 유지됐다. 임시 데이터의 제어 시험이며 현장 복구 시간 추정에 사용하지 않는다.

**다음 과제**　원본 쓰기가 계속될 때 최신 복구 시점 이후의 변경을 대조한다. 객체 본문과 보존 상태, 미완료 파트, 삭제 마커의 차이를 분리한다. 버킷 단위 실시간 복제와 자동 전환은 계속 미지원이다.

## 2026-12-17 · 122차 복구 시점 이후의 변경량

**조사**　2026-12-17에 확인한 [AWS 복제 모니터링](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-metrics.html)은 대기 바이트, 작업 수와 지연을 따로 관리한다. [삭제 마커](https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html)는 버전 ID가 있으며 본문이 없다. 복구 차이를 바이트 수만으로 판단하면 삭제나 보존 정책 변경을 놓친다. [restic의 두 시점 비교](https://github.com/restic/restic/blob/master/doc/040_backup.rst#comparing-snapshots)와 [ZFS 사본에서 메타데이터 변화가 대량 변경으로 표시된 공개 이슈 #3041](https://github.com/restic/restic/issues/3041)을 참고해 메타데이터 변경과 실제 본문 교체를 구분했다.

**RICE 가정**　검토 팀 10곳 중 예상 도달 팀 수 × 영향 × 확신 ÷ 예상 인주다. 시장 조사와 운영 통계는 없다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 서로 다른 원본이나 미완료 수신 세대로 비교하는 오류 방지 | 7 | 3 | 0.85 | 1 | 17.85 |
| P1 보존·본문·삭제·파트 변경 집계와 모니터링 | 7 | 2 | 0.8 | 1.5 | 7.47 |
| P1 쓰기 중단 시점과 최종 수신 세대를 함께 검증 | 7 | 3 | 0.7 | 2.5 | 5.88 |
| P1 실제 호스트 차단과 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[복구 시점 간 변경](adoption.md#복구-시점-간-변경)에서 실제 쓰기와 삭제, 보존 설정과 미완료 업로드를 바꾸며 비교했다. 동일 길이 262,145바이트 중 마지막 바이트 변경도 검출했다. DB 형식, 수신 프로토콜과 기본 승인 조건은 그대로다. 이번 비교 명령은 새 바이너리가 필요하다. 두 사본의 복구 키나 스키마가 다르면 비교가 지원되지 않는다.

**다음 과제**　계획 전환 시 마지막 쓰기 중단과 마지막 수신·복원 세대를 대조한다. 원본이 사라진 사고 복구와 계획 전환을 구분한다. 실시간 버킷 복제와 자동 전환은 미지원이다.

## 2026-12-17 · 123차 계획 전환과 마지막 쓰기 확인

**조사**　2026-12-17에 [AWS S3 복제 지표](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-metrics.html)의 대기 바이트·작업·지연과 [Patroni의 차단 장치 운영 설명](https://patroni.readthedocs.io/en/latest/watchdog.html)을 확인했다. [Patroni 공개 이슈 #2819](https://github.com/patroni/patroni/issues/2819)는 운영자가 의도한 비동기 복제와 실제 자동 승격 조건이 어긋난 사례다. 계획 전환에 필요한 원본 대조와 기존 사고 복구의 승인 조건을 구분했다. [SQLite WAL 문서](https://www.sqlite.org/wal.html)는 WAL도 DB의 지속 상태에 포함하고 읽기 전용 접근 시 부속 파일이 생길 수 있음을 설명한다. 원본에 직접 비교용 SQLite 연결을 열지 않는다.

**RICE 가정**　잠재 검토 팀 10곳을 기준으로 도달 팀 수 × 영향 × 확신 ÷ 예상 인주를 계산했다. 고객 수와 장애 발생률은 측정하지 않았다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 차단 확인 도중 수신 이력과 원장 변경을 탐지 | 7 | 3 | 0.9 | 1 | 18.9 |
| P0 마지막 쓰기와 복원 대상의 불일치 시 승인 보류 | 7 | 3 | 0.85 | 2 | 8.93 |
| P1 키 없는 공간 산정과 서명 없는 점검 | 8 | 2 | 0.8 | 1.5 | 8.53 |
| P1 원본 키와 승인 키를 다른 호스트에 두는 계획 전환 | 6 | 3 | 0.65 | 3 | 3.9 |
| P1 실제 호스트 차단과 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[계획 전환 시험](adoption.md#계획-전환과-사고-복구)을 통해 마지막 사본 이후 발생한 네 종류의 변경을 각각 검출했다. 외부 차단 확인 중 수신 사본이나 승인 원장이 바뀌는 조건도 실험했다. DB와 서명 메시지 형식은 유지한다. 새 선택 인자는 예전 승인 도구에서 인식하지 못한다.

**분리 시험과 다음 과제**　별도 키를 사용한 두 로컬 프로세스에서 원본 확인 응답을 유실한 뒤 같은 승인 요청에 이전 응답을 다시 쓰지 못함을 확인했다. 검사 서명을 별도 파일에 보관하고 공개 키로 원장의 승인 요청과 대조했다. 다음은 검사 기록과 두 원장 사이에서 중단된 작업을 분류하고, 미완료 기록이 섞인 상태의 일괄 감사와 별도 백업 복구를 검증한다. 자동 장애 전환과 실시간 버킷 복제는 미지원이다.

## 2026-12-17 · 124차 검사 기록의 누락과 복구

**조사 기준일 2026-12-17**　[AWS CloudTrail 무결성 검증](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)은 파일 변경과 유실을 검증한다. [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)의 보존과 법적 보류는 객체 버전 단위다. 검사 파일의 서명 검증과 보관 매체의 삭제 방지는 별도로 다룬다. [restic의 누락 파일 보고](https://github.com/restic/restic/issues/1404)와 [저장소 전체 읽기 검사](https://restic.readthedocs.io/en/stable/045_working_with_repos.html)를 참고해 사본의 모든 파일을 다시 읽고 서명과 목록을 대조한다.

**RICE 가정**　도달은 가상 도입 후보 10곳 중 예상 수, 영향은 3점 척도, 확신은 0~1, 노력은 인주다. 아래 점수는 도달 × 영향 × 확신 ÷ 노력으로 산정했다. 고객 수나 장애 빈도를 측정한 값은 없다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 승인과 연결되지 않은 검사 및 누락 탐지 | 6 | 3 | 0.85 | 1.5 | 10.2 |
| P0 검사 사본의 중단·유실과 복구 검증 | 6 | 3 | 0.8 | 1.5 | 9.6 |
| P1 검사 키 교체 전후의 이력 대조 | 5 | 2 | 0.7 | 1.5 | 4.67 |
| P1 실제 호스트 차단과 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[전환 기록의 누락과 복구](adoption.md#전환-기록의-누락과-복구)에서 승인 한 건과 검사 세 건을 구분했다. 복사 도중 종료한 디렉터리의 재사용을 거부하고 새 경로로 복구했다. 원장이나 DB 형식 변경은 없다. 이전 도구에는 두 일괄 명령이 없다. 이 검증은 SDK 작업 수에 포함하지 않는다.

**다음 과제**　검사 키 교체 전후의 서명과 신뢰 구간을 대조한다. 단일 검사 키에 의존하는 현재 목록 검증은 교체 구간을 합쳐 검증할 수 없다. 실제 차단 장치, 다중 노드 자동 전환과 실시간 버킷 복제도 남아 있다.

## 2026-12-17 · 125차 검사 키 교체와 보존 버전 복구

**조사 기준일 2026-12-17**　[AWS CloudTrail ListPublicKeys](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_ListPublicKeys.html)는 과거 서명 검증에 필요한 공개 키를 기간별로 제공한다. [Corepack 공개 이슈 612](https://github.com/nodejs/corepack/issues/612)에서는 검증기에 없는 서명 키로 인해 설치가 막혔다. 이 사례를 참고해 검사 호스트와 검증 도구의 키 교체 순서를 문서화했다. [S3 Object Lock 운영 문서](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)에 따라 삭제 마커와 보호된 과거 버전을 분리해 복원 시험에 포함했다.

**RICE 가정**　도달은 가상 도입 후보 10곳 중 예상 수, 영향은 3점 척도, 확신은 0~1, 노력은 인주다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 실제 고객 수와 장애 확률은 측정하지 않았다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 삭제 마커 뒤의 승인 자료 복구 시험 | 7 | 3 | 0.85 | 1.5 | 11.9 |
| P1 검사 키 교체와 승인·복구 시점 대조 | 5 | 3 | 0.8 | 1.5 | 8 |
| P1 별도 저장소에 보존 버전 기록과 복원 자동화 | 6 | 3 | 0.7 | 2 | 6.3 |
| P1 실제 호스트 차단과 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[키 교체 인수 시험](adoption.md#검사-키-교체-후-보존-기록-복원)에서 사본 번호별로 검사 키를 선택하고 보존된 여덟 버전을 재시작 뒤 복구했다. 교체 내역을 지정하면 새 목록 해시 규칙을 사용한다. 기존 단일 키 목록과 DB, 원장 및 서명 메시지 형식은 유지한다.

**다음 과제**　별도 보존 저장소에 기록하는 작업을 자동화하고 중단 후 버전 ID 유실과 중복 쓰기를 시험한다. 검사 키의 현장 배포와 승인 키 교체, 실시간 복제, 실제 호스트 장애 전환은 남아 있다.

## 2026-12-17 · 126차 별도 보관과 버전 ID 복구

**조사 기준일 2026-12-17**　[AWS 조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)의 If-None-Match는 현재 버전에 적용된다. [Object Lock과 삭제 마커](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)를 고려해 보관 전에 실제 버전 이력을 확인한다. [ListObjectVersions 권한](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html)을 일반 복원 계정에 주지 않아도 고정한 버전 ID로 복구할 수 있게 했다. [rclone의 버전 조회](https://rclone.org/s3/#versions)와 [실패한 PUT 정리와 재시도의 경합 보고](https://github.com/rclone/rclone/issues/9718)를 참고했다. 응답을 놓쳐도 기존 키를 지우지 않고 다시 읽는다.

**RICE 가정**　도달은 가상 도입 후보 10곳 중 예상 수, 영향은 3점 척도, 확신은 0~1, 노력은 인주다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 실제 고객 수, 장애율이나 비용 절감치는 측정하지 않았다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 보관 중단 후 버전 식별과 복구 | 7 | 3 | 0.85 | 2 | 8.93 |
| P0 복원 전용 계정에서 변경과 목록 차단 | 6 | 3 | 0.8 | 2 | 7.2 |
| P1 보관 등록과 관리자 권한 분리 | 6 | 3 | 0.75 | 2 | 6.75 |
| P1 실제 호스트 차단과 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[보관 인수 시험](adoption.md#별도-s3로-전환-기록-보관과-복구)에서 서버 저장 후 중단과 두 번의 재시도에도 데이터 버전 한 개를 유지했다. 삭제 마커 이후의 복원과 여러 버전이 존재할 때 자동 선택 거부를 확인했다. 기존 DB와 원장 형식을 유지했다. 새 계정 역할이 포함된 설정은 이전 바이너리에서 사용할 수 없다.

**다음 과제**　현재 보관 등록에는 관리자 권한이 필요하다. 다른 키에 접근하거나 기록을 삭제할 수 없는 보관 전용 권한을 검증한다. 자동 스케줄링, 8 MiB 초과 묶음, 실제 사이트 간 복제와 장애 전환은 미지원이다.

## 2026-12-17 · 127차 보관 등록과 관리자 권한 분리

**조사 기준일 2026-12-17**　[AWS 조건부 쓰기 강제](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html)와 [현재 버전 판정](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)을 확인했다. 전용 보관 계정에는 더 엄격한 규칙을 적용해 삭제 마커가 남은 키도 재사용할 수 없게 했다. 일반 S3 사용자의 조건부 쓰기 규칙은 유지한다. [restic 잠금 파일 이슈](https://github.com/restic/restic/issues/5411)에서 보존 버킷과 임시 잠금 파일을 함께 다룰 때의 운영 제약을 확인했다. [restic 저장소 전체 검사](https://restic.readthedocs.io/en/stable/045_working_with_repos.html)를 참고해 쓰기 경합 후에도 본문 전체를 다시 대조한다. 보관 계정은 일반 백업 클라이언트용 계정과 분리한다.

**RICE 가정**　도달은 가상 도입 후보 10곳 중 예상 수, 영향은 3점 척도, 확신은 0~1, 노력은 인주다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 도입 기업 수나 사고 빈도를 측정한 값은 없다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 관리자 키 없이 보관하고 기존 버전 보호 | 7 | 3 | 0.85 | 2 | 8.93 |
| P0 조건부 쓰기 경합 후 기존 기록 확인 | 6 | 3 | 0.8 | 1.5 | 9.6 |
| P1 보관 계정별 용량과 요청 수 제한 | 6 | 3 | 0.7 | 2 | 6.3 |
| P1 실제 호스트 차단과 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 외부 KMS·HSM 실물 시험 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[보관 전용 계정 시험](adoption.md#보관-전용-계정과-조건부-쓰기)에서 동시 등록과 삭제 마커 뒤의 재등록, 임시 키와 감사 기록을 확인했다. 네 SDK에서 장기 키, GetSessionToken, AssumeRole로 각각 2,124건의 거부 요청과 관리자 오류를 대조했다. 이 수치는 작업 종류의 수와 별도로 관리한다. 기존 DB와 원장 형식을 유지한다. 이전 서버는 새 역할을 인식하지 못한다. 새 역할로 전환하기 전 서버와 보관 도구를 함께 업그레이드한다.

**다음 과제**　보관 계정은 내용이 다른 새 파일을 계속 등록할 수 있다. 등록 한도와 보존 데이터의 용량 산정, 장애 시 복구 절차를 검증한다. 실제 사이트 간 복제와 장애 전환은 여전히 남아 있다.

### 2026-12-17 보류 중인 전환 기록의 등록 한도와 복원

**조사**　[AWS 버전 관리](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)와 [삭제 마커](https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html)에 따르면 삭제 후에도 과거 데이터가 남을 수 있다. [restic #5204](https://github.com/restic/restic/issues/5204)에서도 버전 관리 버킷의 정리 작업으로 기대한 공간이 확보되지 않는 문제가 제기됐다. [Ceph Object Gateway 운영 문서](https://docs.ceph.com/en/latest/radosgw/admin/)는 버킷별 객체 수와 용량, 할당량 캐시의 영향을 설명한다. 단일 노드에서는 등록과 동일한 쓰기 트랜잭션에서 버전 이력을 집계한다. 삭제 마커는 버전 수에만 반영하므로 AWS의 과금 용량과 다르다.

**RICE 가정**　도달은 가상의 도입 후보 10곳 중 영향받는 곳의 수다. 영향은 3점 척도, 확신은 0~1, 노력은 인주로 가정한다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 실제 고객 조사나 개발 시간 측정치는 아니다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 보관 한도와 복원 후 재계산 | 7 | 3 | 0.85 | 2 | 8.93 |
| P1 등록 전 여유 확인과 거부 감시 | 6 | 2 | 0.9 | 1 | 10.8 |
| P1 등록 계정별 요청 빈도 제한과 임시 키 우회 방지 | 6 | 2 | 0.7 | 2 | 4.2 |
| P1 장기 이력 집계 부하와 일반 쓰기 지연 검증 | 6 | 2 | 0.8 | 1 | 9.6 |
| P1 독립 호스트의 차단과 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 실물 KMS·HSM 전환 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측과 다음 과제**　[동시 등록과 복원 시험](adoption.md#보관-한도와-암호화-복원)에서 마지막 한 자리를 두고 경합한 요청 중 한 건만 저장됐다. [용량 점검](standby.md#보관-한도-점검과-복구)은 보관 도구가 산출한 본문 길이를 사용한다. 삭제 마커 1만 개에서 96바이트 등록 40건의 p95는 3.04 ms였다. 다음은 대용량 본문 이력과 일반 쓰기가 경합할 때의 지연을 측정하고 계정별 요청 제한을 검증한다. 버킷을 공유하는 사용자 간 용량 분리와 실물 장애 전환은 남아 있다.

### 2026-12-17 보관 계정의 과부하 대응과 전환 기록의 단방향 복사

**조사**　[AWS S3 성능 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-design-patterns.html)과 [SDK 재시도 동작](https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html)은 503 SlowDown의 재시도와 대기 시간을 다룬다. [AWS Go SDK #3413](https://github.com/aws/aws-sdk-go-v2/issues/3413)은 연속 실패 때 재시도 할당량이 소진되어 예상한 대기와 다르게 동작할 수 있다는 보고다. [Ceph 운영 가이드](https://docs.ceph.com/en/latest/radosgw/admin/)는 사용자와 버킷의 요청 제한을 구분한다. 수신 서버에서 보관 계정 단위로 PUT을 제한하고 감사 기록으로 실제 요청 횟수를 확인한다.

[AWS 복제 전제 조건](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-requirements.html)은 양쪽의 버전 관리와 잠금 버킷 간 복제를 요구한다. [복제할 내용](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)에는 보존 정보와 규칙에 따른 삭제 마커 처리도 있다. 현 단계는 별도 키를 쓰는 두 서버에서 기한이 없는 법적 보류 기록 하나를 복사하고 다시 검증하는 범위다. 기한이 설정된 원본은 수신 쪽에 더 약한 조건으로 저장하지 않도록 거부한다.

**RICE 가정**　도달은 가상 도입 후보 10곳 기준, 영향은 3점 척도, 확신은 0~1, 노력은 인주로 놓았다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 실제 고객 수, 장애 빈도나 개발 시간 측정치는 아니다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 보존 기간 확인 후 전환 기록 한 건의 복사와 독립 복구 | 7 | 3 | 0.85 | 2 | 8.93 |
| P1 보관 빈도 제한, 임시 키 갱신과 재시도 통제 | 6 | 2 | 0.85 | 1.5 | 6.8 |
| P1 대형 이력과 일반 쓰기 경합 확인 | 6 | 2 | 0.8 | 1 | 9.6 |
| P0 수신 사본의 정기 검증과 기한이 있는 버전 보호 | 7 | 3 | 0.75 | 2 | 7.88 |
| P1 복제 규칙, 재시작 가능한 변경 전달과 삭제 마커 | 8 | 3 | 0.65 | 5 | 3.12 |
| P1 실제 호스트 차단과 복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 실물 KMS·HSM 전환 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　첫 복사 시험에서 읽기 계정의 일반 GET에 보존 기한이 보이지 않아 기한이 있는 버전까지 복사됐다. 고정 버전의 GetObjectRetention을 별도로 요구하도록 수정한 뒤 같은 입력이 수신 버전을 만들기 전에 거부됐다. [복사 및 빈도 제한 인수 시험](adoption.md#보관-요청의-과부하와-두-번째-서버-복원)에 정상·오류·재시도와 부하 관찰을 구분해 기록했다.

**다음 과제**　승인된 복사 목록을 바탕으로 각 수신 버전과 법적 보류를 주기적으로 확인한다. 기한 보존은 대상에서 원본 이상의 조건을 검증할 수 있을 때만 허용한다. 버킷 단위 복제에는 전달 중단과 재개, 삭제 마커 정책, 충돌 처리, 복제 지연 감시가 필요하다.

### 2026-12-17 기한이 있는 전환 기록의 보관과 재검증

**조사 근거**　[AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)은 법적 보류와 기한을 따로 적용하며 객체별 명시적 기한은 버킷 기본값보다 우선한다. [GetObjectRetention](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectRetention.html)의 버전 ID로 양쪽 조건을 대조한다. [restic 이슈 5411](https://github.com/restic/restic/issues/5411)은 단기 잠금 파일과 버킷 단위 보존의 충돌을 설명한다. 전환 증거는 작업 버킷과 분리한다. [restic 무결성 검사](https://restic.readthedocs.io/en/stable/045_working_with_repos.html)에서 메타데이터와 실제 데이터 읽기를 구분하는 것처럼 승인 목록의 각 사본을 끝까지 읽는다.

**RICE 가정**　도달은 가상 도입팀 10곳 중 해당 팀 수, 영향은 1~3, 확신은 0~1, 노력은 인주로 가정했다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 실제 고객 수나 소요 시간은 측정하지 않았다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 기한 보존·읽기 전용 재검증 및 만료 경고 | 7 | 3 | 0.8 | 2 | 8.4 |
| P0 복사 중 원본 조건 변경과 재시도 충돌 시험 | 6 | 3 | 0.8 | 1 | 14.4 |
| P1 중단 후 재개 가능한 일반 버전 복제와 삭제 마커 | 8 | 3 | 0.65 | 5 | 3.12 |
| P1 실제 호스트 차단과 복귀 시험 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 실물 KMS·HSM과 장애 복구 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　[인수 시험](adoption.md#기한-있는-기록-복사와-두-서버의-정기-점검)에서 기존 사본이 약할 때의 거부, 두 건 중 한 건만 검증에 실패한 경우, 임시 키와 구버전 프로필을 대조했다. 64 MiB 보류 이력 시험에서 일반 PUT 40건의 p95는 단독 2.71 ms, 동시 실행 4.96 ms였다. 함께 실행한 보관 PUT 40건은 5.18 ms였다. 로컬 단기 표본으로 운영 처리량을 추정하지 않는다. 외부 키 관리는 SoftHSM과 로컬 KMS 모의 서비스로만 검증했다.

**추가 검증**　수신 직후 원본 관리자가 COMPLIANCE 기한을 연장하는 시험에서 두 버전의 기한이 밀리초까지 같은데 재검증이 실패했다. 새 PUT에서만 초 단위 올림을 적용하고 기존 사본은 실제 원본 시각과 비교하도록 수정했다. 원본 기한 연장, 보류 해제, 관리자 조치 후 재검사를 별도로 검증했다.

**다음 과제**　일반 객체의 버전 복제에 앞서 대기 서버에서 원본 버전과 대상 버전의 대응을 영속적으로 기록하고 전송 중단·재개와 삭제 마커의 순서를 검증한다. 실제 원격 사이트의 장애 전환과 자동 복구는 남아 있다.

### 2026-12-17 버전 복사 재개와 수신 서버의 독립 복원

**근거**　[AWS ListObjectVersions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html)는 다음 페이지의 키와 버전 ID를 함께 제공한다. [Boto3 공개 이슈 3460](https://github.com/boto/boto3/issues/3460)에는 삭제 마커가 포함된 페이지의 개수 차이에 관한 보고가 있다. SDK가 본문과 마커를 별도 배열에 담으므로 이번 도구는 한 페이지에 한 건씩 요청하고 두 커서를 확인한다. 초 단위 시각으로 두 배열을 다시 정렬하지 않는다.

[AWS 복제 범위](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)를 참고해 마커 추가와 버전의 영구 삭제를 구별했다. 수신 사본에 원본 영구 삭제를 전파하지 않는다. [restic의 저장소 검사](https://restic.readthedocs.io/en/stable/045_working_with_repos.html)에 따라 실제 데이터 재읽기와 파일 복원을 모두 시험했다.

**RICE 가정**　가상의 도입팀 10곳에서 도달할 팀 수와 영향 1~3, 확신 0~1, 노력 인주를 추정했다. 도달 × 영향 × 확신 ÷ 노력으로 계산하며 고객 수요나 실제 개발 시간은 측정하지 않았다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 응답 유실 후 마커 순서와 복원 검증 | 8 | 3 | 0.85 | 2 | 10.2 |
| P0 복사 역할 분리와 기한 상한 | 8 | 3 | 0.9 | 1 | 21.6 |
| P1 큰 본문 분할 전송과 업로드 재개 | 8 | 3 | 0.75 | 3 | 6.0 |
| P1 페이지 수 절감과 변경 전달 지연 측정 | 7 | 2 | 0.8 | 2 | 5.6 |
| P1 실제 호스트 차단·복귀 | 7 | 3 | 0.6 | 4 | 3.15 |
| P2 실물 KMS·HSM 장애 복구 | 4 | 3 | 0.6 | 3 | 2.4 |

**실측**　처음에는 64 MiB 멀티파트 본문을 단일 PUT으로 옮길 때 수신 서버 기본 한도 32 MiB에서 EntityTooLarge가 발생했다. 수신 PUT 한도를 기본 32 MiB로 두고 작업 전 원본 크기를 대조하도록 고쳤다. [경계 시험과 restic 복원](adoption.md#서로-다른-서버의-버전-이력과-restic-복구)에서 한도 거부, 별도 버킷의 마커 순서와 전체 데이터 복원을 확인했다. [역할 대조](security.md#버킷이-지정된-사용자의-역할-검사)는 9개 역할을 포함한다.

**다음 과제**　대형 본문의 고정 버전 Range와 UploadPart를 연계한다. 중단된 파트의 소유권, 재개 시 체크섬과 조건부 완료, 응답 유실 후 버전 대조를 먼저 검증한다. 일회성 복사 도구의 성공으로 S3 복제 API나 자동 장애 전환을 통과 처리하지 않는다.

### 2026-12-17 보존 버전의 멀티파트 복사와 취소

**설계 근거**　2026-12-17에 [AWS 멀티파트 안내](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html), [ListParts](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListParts.html)와 [CompleteMultipartUpload](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html)를 확인했다. 업로드 응답의 파트 번호와 ETag를 직접 보존하고 서버 목록은 대조에만 사용한다. [AWS CLI 공개 이슈 #1425](https://github.com/aws/aws-cli/issues/1425)에 제기된 중단 후 재개 요구를 프로세스 종료 시험으로 재현했다. [rclone의 S3 운영 문서](https://rclone.org/s3/)에서 파트 크기와 동시성에 따른 메모리 비용을 검토했다. 단일 작업은 8 MiB씩 순차 전송한다. 이 수치는 프로세스 전체 메모리 한도가 아니다.

**우선순위 가정**　도달은 가상 도입 10건 중 영향을 받는 건수, 영향은 0.5~3점, 확신은 0~1, 노력은 인주다. 도달 × 영향 × 확신 ÷ 노력으로 계산했다. 고객 측정치는 없다.

| 후보 | 도달 | 영향 | 확신 | 노력 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 보존 기한과 소유권 재검사, 조건 없는 완료 차단 | 8 | 3 | 0.95 | 1 | 22.8 |
| P0 큰 버전의 재개와 승인 기반 중단, 키 교체 복구 | 7 | 3 | 0.9 | 1.5 | 12.6 |
| P1 수신 용량 사전 검사와 미완료 파트 공간 추적 | 7 | 2 | 0.8 | 1 | 11.2 |
| P1 서버 간 지속 복제와 복구 지점 측정 | 6 | 3 | 0.6 | 4 | 2.7 |

**실측**　[시험 기록](adoption.md#보존-버전의-멀티파트-복구)에서 생성·파트·완료·취소 응답 유실과 키 교체 후 복구를 구분했다. 33 MiB 시험 중 동일 키의 다음 대형 버전을 검사할 때 첫 버전의 미완료 업로드까지 충돌로 판단할 수 있어, 기록한 세션은 파트별로 대조하고 다음 업로드 생성 직전에 다시 확인한다. S3 복제 설정 API, 실시간 상태 추적, 운영 사이트 간 자동 전환은 미검증이다.

**상한 시험 후 조정**　2026-12-17 [768 MiB 실측](adoption.md#보존-버전의-멀티파트-복구)에서 30초 읽기 제한을 넘긴 암호화 완료 요청을 확인했다. 수신 클라이언트 제한을 멀티파트 모드에서 120초로 늘렸다. 연결 제한과 요청 시도 횟수는 유지했다. 다음 우선순위는 수신 측 디스크 여유와 미완료 업로드의 점유 공간을 함께 점검하는 것이다.

### 2026-12-17 수신 용량과 미완료 업로드 보호

**조사**　2026-12-17 확인한 [AWS 멀티파트 안내](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html)는 완료 또는 중단까지 파트가 남는다고 설명한다. [AbortMultipartUpload](https://docs.aws.amazon.com/AmazonS3/latest/API/API_AbortMultipartUpload.html)는 중단과 진행 중인 전송이 겹칠 때 잔여 파트를 확인하도록 안내한다. [rclone 이슈 #4033](https://github.com/rclone/rclone/issues/4033)과 [S3 설정](https://rclone.org/s3/)에서 실패한 업로드의 정리와 재개를 위해 파트를 남기는 운영 요구를 함께 확인했다. [SQLite WAL 문서](https://sqlite.org/wal.html)에 따라 DB 본문 크기 외에 WAL과 체크포인트에 필요한 공간을 별도 고려했다. 공간 부족 시 자동 삭제하지 않고 등록을 거부하며, 운영자가 확인한 미완료 업로드만 정리한다.

**RICE 가정**　도달은 가상 도입 10건 기준, 영향은 0.5~3점, 확신은 0~1, 노력은 인주다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 아래 수치는 고객 관측치가 아니다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P0 수신 공간 부족 시 기존 파트 보존과 동시 쓰기 제한 | 8 | 3 | 0.9 | 1 | 21.6 |
| P1 계획과 미완료 파트 대조, 중단 후 재점검 | 7 | 3 | 0.9 | 1.5 | 12.6 |
| P1 임시 키를 사용한 네 SDK의 멀티파트 복사 권한 검증 | 6 | 2 | 0.9 | 1 | 10.8 |
| P1 원본과 수신 이력의 시점 차이 및 복구 지점 측정 | 7 | 2 | 0.8 | 1.5 | 7.5 |
| P1 서버 간 지속 복제와 자동 전환 | 6 | 3 | 0.6 | 4 | 2.7 |

**실측과 다음 과제**　[인수 시험](adoption.md#수신-공간과-파트-경합)에서 동시 생성 제한과 재시작 후 한도, 응답을 잃은 파트의 재전송량, 300 MiB 복원과 키 교체를 확인했다. 다음에는 원본이 어느 버전까지 반영됐는지와 두 서버의 시점 차이를 기록해 복구 지점을 측정한다. 현재 시점 점검만으로 실시간 복제나 자동 장애 전환을 통과 처리하지 않는다.

### 2026-12-18 원본과 수신 서버의 미확정 이력 대조

앞선 RICE의 복구 지점 측정 과제에서 [읽기 전용 대조](replication.md#복사가-얼마나-밀렸는지-확인하기)를 구현했다. 응답이 유실된 버전은 실제 수신 여부와 관계없이 이력에 확정하기 전까지 미확정으로 취급한다. [측정 결과](adoption.md#수신-공간과-파트-경합)에서 미확정 개수, 마커, 본문 바이트와 원본 종료 후 확정 해시를 대조했다. 다음으로 장기 실행 중 원본이 바뀐 경우의 재시도와 복구 시점 기록 보관을 검증한다. 원본 쓰기를 계속 허용하는 복제와 자동 승격은 남아 있다.

**CI 회귀**　[이전 SDK 작업](https://github.com/wonjangcloud9/cutie-storage/actions/runs/50078987090)은 Python·JavaScript·Java 단계를 통과한 뒤 Go 검사 중 20분 제한으로 취소됐다. 마지막 Linux 파일 시스템 복구 시험은 실행되지 않았다. 2026-12-18 [워크플로 시간 제한](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idtimeout-minutes)과 [Cargo 프로필](https://doc.rust-lang.org/cargo/reference/profiles.html)을 확인했다. 기존 10단계와 읽기 권한을 유지하고 일회성 빌드의 증분 캐시 및 개발·테스트 디버그 정보를 끄고 제한을 30분으로 변경했다. 실제 소요 시간과 비용 절감 여부는 다음 실행에서 확인한다.

### 2026-12-18 · 새 버전을 계속 받는 원본과 대기 서버

**조사**　2026-12-18 확인. [AWS의 복제 범위](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)와 [삭제 마커 처리](https://docs.aws.amazon.com/AmazonS3/latest/userguide/delete-marker-replication.html)는 버전의 영구 삭제와 마커 복제를 구분한다. [AWS 복제 지표](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-metrics.html)는 지연과 미처리 작업을 따로 다룬다. [rclone copy](https://rclone.org/commands/rclone_copy/)는 수신 쪽의 추가 파일을 지우지 않는다. [공개 이슈 #9557](https://github.com/rclone/rclone/issues/9557)은 목록 작성 후 전송 전에 원본이 삭제되는 경우를 다룬다. 보존용 사본에서는 이런 누락을 건너뛰지 않고 중단한다.

[AWS ListObjectVersions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html)의 키·버전 커서를 함께 검사한다. [Boto3 반환 형식](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/s3/client/list_object_versions.html)에서 삭제 마커와 본문은 별도 배열이다. 한 페이지에서 같은 키에 두 종류가 섞이면 그 부분만 한 건씩 다시 조회한다. 시간이나 버전 ID로 순서를 추측하지 않는다.

**RICE 가정**　도달은 가상의 온프레미스 도입 검토 10건 중 건수, 영향은 0.5~3점, 확신은 0~1, 노력은 인주다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 고객 조사 결과는 없다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 변경 중 누락 방지와 검증된 이력 보관 | 8 | 3 | 0.85 | 2 | 10.2 |
| 목록 조회 절감과 순서 검증 | 6 | 2 | 0.8 | 1 | 9.6 |
| 반복 작업 중 임시 키 교체 | 5 | 2 | 0.85 | 1 | 8.5 |
| 복제 지연 경보와 백업·확정 해시 자동 대조 | 7 | 2 | 0.8 | 2 | 5.6 |
| S3 복제 규칙 실행과 장애 후 재처리 | 6 | 3 | 0.6 | 6 | 1.8 |

**실측과 다음 단계**　[추가 쓰기와 복구 시험](adoption.md#새-버전-추적과-복구-기록)에서 앞의 네 과제를 로컬 프로세스와 독립 검사 명령으로 확인했다. 단발 복사와 DB 형식을 유지했다. 다음은 별도 호스트에서 서명된 검사 결과를 수집하고 장기 중단 뒤 재처리하는 시험이다. 서버가 S3 복제 규칙을 실행하고 원격 장애에 대응하는 단계는 별도로 남았다.

### 2026-12-18 · 수신 중단과 독립적인 복구 보고서 검증

**조사**　2026-12-18 확인. [AWS S3 복제 모니터링](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-metrics.html)은 복제 대기량과 지연을 구분한다. [CloudTrail 무결성 확인](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)에서는 서명된 요약 정보로 로그 파일의 변조 여부를 검사한다. [OpenSSL pkeyutl](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/)의 Ed25519 원문 서명과 검증을 기존 승인 도구에서 재사용했다. [restic 이슈 #4558](https://github.com/restic/restic/issues/4558)은 검사 과정의 디스크 부족 사례다. [rclone 이슈 #9557](https://github.com/rclone/rclone/issues/9557)은 전송 중 원본이 바뀌는 상황을 다룬다. 복사 성공, 원본 이력 보존과 복원 공간 확보를 개별 조건으로 확인한다.

**RICE 가정**　도달은 가상의 온프레미스 도입 검토 10건 중 건수, 영향은 0.5~3점, 확신은 0~1, 노력은 인주다. 점수는 도달 × 영향 × 확신 ÷ 노력이다. 아래는 실제 수요나 측정한 개발 기간이 아니다.

| 과제 | 도달 | 영향 | 확신 | 노력 | 점수 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 수신 프로세스 강제 종료 후 이력 재대조 시험 | 8 | 3 | 0.9 | 1 | 21.6 |
| 쓰기 권한 없는 감시와 복원 보고서 서명 | 8 | 3 | 0.85 | 2 | 10.2 |
| 임시 원본 제거 후 수신 사본만으로 복원 | 6 | 2 | 0.8 | 1 | 9.6 |
| 장기 중단과 서명 키 교체를 서로 다른 호스트에서 검증 | 6 | 3 | 0.7 | 3 | 4.2 |
| S3 복제 규칙 실행과 재처리 | 6 | 3 | 0.6 | 6 | 1.8 |

**결과와 한계**　[수신 중단과 서명 검증](adoption.md#수신-중단과-서명-검증)에서 구현과 실측을 구분했다. 로컬 프로세스를 종료하고 재시도 한도를 넘긴 뒤 복구했다. 실제 망 단절, 장기간의 쓰기 누적, 서로 다른 사이트의 키 폐기와 재발급, 서버가 직접 처리하는 S3 복제 규칙은 후속 검증 대상이다.

## 2026-12-18 · S3 복제 규칙으로 단방향 전송 제어

**조사일 2026-12-18**　AWS [등록·전체 교체](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html), [조회](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketReplication.html), [삭제](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucketReplication.html)와 [규칙 필드](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ReplicationRule.html)를 대조했다. [복제 구성](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html)과 [삭제 마커 운영 지침](https://docs.aws.amazon.com/AmazonS3/latest/userguide/delete-marker-replication.html)에 따라 V1 접두사와 V2 필터를 구분했다. V2에서 마커를 복사하지 않는 구성을 지정하면 사본에서 삭제한 본문이 최신으로 보일 수 있다. 현재 도구는 원본 이력을 따라가므로 그런 구성은 거부한다.

[Terraform AWS 공급자 문서](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/r/s3_bucket.html.markdown#replication_configuration)는 버킷의 복제 설정 전체를 관리할 때 다른 규칙이 차이로 감지될 수 있다고 설명한다. [공개 이슈 #22774](https://github.com/hashicorp/terraform-provider-aws/issues/22774)에는 Metrics와 ReplicationTime 필드 조합 및 기본값에 따른 반복 차이가 보고됐다. 한 규칙을 정확히 돌려주고 미지원 옵션은 교체 전에 거부한다. Terraform 자체 실행은 미검증이다.

| 분기 가정 | 도달 / 10팀 | 영향 | 확신 | 노력 인주 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 기존 전송 도구를 단일 규칙에 연결하고 중단 시 다음 쓰기 차단 | 6 | 3 | 0.8 | 2 | 7.2 |
| 작업자 장애 후 누락·지연 탐지와 운영자 재처리 | 6 | 3 | 0.7 | 3 | 4.2 |
| 로컬 ACL 소유권과 공개 권한 차단을 여러 SDK로 검증 | 5 | 2 | 0.6 | 2 | 3.0 |
| 다중 대상 우선순위와 태그 조건 | 3 | 2 | 0.5 | 5 | 0.6 |

가상의 도입 팀을 기준으로 도달 × 영향 × 확신 ÷ 노력으로 계산했다. 기존 복제 과제를 분리해 첫 항목은 버전 전송과 서명된 점검 기능을 재사용하는 비용만 추정했다. 실측한 [동작과 남은 차이](adoption.md#복제-규칙과-실제-전송)는 수요 추정과 구분한다. 데이터 손실과 권한 회귀는 점수와 무관하게 우선한다.

## 2026-12-18 · 복제 작업 중단과 과거 이력 탐지

**조사일 2026-12-18**　AWS [S3 복제 지표](https://docs.aws.amazon.com/AmazonS3/latest/userguide/repl-metrics.html)는 대기 바이트, 대기 작업 수, 지연과 실패를 구분한다. 삭제 마커는 본문이 없어 바이트 한도만으로 탐지하기 어렵다. 여기서는 버전과 마커를 세며 실패한 요청 수는 추정하지 않는다. 실제 스캔에서 아직 확정되지 않은 본문 전체 크기를 사용한다. CloudWatch와 동일한 측정 방식은 보장하지 않는다.

[Prometheus 공개 이슈 #16510](https://github.com/prometheus/prometheus/issues/16510)은 원격으로 지표를 보내는 감시 주체의 중단을 어떻게 발견할지 다룬다. [계측 지침](https://prometheus.io/docs/practices/instrumentation/)에 따라 스캔 시각을 노출하고, [node_exporter의 파일 수집 방식](https://github.com/prometheus/node_exporter#textfile-collector)에 맞춰 임시 파일을 동기화하고 이름을 바꾼다. [규칙 단위 시험](https://prometheus.io/docs/prometheus/latest/configuration/unit_testing_rules/)으로 마지막 값이 정상인 채 멈춘 경우와 지표 자체가 사라진 경우를 구별했다.

| 분기 계획 가정 | 도달 / 10팀 | 영향 | 확신 | 노력 인주 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 미확정 마커와 점검 중단 경보, 이전 복구 시점 확인 | 6 | 3 | 0.8 | 2 | 7.2 |
| 읽기 전용 확인과 복원 담당자의 독립 서명 대조 | 5 | 3 | 0.8 | 2 | 6.0 |
| 장애 복구 후 재처리 승인과 마지막 정상 시점 보관 자동화 | 6 | 3 | 0.7 | 3 | 4.2 |
| 다중 대상의 분리된 이력과 재시도 | 3 | 2 | 0.5 | 5 | 0.6 |

도달 × 영향 × 확신 ÷ 노력은 가상의 도입 검토 10팀에 대한 가정이다. 앞 두 항목은 [독립 검증 시험](adoption.md#복제-지연과-독립-복원-검증)에서 확인했다. 사이트별 장애 횟수, 복구 시간과 실제 수요는 아직 측정하지 않았다. 자동 재시도 시 대상을 바꾸거나 임의의 새 이력을 신뢰하지 않도록 한다.

## 2026-12-18 · 복구 이력 분리와 승인한 시점에서의 재처리

**조사일 2026-12-18**　AWS [S3 Batch Replication](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-batch-replication-batch.html)은 대상 목록과 버전 식별자, 이전 복제 결과에 따른 필터를 지원하며 수명주기 규칙이 이력 대조에 미치는 영향을 설명한다. [복제 대상과 예외](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)를 참고해 이미 확인한 버전이 사라지면 자동으로 다른 버전을 채우지 않고 중단한다. 로컬 이력 계획은 AWS 관리형 배치 작업과 별개다.

[Nextcloud AIO 이슈 #2570](https://github.com/nextcloud/all-in-one/issues/2570)은 이전 과정에서 백업 관련 파일이 보이지만 원하는 아카이브를 찾지 못한 사례다. [Borg의 저장소 보안 설계](https://borgbackup.readthedocs.io/en/stable/internals/security.html)는 매니페스트 신뢰와 이력 되돌리기 문제를 다룬다. 이번에는 작업자와 감시자의 이력을 분리하고 작업자 파일이 실제로 사라진 상태에서 이전 시점과 최신 시점을 각각 복구했다.

| 분기 가정 | 도달 / 10팀 | 영향 | 확신 | 노력 인주 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 두 서명을 확인해 감시 호스트에 이력 보관 및 복원용 사본 발급 | 6 | 3 | 0.8 | 2 | 7.2 |
| 기준 시점부터 재처리할 계획과 수신 용량 승인 연결 | 5 | 3 | 0.8 | 2 | 6.0 |
| 장기 보관을 위한 이력 크기 예측과 오프라인 매체 순환 시험 | 5 | 2 | 0.7 | 2 | 3.5 |
| 서로 다른 실제 서버에서 쓰기 차단과 복원 후 승격 확인 | 6 | 3 | 0.6 | 5 | 2.16 |

점수는 가상 도입 팀 기준 도달 × 영향 × 확신 ÷ 노력이다. 데이터 보존과 권한 회귀는 점수와 무관하게 우선한다. 앞의 두 항목은 [작업자 이력 유실 시험](adoption.md#작업자-이력-유실과-승인된-재처리)에서 확인했다. 동기화 경계별 강제 종료로 실제 디스크 내구성이나 정전 복구 시간을 추정하지 않는다.

## 2026-12-18 · 로컬 사용량 보고와 비공개 문서 설정

[AWS의 분석 설정](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAnalyticsConfiguration.html)과 [웹사이트 설정](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketWebsite.html)의 요청 구조를 기준으로 테스트를 구성했다. [기본 등급](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketDefaultStorageClass.html), [비용 부담](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketRequestPayment.html), [전송 가속](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAccelerateConfiguration.html)은 설치에서 실제 적용할 수 있는 값으로 한정한다.

| 분기 가정 | 도달 / 10팀 | 영향 | 확신 | 노력 인주 | RICE |
| --- | ---: | ---: | ---: | ---: | ---: |
| 자동 설치에서 기본 설정을 반복 적용하고 위험한 변경 거부 | 6 | 2 | 0.7 | 1 | 8.4 |
| 접두사별 일일 용량 보고와 보호된 CSV 전달 | 7 | 2 | 0.7 | 2 | 4.9 |
| 비공개 안내 문서의 인덱스 조회 | 3 | 1 | 0.6 | 1 | 1.8 |
| 별도 호스트에 메타데이터 테이블을 발행하고 커밋 중단 후 복원 | 4 | 2 | 0.5 | 5 | 0.8 |

도달 × 영향 × 확신 ÷ 노력으로 계산한 계획용 추정치다. 앞 세 항목의 [지원 범위](adoption.md#버킷-분석과-설정-검증)를 기록했다. 메타데이터 테이블은 실제 조회 가능한 데이터와 실패 후 재처리까지 확인한 뒤 성공 목록에 추가한다.
