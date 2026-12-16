# 온프레미스 도입 점검표

2026-12-16 기준이다. 검증 결과는 임시 데이터와 명시된 SDK 버전에 한정한다. [SDK별 직접 호출 목록](s3.md)은 테스트에서 호출한 작업을 센다. 각 작업의 선택 인자, 장기 운영 안정성, 애플리케이션 호환성은 별도로 판단한다.

| 사용 환경 | 확인한 동작 | 도입 전에 남은 검증과 개발 |
| --- | --- | --- |
| 단일 노드 문서·증적 보관 | [버전별 법적 보존과 삭제 제한](versions.md), 암호화 사본 복원, 키 교체, 감사 로그 | 실물 KMS·HSM, 장기 보존 용량, 복구 시간, 별도 매체 백업과 현장 인수 |
| 애플리케이션 첨부파일 | 서명 URL, 범위 읽기, 목록 V1·V2, 복사, 일괄 삭제, 표준 응답 헤더, 300 MiB 멀티파트 복원, Chrome CORS, 버전별 객체 태그 | 다른 브라우저와 프록시, 태그 기반 정책, 세분화된 버킷 정책, STS, 이벤트와 객체별 암호화 요청 |
| 백업 대상 | 보존 버전, 멀티파트, 실패 후 이전 데이터 유지 | 실제 백업 제품의 전체·증분 백업과 복원, 더 큰 객체, 수명주기와 독립된 복제본 |
| 데이터레이크·AI | 조건부 쓰기와 분할 읽기, 이전 버전 조회 | Spark·Iceberg 연동, 동시 커밋, 대규모 목록, 처리량 및 장애 복구 부하 시험 |
| 다중 노드 고가용성 | 단일 노드의 장애 후 재시작과 롤백 | 서버 간 복제, 장애 전환, 중복 쓰기 차단, 복구 시점과 복구 시간 검증 |

## 첨부파일 인수 시험

`./tools/check.sh`는 Rust 검사와 빌드 후 Python·JavaScript SDK 시험을 실행한다. 모든 시험은 임시 저장소를 사용한다. 다음 명령은 추가 로컬 시험이다. 순차 실행하며 여유 디스크 5 GiB 이상을 확보한다. CLI 시험에는 PATH에 AWS CLI가 필요하다. 암호화 시험에는 X25519MLKEM768을 지원하는 Python TLS 환경이 필요하다.

```sh
.venv/bin/python tests/cli_attachments.py
.venv/bin/python tests/attachment_restore.py
.venv/bin/python tests/multipart_limit.py
```

- [태그 시험](../tests/tags.py)은 이전 버전에서 생성한 객체, 버전 관리 활성화, 과거 버전 복사, 멀티파트 재시작, 권한과 암호화 복원을 확인한다. 이전 실행 파일 경로를 `CUTIE_PRE_TAGS_BIN`으로 지정하고 `.venv/bin/python tests/tags.py`를 실행한다. 기본 검사는 같은 바이너리로 재시작한다.
- [버킷 CORS](security.md#브라우저-첨부파일과-cors) 관리 요청을 Python·JavaScript·Java·Go SDK와 CLI에서 확인했다. [Chrome 시험](../tests/browser_cors.py)은 임시 프로필과 별도 루프백 출처를 사용해 사전 서명 PUT, ETag 노출, GET과 미허용 헤더 차단을 확인한다. Chrome 또는 Chromium 실행 파일 경로를 `CUTIE_TEST_CHROME`으로 지정하고 `.venv/bin/python tests/browser_cors.py`를 실행한다. 이 시험은 로컬 HTTP로 동작한다. 하이브리드 TLS의 관리 요청은 별도 SDK 시험에서 확인했다.
- [기본 호환성](../tests/attachments.py)에서 V1의 구분자 사용 여부에 따른 Marker 페이지 순회, GetBucketLocation, 표준 헤더와 사용자 메타데이터의 분리, 재기동 후 버전별 조회를 확인한다. 단일 논리 리전은 us-east-1이며 GetBucketLocation은 빈 LocationConstraint를 반환한다. V1의 소유자 정보와 리전별 배치는 지원하지 않는다.
- [AWS CLI 1.46.3](../tests/cli_attachments.py)에서 sync, 단일 복사, 40 MiB 분할 복사, V1 페이지 순회와 일괄 삭제를 확인했다. 기본 분할 복사 시 Cache-Control과 Content-Disposition이 누락됐다. 두 속성이 필요하면 `--metadata-directive REPLACE`에 `--cache-control`과 `--content-disposition`을 함께 지정하고 유지할 다른 메타데이터도 전달한다. CLI v2의 동일 경로는 미검증이다.
- [암호화 복원](../tests/attachment_restore.py)은 기본 boto3 전송 설정으로 300 MiB를 올린 뒤 현재 객체를 교체한다. 서버를 종료하고 복사한 DB에서 이전 버전의 SHA256, 법적 보존과 다운로드 헤더를 확인한다. [용량 시험](../tests/multipart_limit.py)은 512 MiB 분할 업로드와 범위 복사, 1바이트 초과 거부를 검사한다. 단일 PUT과 개별 파트는 32 MiB까지다.
- [연결 시험](../tests/health.py)은 32 MiB 다운로드 16건을 일시 정지하고 기본·별도 포트 상태 확인, HEAD와 PUT, 추가 GET 거부와 슬롯 반환을 확인한다. 호스트 전체의 CPU·메모리·디스크 고갈과 프록시의 연결 제한은 별도 시험이 필요하다.

## 데이터 형식과 복구

태그 도입 이전 DB를 열면 객체·버전·미완료 업로드용 테이블을 추가한다. 기존 객체는 태그가 없는 상태로 시작한다. 구버전 서버는 이 태그를 관리할 수 없으므로 새 DB에 구버전 서버를 연결하지 않는다.

CORS 도입 이전 DB를 열면 정책 테이블을 추가한다. 기존 버킷은 관리자가 규칙을 설정하기 전까지 교차 출처 응답을 허용하지 않는다. 기존 메타데이터는 그대로 읽는다. Cache-Control 또는 Content-Disposition을 지정한 새 객체와 미완료 업로드는 확장된 메타데이터 형식을 쓴다. 이전 서버는 이 형식을 해석하지 못한다. 업그레이드 전 서버를 정지하고 DB 디렉터리와 키 복구 자료를 분리 보관한다. 롤백에는 업그레이드 전 사본을 사용하고 이후 발생한 쓰기를 별도 보전한다.

본문과 버전 이력은 여전히 SQLite 안에 있다. 서버나 디스크 한 대가 중단되면 서비스도 중단된다. 외부 본문 저장은 암호화, 원자적 공개, 보존 만료 전 삭제 방지, 고아 파일 정리, 구버전 이관과 일관된 백업 복원을 검증한 후 도입한다. 단방향 복제에서는 삭제 마커와 보존 상태까지 비교하고 대기 서버 승격 전에 이전 서버의 쓰기를 차단해야 한다.
