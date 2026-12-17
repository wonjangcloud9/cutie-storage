# 암호화된 전체 사본으로 대기 서버 복구

실행 중인 암호화 단일 노드에서 읽기 시점을 고정해 새 DB를 만든다. 별도 키로 암호화한 전체 DB를 한 방향으로 전송하고, 수신자는 검증을 통과한 세대만 복원 지점으로 공개한다. [중단된 전송을 재개](#끊긴-전송-재개)할 수 있다. 전환은 운영자가 원본 쓰기를 차단하고 복원 시점을 선택한 후 수행한다. 새 복원본에 [외부 승인](#외부-승인을-요구하는-수동-전환)을 요구할 수 있다. 첫 세대 이후 변경된 암호문 블록만 전송할 수 있다. S3 버킷 복제 API, 자동 장애 전환과 다중 노드 합의는 지원하지 않는다.

전체 서버 복구 없이 특정 문서만 전달할 때는 [버전별 내보내기와 키 교체](sealed-versions.md)를 사용한다. 원본 사본과 영수증은 유지한다.

## 준비

- 원본과 수신자는 같은 버전의 실행 파일과 로컬 파일시스템을 사용한다. DB를 네트워크 공유 폴더에서 열지 않는다. 전송 도구에는 Unix와 Python 3.11 이상, 같은 디렉터리의 `audit_log.py`가 필요하다. 오프라인 이미지 번들의 도구를 호스트에서 실행하려면 호스트용 실행 파일도 준비한다.
- 운영 DB 키와 별개인 복구용 DB 키를 생성한다. 원본에서는 두 키에 접근할 수 있어야 한다. 수신자에게는 복구용 키만 제공한다. [프로필](security.md)은 검토한 로컬 파일만 사용한다. 키 제공 명령을 실행할 수 있으므로 전송받은 프로필을 사용하지 않는다. 두 사이트의 복구용 프로필은 같은 DB 키를 가져와야 한다.
- `--snapshot`, `--restore-snapshot`, `--check-all`은 프로필에서 DB 키를 읽고 S3 자격증명과 TLS 개인 키 파일을 열지 않는다. 기존 전체 프로필과 [DB 키 전용 프로필](security.md#복구-작업의-최소-권한)을 모두 지원한다. 실제 서비스 시작 시에는 TLS, 접근 키, 사용자 및 감사 수집기 설정이 필요하다. 인증서, 사용자 설정, 외부 키 재료, 감사 로그는 DB 사본에 들어가지 않는다. 따로 백업하고 변경 시점을 대조한다.
- 전송 인증용으로 새 32바이트 난수 파일을 생성하고 두 사이트에 별도 신뢰 경로로 배포한다. DB 키, 감사 키와 공유하지 않는다. 예시는 `umask 077`을 적용한 전용 계정과 소유자만 읽고 쓸 수 있는 디렉터리를 가정한다. 다른 서비스가 쓸 수 있는 경로와 심볼릭 링크는 피한다.

## 복구용 디스크 사전 점검

Unix에서 새 출력 디렉터리의 상위 경로를 먼저 준비한다. `--check-recovery`는 파일 크기와 대상 파일시스템의 가용량을 읽는다. 프로필을 읽거나 키 제공자를 실행하지 않으며 DB를 열거나 대상 디렉터리를 만들지 않는다. 이 명령은 파일 무결성이나 복원 가능성을 판정하지 않는다.

```sh
export CUTIE_DATA=/backup/g2 CUTIE_RECOVERY_RESERVE_MIB=1024
./cutie-storage --check-recovery incremental /srv/live/cutie.db /backup/g1/cutie.db
```

표의 입력은 파일 경로다. 원본 DB와 같은 위치의 `-wal` 파일 길이를 합하고 25%를 올림해 더한 값을 E로 둔다. 모든 추정치에 고정 4 MiB와 설정한 여유 공간을 한 번 더한다. 이 비율은 배치와 페이지 비용을 고려한 가정이며 파일시스템 할당량이나 최악의 경우를 보장하지 않는다.

| 점검 모드 | 입력 | 작업 공간 추정 | 실제 명령 |
| --- | --- | --- | --- |
| `snapshot` | 운영 DB | E | `--snapshot` |
| `incremental` | 운영 DB, 이전 사본 B | E와 B 중 큰 값에 B의 크기를 더한다. 전체 사본과 롤백 저널이 공존할 수 있다. | `--snapshot`에 이전 DB와 SHA256 추가 |
| `restore` | 봉인된 DB | 파일 길이 | `--restore-snapshot` |
| `encrypt` | 정지한 원본 DB | E | `--encrypt-copy`, [구형 변환](security.md#이전-버전의-멀티파트-변환), [`--rotate-key`](security.md#콜드-백업-전환과-db-키-교체) |
| `repack` | 정지한 이전 형식 DB | 3 × E | `--repack-copy` |

- JSON의 `estimated_required_bytes`, `available_bytes`, `shortfall_bytes`와 `sufficient`를 확인한다. 공간이 부족하면 JSON을 출력하고 0 이외의 종료 코드를 반환한다. 개별 파일과 WAL 크기는 점검 중에도 달라질 수 있다. 증분 전송 파일 길이로 전체 복원 공간을 계산하지 않는다.
- 실제 작업에 같은 `CUTIE_RECOVERY_RESERVE_MIB`를 전달하면 프로필의 키를 요청하기 전에 다시 점검한다. 설정하지 않으면 기존 동작을 유지한다. 명시적인 0도 예상 사용량을 검사한다. 서버의 `CUTIE_RESERVE_MIB`와 별개다. 온라인 작업은 원본의 [WAL 공간 감시](#wal-공간-감시)도 필요하다.
- SQLCipher 내보내기 중 약 100 ms마다, 이전 세대 복사와 복원 도중에는 일정 크기마다, 검증 후 최종 파일을 연결하기 전에 대상의 실제 여유 공간을 확인한다. 이 검사는 공간을 물리적으로 선점하지 않는다. 동시 쓰기나 장치 장애로 관측 사이에 볼륨이 가득 찰 수 있다.
- 실패 후 기존 세대와 키를 보존한다. 미완료 디렉터리의 `cutie.encrypting`이나 `cutie.snapshot`을 지워 서비스로 전환하지 않는다. 원인을 확인하고 새 경로에서 재시도한다. 게시 직후 동기화 실패도 가능하므로 종료 코드와 수신 영수증, 독립적으로 보관한 해시를 모두 대조한다.

## 1. 원본에서 읽기 시점 고정

부모 디렉터리만 미리 만든다. 출력 디렉터리가 이미 있으면 거부한다. 실행 중인 WAL 모드의 암호화 DB만 지정한다.

```sh
umask 077
CUTIE_DATA=/backup/g1 CUTIE_SECURITY_FILE=/secure/dr.json \
  ./cutie-storage --snapshot /srv/live/cutie.db /secure/live.json
```

- 표준 오류의 `Snapshot read view pinned` 시점까지 확정된 상태를 읽는다. 이후 커밋은 다음 세대에 들어간다. 이 시점의 시각과 서버 식별자를 별도 기록한다. SQLCipher 내보내기와 원본 대조 중 WAL 재사용이 지연될 수 있다. DB 전체 사본, WAL 증가량과 임시 공간을 감당할 수 있는지 먼저 측정한다.
- 스키마, 모든 테이블의 키·값과 본문, 무결성, 외래 키를 같은 트랜잭션에서 비교한다. 커밋 후 사본을 다시 열어 본문·버전·파트·주석을 검사한다. 종료 코드 0과 첫 JSON의 `verified`, 버킷 수와 미완료 수, 마지막 JSON의 `snapshot_sha256`과 `bytes`를 함께 확인한다. 실패한 출력은 전환에 사용하지 않는다. 재시도는 새 디렉터리에서 한다.
- 성공한 디렉터리의 `cutie.snapshot`은 기동 금지 표시다. 수신 측에서는 같은 파일명에 인증된 세대 정보를 기록한다. 사본을 쓰기 가능한 서버로 시작하거나 표시를 지우지 않는다. 사본의 DB만 전송 도구에 입력한다.

### WAL 공간 감시

운영 측에서 먼저 측정한 후 `CUTIE_SNAPSHOT_MAX_WAL_BYTES`를 양의 정수로 설정할 수 있다. 기본은 제한 없이 관측한다. 표준 오류의 `Snapshot WAL` 행에 읽기 시점 고정 직후의 파일 길이, 관측한 최대 길이와 내보내기·대조 시간(ms)을 기록한다. 이전 체크포인트 후 남긴 공간도 파일 길이에 포함된다. 한도를 넘으면 내보내기 연결에 중단을 요청하고 최종 사본을 공개하지 않는다. 원본 쓰기는 계속된다. 약 100 ms 주기로 확인해 짧은 급증을 놓칠 수 있고 중단이 즉시 완료된다는 보장도 없다. 원본과 출력 디스크의 여유 공간을 별도로 감시한다.

## 2. 인증된 전송과 수신

첫 세대 예시다. `G1_SHA256`은 앞에서 따로 기록한 해시다. 매체 또는 호스트 인증을 적용한 전용 전송 경로로 g1.bin을 옮긴다. 수신 계정에 임의 원격 명령이나 기존 사본 삭제 권한을 주지 않는다.

```sh
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  send /backup/g1/cutie.db --generation 1 --sha256 "$G1_SHA256" > g1.bin
```

수신 서버에서 전용 보관 디렉터리 `/vault/site-a`를 처음 한 번만 권한 0700으로 준비한다. 예시의 세대당 한도는 64 GiB다. 예상 크기, 공간과 처리 속도에 따라 한도 및 시간 제한을 정한다.

```sh
CUTIE_SECURITY_FILE=/secure/dr.json \
  python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  receive --root /vault/site-a --binary ./cutie-storage \
  --max-bytes 68719476736 --timeout 3600 < g1.bin
```

- 헤더에는 형식 버전, 스트림 이름 해시, 세대 번호, 바이트 길이, 이전 및 현재 DB의 SHA256이 담긴다. HMAC-SHA256으로 인증한다. 수신자는 순서와 이전 해시를 대조하고, 지정 길이만큼 기록해 해시와 입력 종료를 확인한 후 `--check-all`을 실행한다. 전송과 DB 검사에 각각 제한 시간을 적용한다. 파일과 디렉터리를 동기화하고 새 번호로 공개한다. 수신 결과의 번호, 해시와 크기를 원본 기록과 대조해 독립된 장소에 보관한다.
- 다음 전송은 같은 스트림에 `--generation 2 --previous "$G1_SHA256" --sha256 "$G2_SHA256"`을 사용한다. 수신 명령은 입력 파일만 바꾼다. 수신 중 기존 DB의 길이와 인증된 목록을 검사한다. 이전 본문은 아래 전수 검사를 통해 확인한다. 번호 누락, 동일 DB 재전송, 다른 키나 스트림, 변조, 길이 불일치는 거부한다. 성공 응답이 유실됐으면 먼저 전수 검사한다.
- 세대는 자동 삭제하지 않는다. 중단된 `.incoming-*` 디렉터리는 기동하거나 다음 세대로 사용하지 않는다. 저장 공간과 보존 기간을 별도로 관리한다. 전송 키를 계획 교체할 때는 아래 절차로 새 디렉터리를 만들거나 새 스트림으로 시작한다. 디스크 권한이 있는 관리자나 공유 키 유출에 대비해 별도 불변 매체도 유지한다.

### 이전 세대로부터 변경분 전송

원본 사이트에 첫 세대의 온전한 사본과 외부에서 보관한 SHA256이 필요하다. 두 번째 세대를 만들 때 마지막 두 인자로 첫 세대의 DB와 SHA256을 지정한다. 다음 예시에서 `G2_SHA256`은 명령 성공 후 출력된 새 해시로 설정한다.

```sh
CUTIE_DATA=/backup/g2 CUTIE_SECURITY_FILE=/secure/dr.json \
  ./cutie-storage --snapshot /srv/live/cutie.db /secure/live.json \
  /backup/g1/cutie.db "$G1_SHA256"
```

이전 사본을 새 임시 파일로 복사하며 해시를 확인한다. 같은 설치의 동일한 스키마와 복구 DB 키가 필요하다. 읽기 시점에 맞춰 변경된 행을 새 사본에 반영한다. 보존 상태, 삭제 마커, 파트, 주석, 이력 순번을 포함한 모든 테이블을 대조하고 다시 열어 검사한다. 스키마 변경이나 키 변경 시 두 인자를 생략해 전체 사본을 만든다. 버전 관리 첫 활성화로 트리거가 생겨도 이 절차가 필요하다. 키 교체 전 세대의 복구 키도 계속 보관한다.

```sh
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  send /backup/g2/cutie.db --generation 2 --previous "$G1_SHA256" \
  --base /backup/g1/cutie.db --sha256 "$G2_SHA256" > g2.bin
```

- 같은 해시라면 번호를 올리거나 전송하지 않는다. 변경이 있으면 수신 명령은 앞과 같고 입력만 g2.bin으로 바꾼다. 수신자의 `--max-bytes`는 재구성된 전체 DB의 길이에 적용된다.
- 64 KiB씩 같은 위치의 암호문을 비교한다. 블록별 한 바이트로 재사용 또는 새 데이터 전송을 표시한다. 송수신 양쪽이 이전 DB의 해시와 전체 결과 해시를 대조한다. 블록이 바뀐 위치와 파일 크기는 관측할 수 있으므로 전송 경로도 보호한다.
- 전체 세대 형식 CUTIEDR1을 계속 지원한다. 변경분 형식 CUTIEDD1을 받기 전에 수신 측을 먼저 업그레이드한다. 구버전 도구는 변경분 이력이 있는 보관 목록을 검증하지 못한다. 수신자는 매번 독립된 전체 DB를 저장한다. **디스크 사용량과 전수 읽기 비용은 여전히 전체 크기에 비례한다.** 변경이 많으면 전체 전송보다 커질 수 있다. 이 경우 `--base`만 생략해 같은 번호의 전체 사본을 전송한다.

### 끊긴 전송 재개

처음 수신할 때부터 `receive --resumable`을 지정한다. 스트림당 한 건을 전용 경로 `.incoming-resume`에 둔다. 기본 수신은 중간 상태를 재사용하지 않는다. 아래는 2세대 증분 전송 예시다. 양쪽에 같은 버전의 도구를 먼저 설치한다.

```sh
umask 077
CUTIE_SECURITY_FILE=/secure/dr.json \
  python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  receive --resumable --root /vault/site-a --binary ./cutie-storage \
  --max-bytes 68719476736 --timeout 3600 --reserve-mib 1024 < g2.bin
```

1. 수신이 끊기면 수신 작업이 종료됐는지 확인한다. 응답만 유실됐다면 새 세대 번호와 원본 SHA256으로 먼저 `verify`한다. 이미 검증된 세대를 다시 전송하지 않는다.
2. 수신 측에서 아래 명령을 실행한다. `generation`, `snapshot_sha256`, `delta`를 원본 기록과 대조한다. `resume_offset`은 복원된 암호문 기준이며 전송 파일의 위치와 다를 수 있다. 결과 파일을 인증된 경로로 송신 측에 전달한다.

```sh
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  resume-info --root /vault/site-a > progress.json
```

3. 송신 측에서 원래의 고정 사본과 같은 세대·해시·전송 방식으로 나머지를 만든다. 전체 사본이면 `--base`를 제외한다. 1세대는 `--previous`도 생략한다. 송신이 성공한 파일만 전달한다.

```sh
TOKEN=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["resume_token"])' < progress.json)
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  send /backup/g2/cutie.db --generation 2 --previous "$G1_SHA256" \
  --base /backup/g1/cutie.db --sha256 "$G2_SHA256" \
  --resume-token "$TOKEN" > g2-rest.bin
```

4. 수신 측에서 처음 명령의 입력만 `g2-rest.bin`으로 바꾼다. 다시 끊기면 현재 상태에서 토큰을 새로 발급한다. 성공 후 외부에 보관한 세대와 SHA256을 사용해 전수 검사한다.

토큰은 원본 매니페스트, 수신 길이, 64 KiB 경계와 앞부분의 SHA256을 HMAC으로 묶는다. 양쪽에서 앞부분을 읽어 대조한다. 원본 DB와 증분 기준 사본을 바꾸지 않는다. 손상이 확인되면 원인 조사와 별도 사본 확보 후 `resume-info --offset 0`으로 처음부터 다시 보낼 수 있다. 지정한 위치 이후의 미완료 데이터는 재개 수신 시 잘린다. 토큰과 임시 파일은 전용 계정으로 관리한다.

- 중간 파일은 복원 지점으로 사용할 수 없다. 전수 검사를 거친 이전 세대는 별도 경로에 복원할 수 있다. 진행 중인 사본이 남아 있는 동안 새 수신, 전송 키 교체와 외부 쓰기 승인을 거부한다.
- 이전 세대를 모두 읽어 대조하고 재구성된 전체 사본을 다시 읽는다. 네트워크 사용량은 줄지만 로컬 읽기와 저장 공간은 계속 필요하다. 중간 파일은 전원 장애 후 일부가 유실될 수 있으므로 반드시 현재 길이와 해시를 다시 확인한다.
- 재개 전송 형식 `CUTIERS1`은 구형 수신기에서 처리할 수 없다. 완료된 세대의 파일 형식은 유지된다. 구형 승인 도구는 중간 상태를 감지하지 못한다. 미완료 작업이 남은 채로 도구를 이전 버전으로 바꾸지 않는다.

### 수신 영수증과 세대 차이

수신 성공 응답이 유실됐거나 대기 측의 복원 지점을 점검할 때 사용한다. 원본 측은 검증할 때마다 새 난수를 만든다. 난수만 인증된 경로로 수신 측에 전달한다. 기준 세대와 SHA256은 원본에서 보관한 값을 사용한다.

```sh
umask 077
CHALLENGE=$(openssl rand -hex 32)
```

수신 측에서 같은 난수를 사용한다. 명령은 보관 목록 전체와 각 DB의 바이트를 읽어 검증한 뒤 바이너리 영수증을 출력한다. 다른 작업이 배타 잠금을 보유하고 있거나 DB가 손상되면 정상 영수증이 나오지 않는다.

```sh
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  receipt --root /vault/site-a --challenge "$CHALLENGE" > receipt.bin
```

수신 측에서 명령이 성공하면 영수증을 원본 측으로 돌려보낸다. 원본 측에서 처음에 만든 난수를 사용해 대조한다.

```sh
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  check-receipt --generation 2 --sha256 "$G2_SHA256" \
  --challenge "$CHALLENGE" < receipt.bin
```

| 결과 | 의미와 대응 |
| --- | --- |
| 종료 0, `current` | 세대와 해시가 같고 재개 대기 중인 사본이 없다. |
| 종료 3, `pending` | 기준 세대가 일치하지만 재개 대상이 있다. 수신을 먼저 마친다. |
| 종료 3, `behind` 또는 `ahead` | 번호가 다르다. `generation_gap`은 기준 번호에서 수신 번호를 뺀 값이다. 원본 기록과 수신 이력을 대조한다. |
| 종료 3, `diverged` | 세대가 같은데 해시가 다르다. 전환을 중단하고 양쪽 사본을 보존한다. |
| 기타 오류 | 인증 실패, 다른 스트림·난수, 길이 오류 등으로 판정할 수 없다. 새 난수로 다시 검사한다. |

번호가 다르면 두 이력의 공통 조상은 확정할 수 없다. `pending` 필드는 번호 차이와 별도로 `.incoming-resume` 경로 존재 여부를 표시한다. 결과는 서명 시점에 한정된다. 호출 측이 난수를 재사용하면 과거 영수증을 구분할 수 없다. 응답 기한을 정하고 성공과 실패를 포함해 한 번 사용한 난수는 폐기한다. 경과 시간과 마지막 복원 시점은 외부 운영 기록과 대조한다.

### 복원 시점과 시험 경과 시간 점검

[복원 시험 도구](../tools/recovery_drill.py)는 Unix에서 실행한다. 원본의 사본 생성 기록, 대기 서버의 실제 복원 기록과 새 수신 영수증을 대조한다. 기존 전송 방식은 그대로 쓸 수 있다. 기존 DB 파일의 수정 시각을 신뢰해 사후에 기록을 만들지는 않는다.

**원본에서 사본 만들기**

전용 계정의 새 작업 경로에서 아래 명령을 실행한다. `CUTIE_SECURITY_FILE`에는 복구 키용 프로필을, `--source-profile`에는 원본 키용 프로필을 지정한다. 두 프로필과 전송 키는 각각 관리한다. 아래와 이후 예시에서 출력 파일과 대상 디렉터리는 매번 새 경로를 사용한다. 명령이 실패하면 해당 출력을 사용하지 않는다.

```sh
umask 077
set -C
CUTIE_SECURITY_FILE=/secure/dr.json CUTIE_RECOVERY_RESERVE_MIB=1024 \
  python3 tools/recovery_drill.py --key-file /secure/transfer.key --stream site-a \
  capture --binary ./cutie-storage --source /srv/live/cutie.db \
  --source-profile /secure/live.json --generation 1 --dest /backup/g1 > capture.json
```

1. 원본에서 `generation`과 `snapshot_sha256`을 별도 보관한다. 예시에서는 이 값을 `GEN`과 `PIN`에 설정한다. 외부 승인에 쓰는 기준값은 대기 측이 보내온 파일에서 읽지 않는다.
2. [인증된 전송](#2-인증된-전송과-수신)으로 사본을 보낸다. `capture.json`은 별도 인증 경로로 전달한다. 아카이브 루트 바깥에 보관하고 파일의 그룹·기타 권한을 제거한다.
3. 다음 세대에서는 `--generation 2 --previous "$PIN"`을 지정한다. 증분 생성에는 `--base /backup/g1/cutie.db`도 추가한다. 실제 읽기 결과가 직전 해시와 같으면 `idle=true`와 직전 번호를 반환한다. 같은 사본을 다시 보내지 않는다. 새 생성 기록으로 점검하려면 다시 복원 시험을 실행한다.

**대기 측에서 복원 시험하기**

```sh
umask 077
set -C
CUTIE_SECURITY_FILE=/secure/dr.json CUTIE_RECOVERY_RESERVE_MIB=1024 \
  python3 tools/recovery_drill.py --key-file /secure/transfer.key --stream site-a \
  drill --root /vault/site-a --generation "$GEN" --sha256 "$PIN" \
  --capture-file capture.json --binary ./cutie-storage --dest /dr-tests/run-001 > restore.json
```

이 명령은 전수 검사, 현재 세대와 부모 해시 대조, 실제 복원, 복원 DB의 길이와 SHA256 재검사를 수행한다. 수신 중인 사본이 있거나 복구 키를 사용할 수 없으면 성공 기록을 발급하지 않는다. 시험 DB는 자동 삭제하지 않는다. 격리 상태에서 보존 중인 객체의 읽기, 삭제 거부와 애플리케이션 복구를 확인하고 현장 보존 절차를 적용한다.

**기준값을 보관하는 측에서 점검하기**

`restore.json`을 인증 경로로 받고 매번 [새 난수로 영수증](#수신-영수증과-세대-차이)을 요청한다. 작업 기한을 별도로 정한다. 다음은 현장 요구사항에 맞춰 바꾸는 예시 값이다.

```sh
python3 tools/recovery_drill.py --key-file /secure/transfer.key --stream site-a \
  check --generation "$GEN" --sha256 "$PIN" --challenge "$CHALLENGE" \
  --capture-file capture.json --drill-file restore.json \
  --max-point-age 86400 --max-drill-age 7200 --max-restore 900 < receipt.bin
```

| 경보 | 초 단위 측정 범위 |
| --- | --- |
| `point_age` | 원본의 사본 생성 명령 시작부터 현재까지. 실제 DB 읽기 시점보다 이르게 잡은 보수적 값이다. |
| `drill_age` | 해당 생성 기록과 일치하는 복원 시험 완료부터 현재까지 |
| `restore` | 아카이브 잠금 획득 시도부터 복원 후 바이트 대조까지 단조 시계로 측정한 시간 |

- 종료 0은 세대와 해시가 일치하고 세 한도를 모두 충족한 경우다. 종료 3은 유효한 기록의 시간 초과나 `archive_pending`, `archive_behind`, `archive_ahead`, `archive_diverged` 경보다. 다른 오류는 판정 불가로 처리한다. 증거가 없거나 시각 순서가 뒤집힌 경우도 경보 대상으로 둔다.
- `--prometheus`를 추가하면 텍스트 형식으로 출력한다. 한 스트림의 한 작업이 관리하는 전용 파일을 쓴다. 종료 0 또는 3에서만 같은 파일시스템의 임시 파일을 원자적으로 교체한다. 이전 출력이 남을 수 있으므로 `cutie_recovery_healthy == 0` 외에 점검 중단도 감시한다. 예를 들어 5분 주기로 점검하면 `time() - cutie_recovery_checked_timestamp_seconds > 900`과 수집 대상별 지표 누락을 확인한다. 원본과 복원 기준 시각은 `cutie_recovery_point_timestamp_seconds`, `cutie_recovery_drill_timestamp_seconds`다.
- 원본, 대기 측과 검사 호스트의 시계를 동기화한다. 시간 기준은 DB 사본과 시험 절차에 한정된다. 원본에서 누락된 쓰기 수, 실시간 복제 지연, 트래픽 전환과 애플리케이션 기동 시간은 포함하지 않는다.
- 세대와 해시가 같아도 생성 기록이 바뀌면 이전 복원 기록은 재사용할 수 없다. 전송 키를 교체하면 새 키로 생성과 복원 시험을 다시 진행한다.

### 전송 인증 키의 계획 교체

기존 전송 인증 키와 전체 세대를 계속 신뢰할 수 있을 때만 사용한다. 수신을 중단하고 별도로 보관한 최신 세대 번호와 SHA256을 준비한다. DB 암호화 키와 전송 인증 키는 각각 독립적으로 보관한다. 새 디렉터리의 상위 경로는 운영자만 변경할 수 있어야 하고, 원본 전체를 복사할 여유 공간이 필요하다.

```sh
# 기존 키를 덮어쓰지 않고, 새 키를 보호된 경로에 한 번만 생성한다.
(umask 077 && set -C && openssl rand 32 > /secure/transfer-next.key) || exit 1
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  rotate-transport --root /vault/site-a --generation 2 --sha256 "$G2_SHA256" \
  --new-key-file /secure/transfer-next.key --dest /vault/site-a-next || exit 1
python3 tools/standby.py --key-file /secure/transfer-next.key --stream site-a \
  verify --root /vault/site-a-next --generation 2 --sha256 "$G2_SHA256"
```

- 기존 아카이브를 전수 검사하고 DB 파일을 세대별로 독립 복사한다. 스트림, 세대 번호, 암호문과 SHA256은 그대로 유지하고 각 매니페스트의 HMAC을 새 키로 계산한다. 결과를 다시 읽어 확인한 후에만 `.rotating` 표시를 제거한다. 기존 아카이브는 변경하지 않는다.
- 중단되거나 검증이 실패한 경로는 격리한다. 표시를 직접 제거하지 않는다. 새 목적지로 다시 시도한다. 교체 도구는 전송 키의 폐기, DB 재암호화 또는 KMS 키 교체를 수행하지 않는다.
- 새 사본의 검증이 성공하면 송신과 수신 양쪽을 새 전송 키로 바꾸고 수신 대상을 새 디렉터리로 변경한다. 3세대는 같은 스트림과 검증된 2세대 해시를 사용한다. 이전 사본과 검증용 키는 분리 보관한다. 이전 키 유출이 의심되면 독립적으로 신뢰할 수 있는 백업과 외부 기록으로 검증하기 전까지 그 키가 인증한 내역을 새로 인증하지 않는다.

## 3. 전수 검사와 전환

검사 시점의 보관 디렉터리에서 최신 해시를 다시 구하면 마지막 세대 삭제를 놓칠 수 있다. 외부에서 보관한 최신 번호와 해시를 사용한다. 아래는 두 세대가 수신된 경우다.

```sh
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  verify --root /vault/site-a --generation 2 --sha256 "$G2_SHA256"
CUTIE_SECURITY_FILE=/secure/dr.json python3 tools/standby.py \
  --key-file /secure/transfer.key --stream site-a restore --root /vault/site-a \
  --generation 2 --sha256 "$G2_SHA256" --binary ./cutie-storage --dest /srv/recovered-g2
```

위 예시는 키 교체 전 경로다. 교체했다면 새 키와 새 경로를 함께 사용한다. `verify`는 단독 점검용이다. `restore`도 전수 검사를 하고 복원 종료까지 공유 잠금을 유지해 같은 보관소의 수신 도구가 그 사이 다음 세대를 공개할 수 없게 한다. 수신이 잠금 충돌로 실패하면 복원 종료 후 재시도한다. DB 옆에 예상하지 않은 파일이 있으면 전수 검사를 거부한다. 이전 보관소에서 이 오류가 발생하면 원본을 보존하고 별도 사본에서 원인을 조사한다.

`restore`는 외부 기록과 일치하는 최신 세대만 보관소 밖 새 디렉터리에 복원한다. 성공 시 `verified_generations`, `snapshot_sha256`, `restored_bytes`를 확인한다. 시간 제한은 전수 검사 이후 실행 파일의 복원에 적용한다. 실패한 디렉터리는 자동으로 사용하지 않는다. 서비스 기동과 원본 쓰기 차단은 별도 절차다.

### 이전 세대 격리 복원

잘못된 쓰기나 삭제가 최신 사본에도 포함됐다면 `restore-point`로 이전 세대를 새 디렉터리에 복원한다. 최신 세대와 선택한 이전 세대의 번호 및 SHA-256을 각각 독립 보관 기록에서 가져온다. 이전 세대를 만들 때 사용한 복구 DB 키를 준비한다.

```sh
CUTIE_SECURITY_FILE=/secure/dr.json python3 tools/standby.py \
  --key-file /secure/transfer.key --stream site-a restore-point --root /vault/site-a \
  --generation 2 --sha256 "$G2_SHA256" --point-generation 1 --point-sha256 "$G1_SHA256" \
  --binary ./cutie-storage --dest /srv/isolated-g1
```

공유 잠금 아래 전체 세대의 인증값과 파일 해시를 확인한다. 이후 세대가 누락·손상돼도 거절한다. `verified_generations`와 `snapshot_sha256`은 최신 세대를 가리킨다. 실제 복원본은 `restored_generation`, `restored_sha256`, `restored_bytes`로 확인한다. 보관소와 운영 데이터는 그대로 유지된다. 복원 이후 추가된 법적 보존, 권한 변경과 삭제 기록은 이전 세대에 없을 수 있다. 사본을 격리하고 이를 대조한 뒤 필요한 데이터만 복구한다.

### 격리된 읽기 전용 점검

전수 검사 후 쓰기 전환 전에 보관 디렉터리를 읽기 전용으로 마운트해 확인할 수 있다. 서비스용 TLS 개인 키, 감사 수집기, S3 관리자 자격증명이 필요하다. 원본 트래픽과 분리된 주소를 사용한다.

```sh
CUTIE_DATA=/vault/site-a/0000000000000002 CUTIE_SECURITY_FILE=/secure/dr.json \
  CUTIE_BIND=127.0.0.1:9443 ./cutie-storage --serve-snapshot "$G2_SHA256"
```

외부 해시와 DB를 검사한 후 읽기 전용으로 열며 설정 변경, 객체 쓰기 및 삭제, 업로드 정리와 버킷 접근 로그 생성을 차단한다. 프로필 권한과 외부 감사 로그는 계속 적용된다. S3 응답의 `x-cutie-mode`는 `read-only-snapshot`이고 인증된 감사 요청에 `snapshot_sha256`이 기록된다. 시작 후에도 파일과 경로가 바뀌지 않게 보장한다. 이후 변경과 폐기된 접근 권한을 반영한 별도 프로필을 사용한다. 같은 디렉터리를 쓰기 모드로 바꾸는 명령은 없다.

### 운영 전환 전 확인

1. 전수 검사는 모든 세대의 인증 정보와 DB 전체 해시를 읽는다. 복원은 선택한 DB를 새 경로에 복사하고 해시와 DB 검사를 통과한 뒤 최종 이름으로 공개한다. 원본 디렉터리와 보관본은 그대로 둔다.
2. **기존 서버의 쓰기와 자동 재기동을 외부에서 차단하고 확인한 후에만 전환한다.** Unix 데이터 디렉터리 잠금은 같은 디렉터리를 여는 현 버전 프로세스 사이에서만 유효하다. 다른 매체, 구버전, 다른 호스트의 쓰기는 막을 수 없다.
3. 복원 시점 이후 생성한 객체와 법적 보존, 삭제, 권한 변경, 미완료 업로드 취소를 별도 기록과 대조한다. 이전 미완료 업로드가 복원될 수 있다. 프로필의 사용자 이름과 소유권을 재검토하고 새 접근 키로 제한된 부팅 시험을 한다. 격리된 상태에서 과거 버전, 보존 대상의 삭제 거부, 체크섬과 새 쓰기를 확인한 뒤 경로를 전환한다.
4. 마지막으로 복구할 수 있는 시점과 실제 서비스 재개 시각을 기록한다. 전환 후 새 쓰기가 발생했다면 이전 서버를 곧바로 다시 연결하지 않는다. 두 시점의 변경분을 보존하고 일치 여부를 확인한 후 새 원본에서 다음 세대를 만든다.

[프로세스 시험](../tests/snapshot.py)은 임시 원본과 키를 제거한 뒤 두 세대를 복구한다. [네트워크를 끈 Linux 컨테이너 시험](../tests/offline.py)은 `python tests/offline.py --standby IMAGE`로 실행한다. 호스트에 OpenSSL과 botocore가 필요하다. 암호화 원본 볼륨을 연결하지 않은 별도 볼륨에서 키와 DB 본문을 검사한다. 물리 서버 분리와 자동 전환은 시험 범위에 포함되지 않는다.

## 단일 호스트의 쓰기 권한 이전

같은 Unix 호스트의 두 복구 디렉터리 중 한 곳에서만 쓰기 서버를 기동하도록 제한할 수 있다. 두 서버를 멈추고 각각 복구한 비어 있지 않은 `cutie.db`를 준비한다. 운영자가 관리하는 로컬 파일시스템에 데이터 디렉터리와 분리된 경로를 하나 정한다. 다음 명령은 최초 한 번만 실행한다. 서비스 계정이 경로와 승인 파일을 읽을 수 있어야 한다.

```sh
python3 tools/writer_guard.py /srv/writer-guard init site-a
python3 tools/writer_guard.py /srv/writer-guard check
```

기존 TLS 보안 프로필 최상위에 다음 필드를 추가한다. 경로는 각 프로세스에서 보이는 절대 경로다.

```json
{
  "writer_guard": {
    "directory": "/srv/writer-guard",
    "data_directory": "/srv/active",
    "writer": "site-a",
    "generation": 1
  }
}
```

1. A를 기동한다. 쓰기 서버는 종료할 때까지 디렉터리를 배타적으로 잠근다. 실행 중에는 관리 도구의 check와 transfer도 실패한다. 읽기 전용 스냅샷과 복구 명령은 별도로 동작한다.
2. 이전할 때 신규 쓰기를 차단하고 A를 완전히 중지한다. 최신 백업을 B에 복원하고 본문과 보존 상태를 대조한다. 백업 이후의 쓰기, 법적 보존 변경과 자격증명 폐기를 모두 반영하기 전에는 승격하지 않는다.
3. `python3 tools/writer_guard.py /srv/writer-guard transfer site-a 1 site-b`를 실행한다. 현재 소유자와 세대가 맞을 때만 새 파일을 원자적으로 공개한다. 실패하거나 중단됐다면 check로 먼저 상태를 확인한다.
4. B의 프로필에 같은 잠금 디렉터리, B의 실제 데이터 디렉터리, site-b와 세대 2를 지정하고 기동한다. A의 이전 프로필은 기동할 수 없다. 복귀 시에는 B의 최신 사본을 다시 검증하고 B를 중지한 상태에서 site-b 2 site-a로 이전해 세대 3을 사용한다.

설정을 생략한 서버는 이 제한을 받지 않는다. 명시적인 null은 거부한다. 두 프로필과 시작 명령을 보호하고 같은 디렉터리 inode를 유지한다. 승인 파일을 직접 편집하거나 잠금 디렉터리를 교체·복원하지 않는다. 다른 호스트, NFS, 별도 복제한 잠금 경로나 보호 설정을 우회한 프로세스에는 효과가 없다. 다중 노드에서는 별도 쓰기 차단 장치와 장애 전환 절차가 필요하다. [강제 종료 및 경합 시험](../tests/writer_guard.py)에서 이전과 복귀를 확인했다.

### 전환 중 모니터링 자격증명

쓰기를 넘기기 전에 각 프로필에 독립적인 `metrics_token_file`을 준비한다. 전환 후 수집기는 새 프로필의 CA와 토큰을 사용해야 한다. 스냅샷의 버킷 지표 설정은 복원되지만 토큰은 서버 설정에서 읽는다.

[전환 시험](../tests/writer_guard.py)은 쓰기 프로세스 종료 후 같은 세대에서 권한 이전 16건을 시도해 하나만 성공하는지 검사한다. 최초 서버, 읽기 전용 사본, 전환한 서버와 복귀한 서버에서 해당 프로필 토큰으로 지표를 조회하고 다른 프로필의 토큰은 401로 거부하는지 확인한다. 한 호스트의 로컬 잠금을 사용한 결과다. 네트워크 분할과 여러 호스트의 동시 승격은 검증하지 않았다.

## 대기 서버 공간 계획

수신한 변경분도 디스크에는 독립된 전체 DB로 보관한다. 송신 파일 크기로 복구 공간을 정하면 부족할 수 있다. 다음 명령은 보관한 세대 전체의 HMAC, 순서와 파일 해시를 대조한 뒤 대상 상위 디렉터리의 여유 공간을 측정한다. 별도로 보관한 최신 번호와 해시를 사용한다. 대상 상위 디렉터리는 존재해야 하고 대상 자체는 없어야 한다. 대상은 생성하지 않는다.

```sh
python3 tools/standby.py --key-file /secure/transfer.key --stream site-a \
  plan --root /vault/site-a --generation 2 --sha256 "$G2_SHA256" \
  --dest /recovery/new-site --reserve-mib 1024
```

- `restore`는 최신 DB 한 개, `rotate_transport`는 모든 세대 합계를 기준으로 계산한다. 같은 목적지에서 각각 실행할 때의 예상량이다. 4 MiB와 세대당 64 KiB, 지정한 여유 공간을 더한다. 명령이 성공해도 각 작업의 `sufficient`와 `shortfall_bytes`를 확인한다. 이 검사는 복구 키로 실제 복원하는 훈련을 대신할 수 없다.
- `receive`, `restore`, `restore-point`, `rotate-transport`에도 `--reserve-mib 1024`처럼 지정한다. 잠금 안에서 수신할 전체 크기, 복원할 세대 또는 회전 대상 전체의 크기를 확인한다. 부족하면 임시 세대나 새 대상 디렉터리를 만들기 전에 실패한다. 수신의 `--max-bytes` 한도는 그대로 적용한다.
- `CUTIE_RECOVERY_RESERVE_MIB`와 `--reserve-mib`를 함께 지정하면 큰 값이 적용된다. 수신과 전송 키 교체는 복사 중과 공개 직전에 여유 공간을 확인한다. 복원 시 실행 파일에도 같은 설정을 전달한다. 전송 도구와 서버 실행 파일을 함께 업데이트한다.
- 두 설정을 모두 생략하면 기존 전송 동작을 유지한다. 명시적으로 0을 주면 여유 공간 추가 없이 예상 사용량을 점검한다. S3 서버의 `CUTIE_RESERVE_MIB`는 별개다. 다른 프로세스의 쓰기, 디스크 할당량과 파일시스템 비용으로 점검을 통과한 뒤에도 실패할 수 있다. 검증한 이전 세대와 키를 보존하고 실패한 출력은 승격하지 않는다.

## 외부 승인을 요구하는 수동 전환

새로 복원한 DB의 **첫 쓰기 기동 한 번**을 독립 승인 서버가 허가한다. 기존 호스트가 다시 쓰지 못하도록 전원·스토리지·네트워크를 차단하고 그 상태를 유지할 수 있는 현장에서만 사용한다. 이 기능은 차단 장치를 제어하거나 상시 임대권을 갱신하지 않는다. 프로필을 바꿀 수 있는 관리자는 제한을 우회할 수 있다. 자동 재시작과 자동 전환은 끈다.

### 승인 서버 준비

후보와 분리된 신뢰 호스트 한 곳에서 전용 계정, 로컬 파일시스템, Python 3.11 이상과 Ed25519를 지원하는 OpenSSL 3 이상을 사용한다. 오프라인 패키지의 tools 디렉터리를 함께 설치한다. 승인 서버에 검증된 전송 보관소와 전송 인증 키가 필요하다. DB 복호화 키는 필요 없다. 아래 예시는 기존 site-a의 쓰기 세대가 1인 경우다. 전용 키 경로와 두 원장 디렉터리는 처음 한 번만 만든다. /witness-backup에는 장애 영역이 다른 전용 볼륨을 미리 마운트한다. 두 경로가 실제로 다른 장치인지는 운영자가 확인한다. 기존 원장이 있으면 [이전 절차](#승인-원장-이전과-불일치-복구)를 먼저 따른다.

```sh
umask 077
mkdir /secure/cold-witness || exit 1
/usr/bin/openssl genpkey -algorithm ED25519 -out /secure/cold-witness/sign.pem || exit 1
python3 tools/promotion_authority.py init --ledger /secure/cold-witness/history --mirror /witness-backup/history \
  --stream records --writer site-a --writer-generation 1 \
  --openssl /usr/bin/openssl --signing-key /secure/cold-witness/sign.pem
```

결과의 `public`과 `ledger_sha256`을 별도 변경 불가 기록에 보존한다. 서명 키와 원장은 후보 서버로 복사하지 않는다. 승인 서버를 같은 원장에서 복제해 동시에 가동하지 않는다. 파일 잠금은 다른 호스트와 공유되지 않는다.

### 전환 절차

1. 쓰기 진입을 중단하고 진행 중인 작업을 정리한다. 마지막 사본을 전송하고 발신 측에서 따로 보관한 세대와 SHA-256으로 수신 기록을 확인한다. 마지막 커밋 이후의 변경, 법적 보존, 삭제, 사용자 철회, 키 교체와 감사 기록을 대조한다. 누락 여부를 확인할 수 없다면 전환을 보류한다.
2. 모든 종전 쓰기 서버와 재시작 경로를 차단한다. 전원이 꺼진 것만으로는 재기동을 막을 수 없다. 현장 차단 시스템이 **지속적 차단과 최종 동기화**를 독립적으로 확증해야 한다. 로그나 헬스체크 실패만으로 승인하지 않는다.
3. 후보 호스트에 새 디렉터리로 최신 세대를 복원한다. 필요한 키와 암호화 환경을 유지하고 `--check-all` 및 읽기 전용 사본으로 내용을 확인한다. 예시에서는 후보 전용 잠금 디렉터리를 `python3 tools/writer_guard.py /srv/site-b-lock init site-a`로 준비한 뒤 `transfer site-a 1 site-b`로 변경한다. 다른 호스트의 로컬 허가 파일은 복사하지 않는다. [승격의 신뢰 경계](security.md#쓰기-승격의-신뢰-경계)를 확인한다.
4. 승인 서버에 아래 인자를 고정한다. `PRIOR`는 별도 보존한 직전 원장 해시, `GEN`과 `TIP`은 발신 측에서 확인한 최신 세대와 DB 해시다. 후보가 지정한 명령·인자·환경을 받아 실행하면 안 된다. 인증된 후보 한 곳의 전용 연결만 허용하고 표준 입력과 출력을 그대로 전달한다.

```sh
python3 tools/promotion_authority.py authorize --ledger /secure/cold-witness/history --mirror /witness-backup/history \
  --prior-sha256 "$PRIOR" --stream records --writer site-b --writer-generation 2 \
  --root /vault/records --key-file /secure/transfer.key --generation "$GEN" --sha256 "$TIP" \
  --openssl /usr/bin/openssl --signing-key /secure/cold-witness/sign.pem \
  --fence-check /opt/site/confirm-isolation
```

`--fence-check`는 마지막 인자로 지정한다. 현장에서 설치한 절대 경로의 실행 파일이 요청 한 줄 전체를 표준 입력으로 받는다. 승인 대상, 모든 이전 서버의 차단 상태, 쓰기 시점과 영구 차단 정책을 검사한다. 확실한 경우에만 `FENCED `와 입력 바이트 전체의 소문자 SHA-256, LF 한 개를 출력하고 0으로 종료한다. 입력의 마지막 LF도 해시에 포함한다. 15초 이내에 확인할 수 없으면 거부한다. 단순히 해시만 돌려주는 프로그램을 운영에 사용하지 않는다.

5. 후보 서버의 기존 보안 프로필에 아래 항목을 추가한다. 두 해시 자리에는 각각 실제 소문자 64자리 값을 넣고 세대 7은 실제 전송 세대로 바꾼다. `/opt/site/request-approval`은 인증된 연결로 위 고정 명령에 요청을 보내는 현장 어댑터다. 예를 들어 호스트 키를 고정한 SSH 강제 명령을 전용 인증서에 연결하고 셸·포트 전달·TTY를 비활성화한다. 기본 이미지에는 이 어댑터가 없다.

```json
{
  "writer_guard": {
    "directory": "/srv/site-b-lock",
    "data_directory": "/srv/site-b-restored",
    "writer": "site-b",
    "generation": 2,
    "promotion": {
      "stream": "records",
      "previous_writer": "site-a",
      "snapshot_generation": 7,
      "snapshot_sha256": "<TIP>",
      "public_key_hex": "<PUBLIC>",
      "command": ["/opt/site/request-approval"],
      "timeout_seconds": 120
    }
  }
}
```

6. 승인 서버는 원장의 모든 이전 서명과 세대 연결, 전송 사본 전체의 MAC과 해시, 마지막 승격 사본이 같은 이력에 있는지와 최신 세대를 검사한다. 두 원장의 해시와 모든 서명이 일치해야 차단을 확인한다. 양쪽에 영수증을 새 파일로 만들고 각 파일과 상위 디렉터리를 동기화한 뒤 다시 읽어 대조하고 서명을 돌려준다. 후보가 기동하면 쓰기 개방 전에 이전 서버가 여전히 차단됐는지 확인한다.
7. 승인 서버에서 `python3 tools/promotion_authority.py status --ledger /secure/cold-witness/history`로 마지막 상태를 조회한다. 이 명령은 기록 구조와 해시 연결을 확인한다. 새 파일의 해시를 독립적으로 대조해 외부에 남기고, 서명과 외부 기준값을 다음과 같이 검증한다. 개인 키 없이 별도 감사 호스트에 원장 사본만 두고 실행할 수 있다.

```sh
python3 tools/promotion_authority.py verify --ledger /secure/cold-witness/history --mirror /witness-backup/history \
  --openssl /usr/bin/openssl --public-key-hex "$PUBLIC" --ledger-sha256 "$EXPECTED_HEAD"
```

**중단과 복귀**　서명 응답 유실이나 후보 기동 실패도 승인 세대를 소비할 수 있다. 응답이 없으면 두 호스트의 쓰기를 막고 원장·현장 차단·DB와 감사 기록을 먼저 대조한다. 원장을 지우거나 예전 값으로 되돌리지 않는다. 과거 승인 명령도 비활성화한다. 원장 전체와 외부 기준값을 함께 되돌리면 이 도구로 탐지할 수 없다. 승격 뒤 바뀐 DB는 같은 프로필로 재시작할 수 없다. 지속 운영에 필요한 재시작 절차를 별도 승인하고 검증하기 전에는 실서비스에 사용하지 않는다. 복귀는 변경된 DB의 새 사본을 같은 전송 계보에 추가하고, 이전 후보까지 차단한 뒤 쓰기 세대 3과 새 대상 프로필로 진행한다.

### 복원 시험을 승인 조건으로 사용하기

승인 서버에서 고정한 `authorize` 명령에 다음 인자를 추가한다. 위치는 `--fence-check` 앞이다. 두 파일 경로는 절대 경로로 지정한다.

```text
--require-drill /secure/proofs/capture.json /secure/proofs/restore.json 86400 7200 900
```

세 숫자는 각각 [사본 경과 시간, 복원 시험 경과 시간, 복원 소요 시간](#복원-시점과-시험-경과-시간-점검)의 상한 초다. 원장과 아카이브를 잠근 상태에서 현장 차단 확인 전과 승인 원장 기록 직전에 검사한다. 중간에 파일이 손상되거나 기한을 넘기면 서명을 전달하지 않는다. 기존 승인 원장은 그대로 유지한다. 이때도 원본의 물리적 차단은 이미 완료됐을 수 있으므로 실제 장치 상태를 독립적으로 확인한다.

기존 명령은 이 옵션 없이도 동작한다. 이 조건이 필요한 현장에서는 승인 서버의 강제 명령을 고정하고 후보 서버가 인자를 생략하거나 파일을 교체하지 못하게 한다. 전송 키를 보유한 주체가 두 기록을 만들 수 있다. 차단 장치와 승인 서명 키를 별도로 보호한다.

### 승인이 전달되지 않았을 때

응답을 받지 못한 후보도 서명을 받았을 가능성이 있다. 승인 원장에 후보가 기록됐다면 해당 쓰기 세대는 사용된 것으로 간주한다. 다른 후보가 같은 세대를 다시 요청하지 않는다.

1. 원본과 모든 후보를 차단하고 재기동을 막는다. 독립적으로 보관한 원장 해시, 승인 기록과 실제 서버의 쓰기·감사 기록을 확인한다. 어떤 쓰기가 마지막인지 확정할 수 없다면 복구를 중단하고 사본과 WAL을 보존한다.
2. [격리 시험](adoption.md#외부-서명과-복귀-시험)에서는 후보가 쓰기 포트를 열기 전에 응답을 버렸고 DB가 고정한 복원본과 같았다. 이 조건에서는 정지한 사본에 `--rotate-key`를 사용해 새 키로 전체 사본을 만들고 이전 세대 해시를 `send --previous`에 지정했다. 새 DB 키로 보관소에 수신한다. 변경된 DB가 있으면 반드시 해당 쓰기와 보존 이력까지 대조한 최신 사본을 사용한다.
3. 마지막 원장에 기록된 후보를 이전 쓰기 서버로 지정한다. 다른 서버에 새 쓰기 세대, 새 전송 세대와 해시를 설정하고 외부 승인을 다시 받는다. 전체 검증과 복귀 시험 전까지 두 DB 키와 사본을 모두 보존한다.


### 승인 원장 이전과 불일치 복구

23a1c2e에서 쓰던 원장 형식은 유지한다. 새 도구는 `init`과 `authorize`에서 `--mirror`를 요구한다. 기존 단일 원장 인자만 넘기는 강제 명령은 실패하므로 전환 전에 승인 서버 설정을 갱신한다. 예전 도구로 승인하는 경로도 닫는다.

1. 승인 발급과 후보 재기동을 중지한다. 모든 관련 서버의 쓰기 차단을 유지한다. 원장 파일을 삭제하거나 덮어쓰지 않는다. 각 원장에 `status --ledger 경로`를 실행해 마지막 기록을 확인한다.
2. 독립적으로 보존한 공개 키와 최신 원장 해시로 각각 `verify`를 실행한다. 이때는 `--mirror`를 생략해 단일 원장을 검증한다. 최초 이전 시에도 이 단계가 필요하다. 두 기록이 다르면 서명 응답이 전달되지 않았어도 새 권한이 발급됐을 수 있다. 최신 세대를 확정할 수 없으면 복구를 보류한다. 더 짧은 원장에 맞춰 세대를 낮추지 않는다.
3. 다음 명령은 신뢰하는 원장 전체의 서명과 마지막 해시를 검증한 뒤 **존재하지 않는 새 경로**에 복사한다. 원본과 대상은 서로 포함되지 않는 절대 경로여야 한다. 키 파일은 필요 없다. 중간에 실패한 디렉터리는 조사용으로 남기고 다음 시도에 새 경로를 사용한다.

```sh
python3 tools/promotion_authority.py copy-ledger --ledger "$VERIFIED_SOURCE" --mirror "$FRESH_PATH" \
  --public-key-hex "$PUBLIC" --ledger-sha256 "$EXPECTED_HEAD" --openssl /usr/bin/openssl
python3 tools/promotion_authority.py verify --ledger "$VERIFIED_SOURCE" --mirror "$FRESH_PATH" \
  --public-key-hex "$PUBLIC" --ledger-sha256 "$EXPECTED_HEAD" --openssl /usr/bin/openssl
```

4. 재검증 뒤 승인 서버의 두 경로를 갱신하고 새 세대와 고정 해시를 사용한다. 복사는 쓰기 권한을 발급하거나 기존 세대를 재사용하지 않는다. 두 디렉터리와 외부 기준값을 함께 과거로 되돌리면 이 검사로 탐지할 수 없다. 이 절차에는 자동 선출이나 분산 합의가 없다.

### 복구 시점 이후의 변경 확인

원본이 살아 있고 다음 사본을 만들 수 있을 때 사용한다. 대기 측에서 마지막으로 복원 시험과 수신 점검을 마친 세대의 번호와 SHA256을 외부 기록에서 가져온다. 같은 스트림의 원본 측에서 [생성 절차](#복원-시점과-시험-경과-시간-점검)를 따라 두 번째 사본을 만든다. 두 생성 기록과 사본을 덮어쓰지 않는다. 다음 예는 1세대 이후에 생성한 사본을 전송하기 전에 실행한다. 호출할 때마다 [새 난수로 수신 영수증](#수신-영수증과-세대-차이)을 요청해 `CHALLENGE`와 `receipt.bin`을 준비한다. 수신 중인 세대가 있거나 기준 세대와 수신 기록이 다르면 비교를 중단한다. `NEXT_PIN`은 방금 발행한 생성 기록의 해시 필드 `snapshot_sha256`을 별도로 보관한 값이다.

```sh
umask 077
rc=0
CUTIE_SECURITY_FILE=/secure/dr.json \
  python3 tools/recovery_drill.py --key-file /secure/transfer.key --stream site-a \
  gap --binary ./cutie-storage --challenge "$CHALLENGE" --generation 1 --sha256 "$PIN" \
  --capture-file capture.json --base /backup/g1/cutie.db \
  --next-capture next.json --next-db /backup/g2/cutie.db --next-sha256 "$NEXT_PIN" < receipt.bin || rc=$?
case "$rc" in
  0) echo '두 사본의 저장 행이 같습니다.' ;;
  3) echo '변경 내역을 확인하고 전송과 복원 시험을 진행하세요.' ;;
  *) echo '비교 실패. 전환을 보류하세요.' >&2; exit "$rc" ;;
esac
```

- MAC으로 인증한 생성 기록의 스트림, 이전 해시, 세대 순서와 시간 순서를 검사한다. 내용이 같은 증분 사본은 같은 번호를 유지한다. 독립적으로 만든 전체 사본은 암호문 해시가 달라도 행이 같을 수 있다.
- 두 사본은 같은 복구 키로 열려야 한다. 도구는 각각 전체 검사를 수행하고 동일한 저장소 식별자와 스키마를 요구한다. 삭제나 재작성 없이 기본 키 순으로 읽는다. 공통 행의 본문은 복호화해 256 KiB씩 비교한다. 두 사본 전체를 여러 번 읽으므로 운영 I/O 예산에 맞춰 실행한다.
- JSON의 `changes`에는 차이가 난 테이블만 표시한다. 기준에서 다음 사본으로 이동할 때 추가·삭제·수정된 행은 `added`, `removed`, `modified`다. `content_changed`는 기존 행의 본문이 달라진 경우다. `old_body_bytes`는 삭제 또는 교체된 이전 본문, `new_body_bytes`는 추가 또는 교체된 다음 본문의 전체 크기다. 메타데이터만 수정하면 두 값은 0이다.
- `objects`는 현재 조회 결과, `history`는 버전, `delete_markers`는 삭제 마커, `upload_parts`는 미완료 파트다. 같은 내용이 현재 조회 결과와 버전에 함께 나타날 수 있어 합산하지 않는다. `history.protection_changed`는 기존 버전의 법적 보존, 보존 모드 또는 기한 변경 건수다. 추가·제거된 버전에 법적 보존이나 보존 기한이 기록돼 있으면 `added_with_protection`과 `removed_with_protection`에 집계한다. 이미 지난 기한도 포함한다. 태그, 파트 구성, 버킷 정책, 키 재료 등은 별도 행으로 표시한다.
- 두 시점 사이에서 생성 후 삭제된 객체, 다음 사본 이후의 쓰기, 별도 감사 로그와 외부 카탈로그는 이 비교로 복원할 수 없다. 실제 전송량이나 미복제 API 요청 수를 나타내지 않는다. 변경이 없어도 수신·복원 확인, 원본 쓰기 차단과 승인 절차는 모두 필요하다.
- `--prometheus`를 추가하면 고정된 지표만 출력한다. 변경 여부는 `cutie_snapshot_gap_changed`, 기존 버전 보호 변경은 `cutie_snapshot_gap_protection_changed`, 새 파트 본문 크기는 `cutie_snapshot_gap_new_body_bytes{table="upload_parts"}`에서 확인한다. 각 값은 최근 비교 한 번에 대한 게이지다. 이전 결과가 남아 있을 수 있으므로 `cutie_snapshot_gap_checked_timestamp_seconds`와 원본 사본의 `cutie_snapshot_gap_next_timestamp_seconds`도 확인한다. 파일 교체는 종료 0과 3에서만 수행한다.

### 계획 전환 전 마지막 쓰기 확인

계획 점검으로 기존 서버를 정상 종료할 수 있을 때 사용하는 선택 기능이다. 중단한 서버의 실제 데이터 디렉터리와 승인 서버가 보관하는 수신 이력을 신뢰할 수 있는 Unix 호스트에서 함께 읽을 수 있어야 한다. 원본 검사를 별도 호스트에서 실행할 수도 있다. 원본을 잃었거나 사본만 접근할 수 있는 사고 복구에는 적용할 수 없다. 현장 차단 장치와 [전환 절차](#전환-절차)는 별도로 필요하다.

**1. 쓰기를 중단하기 전에 공간을 확인한다.** 원본과 임시 작업 디렉터리는 운영 계정 소유이고 그룹·기타 권한이 없어야 한다. 원본, 작업 공간, 수신 이력은 서로 포함되지 않는 별도 경로를 사용한다. 예시는 작업 공간에 1 GiB를 남긴다.

```sh
python3 tools/promotion_authority.py plan-source \
  --source /srv/live --scratch /var/lib/cutie/verify --reserve-mib 1024
```

이 명령은 키가 필요 없고 운영 서버의 잠금을 획득하지 않는다. 측정 시점의 DB와 WAL 크기에 4 MiB와 지정한 여유 공간을 더한다. 종료 3이면 `shortfall_bytes`를 확인한다. 종료 0이어도 전환 시점까지의 증가분과 복원 시험용 공간을 별도로 확보한다. 승인 단계에서는 잠금을 얻은 후 다시 계산한다.

**2. 최종 사본을 준비한다.** 외부에서 새 쓰기를 막고 진행 중인 요청을 마친 뒤 원본 서비스를 정상 종료한다. 자동 재시작도 차단한다. [사본 생성과 복원 시험](#복원-시점과-시험-경과-시간-점검)에 따라 최종 사본을 만든다. 새 세대라면 수신까지 마친다. 무변경 증분이라면 직전 번호와 해시를 유지하고 새로운 생성 기록으로 다시 복원 시험을 한다. 전환 대상 세대는 직전 승인 원장의 사본 세대보다 커야 한다. 설정한 제한 시간 동안 원본 정지 상태를 유지한다.

**3. 서명 키 없이 모의 점검한다.** 승인 서버에서 독립적으로 확인한 수신 번호와 해시를 `GEN`과 `PIN`에 넣는다. 아래 인자는 신뢰된 로컬 설정에서 읽는다. 후보가 보내는 요청에서 경로를 가져오지 않는다.

```sh
python3 tools/promotion_authority.py verify-source \
  --stream site-a --root /vault/site-a --key-file /secure/transfer.key \
  --generation "$GEN" --sha256 "$PIN" \
  --require-drill /secure/proofs/capture.json /secure/proofs/restore.json 86400 7200 900 \
  --require-stopped-source /srv/live /secure/live.json /secure/dr.json \
  /opt/cutie/cutie-storage /var/lib/cutie/verify 1024
```

종료 0과 `source_matches=true`인 경우에만 다음 절차로 진행한다. 이 결과는 해당 시점에 한정된다. 원장 변경, 차단 명령과 서명 발급은 일어나지 않는다. 새 쓰기가 있었다면 원본을 다시 중단하고 새 사본의 전송과 복원 시험부터 반복한다. WAL이 남아 있거나 비정상 종료했다면 원본과 부속 파일을 함께 보존하고 정상 복구·종료 후 재시도한다. WAL이나 공유 메모리 파일을 직접 지우지 않는다.

**4. 실제 승인에도 조건을 고정한다.** 승인 서버의 `authorize` 명령에 위와 같은 `--require-drill`과 `--require-stopped-source` 두 옵션을 `--fence-check`보다 앞에 넣는다. 원본 디렉터리, 원본 키 프로필, 수신 키 프로필, 바이너리, 임시 공간, 보존할 MiB 순이다. 소스 비교 옵션만 주면 거부한다. 승인 서버는 사전 점검 결과를 재사용하지 않고 다시 검사한다. 기존 승인 명령의 인자와 서명 형식은 유지된다.

- 승인 서버는 원본 디렉터리를 잠그고 암호화 DB를 임시 공간에 복사한다. SQLCipher가 읽기 과정에서 만드는 WAL과 공유 메모리 파일을 원본에서 분리한다. `--verify-copy`로 서로 다른 DB 키로 열리는 두 DB의 논리 행과 본문을 대조한다. 변경 메타데이터, 삭제 마커와 미완료 파트도 대상이다.
- 외부 차단을 확인하고 서명을 준비한 뒤 전체 수신 이력, 미완료 상태, 두 원장과 복원 기록 기한을 다시 확인한다. 원본 잠금은 원장 기록과 서명 응답까지 유지한다. 실패 시 이미 차단됐거나 원장에 기록됐을 수 있으므로 [응답 누락 절차](#승인이-전달되지-않았을-때)를 따른다.
- 바이너리 호출 한도는 240초이고 후보 측 승인 요청 한도는 최대 300초다. 전체 이력을 두 번 읽고 원본 DB와 복구 사본을 비교하는 비용을 포함해 실제 크기로 연습한다. 기한을 넘기면 승인을 보류한다. 외부 키 공급자는 프로필에 고정한 절대 경로의 프로그램으로 설정한다. 비교 프로세스에 전달되는 환경 변수는 `PATH`, `CUTIE_DATA`, `CUTIE_SECURITY_FILE`뿐이다. 공급자 설정과 권한은 전용 실행 환경에서 준비한다.

### 원본 검사와 쓰기 승인 분리

검사 전용 호스트가 정지한 DB와 복구 사본을 읽고 별도 승인 서버가 최종 쓰기 서명을 발급하는 선택 방식이다. 승인 서버에는 DB 키를 두지 않는다. 두 호스트는 같은 수신 세대를 확인할 수 있어야 하며 전송 키, 수신 이력, 생성·복원 시험 기록과 외부에 고정한 마지막 번호와 해시가 필요하다. 승인 서버는 후보의 요청에서 명령이나 경로를 가져오지 않는다.

1. 원본 쓰기를 차단한 뒤에도 검사 호스트에서 실제 정지된 원본을 읽을 수 있도록 준비한다. 읽기 전용으로 전환한 전용 볼륨을 예로 들 수 있다. 원본 서버의 전원을 끄면 검사 호스트도 함께 접근을 잃는 배치에는 이 방법을 사용할 수 없다.
2. 검사 호스트에서 전용 Ed25519 키 쌍을 만든다. [승인 서버 준비](#승인-서버-준비)와 같은 방식으로 새 파일에 생성하고 원본 검사 공개 키 32바이트를 소문자 64자리 16진수로 승인 서버에 고정한다. 승인 키와 검사 키는 별도로 관리한다.
3. 검사 호스트에서 앞의 `verify-source`를 실행해 정상 대조를 확인한다. 인증된 관리 경로로 아래 고정 명령만 실행하도록 설정한다. `GEN`과 `PIN`은 운영자가 지정한 이번 수신 세대 값이다. 계정 권한으로 인자나 실행 파일을 교체할 수 없어야 한다.

```sh
exec /usr/bin/python3 /opt/cutie/tools/promotion_authority.py attest-source \
  --stream site-a --root /vault/site-a --key-file /secure/transfer.key \
  --generation "$GEN" --sha256 "$PIN" \
  --require-drill /secure/proofs/capture.json /secure/proofs/restore.json 86400 7200 900 \
  --require-stopped-source /srv/live /secure/live.json /secure/dr.json \
  /opt/cutie/cutie-storage /var/lib/cutie/verify 1024 \
  --openssl /usr/bin/openssl --signing-key /secure/inspector.pem
```

4. 승인 서버에는 검사 명령을 호출하는 현장 전용 실행 파일을 준비한다. 예시 경로는 `/opt/site/check-stopped`이다. 인자 없이 실행하며 표준 입력을 그대로 전달하고 표준 출력으로 검사 서명 64바이트만 반환한다. 원격 호스트 인증과 명령 고정, 시간 제한, 재시도 정책은 운영자가 구성한다. 이 실행 파일에 전달되는 환경은 `PATH=/usr/bin:/bin`뿐이다. 실패하면 0 이외의 상태로 종료한다.
5. 승인 서버의 `authorize` 명령에 아래 옵션을 `--fence-check` 앞에 둔다. 승인 서버에서 `--require-stopped-source`를 함께 지정하면 거부한다.

```text
--require-drill /secure/proofs/capture.json /secure/proofs/restore.json 86400 7200 900
--require-source-proof /opt/site/check-stopped <INSPECTOR_PUBLIC_HEX>
```

승인 서버는 현장 차단 확인 후 난수 32바이트를 새로 생성한다. 검사 호스트는 요청 형식, 스트림과 수신 세대를 검증하고 원본 대조를 실행한다. 응답은 이번 난수와 후보 요청의 SHA256, 스트림, 사본 번호·해시를 포함하는 `cutie-stopped-source-v1` 메시지에 대한 서명이다. 실행 파일 응답 제한 240초에는 원격 검사 시간도 포함된다. 연결이 끊기면 이전 응답을 재사용하지 않는다.

검사 호스트의 디렉터리 잠금은 검사 응답 뒤 해제된다. 외부 차단은 전환을 마친 뒤에도 계속 유지해야 한다. 실패하면 원본이 이미 차단됐을 수 있다. 승인 원장은 최종 승인 서명만 보관하므로 원장만 보고 두 호스트에서 어떤 검사를 수행했는지 추론하지 않는다.

### 검사 서명 보관과 사후 대조

분리 구성에서 원본 확인 서명을 보존하려면 승인 서버의 `authorize`에 `--save-source-receipt /secure/source-checks/attempt-0001.json`을 추가한다. `--fence-check` 앞에 두고 시도마다 새 파일 경로를 지정한다. 상위 디렉터리는 실행 계정 전용으로 미리 만들고 수신 이력과 두 승인 원장 바깥에 둔다. 기존 파일은 덮어쓰지 않는다. 이 옵션은 `--require-source-proof`와 함께 사용한다.

승인 서버는 검사 요청과 검사 서명을 파일과 상위 디렉터리에 동기화하고 다시 읽은 뒤 두 원장에 기록한다. 검사 파일에 최종 쓰기 승인 서명은 포함하지 않는다. 파일이 만들어진 직후 중단되면 검사 파일만 남을 수 있다. 운영자는 파일의 SHA256과 원장 헤드를 각자 독립적으로 보존하고, 원장 교체나 복사 시 검사 파일도 별도 백업한다. `copy-ledger`는 이 파일을 복사하지 않는다.

```sh
python3 tools/promotion_authority.py verify \
  --ledger /secure/cold-witness/history --mirror /witness-backup/history \
  --openssl /usr/bin/openssl --public-key-hex "$PUBLIC" --ledger-sha256 "$EXPECTED_HEAD" \
  --source-receipt /secure/source-checks/attempt-0001.json "$INSPECTOR_PUBLIC" "$RECEIPT_SHA256"
```

검증에는 두 개인 키와 DB 키가 필요 없다. 성공하면 `source_grant_sha256`은 검사 서명이 가리킨 후보 요청의 해시다. 원장 헤드가 이후에 진행됐더라도 전체 서명 이력 중 일치한 요청을 찾는다. 파일 해시, 검사 서명, 스트림·사본 번호·사본 해시와 원장 속 요청을 대조한다. 검증 실패 시 인수 근거로 사용하지 않는다. 일치는 해당 요청에 대한 두 서명을 확인해 준다. 실제 차단 장치의 상태, 현장 시각과 두 서명의 발급 순서는 별도 운영 기록으로 확인한다.

### 검사 기록 일괄 감사와 복구

원본 검사 기록을 쓰기 승인과 구분하려면 먼저 두 원장과 검사 기록 디렉터리의 변경을 중지한다. 같은 스트림에 속한 파일만 전용 디렉터리에 모은다. 여러 검사 키를 사용했다면 아래 교체 내역을 함께 지정한다. 파일명도 보존한다. 디렉터리는 소유자만 접근 가능한 절대 경로로 지정한다. 경로에 심볼릭 링크를 쓰지 않는다. 감사 중에는 승인 도구와 같은 잠금을 사용하므로 새 전환이 거부될 수 있다.

아래 예시에서 첫 원장 항목은 쓰기 세대 1이고 세대 2부터 모든 전환에 별도 검사 기록이 필요하다고 가정한다. 사본 번호와 쓰기 세대는 다를 수 있다. 두 공개 키와 원장 헤드는 운영자가 별도 보관한 값을 사용한다.

```sh
set -- --ledger /secure/cold-witness/history --mirror /witness-backup/history \
  --public-key-hex "$PUBLIC" --ledger-sha256 "$EXPECTED_HEAD" --openssl /usr/bin/openssl \
  --inspector-public-hex "$INSPECTOR_PUBLIC" --from-writer-generation 2
python3 tools/promotion_authority.py audit-sources "$@" --receipts /secure/source-checks
```

첫 조회는 종료 코드 3으로 검토를 요청한다. `covered`는 원장과 연결된 세대, `missing`은 해당 서명이 없는 세대다. `multiple`은 한 요청에 서로 다른 검사 기록이 있는 세대다. 재시도 중 어느 검사가 승인 직전에 수행됐는지 단정할 수 없다. `unpaired_receipt_sha256`은 두 원장에서 요청을 찾지 못한 파일의 SHA256이다. 최초 승인 전에도 초기 세대의 다음 번호를 지정해 미연결 기록을 찾을 수 있다. 승인된 세대가 하나도 없으면 항상 검토가 필요하다.

운영 기록 및 파일별 해시와 대조한 후 `inventory_sha256`을 별도 신뢰 저장소에 보존한다. 이 값은 파일명과 내용 해시, 두 공개 키, 원장 헤드와 시작 세대를 묶는다. 최초 대조 이전의 유실은 목록만으로 알아낼 수 없다. 원장이나 파일이 추가되면 이전 시점의 원장과 목록을 함께 보존하고 새 목록을 다시 대조한다.

```sh
python3 tools/promotion_authority.py copy-sources "$@" --receipts /secure/source-checks \
  --inventory-sha256 "$EXPECTED_INVENTORY" --destination /vault/checks-0001 --reserve-mib 512
python3 tools/promotion_authority.py audit-sources "$@" --receipts /vault/checks-0001 \
  --inventory-sha256 "$EXPECTED_INVENTORY"
```

| 종료 코드 | 운영 판단 |
| --- | --- |
| 0 | 고정한 목록과 두 원장이 일치하고 지정한 구간의 모든 승인에 검사 기록이 하나씩 있다. |
| 3 | 신뢰 기준 미지정 또는 추가 조사 필요. `copy_verified=true`이면 미연결 기록까지 보존하고 재검증했다. |
| 1 | 서명 또는 목록 불일치, 한쪽 원장만 갱신됨, 링크·중복 파일, 공간 부족 등의 실패. 원본을 보존하고 양쪽 원장을 별도로 조사한다. |

복구할 때는 동일한 시점의 두 원장과 검사 기록 사본을 대조한다. 새 위치에 복원하려면 검증된 사본을 입력으로 다시 `copy-sources`를 실행한다. 복사 도중 중단된 경로는 격리하고 다른 새 경로로 재시도한다. 이 도구는 전환을 승인하거나 차단을 해제하지 않는다. 실제 장치 상태와 기존 서버의 쓰기 차단 여부를 따로 확인한다.

### 검사 키 교체

기준은 검사 요청과 승인 원장에 서명된 **사본 번호**다. 쓰기 세대와 다를 수 있다. 예를 들어 쓰기 세대 2에서 사본 2를 승인하고 다음 전환에서 사본 4를 승인했다면 새 검사 키가 사본 4부터 적용되도록 지정할 수 있다.

1. 새 검사 호스트에서 별도의 Ed25519 키를 준비한다. 최초 공개 키, 새 공개 키와 적용 시작 번호를 운영자가 독립적으로 확인하고 보존한다. 키 교체 전에 원장 두 개와 검사 기록, 이전 목록 해시를 함께 보존한다.
2. 승인 명령의 기존 `--require-source-proof "$EXECUTABLE" "$FIRST_PUBLIC"`에는 최초 공개 키를 둔다. `--fence-check` 앞에 `--rotate-inspector 4 "$NEXT_PUBLIC"`을 넣는다. 실행 파일은 사본 4부터 새 키로 서명하는 검사 호스트를 호출해야 한다. 이전 공개 키로 재시도하지 않는다.
3. `verify --source-receipt`의 공개 키와 일괄 명령의 `--inspector-public-hex`에도 최초 공개 키를 지정한다. 모든 명령에 같은 교체 내역을 전달한다. 다음 교체는 번호가 커지는 순서대로 옵션을 반복한다. 번호 1은 최초 키가 사용한다. 승인 키 재사용, 이전 검사 키 재등록, 같은 번호 반복과 역순은 거부한다.

위 일괄 감사 예시의 공통 인자에 교체 내역을 추가한 경우다. `INSPECTOR_PUBLIC`은 최초 공개 키다.

```sh
set -- "$@" --rotate-inspector 4 "$NEXT_PUBLIC"
python3 tools/promotion_authority.py audit-sources "$@" --receipts /secure/source-checks
```

첫 조회는 검토용이다. 두 원장과 전환 기록, 교체 내역을 대조한 뒤 새 목록 해시를 보존한다. 현재 파일에 사용되지 않은 구간을 바꿔도 목록 해시가 달라진다. 이전 단일 키 목록은 교체 인자 없이 기존 헤드와 사본을 사용해 검증한다. 교체 인자를 지원하지 않는 구버전에 새 목록을 전달할 수 없다.

보존용 S3에 별도 복사하는 경우 파일명, 버전 ID와 목록 해시를 독립적으로 보존한다. 최신 버전에 삭제 마커가 있어도 보호된 버전을 버전 ID로 가져와 원래 이름으로 복구할 수 있다. 복원한 두 원장과 검사 파일을 다시 대조한다. 이 명령은 외부 S3에 파일을 자동으로 업로드하지 않는다.

### 전환 기록을 별도 S3에 보관하고 복구하기

[보관 도구](../tools/evidence_vault.py)는 두 승인 원장과 검사 기록을 한 객체로 묶는다. DB와 객체 본문, 개인 키는 별도 백업한다. 승인 원장은 민감한 서명 자료다. 서비스와 장애 영역을 분리한 HTTPS 저장소에 전용 Object Lock 버킷을 미리 만든다. 버킷의 쓰기 및 삭제 권한, 키 접근과 보관 매체의 관리자 권한을 분리한다. 같은 저장소가 고장나면 그 안에 둔 복구 자료도 읽지 못한다.

호스트에 [오프라인 설치](offline.md)로 Boto3를 준비하고 Ed25519를 지원하는 OpenSSL 3 실행 파일의 절대 경로를 지정한다. 검사 및 복구 중 운영체제의 임시 디렉터리에 서명 자료가 평문으로 기록된다. 전용 계정과 암호화된 임시 공간을 사용한다. 아래 명령은 Bash 예시다. 신뢰할 수 있는 위치에서 확인한 두 공개 키와 해시를 준비한다. 검사 키가 교체되었다면 `trust` 배열에 [교체 내역](#검사-키-교체)을 동일하게 추가한다.

```bash
tool=(.venv/bin/python tools/evidence_vault.py)
trust=(--openssl /usr/bin/openssl --public-key-hex "$PUBLIC"
       --inspector-public-hex "$INSPECTOR_PUBLIC" --from-writer-generation 2
       --ledger-sha256 "$EXPECTED_HEAD" --inventory-sha256 "$EXPECTED_INVENTORY")
source_dirs=(--ledger /secure/cold-witness/history --mirror /witness-backup/history
             --receipts /secure/source-checks)
"${tool[@]}" plan "${trust[@]}" "${source_dirs[@]}"
```

`plan`은 네트워크 연결 없이 파일을 읽고 서명, 원장과 목록을 재검증한다. 출력의 `sha256`과 `key`를 독립적으로 보존한다. 파일명은 영문자 또는 숫자로 시작하고 영숫자, 점, 밑줄, 하이픈만 허용한다. 파일당 이름은 최대 200자, 내용은 최대 2,048바이트다. 인코딩한 전체 묶음의 상한은 8 MiB다.

관리자가 사전에 Object Lock 버킷을 만들고 AES256을 지원하는 암호화 저장소를 준비한다. `publish`에는 전용 `evidence_publisher` 계정을 사용한다. 아래 예시는 HTTPS 보안 프로필의 `users` 배열에 추가할 항목이다. 기존 서버는 이 역할을 해석하지 못하므로 서버를 먼저 업그레이드한다.

```json
{
  "name": "archive-publisher",
  "access_key": "archive-publisher",
  "secret_file": "/secure/publisher.secret",
  "role": "evidence_publisher",
  "buckets": ["handoff-archive"],
  "session_tokens": true
}
```

이 계정은 본문 SHA256의 소문자 64자리와 일치하는 `cutie-evidence/v1/<sha256>.json` 키에 1바이트부터 8 MiB까지 등록할 수 있다. 새 기록은 길이를 명시하고 SigV4 Authorization 헤더로 서명한다. 서명 대상에는 `If-None-Match: *`, SHA256 체크섬, AES256 및 법적 보류 ON 헤더가 모두 필요하다. 태그, 사용자 메타데이터, 별도 보존 기간 지정, 멀티파트, 복사 및 삭제는 허용하지 않는다. 이 역할로 기록한 자료의 내용이 실제 원장인지는 서버가 판단하지 않는다. 키를 탈취하면 임의의 새 자료로 공간을 소모할 수 있으므로 용량과 등록 건수를 감시한다.

AWS_ACCESS_KEY_ID와 AWS_SECRET_ACCESS_KEY를 해당 프로세스에 주입한다. 임시 자격증명은 AWS_SESSION_TOKEN도 필요하다. URL에는 자격증명을 넣지 않는다. 검토한 해시를 ARCHIVE_SHA256에 지정한다.

```bash
vault=(--endpoint https://vault.example.org:9000 --ca /secure/vault-ca.pem
       --bucket handoff-archive --sha256 "$ARCHIVE_SHA256")
"${tool[@]}" publish "${trust[@]}" "${source_dirs[@]}" "${vault[@]}"
```

도구는 Object Lock 설정과 버전 목록을 먼저 확인한다. 새 객체에만 조건부 PUT을 보내며 AES256, SHA256 체크섬과 법적 보류를 지정한다. 응답의 버전 ID로 본문과 보류를 다시 확인한다. 성공한 결과의 `version_id`를 해시와 함께 보존한다. 만료 기한이 있는 보존이나 관리자도 해제할 수 없는 COMPLIANCE 설정은 별도 운영 정책이 필요하다.

보관 전용 계정은 키 전체를 prefix로 지정한 버전 목록만 읽는다. 이름 뒤에 문자가 더 붙은 다른 키도 결과에서 제외한다. 일반 조건부 PUT과 달리 이 계정은 삭제 마커만 남았더라도 해당 키의 이력이 하나라도 존재하면 새 버전을 만들 수 없다. 경합으로 HTTP 412 PreconditionFailed가 발생하면 도구는 쓰기를 반복하지 않고 버전 목록을 다시 조회한다. 유일한 실제 데이터 버전의 바이트와 보류 상태가 일치해야 성공으로 처리한다.

응답 유실 시 동일한 입력으로 재시도하거나, 아래 조회로 버전 ID를 찾는다. `--discover-version`은 버전 목록 권한이 필요하다. 삭제 마커가 있어도 실제 버전이 하나면 검증한다. 이력이 여러 버전이거나 목록이 잘리면 추측하지 않는다. 새 버전을 추가하거나 마커를 지우기 전에 별도로 조사한다. 동시 변경과 중복 기록을 완전히 방지하려면 보관 중에는 다른 쓰기와 삭제를 차단한다.

```bash
"${tool[@]}" check "${trust[@]}" "${vault[@]}" --discover-version
```

정상적인 확인과 복원은 버전 ID를 고정하고 전용 버킷에만 허용한 [evidence_reader](security.md#권한과-보호-정책) 자격증명으로 실행한다. 복원 명령에도 버전 조회 권한이 있는 계정이라면 `--version-id` 대신 `--discover-version`을 사용할 수 있다.

```bash
"${tool[@]}" check "${trust[@]}" "${vault[@]}" --version-id "$VERSION_ID"
"${tool[@]}" restore "${trust[@]}" "${vault[@]}" --version-id "$VERSION_ID" \
  --destination /recovery/inspection-001 --reserve-mib 512
```

복원 대상은 운영 디렉터리에서 분리된 새 절대 경로다. 검증이 끝나면 그 아래에 `ledger`, `mirror`, `receipts`가 있다. 복원한 두 원장은 같은 사본에서 나왔으므로 독립적인 장애 증거로 계산하지 않는다. 중단된 경로는 격리하고 새 위치로 재시도한다. 복원은 쓰기 승인이나 차단 해제를 수행하지 않는다.

| 종료 코드 | 해석 |
| --- | --- |
| 0 | 요청한 작업과 검증 완료 |
| 3 | 서명과 해시는 일치했지만 누락, 재시도, 미연결 기록 또는 승인 부재로 검토가 필요하다. 보관·복원 결과는 유지된다. |
| 1 | 검증 또는 실행 실패. PUT 후 응답이 유실됐을 수 있으므로 기존 버전을 먼저 확인한다. |

### 보관 한도 점검과 복구

1. `evidence_vault.py plan` 결과에서 `bytes`와 `sha256`을 확인한다. 보관 서버의 운영자가 해당 서버의 전체 보안 프로필과 데이터 경로로 아래 명령을 실행한다. 등록 클라이언트에 DB 키를 전달하지 않는다.
2. `sufficient`가 참이면 계획의 해시를 고정해 등록한다. 조회 시점의 공간 추정치이므로 동시 등록에 대비해 서버가 쓰기 직전에 한도를 다시 확인한다. 이 명령은 키의 중복 여부나 호출자의 권한을 판정하지 않는다.
3. 실패하면 `evidence.within_limits`와 디스크 부족분 `shortfall_bytes`를 구분한다. `remaining_versions`와 `remaining_bytes`가 0이면 해당 한도에 도달했거나 초과했다. 한도 미설정 시 두 값은 null이다. 등록하려던 키가 이미 있다면 기존 버전 ID로 본문과 보류를 먼저 확인한다.
4. 미등록 상태에서 한도가 부족하면 새 발급을 중지하고 감사 기록과 버전 증가 원인을 확인한다. 보존 중인 버전을 삭제하거나 보류를 풀지 않는다. 여유 공간과 복원 사본을 확인한 뒤 승인된 한도로 프로필을 갱신하고 재시작한다. 복구 서버에도 [동일한 설정](security.md#보관-버킷-등록-한도)을 별도로 배포한다. 복원된 DB에서 사용량을 다시 계산한 뒤 최초 계획의 해시로 재시도한다.

```bash
CUTIE_SECURITY_FILE=/etc/cutie/vault.json CUTIE_DATA=/srv/vault \
  cutie-storage --check-evidence records 4096
```

위 예시의 4096은 실제 계획의 바이트 수로 바꾼다. 1바이트부터 8 MiB까지 검사한다. 버킷에는 Object Lock이 활성화되어 있어야 한다.

### 보관 요청이 지연될 때

`--check-evidence`의 `evidence.puts_per_minute`는 설정한 분당 충전량이다. 설정하지 않으면 null이다. 이 점검은 실행 중인 계정의 잔여 횟수를 읽거나 선점하지 않는다. 공간이 충분해도 빈도 제한으로 등록이 지연될 수 있다.

| 관찰 결과 | 운영자가 할 일 |
| --- | --- |
| PUT 503 `SlowDown` | `evidence_vault.py publish`는 버전 ID를 출력하지 않고 75로 종료한다. 자동화가 즉시 반복하지 않게 한다. 기본 대기 시간은 60초를 분당 충전량으로 나눈 값으로 잡고 지수 백오프와 임의 지연을 적용한다. 횟수와 전체 대기 시간에 상한을 둔다. |
| 재시도할 때 | 원래 입력과 독립적으로 기록한 SHA-256을 고정해 같은 명령을 실행한다. 이미 등록된 버전이 하나면 본문과 보류 상태를 확인한다. 목록이 모호하거나 입력이 달라졌다면 등록을 멈추고 원장과 보관 기록을 대조한다. |
| PUT 400 `InvalidRequest` | 용량 한도와 요청 형식을 점검한다. 빈도 제한이 해제돼도 부족한 공간은 늘지 않는다. |
| PUT 412 `PreconditionFailed` | 도구가 기존 이력을 다시 조회한다. 확인 없이 새 키를 만들어 중복 등록하지 않는다. |

75는 PUT에서 HTTP 503과 `SlowDown`을 함께 받았을 때만 사용하는 도구의 종료 코드다. 서버 장애나 다른 요청에서 발생한 오류까지 자동 재시도 대상으로 취급하지 않는다. 보관 요청 한 번에 SDK 요청이 여러 번 발생할 수 있다. 등록 도구에서는 각 SDK 호출의 자동 재시도를 끈다.

### 고정한 전환 기록 한 건을 두 번째 서버로 복사하기

`mirror`는 이미 보관한 서명 기록 묶음 한 건을 별도 HTTPS 서버로 전달한다. 원본 DB, 버킷 전체, 삭제 마커, 태그, 수명주기, 권한과 이후 변경은 동기화하지 않는다. S3의 버킷 복제 설정 API, 실시간 복제 및 장애 전환은 별도 과제다.

1. 받는 쪽에 본문 암호화를 켜고 Object Lock 버킷을 만든다. 관리자와 저장 키, 네트워크·전원 장애 범위가 원본과 분리됐는지 운영자가 확인한다. 도구는 호스트와 포트가 같은 주소를 거부하지만 DNS 별칭이나 공용 디스크까지 판별하지 못한다.
2. 원본에는 `evidence_reader`, 수신 서버에는 `evidence_publisher`를 각각 발급한다. 원본의 [AWS 환경 변수](#전환-기록을-별도-s3에-보관하고-복구하기)에 읽기 계정의 키를 넣는다. 수신용 환경 변수는 `CUTIE_REPLICA_ACCESS_KEY_ID`, `CUTIE_REPLICA_SECRET_ACCESS_KEY`이며 임시 키는 `CUTIE_REPLICA_SESSION_TOKEN`도 설정한다. 수신용 키를 생략하거나 양쪽 비밀 키가 같으면 거부한다. 한 프로세스에서 두 계정을 사용하므로 격리된 복사 호스트에서만 실행한다.
3. 독립적으로 검토한 원본 해시와 버전 ID, 서명 검증 값을 사용한다. 아래 명령은 앞에서 구성한 Bash 배열 `tool`, `trust`, `vault`를 사용한다. 수신 리전 기본값은 `us-east-1`이며 다른 리전은 `--replica-region`으로 지정한다.

```bash
"${tool[@]}" mirror "${trust[@]}" "${vault[@]}" \
  --version-id "$ARCHIVE_VERSION_ID" \
  --replica-endpoint https://replica.example.org:9000 \
  --replica-ca /secure/replica-ca.pem --replica-bucket handoff-copy
```

기본 모드에서는 원본의 정확한 버전에 대한 `GetObjectRetention`이 성공하고 보존 기간이 비어 있어야 한다. 기간이 설정된 버전은 만료 여부와 관계없이 거부한다. 일반 GET에서 보존 헤더가 빠질 수 있어 별도 조회 권한이 없으면 복사를 중단한다. 원본 해시, AES256, 법적 보류 ON과 원장·검사 기록의 서명을 검증한 뒤에만 수신 서버에서 조건부 등록을 시도한다. 확인 중 원본의 보류와 보존 정책을 변경하지 않는다. 두 서버를 하나의 트랜잭션으로 묶지 않는다.

수신 서버의 고정 버전 본문과 법적 보류를 다시 읽어 확인한 뒤 결과를 출력한다. `version_id`는 원본, `replica_version_id`는 수신 서버의 버전이다. 각 주소·버킷, 두 ID, 해시와 신뢰 값을 함께 별도 보관한다. 검토 필요 상태인 종료 코드 3은 복사돼도 승격을 승인하지 않는다. 응답을 잃으면 같은 입력으로 다시 실행한다. [503 대응](#보관-요청이-지연될-때)도 동일하다.

복구 시험에서는 원본 접속을 차단하고 AWS 환경 변수에 수신 서버의 별도 읽기 계정을 주입한다. `restore`의 주소·CA·버킷을 수신 서버 값으로 바꾸고 `--version-id`에 `replica_version_id`를 지정한다. 두 번째 사본이 확인돼도 원본의 보류를 자동 해제하지 않는다.

### 전환 기록의 보존 기한과 정기 점검

아직 기한이 남은 원본에는 위 `mirror` 명령에 `--copy-retention --audit-manifest`를 붙인다. 기한 없는 원본에는 `--audit-manifest`만 사용한다. 두 경우 모두 법적 보류 ON이 필요하다. 기한 지정 시 수신 서버의 [기한 상한](security.md#전환-기록의-보존-기한-제한)을 확인하고 기본 보존 규칙이 없는 전용 Object Lock 버킷을 사용한다.

새 사본을 요청할 때는 기한의 초 미만 부분을 올림한다. 기존 사본을 포함해 수신 버전의 모드는 원본 이상이어야 하고 기한은 원본과 같거나 더 늦어야 한다. COMPLIANCE 원본을 GOVERNANCE로 대체할 수 없다. 재시도에서 발견한 사본의 보호가 부족하면 거부하며 기존 버전을 갱신하지 않는다. 수신 확인 후 원본의 기한이나 보류가 바뀌면 실패해도 사본이 남을 수 있다. 원본과 수신 버전을 각각 확인하고 복구 전까지 보류를 유지한다.

1. 출력 JSON의 `audit_manifest` 값만 별도 파일로 보관한다. 같은 두 서버·버킷·리전과 같은 키 검증 조건을 쓰는 기록은 `entries` 배열을 합칠 수 있다. 한 파일은 1 MiB 이하이며 서로 다른 버전 쌍 1~128건을 담는다.
2. 운영 승인자가 양쪽 주소와 버킷, 각 버전 ID, 본문·원장·검사 목록 해시, 원본의 최소 보존 조건을 별도로 대조한다. 파일 권한을 0600으로 설정하고 최종 파일 바이트의 SHA-256을 독립된 경로에 보관한다. 점검할 때마다 받은 파일에서 승인 해시를 다시 계산해 신뢰하면 안 된다.
3. 양쪽의 자격 증명을 각각 `evidence_reader`로 바꾼다. 위와 같은 환경 변수와 암호화된 임시 공간을 사용한다. 아래 명령은 한 번 점검하고 종료한다. 운영 스케줄러에서 원하는 주기로 실행하고 종료 코드와 JSON을 보관한다. 검사 키를 교체했다면 승인한 `--rotate-inspector` 이력도 넘긴다.

```bash
.venv/bin/python tools/evidence_audit.py \
  --manifest /secure/approved.json --manifest-sha256 "$APPROVED_SHA256" \
  --openssl /usr/bin/openssl --public-key-hex "$PUBLIC" \
  --inspector-public-hex "$INSPECTOR_PUBLIC" --from-writer-generation 2 \
  --ca /secure/source-ca.pem --replica-ca /secure/replica-ca.pem --warn-days 30
```

원본을 격리했다면 `--replica-only`로 수신 서버만 점검한다. 원본 키와 연결 없이 승인된 최소 조건을 대조한다. 승인 이후 원본의 보존 조건 변경은 감지할 수 없다. 양쪽 점검에서는 수신 조건을 현재 원본과도 비교한다. 각 버전의 본문 전체와 서명, 법적 보류, 기한을 확인한 뒤 보류와 기한을 다시 읽는다. 서비스 전체에 대한 원자적 스냅샷이나 복구 성공을 보장하지 않는다.

- 종료 0이면 대상 기록을 모두 확인했다.
- 종료 3이면 검사 기록의 누락·중복 등 검토할 내용이 있거나 기한이 경고 범위에 들어왔다. `--warn-days` 기본값 0은 이미 만료된 기한을 경고한다. 기한이 없는 기록에는 만료 경고가 없다.
- 종료 1이면 시작 실패 또는 한 건 이상의 검증 실패다. 시작할 수 없으면 JSON이 없다. 개별 실패는 1부터 시작하는 순번과 서버 구분, 실패 단계로 찾는다. 다른 행은 계속 점검한다. 자동 삭제, 보류 해제, 기한 연장은 수행하지 않는다.
