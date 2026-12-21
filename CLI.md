# Cutie Storage preview

[MinIO 호환 옵션과 분산 저장 공간 자동 회수](MINIO.md)

## 첫 파일 올리기

macOS와 Linux에서 Python 3.10 이상으로 실행합니다. 배포 패키지는 같은 폴더의 실행 파일을 사용합니다. 소스 체크아웃에서는 Cargo로 디버그 빌드를 갱신합니다. 이미 빌드한 파일은 `CUTIE_BIN`으로 지정할 수 있습니다.

```sh
./cutie start
```

1. 브라우저가 열리면 액세스 키에 `cutie`를 입력합니다. 시크릿 키는 터미널에 표시된 파일의 내용입니다. 다른 사람에게 보여주지 마세요.
2. **새 버킷**을 누르고 `cutie-demo`를 입력합니다. 실수로 삭제한 파일을 되살리려면 버전 관리를 켭니다. 이전 버전도 디스크 공간을 사용합니다.
3. 파일을 놓고 이름을 눌러 미리보기나 다운로드를 선택합니다. 같은 이름의 쓰기는 거절됩니다. 삭제 후에는 **버전 기록**에서 이전 버전을 선택하고 빈 키에 사본을 복원합니다.
4. Ctrl+C로 서버를 종료합니다. 기본 저장 위치는 `~/.cutie-storage/local/data`입니다. 다른 터미널에서 `./cutie doctor`로 본문을 점검할 수 있습니다.

로컬 테스트 전용입니다. 루프백 HTTP와 암호화하지 않은 SQLite를 사용합니다. 기존 서버 설정이나 `.env`는 읽지 않습니다. `--temp`로 시작하면 정상 종료 시 임시 데이터와 키도 삭제됩니다. `--no-open`은 브라우저 자동 실행을 끄며 `--port 0`은 빈 포트를 선택합니다.

## Homebrew preview

The formula in this checkout builds a pinned Git revision. From a clean checkout containing the formula, use a local tap. Keep that checkout available for future tap updates. The formula has not been submitted to Homebrew Core.

```sh
brew tap wonjangcloud9/cutie-storage "$PWD"
brew install --build-from-source wonjangcloud9/cutie-storage/cutie-storage
brew test wonjangcloud9/cutie-storage/cutie-storage
cutie start
```

For migration, invoke the installed script with Python from an environment containing boto3, for example `.venv/bin/python "$(brew --prefix cutie-storage)/libexec/cutie" migrate --help`.

## File console

Run `./cutie start` on Linux or macOS with Python 3.10+. Source checkouts need Cargo, Rust 1.96+ and a C compiler. An unpacked binary bundle uses its sibling executable. Sign in with access key `cutie` and the contents of the printed secret file. Local preview data is unencrypted in `~/.cutie-storage/local/data`. The launcher ignores server environment settings and binds only to loopback. Use `--temp` for disposable files, `--no-open` for a headless terminal or `--port 0` for an available port.

On an existing server use `/_cutie/files` over HTTPS or localhost. The shell is public, contains no inventory and signs S3 requests in memory with the supplied credentials. Use long-lived keys with list permissions. Locking reloads the tab. The separate read-only overview at `/_cutie/` uses browser Basic authentication, which can remain cached. Close the private browser session after administration. Access key issuance requires an administrator and security profile.

- Create a bucket, enable versioning if needed and drop files. Files above 32 MiB use 8 MiB parts. Server limits still apply. A closed tab can leave pending parts. Check the overview before cancelling.
- Upload and restore require an unused key. Deleting without enabled versioning can be permanent. Compare a version to the current object by SHA-256 up to 32 MiB. Restore copies the selected version without removing history.
- Previews up to 32 MiB support common raster images, MP4, WebM and text (first 64 KiB). Sandboxed PDF display depends on the browser. Use download if blocked. Downloads buffer the object in the browser. Use an SDK for large downloads and keys containing standalone dot segments.
- A signed URL grants read access to anyone holding it until expiry, subject to server policy. The hostname must be reachable by the recipient. Localhost links only work on the same machine. A current-key link can follow later changes. Choose an explicit version to pin content.

## MinIO 이전 순서

대상에는 비어 있는 전용 버킷을 준비하고 외부 접근을 제한합니다. 기본 모드는 현재 파일만 검사합니다. 버전과 삭제 마커가 필요하면 처음부터 양쪽 버킷의 버전 관리를 켜고 아래의 `--versions` 절차로 시작하세요. 새 버전 ID는 원본과 다릅니다. 전환 전에 애플리케이션의 버전 참조를 매핑하고 원본·대상의 쓰기와 수명 주기 작업을 멈추세요.

- `--verify-only`는 쓰지 않고 양쪽을 대조합니다. 현재 파일 비교에서는 누락과 대상에만 있는 키를 각각 보고합니다.
- `--all-buckets`는 접근 가능한 원본 버킷 모두를 대상으로 합니다. 같은 이름의 대상 버킷이 미리 있어야 합니다. 현재 파일에만 사용합니다.
- `--versions --preserve-lock`은 보존 설정과 법적 보존을 별도 API로 대조합니다. 보호된 객체를 만드는 작업은 기한 전에 되돌릴 수 없을 수 있습니다.
- `--policy`는 버킷 정책만 검사합니다. 지원하지 않는 규칙이나 기존 정책과 충돌하는 변경은 거절합니다. 권한이 없는 요청의 거부와 공개 범위를 별도 계정으로 시험한 후 전환하세요.

## MinIO to Cutie

Use a separate destination bucket with the required policies already configured. Grant the source only read access to bucket versioning, listings, object bodies, metadata and tags. Supply `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`, `CUTIE_ACCESS_KEY` and `CUTIE_SECRET_KEY` through the environment. Set `MINIO_REGION` and `CUTIE_REGION` if needed. For other S3 origins use `migrate s3` and replace the MINIO prefix with SOURCE. Install boto3 in a private virtual environment.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install boto3==1.45.0
.venv/bin/python cutie migrate minio --from-url https://old.example.org --to-url https://new.example.org --bucket media --target-bucket media-test --report plan.jsonl
```

The default plan lists current objects and inspects headers. It makes no remote writes. Review the byte count, versioning state, existing keys and skipped objects. Add `--prefix photos/` to limit scope. Use a fresh report path for every run. Reports contain object names.

```sh
.venv/bin/python cutie migrate minio --from-url https://old.example.org --to-url https://new.example.org --bucket media --target-bucket media-test --apply --report copy.jsonl
```

The copy uses create-only writes and checks bytes by SHA-256, tags, user metadata and common content headers. Rerunning rechecks existing objects and adds missing ones. Interrupted objects restart from the beginning. Conflicting targets remain untouched. Exit code 2 means an item needs review. Exit code 1 means the run stopped. A failed check can leave a new object on the target. Review it before retrying.

In the default mode only current visible objects are in scope. Historical versions, delete markers, ACLs, bucket settings, encryption policies, annotations and retention rules require separate handling. Objects reporting retention or active legal hold are skipped. Do not use this workflow for regulated archives. Destination-only keys are never removed. Multipart uses 8 MiB parts and up to 10,000 parts subject to server limits.

Before switching clients, pause writers, repeat verification, independently compare inventories in both directions and exercise the application against the target. Keep the source intact. If a rollback is needed after accepting target writes, stop writers and reconcile those writes before switching back.

### Verify and switch

Use the same arguments with `--verify-only` and a fresh report path. For current objects this streams two sorted inventories and checks contents, tags and supported headers. Missing objects, extra target keys and differing data fail the check. To copy current objects across all visible buckets use `--all-buckets` in place of `--bucket` and omit `--target-bucket`. All same-name targets must exist. The source must allow ListBuckets and both sides must allow reading Object Lock configuration before applying.

### Version history

Start with dedicated buckets with versioning Enabled. Do not seed with a current-only transfer. Stop writers, replication and lifecycle jobs on both sides. Keep the destination private throughout staging. `--exclusive-target` confirms this operational condition. The command does not acquire a distributed lock.

```sh
set -- minio --from-url https://old.example.org --to-url https://new.example.org --bucket media --target-bucket media-test
.venv/bin/python cutie migrate "$@" --versions
.venv/bin/python cutie migrate "$@" --versions --apply --exclusive-target --report versions.jsonl
.venv/bin/python cutie migrate "$@" --versions --verify-only --report verified.jsonl
```

The command reads one version per request to preserve interleaved delete markers. It checks prior target history before extending any key. Rerun after an interruption to recheck and continue. Existing target history must match the beginning of the source history in content and marker order. Version IDs and modification times are assigned by the destination. The report maps source IDs to new IDs. Application references and time-based lifecycle policies need a separate transition plan. Each prefix can contain up to 10,000 history rows. Larger archives need disjoint prefixes. Missing planned rows on verification return 2. Foreign or conflicting history stops with 1.

For locked buckets add `--preserve-lock` to all three commands. Both sides need Object Lock, per-version legal hold and retention read permissions and no default retention at the target. The receiver must also authorize writing these fields. The command copies and checks ON/OFF and future GOVERNANCE or COMPLIANCE deadlines. Fractional seconds round up. Expired retention cannot be written anew. A successful protected write may be irreversible. This procedure does not certify compliance or migrate encryption keys.

### Bucket policy

Run `migrate "$@" --policy` with the same interpreter and endpoints. Review the returned JSON and SHA-256. Only object resources under the source bucket are remapped. The SQLite server parser must accept every statement. To install an absent policy after review use `--policy --apply --exclusive-target --policy-sha256 "$REVIEWED_DIGEST"`. An anonymous read grant also requires `--allow-public-read`. A different existing policy stops the operation. Verify with `--policy --verify-only` and test actual access. Keep administrators from changing settings during the operation. IAM users, ACLs, public access blocks and other bucket settings are separate from this policy. Never assume an identical policy grants identical access across installations.

## Recovery and diagnostics

```sh
./cutie doctor
./cutie doctor --data /srv/cutie --restore /backup/cutie.db "$TRUSTED_SHA256" --scratch /srv/rehearsal
./cutie request "$REQUEST_ID" --log /var/log/cutie/server.log
```

Doctor runs the native SQLite body check and reports available bytes. The optional rehearsal requires an encrypted native snapshot and a trusted digest. Set `CUTIE_SECURITY_FILE` to the appropriate profile for the checked data and snapshot. Restore runs in a fresh temporary directory, verifies the restored bodies, reports elapsed time and removes that copy. Allow enough free space. If recovery uses a separate key, pass its profile with `--restore-profile /path/to/recovery.json`. A successful drill does not establish backup freshness or off-site resilience.

Request lookup reads JSON stderr records from a security-profile server. It selects status and operation fields by exact request ID. A 403 hint is a troubleshooting starting point. Use the authenticated journal for audit reconciliation.


### Capacity trend

Save successful doctor output with `./cutie doctor > baseline.json`. At least one hour later run `./cutie doctor --baseline baseline.json --reserve-mib 1024 --warn-days 7`. Exit code 2 alerts when free space is already at the reserve or projected to reach it within the warning period. The two-point trend measures net free space across the volume, including other applications. With no baseline or no measured growth the estimate stays empty.
