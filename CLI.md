# Cutie Storage preview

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

## File console

Run `./cutie start` on Linux or macOS with Python 3.10+. Source checkouts need Cargo, Rust 1.96+ and a C compiler. An unpacked binary bundle uses its sibling executable. Sign in with access key `cutie` and the contents of the printed secret file. Local preview data is unencrypted in `~/.cutie-storage/local/data`. The launcher ignores server environment settings and binds only to loopback. Use `--temp` for disposable files, `--no-open` for a headless terminal or `--port 0` for an available port.

On an existing server use `/_cutie/files` over HTTPS or localhost. The shell is public, contains no inventory and signs S3 requests in memory with the supplied credentials. Use long-lived keys with list permissions. Locking reloads the tab. The separate read-only overview at `/_cutie/` uses browser Basic authentication, which can remain cached. Close the private browser session after administration. Access key issuance requires an administrator and security profile.

- Create a bucket, enable versioning if needed and drop files. Files above 32 MiB use 8 MiB parts. Server limits still apply. A closed tab can leave pending parts. Check the overview before cancelling.
- Upload and restore require an unused key. Deleting without enabled versioning can be permanent. Compare a version to the current object by SHA-256 up to 32 MiB. Restore copies the selected version without removing history.
- Previews up to 32 MiB support common raster images, MP4, WebM and text (first 64 KiB). Sandboxed PDF display depends on the browser. Use download if blocked. Downloads buffer the object in the browser. Use an SDK for large downloads and keys containing standalone dot segments.
- A signed URL grants read access to anyone holding it until expiry, subject to server policy. The hostname must be reachable by the recipient. Localhost links only work on the same machine. A current-key link can follow later changes. Choose an explicit version to pin content.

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

Only current visible objects are in scope. Historical versions, delete markers, ACLs, bucket settings, encryption policies, annotations and retention rules require separate handling. Objects reporting retention or active legal hold are skipped. Do not use this workflow for regulated archives. Destination-only keys are never removed. Multipart uses 8 MiB parts and up to 10,000 parts subject to server limits.

Before switching clients, pause writers, repeat verification, independently compare inventories in both directions and exercise the application against the target. Keep the source intact. If a rollback is needed after accepting target writes, stop writers and reconcile those writes before switching back.

## Recovery and diagnostics

```sh
./cutie doctor
./cutie doctor --data /srv/cutie --restore /backup/cutie.db "$TRUSTED_SHA256" --scratch /srv/rehearsal
./cutie request "$REQUEST_ID" --log /var/log/cutie/server.log
```

Doctor runs the native SQLite body check and reports available bytes. The optional rehearsal requires an encrypted native snapshot and a trusted digest. Set `CUTIE_SECURITY_FILE` to the appropriate profile for the checked data and snapshot. Restore runs in a fresh temporary directory, verifies the restored bodies, reports elapsed time and removes that copy. Allow enough free space. If recovery uses a separate key, pass its profile with `--restore-profile /path/to/recovery.json`. A successful drill does not establish backup freshness or off-site resilience.

Request lookup reads JSON stderr records from a security-profile server. It selects status and operation fields by exact request ID. A 403 hint is a troubleshooting starting point. Use the authenticated journal for audit reconciliation.
