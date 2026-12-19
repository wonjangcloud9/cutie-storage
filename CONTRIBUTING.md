[English](CONTRIBUTING.md) · [한국어](CONTRIBUTING.ko.md)

# Contributing

For security issues, use the [private reporting process](SECURITY.md). General differences in SDK behavior can be shared through the [compatibility issue form](https://github.com/wonjangcloud9/cutie-storage/issues/new?template=compatibility.yml).

The manuals linked below under `docs/` are written in Korean. Translated versions are published in the [developer guide](https://wonjangcloud9.github.io/cutie-storage/index.html#more).

## Local verification

At the repository root, prepare Rust 1.96.0 with rustfmt and Clippy, a C/C++ compiler, Make, Perl, OpenSSL 3 or later, Python 3.14, and Node.js 22 with npm. For the concurrent download check, `ps` on Linux or macOS and 1 GiB of temporary disk space are recommended. The first dependency installation needs internet access or a local mirror.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install boto3==1.45.0 botocore==1.45.0
npm --prefix tests/js ci --ignore-scripts
./tools/check.sh
```

The script checks, in order, formatting, Clippy, the Rust tests, the release build, the Python and JavaScript SDK tests, and that the operation inventory matches. The SDK tests start test processes in local temporary directories on random ports. No production keys or data are needed. [The same checks](.github/workflows/sdk.yml) run on pushes to main and on pull requests targeting main.

<!-- Legacy anchor: docs/*.md still link to the Korean heading slug. -->
<a id="sdk별-응답과-권한-대조"></a>

## Comparing responses and permissions per SDK

For every operation marked in the [operation inventory](docs/s3.md), the checks cover a success case, a request from an out-of-scope user and a separate administrator error. Run them with `.venv/bin/python tools/s3_inventory.py --verify` for Python and `.venv/bin/python tests/sdk_scope.py` for JavaScript. Go and Java are covered by the hybrid checks below. In CI, `CUTIE_REQUIRE_HYBRID_PYTHON=1` makes the Python that prepares the test server use hybrid TLS as well.

- Success is observed through SDK response hooks in Python, response middleware in JavaScript, and the server audit records written during the SDK tests for Go and Java. A batch delete that returns 200 is not counted as a success case if it contains error entries.
- The [shared inputs](tests/scope_denials.py) create temporary credentials and the target buckets and uploads. The [SDK runner](tests/sdk_scope.py) passes credentials only through standard input. The HTTP status and error code of the requests signed by each SDK are checked, and for HEAD the status is compared. The test fails if serialization fails in the client or if the server's per-key error record is missing.
- When you add an operation, also check the required arguments and the expected result of an invalid request. Add new streaming fields or data types to each language's test conversion code. Besides the response status, compare the body and the changed state in that operation's own test.

## Go SDK hybrid TLS check

After preparing the release build and the Python environment, run it with Go 1.26. The first dependency download needs internet access or a local module proxy. The Go module is for tests only.

```sh
go -C tests/go mod download
go -C tests/go mod verify
go -C tests/go vet -mod=readonly ./...
GOPROXY=off .venv/bin/python tests/go_hybrid.py
```

The test binary and the server each use a temporary directory. The SDK may warn that it skips automatic validation of multipart checksums. The [test code](tests/go/main.go) compares the composite checksum and the actual body separately.

## Java SDK hybrid TLS check

SDK CI runs it as a separate step after the release build. Locally, prepare a JDK that supports X25519MLKEM768 (the verified environment is Temurin 25.0.5.1) and Maven 3.9, and make sure `JAVA_HOME`, `java` and `keytool` point to the same JDK.

```sh
.venv/bin/python tests/java_hybrid.py
```

The [asynchronous test](tests/java/AsyncHybrid.java) uses boto3 to prepare a versioned bucket and to read the encrypted copy back, so Python's TLS runtime must also support X25519MLKEM768. It compares the source hashes of two versions sent by a separate writer with the restored copies.

The first run downloads the [test dependencies](tests/java/pom.xml) and Maven plugins. Dependency resolution is retried once after 30 seconds, and only when Maven returns HTTP 429. When you run again with the same Maven cache, `MAVEN_ARGS=-o .venv/bin/python tests/java_hybrid.py` allows an offline check. Test-only certificates and trust stores are created in a temporary directory. Deploying the server does not require a JDK or Maven.

## Parser fuzzing

`cargo test fuzz` runs dependency-free fuzz targets for parsers of untrusted input: S3 Select expressions, CSV records, the tagging header and XML, bucket policies, STS query bodies, SSE-C key headers and `traceparent`. Each target mutates valid seeds 20,000 times by default and fails on any panic. For a longer run, set `CUTIE_FUZZ_ITERATIONS=1000000`. To replay a run, set the same `CUTIE_FUZZ_SEED`. The harness is in [src/fuzzing.rs](src/fuzzing.rs) and is compiled only for tests.

## Multipart crash recovery check

After the release build you can run it separately with `.venv/bin/python tests/recovery.py`. It is also part of `./tools/check.sh`. `recovery::server`, which `cargo test` shows as ignored, is a test server that only this script invokes. Fault injection code is included only under `cfg(test)`.

Each scenario stores an existing object and two parts in a temporary database. The test server is terminated during assembly, just before commit and just after commit, and recovery is done with the release binary. A separate scenario limits the SQLite page count to induce SQLITE_FULL. The existing object and the part list are compared right after the failure of a conditional PUT, of a part replacement or addition and of an assembly, and again after restart. The error code is confirmed in the server log, and the check verifies that the client receives HTTP 500 InternalError. The host disk is not filled. Real power loss or defects in the storage device itself need separate tests.

Linux SDK CI additionally runs the [filesystem exhaustion check](tests/filesystem_full.py). The last step of the [workflow](.github/workflows/sdk.yml) creates a fresh 64 MiB tmpfs and runs the release binary as an ordinary user. This check uses up all free space on the mount you specify, so run it only on a dedicated temporary mount. Do not point it at a production data path or a shared memory directory. The default `./tools/check.sh` does not need mount privileges.

## WAL reclamation check

After the release build, `CUTIE_WAL_SOAK=1 .venv/bin/python tests/downloads.py` holds three downloads open for about one minute while overwriting the same key 120 times with 1 MiB each. The default check runs 32 overwrites without waiting. Log reclamation is measured without a forced checkpoint, and after the test-only process is killed the last write and the database integrity are verified. On slow environments, take the 120-second connection time limit into account.

## Example of a compatibility change

1. Pick an operation and an SDK from the [operation inventory](docs/s3.md). Check the request's headers, response and error codes in the AWS API documentation.
2. Add a failing example with small synthetic data to `tests/smoke.py` for Python or `tests/js/sdk.test.mjs` for JavaScript. For a checksum error, for example, check both the returned code and that the existing object is preserved.
3. Confirm that it fails before the fix and passes after it. If you add an SDK operation, also verify the disallowed key and the separate error case in the [permission tests](tests/scope_denials.py). When you add an individual error status, after the release build generate the [status list](tests/sdk_errors.json) with `.venv/bin/python tools/s3_inventory.py --record-errors` and review the diff to make sure no existing check was dropped. CI uses `--verify` to confirm that the recorded statuses reproduce. If the set of invoked operations changes, regenerate the inventory with `.venv/bin/python tools/s3_inventory.py > docs/s3.md` and review the changes.
4. If you change a data format, document how existing databases are read and how to recover. For container-related changes, also attach the result of the [air-gapped rehearsal](docs/offline.md).
5. In the pull request, describe the cause, the scope of the change, the tests you ran and the environments you did not verify. When a library changes, review the lock file and the output of `python3 tools/notices.py`. Remove credentials and customer-identifying information from logs.

## Security integration checks

In the default checks, the JavaScript SDK and boto3, both configured to trust a temporary CA, use the same HTTPS server to verify user permissions and key rotation. On Linux, the dedicated 64 MiB mount check runs first with plaintext and then with SQLCipher.

The [PKCS#11 fault injection check](tests/pkcs11_publish.py) in default CI verifies that no new file is created when a mock provider returns the wrong key. Real AES-GCM operations and restoring a backup after key rotation are covered by the [SoftHSM check](tests/softhsm.py).

In addition, in a test environment with SoftHSM 2.7.0 and `python-pkcs11==0.10.1` installed, you can run `.venv/bin/python tests/softhsm.py /path/to/libsofthsm2.so`. softhsm2-util must be on PATH. The check initializes a dedicated temporary token, so point it only at a SoftHSM test module. This optional check is not part of default CI.

## Retention and external key verification

- `./tools/check.sh` includes [version and delete recovery](tests/versions.py), TLS-only SDK connections and audit record verification. Runtimes that do not support hybrid TLS are reported separately. To compare against a previous binary, run `CUTIE_PREVIOUS_BIN=/path/to/b09a5fe .venv/bin/python tests/versions.py`. This test also confirms that the previous binary refuses object writes.
- The default [KMS recovery](tests/kms_recovery.py) check uses synthetic credentials and loopback responses to test restoring a SQLCipher copy after a key change and returning to the previous profile. The mock service uses temporary handles instead of ciphertext and implements neither AWS permissions nor cryptographic operations.
- The optional [KMS mock server](tests/kms_local.py) check runs with `python tests/kms_local.py` in a separate Python environment that has `moto[kms]==5.2.7`, `boto3==1.45.0`, flask and flask-cors installed. It starts the mock KMS on loopback HTTP only. Production credentials are not used.

### Extended per-role checks inside a bucket

The Python permission checks include checks of the operations that the nine roles cannot perform inside their assigned buckets. Run the other SDKs additionally with the commands below. Each command uses its own temporary store and synthetic credentials. For Go and Java, prepare the development tools and dependencies described above.

```sh
CUTIE_ROLE_MATRIX=1 .venv/bin/python tests/sdk_scope.py
CUTIE_ROLE_MATRIX=1 .venv/bin/python tests/go_hybrid.py
CUTIE_ROLE_MATRIX=1 .venv/bin/python tests/java_hybrid.py
```

Compare forbidden operations against the [per-role baseline](tests/scope_denials.py) and the [recorded results](docs/security.md#버킷이-지정된-사용자의-역할-검사). When you change what is allowed, also add success and denial cases that depend on the resource's ownership, version and policy conditions to the individual tests.

<!-- Legacy anchor: docs/*.md still link to the Korean heading slug. -->
<a id="임시-자격-증명-확장-검사"></a>

### Extended temporary credential checks

`CUTIE_SESSION_MATRIX=1` repeats the same permission checks with GetSessionToken and with AssumeRole after the existing long-term key checks. All four SDKs compare the issued fingerprint with the key fingerprint of the actual requests. Run the commands below with a toolchain capable of hybrid TLS.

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

The last command creates 4,096 sessions on a temporary server. Backup and analytics programs are run separately in the [adoption tests](docs/adoption.md#백업과-분석-클라이언트의-임시-키). The extended checks are not part of default CI.

## Low-space and SDK error checks

`./tools/check.sh` checks the [free-space regression](tests/write_reserve.py) and the [per-SDK error-only inputs](tests/sdk_gaps.json). The error-only inputs are verified by the [shared runner](tests/sdk_gaps.py) under the same general purpose bucket conditions. Java and Go run them in their respective hybrid checks. For ListDirectoryBuckets, the service error could not be confirmed with the corresponding local configuration in Java and Go. The SelectObjectContent event stream in Java and WriteGetObjectResponse outside Python also remain unverified. The four legacy APIs were verified only in Python. When a new feature succeeds, remove its input from the error list and add success, permission and error regressions that check the body and the state change.

To create retained objects and uploads with a previous version and then check them with the latest build, run `CUTIE_PREVIOUS_BIN=/path/to/previous .venv/bin/python tests/write_reserve.py`. Separately, in an environment with the AWS CLI and hybrid TLS support, you can verify 256 MiB writes with `.venv/bin/python tests/native_capacity.py`. Reserve at least 5 GiB of temporary disk space and run it sequentially with other large tests.

<!-- Legacy anchor: docs/*.md still link to the Korean heading slug. -->
<a id="버전-이력-복사-시험"></a>

### Version history copy tests

Signature verification and the metrics file are checked with `python3 -S tests/offline_reports.py`. If you change the alert rules, the [offline check](docs/offline.md#복제-감시-도구-업그레이드) can reproduce a threshold breach, missing metrics and the return to normal. The comparison of the three signatures is part of the `--rule --outage` test below.

`--rule` creates an S3 replication rule on the source and, with the current tool, transfers only when the role and the destination match. Omit this option when testing a previous tool. The following commands use temporary servers.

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

`--outage` terminates the local test receiver process and restarts it on the same loopback address. The default mode of the multipart test makes the copy while both the source and the receiving server are running. `--source-offline` makes the copy from the running receiving server after the temporary source has been removed, and `--cold-snapshot` makes it from the receiving store after both servers have stopped. The free-space checks are the same in all three tests. If recovery runs out of space, record the available space and whether each of the two servers was running.

`./tools/check.sh` verifies copying between two HTTPS stores, lost responses, deadline and permission denials, snapshot restore and key rotation. For additional tests, see the [copy acceptance record](docs/adoption.md#서로-다른-서버의-버전-이력과-restic-복구). Use trusted paths for the executable and restic.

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
