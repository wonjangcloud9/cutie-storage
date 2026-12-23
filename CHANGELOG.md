# Changelog

All notable changes to Cutie Storage are recorded in this file. The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). Version numbers are the `version` field in `Cargo.toml`. While the version is 0.x, any release may contain incompatible changes.

## [Unreleased]

- Added a Helm cluster mode for the experimental `stripe-v1` engine: stateless gateways behind an HPA, one shard role per node, disruption budgets, a shard NetworkPolicy and a separate repair and reclamation pod. See [Kubernetes guide](docs/kubernetes.md).
- `stripe-v1` accepts single PUTs and parts up to 5 GiB and moves several 4 MiB pages at once (`CUTIE_STRIPE_PIPELINE`, default 4). The SQLite engine keeps its 768 MiB limit.
- Gateways that publish to one bucket at the same time now retry a lost comparison instead of answering 409 after the whole body was received. Ambiguous results are still reported and never repeated.
- Shard reclamation scans without blocking the service and locks only to delete confirmed garbage. Requests wait for a sweep instead of failing with 503. Request markers and the sweep lock now expire 60 seconds after their process dies. A commit proves that its own marker still exists.
- Parts of an unfinished `stripe-v1` upload on network volumes are separate etcd records. Uploading one no longer rewrites the bucket catalog or competes with other gateways. Stop every gateway before upgrading a cluster: an older collector does not see these parts and could reclaim them.
- A `stripe-v1` bucket catalog on etcd is split by key order into immutable leaves once it passes 128 KiB. A change writes the leaves it touches and one root, listings fetch only the leaves they pass, and gateways cache leaves (`CUTIE_STRIPE_CACHE_MIB`, default 32). Small catalogs keep their format. Older binaries refuse a split catalog.
- Requests of one gateway share a reclamation marker for half a second instead of writing two etcd records each. Proven garbage is removed in batches after the sweep lock is released.
- All `stripe-v1` catalog writes, including batch deletion, copies, tags and bucket settings, retry when another gateway published first.
- With reclamation enabled, `stripe-v1` gateways send bodies above 4 MiB to the shard nodes while they arrive instead of writing a temporary file first. A slow upload does not hold up reclamation, and the pages of a broken upload are reclaimed.
- `stripe-v1` reads fetch two data shards and ask for parity only when one is damaged, unreachable or 100 ms late. A hung shard node no longer delays reads for seconds. Reads repair damaged data shards. Damaged parity is repaired by the periodic scan.
- `stripe-v1` buckets can suspend versioning. New writes and delete markers then replace the single `null` version of a key and other versions stay. Buckets with Object Lock or replication refuse it. An unknown versioning status now returns MalformedXML instead of NotImplemented.
- Gateways and shard nodes keep authenticated connections open between requests instead of opening one per shard. Every request still answers a fresh challenge. Old and new versions work together.
- SHA-256 uses the processor's instructions on ARM (Apple silicon, Graviton). x86 already did. Both engines benefit.
- The scan of `stripe-v1` shard nodes checks several parts at once, continues after a part that is beyond repair and no longer holds up reclamation while it runs. After a failed scan the next one starts in one minute, then two, four and so on up to the configured interval.
- `stripe-v1` accepts `BypassGovernanceRetention` for deletes and retention changes, and policies can deny it. COMPLIANCE retention and legal holds still cannot be lifted.
- `stripe-v1` answers more like S3 and MinIO: bucket creation dates, tag counts, delete marker headers, 404 instead of 412 for `If-Match` on a missing object, and a refusal to copy an object onto itself unchanged. With `CUTIE_MINIO_COMPAT=1` it also takes the `REDUCED_REDUNDANCY` label and `private` ACLs, and aborts uploads when their bucket is deleted.
- `stripe-v1` supports SSE-C for objects, copies, parts and versions. Each part has its own key, which only the client's key opens. The server stores no trace of the client's key, and scans still find and repair damaged shards. A bucket must allow SSE-C first.
- `stripe-v1` supports SSE-KMS on uploads and copies, and a default KMS key per bucket. Objects with a KMS key can be copied now.
- `stripe-v1` runs lifecycle expiration by age, date, size, prefix and tags, for current objects, noncurrent versions and lone delete markers. One gateway does it for all, once an hour. Each removal is judged again when it is committed, and Object Lock always wins.
- `stripe-v1` serves anonymous GET and HEAD where a bucket policy allows `s3:GetObject` for everyone, with the same rules and Block Public Access checks as the default engine.
- The MinIO comparison now covers `stripe-v1` too. It passes 448 of the 495 cases that MinIO passes, all that the default engine passes over HTTPS. `MINIO.md` describes the rest.
- Large bodies cost etcd far less. The pages of one body share a reclamation record instead of writing one for every 4 MiB, and page lists are published together with the part or object. A 256 MiB part took 10 etcd writes instead of 70, and 1 GiB of such parts 30 KB in 10 keys instead of 55 KB in 262. A small PUT took 2 writes instead of 3. Pages from older versions stay readable and reclaimable. Older binaries refuse to collect once new records exist.
- A read no longer waits while shards are copied to added nodes. On one test machine this had raised the median read of a small object from 18 to 56 ms right after the expansion. The maintenance process copies the three shards of a page at the same time.
- Shard nodes can be added to a running `stripe-v1` cluster. Gateways learn the new nodes first (`CUTIE_NEXT_STRIPE_NODES`, or `cluster.shards.growTo` in the chart) and switch over without a restart when `--expand-stripes` commits the change. The command refuses to if a new node does not answer, and waits for gateways that do not know the new nodes. The maintenance process then moves the existing data in two scans, and the old nodes get emptier. A shard that another node of the same role took while its own was away is also copied to its place when the node is back, not only by the next full scan. The command no longer checks all stored data first. Run `--scrub-stripes` before it if you want that.
- The chart spreads shard nodes and gateways over zones (`cluster.shards.zoneSpread`), so a cluster in three zones survives the loss of one. It used to separate only the nodes. Gateways of a lost node are replaced after 30 seconds instead of five minutes (`cluster.gateway.replaceAfterSeconds`). A kind test cuts off a zone under traffic.
- `stripe-v1` clusters can be upgraded with `helm upgrade` while clients write and read, from commit `e81d3ea` on, as long as both versions store the same format. CI upgrades that version in a kind cluster, and a check fails when a stored structure changes. [The Kubernetes guide](docs/kubernetes.md) names the conditions. From versions before `20de580`, stop every gateway and the maintenance process first.
- A server that stops now announces it with `Connection: close` in the next response of a busy connection. Before, it could close a kept connection just as a request arrived, for example when an autoscaler removed a gateway.
- A rolling update of the shard nodes keeps new data readable. The maintenance process notices within about ten seconds that a node is back, where it could take a minute after a longer absence, and the chart waits `shards.minReadySeconds` (30 instead of 10) before it replaces the next pod. `cutie_stripe_thin_parts` counts the parts that still wait for their third shard.
- `stripe-v1` gateways compute the SHA-256 of a shard once instead of up to three times. A large download took 1.6 instead of 2.5 CPU seconds per GiB on one machine, and one gateway served 16 parallel readers with 2.2 instead of 1.8 GiB/s. Uploads need about 14% less processor time.
- A request refused before its body was read, such as an upload answered with 403 or 503, no longer breaks the next request on its connection. The server skips a short rest of the body. Otherwise it answers with `Connection: close` and lets the client finish sending, so that the client can read the response.
- Large transfers on `stripe-v1` survive a short outage of two shard nodes. Uploads and downloads in progress wait up to 30 seconds and go on, where a 5 GiB part used to fail and start over. New requests get `503 ServiceUnavailable` instead of `500 InternalError` while fewer than two shard roles answer.
- Slow downloads take far less memory on `stripe-v1` gateways. The next page is read ahead only for a client that keeps up, and on Linux freed page buffers go back to the system at once. Forty slow downloads held 0.25 GiB instead of 1.2, with the same speed for a quick client beside them.
- Added `cutie_s3_slot_utilization`, `cutie_s3_slots_in_use` and `cutie_s3_slots`. The documentation used to recommend `cutie_s3_requests_in_flight` for scaling with slow clients, but that gauge ends with the response head and misses slow downloads. `/_cutie/metrics` now answers even when every download slot is taken.
- Rebuilding a `stripe-v1` shard disk full of small objects is about twice as fast, and so is the periodic scan of them. Shard nodes cover files that arrive together with one directory sync, and the scan checks more small parts at once.
- A `stripe-v1` shard node that returns with an empty or different disk is rebuilt at once instead of at the next periodic scan. Shard nodes keep an identity in `stripe-disk`, and the time of the last complete scan is stored in etcd, so restarts of the maintenance process no longer postpone scans.
- Data written while a `stripe-v1` shard node is away gets its third shard within about a minute of the node's return. Before, it waited for the periodic scan, up to an hour by default, and the loss of a second node in between made it unreadable. `cutie_stripe_degraded_pages_total` and `cutie_stripe_mended_parts_total` show both sides. This needs etcd and the maintenance process.
- `stripe-v1` gateways ask clients to reconnect after about two minutes (`CUTIE_CONNECTION_SECONDS`, `connections.maxAgeSeconds` in the chart), so gateways that an HPA adds also relieve clients that keep their connections. Before, only new connections reached them. The default engine has no limit unless you set one.
- Reading a part by upload ID on `stripe-v1` starts at once instead of reading the whole part first. The first byte of a 512 MiB part arrived after about 10 ms instead of 1.35 s. `--import-stripe-bucket` writes the pages of an object in parallel.
- Server-side copies on `stripe-v1` no longer read the source. `CopyObject` shares its pages, and `UploadPartCopy` shares a part when the range covers it exactly, as SDKs do by default. Copying 1 GiB took 0.06 s instead of 2.9 s, and an SDK copy in 8 MiB parts 1.2 s instead of 7.3 s without writing new data. Copies that change the key still write new pages.
- A `stripe-v1` gateway takes 64 uploads at once instead of 12. Twelve slow uploads used to turn every other upload away while the processor was idle, so an HPA did not react. Downloads read ahead only while the client keeps up, and `CUTIE_STRIPE_BUFFERS` limits the pages in flight. Sixty slow downloads took 1.1 GiB of memory instead of 1.6.
- Gateways keep up to 64 idle etcd connections per member instead of 16, and changes to a bucket are served in order of arrival.
- `stripe-v1` stores the `Expires` header, also for multipart uploads, copies and imports.
- Gateways reuse etcd connections instead of opening one per metadata request.
- Reads on `stripe-v1` no longer take turns inside a gateway, and they fetch the bucket list and the catalog in one etcd request. With 2 ms to etcd, one gateway answered about 5,800 HEAD requests a second instead of 124 (48 clients, one Mac).
- Changes to a `stripe-v1` bucket that reach a gateway together share one etcd commit. Each is still judged on the state it replaces, and nobody gets an answer before the commit is known.
- `stripe-v1` gateways no longer read the bucket catalog again after every request to look for access logging. Log lines that wait together share one object, and one gateway instead of all looks for undelivered notifications. A busy gateway used to drop log records and could stop with "access log queue still active at shutdown deadline".
- The page lists of `stripe-v1` parts are packed. Gateways also cache these lists. Lists from older versions stay readable, but older binaries cannot read new ones, so stop every gateway before upgrading.
- etcd and shard addresses may be DNS names. Added `/_ready`, `CUTIE_DRAIN_SECONDS`, `CUTIE_NODE_ORDINAL`, `CUTIE_NODE_SLOTS` and `--attach-stripes`. A busy shard server now queues connections instead of closing them.
- Added a Korean and English file console at `/_cutie/files`. The read-only overview remains at `/_cutie/`. The new console signs S3 requests in the browser and supports multipart uploads, version recovery, expiring links, quotas and runtime keys.
- Added the Python launcher, SQLite checks, encrypted restore rehearsal, request lookup and MinIO/S3 migration with bidirectional checks, version replay, lock preservation and reviewed bucket policies. See [CLI guide](CLI.md) for scope and requirements.
- Added capacity projections from two doctor reports. SQLite lifecycle expiration supports exact object tags and combined filters. Public read grants are now reflected in policy status. Empty delimiters and initial V1 markers are normalized.
- Added `tests/minio_baseline.txt`, the 495 pinned ceph/s3-tests cases that a real MinIO passes, and `tools/minio_gap.py` to measure MinIO and Cutie the same way. Cutie passes 482 of them across its HTTP and encrypted HTTPS compatibility servers, up from 414. CI requires them, and `tests/minio_gap.txt` gives a reason for each of the 13 others.
- With `CUTIE_MINIO_COMPAT=1`, PutObject, CopyObject and CreateMultipartUpload accept `REDUCED_REDUNDANCY`, and the last two also `STANDARD_IA` and `GLACIER`. A class can be named in versioned buckets. The class is a label and does not change how data is stored. A copy onto itself no longer keeps the previous class. Older binaries cannot read objects labelled `REDUCED_REDUNDANCY`.
- With `CUTIE_MINIO_COMPAT=1`, a chunked PUT without a length is accepted over HTTP when its SHA-256 is signed, up to 32 MiB.
- With `CUTIE_COMPAT_PUBLIC=1`, a development identity named in an object ACL can read that object, and can copy it into an unversioned bucket whose ACL lets it write. Such grants were stored without effect before. A bucket policy can open one tagging action on one key to signed identities, and `arn:aws:s3:::*` in a policy means the bucket that stores it.
- PutObject and UploadPart answer `InvalidDigest` to an empty or malformed `Content-MD5`. An empty value was ignored before.

## [0.1.0] - 2026-12-20

Developer preview and the first tagged release. Changed and Fixed entries compare with earlier untagged builds.

### Added

- S3 endpoint, SQLite storage and a read-only console in one Rust binary for a single node, with graceful shutdown on SIGTERM.
- Coverage of all 119 pinned S3 operations, with successes and signed access failures verified across the Python, JavaScript, Java and Go SDKs. Some legacy operations are reached through verified test adapters.
- Resumable multipart uploads with atomic completion and composite checksums, and streamed PUTs and parts configurable up to 768 MiB.
- Conditional writes and deletes, CopyObject, ranged UploadPartCopy, and CRC32C and CRC64NVME checksum verification.
- Bucket versioning with recoverable delete markers, Object Lock retention and legal holds.
- Object tags with tag conditions, bucket CORS, event notifications, access logs, inventory reports and bucket subdomain routing.
- Disk headroom checks before large writes and before enabling versioning, with bounded parallel large writes.
- Encrypted online snapshots, incremental snapshot transfer, verified standby generations and read-only recovery serving.
- Tools that replay version histories and delete markers to another server with durable checkpoints, signed reports and lag checks.
- Revision-tagged offline Linux bundles with import and verification scripts.
- Experimental opt-in `stripe-v1` engine: file storage with encrypted 2+1 stripes, parity repair and offline SQLCipher import, served across network shards with Raft-backed catalogs, OIDC and gateway failover.
- Developer guides and 18 operations manuals in English, Simplified Chinese, Korean and Japanese, with an interactive S3 compatibility reference.
- `x-amz-request-id` on every response. With a security profile it equals the audit event ID.
- Connection settings: `CUTIE_CONNECTIONS`, `CUTIE_CONNECTIONS_PER_ADDRESS`, `CUTIE_READ_SLOTS`, `CUTIE_WRITE_SLOTS`, `CUTIE_CONTROL_SLOTS`, `CUTIE_QUEUE_MS`, `CUTIE_IDLE_SECONDS` and `CUTIE_KEEPALIVE_SECONDS`.
- `CUTIE_WAL_MIB` (default 256): above it, streaming downloads release their snapshot so the WAL can restart.
- Lifecycle expiration on the default engine: `Expiration` (Days, Date, ExpiredObjectDeleteMarker), `NoncurrentVersionExpiration` (with NewerNoncurrentVersions) and size filters. Object Lock is honored; bucket policies do not apply, as in S3. Each action is audited.
- Versioning `Suspended` on the default engine: new writes and delete markers replace the key's single `null` version; existing versions remain. Object Lock buckets cannot be suspended.
- Anonymous public read on the default engine: a bucket policy `Allow` of `s3:GetObject` for `"*"` (no conditions) opens unsigned GET and HEAD of the matching keys. Deny still wins; `BlockPublicPolicy` and `RestrictPublicBuckets` are honored; listings, versions, overrides and writes stay signed-only. Audited as actor `anonymous`.
- `cargo test fuzz` runs dependency-free fuzz targets for eight parsers of untrusted input (Select, CSV, tagging header and XML, bucket policy, STS, SSE-C headers, traceparent); `CUTIE_FUZZ_ITERATIONS` and `CUTIE_FUZZ_SEED` lengthen or replay a run.
- LDAP login on the default engine: `ldap_trusts` and AssumeRoleWithLDAPIdentity perform one LDAPS simple bind per exchange for listed users, refuse empty passwords and DN metacharacters, and answer 503 when the directory is down.
- `CUTIE_AUDIT_WEBHOOK` delivers response audit records to an HTTP collector as NDJSON, apart from stderr, with retries and a bounded queue that never slows requests.
- Tracing: every response carries a W3C `traceparent` (continuing a valid caller trace), audit records carry `trace_id` and `span_id`, and `CUTIE_OTLP_ENDPOINT` exports one span per S3 request over OTLP/HTTP JSON without bucket names or keys.
- S3 Select over CSV supports WHERE (comparisons, LIKE, IN, BETWEEN, IS NULL, AND/OR/NOT, CAST), header names with FileHeaderInfo USE, and COUNT(*). String literals keep their case.
- SSE-C for PutObject, GetObject and HeadObject on the default engine with body encryption. The customer key wraps the per-body key and is never stored. Buckets block SSE-C writes until PutBucketEncryption sets `BlockedEncryptionTypes` to `NONE`.
- STS sessions (GetSessionToken, AssumeRole, AssumeRoleWithWebIdentity) are stored in the encrypted database on the default engine and survive a restart; only the token's SHA-256 is kept, and each use is checked against the current profile.
- TLS certificate and key files are reloaded without a restart (`CUTIE_TLS_RELOAD_SECONDS`, default 60); a broken or mismatched pair keeps the current certificate.
- Metrics: `cutie_s3_request_duration_seconds` histogram by S3 operation and status class, `cutie_s3_requests_in_flight`, `cutie_s3_slowdown_total`, `cutie_database_bytes` and `cutie_wal_bytes`.
- OIDC federation (`oidc_trusts`, AssumeRoleWithWebIdentity) on the default engine, not only stripe-v1.
- Runtime users (`/_cutie/admin/users`): issue and revoke reader, writer and object_manager keys without a restart on a server with a security profile. Stored in the encrypted database, audited without keys or secrets, never on protected or inventory buckets.
- Hard bucket quotas and the first admin API routes (`/_cutie/admin/quotas`). Usage is kept by triggers on every write path, existing data is counted at upgrade, and only growth is refused (`400 QuotaExceeded`).
- Webhook delivery of notification queues (`CUTIE_WEBHOOKS_FILE`): ordered, at-least-once HTTP POST with retry and backoff, `X-Cutie-Event-Key` for deduplication, optional bearer token and HMAC-SHA256 signature, HTTPS verified against the system or a named CA. Plain http only to loopback unless `insecure_http` is set.
- Background scrub: re-reads stored bodies at `CUTIE_SCRUB_MIB_PER_MINUTE` (default 256, 0 turns it off) and checks each against its ETag and stored checksums. Mismatches are logged by bucket, key hash and row, and counted in `cutie_scrub_mismatches_total`.
- `tools/bench.py`: small-object, large-object and listing benchmark against a temporary server or an endpoint.
- Helm chart, systemd unit, release workflow, changelog, governance and English contributor documents.

### Changed

- Reads reuse pooled SQLite connections instead of opening one per request. In `tools/bench.py` on an M-series laptop, 4 KiB GETs from 8 processes went from 1,120 to 11,002 per second.
- HTTP keep-alive is on. Connections default to 1024 instead of 64; read slots to 64 instead of 16; other non-write slots to 32 instead of 8.
- A full request slot pool queues for up to 1.5 s before 503 SlowDown instead of refusing at once.
- A request slot is held until its response body ends, not for the life of the connection.

### Fixed

- Transfers longer than 120 s were cut off. Only a peer that makes no progress for `CUTIE_IDLE_SECONDS` is disconnected now; a silent request body fails after the same limit.
- The WAL grew without bound while downloads overlapped writes (6.4 GiB in 60 s in one reproduction). It now stays near `CUTIE_WAL_MIB`.
- ListObjectVersions returned 400 InvalidArgument when the version marker had been deleted between pages, on both engines. Paging resumes at the next remaining version.

### Security

- Opt-in security profile with TLS 1.3, SQLCipher database encryption, bucket policies, audit events and external key providers, including PKCS#11 and AWS KMS.
- Local STS with scoped sessions and AssumeRole with issuer-only trust.
- Per-part keys for pending multipart data, independent keys for live and retained object bodies, ExpectedBucketOwner enforcement, audited TLS key exchange groups and optional synced audit receipts before S3 operations.
- Plain HTTP on a non-loopback address is refused unless `CUTIE_INSECURE_HTTP=1` is set. `compose.yaml` sets it because its port is published on host loopback only.
- One client address can no longer hold every connection slot.

[Unreleased]: https://github.com/wonjangcloud9/cutie-storage/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/wonjangcloud9/cutie-storage/releases/tag/v0.1.0
