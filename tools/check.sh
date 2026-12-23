#!/bin/sh
# Run in the same way locally and on the Linux runner.
set -eu
cd "$(dirname "$0")/.."
unset CUTIE_TIER_WORKER CUTIE_TIER_PYTHON CUTIE_TIER_RECEIPTS CUTIE_TIER_BUCKET CUTIE_TIER_RETENTION_DAYS CUTIE_HOT_CA CUTIE_COLD_URL CUTIE_COLD_ACCESS_KEY CUTIE_COLD_SECRET_KEY CUTIE_COLD_CA
unset CUTIE_DEV_GUEST_EMAIL CUTIE_TIER_EXPORT CUTIE_IAM_ACCOUNT_ID CUTIE_IAM_KEY_FILE CUTIE_IAM_BINDINGS CUTIE_DEV_IAM_USERS CUTIE_DEV_GUEST_KEY CUTIE_DEV_GUEST_SECRET CUTIE_CEPH_LOGS CUTIE_NEW_BUCKET_SSE_C CUTIE_DEV_OWNER CUTIE_DEV_ACCOUNT_ID CUTIE_STRIPE_GC_SECONDS CUTIE_MINIO_COMPAT CUTIE_COMPAT_PUBLIC CUTIE_LEGACY_POST
unset CUTIE_STRIPE_STS CUTIE_TEST_RAFT CUTIE_TEST_DISK CUTIE_OBSERVE_STRIPE CUTIE_PRE_STRIPE_BIN
unset CUTIE_ENGINE CUTIE_VOLUMES CUTIE_STRIPE_LARGE CUTIE_STRIPE_NODES CUTIE_NODE_KEY_FILE
unset CUTIE_STRIPE_REPAIR_SECONDS CUTIE_STRIPE_SOAK_SECONDS CUTIE_ETCD_ENDPOINTS CUTIE_ETCD_NAMESPACE
unset CUTIE_OBJECT_KMS_CONFIG CUTIE_PRIVATE_ACLS
unset CUTIE_PRE_INSPECTOR_TOOL CUTIE_PRE_RESUME_TOOL CUTIE_PRE_UNKNOWN_BIN CUTIE_PRE_REPRESENTATION_BIN CUTIE_PRE_PROMOTION_BIN CUTIE_PRE_ENCRYPTION_POLICY_BIN CUTIE_PRE_BODY_KEYS_BIN CUTIE_SEAL_BODIES CUTIE_PRE_PAGED_SET_BIN CUTIE_SEALED_PREVIOUS CUTIE_SEAL_PARTS CUTIE_PRE_PART_KEYS_BIN CUTIE_RECOVERY_RESERVE_MIB CUTIE_LARGE_WRITES CUTIE_PRE_HISTORY_BIN CUTIE_PRE_RANGE_TEST CUTIE_RESERVE_MIB CUTIE_PRE_EXTERNAL_TEST CUTIE_COPY_PART_MIB CUTIE_PART_MIB CUTIE_PUT_MIB CUTIE_PRE_LIMIT_BIN CUTIE_MULTIPART_MIB CUTIE_PRE_INVENTORY_BIN CUTIE_INVENTORY_BUCKET CUTIE_S3_DOMAIN CUTIE_MEASURE_RSS PYTHONOPTIMIZE CUTIE_PRE_GET_PART_BIN CUTIE_PRE_TAG_CHECK_BIN CUTIE_PRE_LOCK_CHECK_BIN CUTIE_TLS_DIAGNOSTICS CUTIE_PRE_CRC64_BIN CUTIE_PRE_LOGGING_BIN CUTIE_SNAPSHOT_MAX_WAL_BYTES CUTIE_PRE_SNAPSHOT_BIN CUTIE_PRE_ANNOTATIONS_BIN CUTIE_PRE_ROTATION_BIN CUTIE_PRE_CONTROLS_BIN CUTIE_PRE_STREAM_BIN CUTIE_PRE_BODIES_BIN CUTIE_PRE_TAGS_BIN CUTIE_PRE_CORS_BIN CUTIE_HEALTH_BIND CUTIE_PRE_LAYOUT_BIN CUTIE_PREVIOUS_AUDIT CUTIE_PREVIOUS_BIN CUTIE_SECURITY_FILE
export CUTIE_BIN="$PWD/target/release/cutie-storage"
export NO_PROXY=127.0.0.1,localhost
export no_proxy="$NO_PROXY"
export AWS_EC2_METADATA_DISABLED=true
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
unset AWS_REQUEST_CHECKSUM_CALCULATION AWS_RESPONSE_CHECKSUM_VALIDATION

cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
.venv/bin/python tests/cutie_cli.py
.venv/bin/python tests/security.py
.venv/bin/python tests/minio_compat.py
.venv/bin/python tests/compat_copy.py
.venv/bin/python tests/iam_tls.py
.venv/bin/python tests/tier_transfer.py
.venv/bin/python tests/stripe_acceptance.py
if [ -n "${ETCD_BIN:-}" ]; then
  .venv/bin/python tests/stripe_cluster.py
  .venv/bin/python tests/stripe_scale.py
  .venv/bin/python tests/stripe_grow.py
fi
.venv/bin/python tests/kms_recovery.py
.venv/bin/python tests/pkcs11_publish.py
.venv/bin/python tests/audit_concurrency.py
.venv/bin/python tests/tls_parallel.py
.venv/bin/python tests/tls_diagnostics.py
.venv/bin/python tests/audit_rotation.py
.venv/bin/python tests/audit_segments.py
.venv/bin/python tests/metrics_security.py
.venv/bin/python tests/credential_expiry.py
.venv/bin/python tests/session_tokens.py
.venv/bin/python tests/assume_role.py
.venv/bin/python tests/session_sdk.py
.venv/bin/python tests/profile_sdk.py
.venv/bin/python tests/audit_backlog.py
.venv/bin/python tools/s3_inventory.py --verify
.venv/bin/python tests/part_reads.py
.venv/bin/python tests/check_bodies.py
.venv/bin/python tests/rotation_integrity.py
.venv/bin/python tests/presigned_fields.py
.venv/bin/python tests/lock_integrity.py
.venv/bin/python tests/lock_policy.py
.venv/bin/python tests/tag_policy.py
.venv/bin/python tests/conditional_policy.py
.venv/bin/python tests/bucket_abac.py
.venv/bin/python tests/snapshot.py
.venv/bin/python tests/standby_resume.py
.venv/bin/python tests/drill_age.py
.venv/bin/python tests/snapshot_gap.py
.venv/bin/python tests/recovery_space.py
.venv/bin/python tests/sealed_version.py
.venv/bin/python tests/writer_guard.py
.venv/bin/python tests/promotion.py
.venv/bin/python tests/evidence_capacity.py
.venv/bin/python tests/replicate_versions.py
.venv/bin/python tests/replication_worker.py
.venv/bin/python -S tests/offline_reports.py
.venv/bin/python -S tests/offline_archive.py
.venv/bin/python tests/replica_follow.py
.venv/bin/python tests/replica_multipart.py
.venv/bin/python tests/representation.py
CUTIE_TEST_UNKNOWN_JS="${CUTIE_REQUIRE_HYBRID_PYTHON:-0}" .venv/bin/python tests/unknown_length.py
.venv/bin/python tests/signed_chunks.py
.venv/bin/python tests/external_bodies.py
.venv/bin/python tests/health.py
.venv/bin/python tests/transport.py
.venv/bin/python tests/wal_pressure.py
.venv/bin/python tests/lifecycle_expiry.py
.venv/bin/python tests/versioning_suspend.py
.venv/bin/python tests/public_read.py
.venv/bin/python tests/scrub.py
.venv/bin/python tests/webhooks.py
.venv/bin/python tests/quota.py
.venv/bin/python tests/runtime_users.py
.venv/bin/python tests/oidc.py
.venv/bin/python tests/request_metrics.py
.venv/bin/python tests/refused_body.py
.venv/bin/python tests/farewell.py
.venv/bin/python tests/stripe_format.py
.venv/bin/python tests/tls_reload.py
.venv/bin/python tests/sts_persistence.py
.venv/bin/python tests/sse_c.py
.venv/bin/python tests/tracing.py
.venv/bin/python tests/audit_webhook.py
.venv/bin/python tests/ldap.py
.venv/bin/python tests/part_recovery.py
.venv/bin/python tests/sealed_parts.py
.venv/bin/python tests/sealed_bodies.py
.venv/bin/python tests/encryption_policy.py
.venv/bin/python tests/version_capacity.py
.venv/bin/python tests/write_reserve.py
.venv/bin/python tests/multipart_capacity.py
.venv/bin/python tests/large_put.py
.venv/bin/python tests/parallel_writes.py
.venv/bin/python tests/streamed_upload.py --part
if [ "${CUTIE_REQUIRE_HYBRID_PYTHON:-0}" = 1 ]; then
  .venv/bin/python tests/streamed_js.py
fi
.venv/bin/python tests/downloads.py
.venv/bin/python tests/verified_download.py
.venv/bin/python tests/backlog.py
.venv/bin/python tests/upload_order.py
.venv/bin/python tests/multipart_race.py
.venv/bin/python tests/part_integrity.py
.venv/bin/python tests/multipart_mirror.py
.venv/bin/python tests/completion_timeout.py
.venv/bin/python tests/checkpoint_recovery.py
.venv/bin/python tests/cleanup.py
.venv/bin/python tests/recovery.py
.venv/bin/python tests/history_layout.py
.venv/bin/python tests/sdk_scope.py

inventory=$(mktemp)
trap 'rm -f "$inventory"' EXIT
.venv/bin/python tools/s3_inventory.py > "$inventory"
diff -u docs/s3.md "$inventory"
