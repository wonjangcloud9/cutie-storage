#!/bin/sh
# Build exclusively from one committed snapshot, including the documents.
set -eu
cd "$(dirname "$0")/.."
revision=$(git rev-parse --verify HEAD)
image=cutie-storage:0.1.0-$revision
mkdir -p dist
stage=$(mktemp -d dist/offline.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
src=$stage/src
mkdir "$src"
git archive --format=tar -o "$stage/source.tar" "$revision"
tar -C "$src" -xf "$stage/source.tar"
docker build --build-arg "CUTIE_BASE_REGISTRY=${CUTIE_BASE_REGISTRY:-docker.io}" --build-arg "CUTIE_REVISION=$revision" -t "$image" "$src"
platform=$(docker image inspect --format '{{.Os}}-{{.Architecture}}' "$image")
bundle=cutie-storage-0.1.0-$platform-$revision
dir=$stage/$bundle
mkdir -p "$dir/tools" "$dir/tests" "$dir/docs"
cp "$src"/init.sh "$src"/LICENSE "$src"/THIRD_PARTY.txt "$src"/README.md "$src"/SECURITY.md "$dir/"
cp "$src/compose.secure.yaml" "$dir/"
cp "$src"/docs/*.json "$src"/docs/*.md "$dir/docs/"
cp "$src/tests/offline.py" "$src/tests/offline_promotion.py" "$src/tests/offline_cli.py" "$src/tests/cli_capacity.py" "$src/tests/local_store.py" "$src/tests/provider_archive.py" "$src/tests/recovery.py" "$dir/tests/"
cp "$src/tests/offline_body_keys.py" "$src/tests/offline_sets.py" "$src/tests/sealed_parts.py" "$src/tests/sealed_version.py" "$src/tests/crc_reference.py" "$dir/tests/"
cp "$src/tools/check_tls.mjs" "$src/tools/audit_log.py" "$src/tools/pkcs11_key.py" "$src/tools/kms_key.py" "$src/tools/pending_uploads.py" "$src/tools/session_credentials.py" "$src/tools/standby.py" "$src/tools/writer_guard.py" "$src/tools/promotion_authority.py" "$src/tools/verified_download.py" "$src/tools/receive_events.py" "$dir/tools/"
cp "$src/tools/import_image.sh" "$dir/"
printf '%s\n' "$revision" > "$dir/REVISION"
printf '%s\n' "$platform" > "$dir/PLATFORM"
docker image inspect --format '{{.Id}}' "$image" > "$dir/IMAGE_ID"
sed -e '/^    build: /d' -e "s|^    image: .*|    image: $image|" "$src/compose.yaml" > "$dir/compose.yaml"
export CUTIE_ACCESS_KEY=check CUTIE_SECRET_KEY=check
resolved=$(docker compose -f "$dir/compose.yaml" config --images)
[ "$resolved" = "$image" ] || exit 1
docker save -o "$dir/image.tar" "$image"
(
    cd "$dir"
    set -- image.tar init.sh import_image.sh compose.yaml compose.secure.yaml tools/check_tls.mjs tools/audit_log.py tools/pkcs11_key.py tools/kms_key.py tools/pending_uploads.py tools/session_credentials.py tools/standby.py tools/writer_guard.py tools/promotion_authority.py tools/verified_download.py tools/receive_events.py tests/offline.py tests/offline_promotion.py tests/offline_cli.py tests/cli_capacity.py tests/local_store.py tests/provider_archive.py tests/recovery.py tests/offline_sets.py tests/sealed_parts.py tests/sealed_version.py tests/crc_reference.py docs/*.json docs/*.md README.md SECURITY.md LICENSE THIRD_PARTY.txt REVISION PLATFORM IMAGE_ID
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi > SHA256SUMS
)
COPYFILE_DISABLE=1 tar -C "$stage" -czf "$stage/$bundle.tar.gz" "$bundle"
mv "$stage/$bundle.tar.gz" dist/
echo "dist/$bundle.tar.gz"
