#!/bin/sh
# Run from the repository root with a locally built image.
set -eu
image=cutie-storage:0.1.0
platform=$(docker image inspect --format '{{.Os}}-{{.Architecture}}' "$image")
mkdir -p dist
stage=$(mktemp -d dist/offline.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
bundle=cutie-storage-0.1.0-$platform
dir=$stage/$bundle
mkdir -p "$dir/tests" "$dir/docs"
cp init.sh LICENSE THIRD_PARTY.txt README.md "$dir/"
cp docs/*.md "$dir/docs/"
cp tests/offline.py "$dir/tests/"
# Offline installations should never need a Dockerfile or a registry.
sed '/^    build: /d' compose.yaml > "$dir/compose.yaml"
CUTIE_ACCESS_KEY=check CUTIE_SECRET_KEY=check docker compose -f "$dir/compose.yaml" config -q
docker save -o "$dir/image.tar" "$image"
(
    cd "$dir"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum image.tar init.sh compose.yaml tests/offline.py docs/*.md README.md LICENSE THIRD_PARTY.txt
    else
        shasum -a 256 image.tar init.sh compose.yaml tests/offline.py docs/*.md README.md LICENSE THIRD_PARTY.txt
    fi > SHA256SUMS
)
COPYFILE_DISABLE=1 tar -C "$stage" -czf "$stage/$bundle.tar.gz" "$bundle"
mv "$stage/$bundle.tar.gz" dist/
echo "dist/$bundle.tar.gz"
