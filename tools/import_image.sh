#!/bin/sh
# Run inside a trusted, extracted bundle after checking the outer archive digest.
set -eu
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
revision=$(cat REVISION)
platform=$(cat PLATFORM)
case "$revision" in *[!0-9a-f]*|'') exit 1;; esac
[ "${#revision}" = 40 ] || exit 1
image="cutie-storage:0.1.0-$revision"
actual=$(docker version --format '{{.Server.Os}}-{{.Server.Arch}}')
if [ "$actual" != "$platform" ]; then
    echo "Platform mismatch: bundle=$platform engine=$actual" >&2
    exit 1
fi
existing=$(docker image ls --quiet --no-trunc "$image")
if [ -z "$existing" ]; then
    docker load -i image.tar
else
    echo "Checking existing image without replacing it"
fi
identity=$(docker image inspect --format '{{.Os}}-{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}} {{.Id}}' "$image")
if [ "$identity" != "$platform $revision $(cat IMAGE_ID)" ]; then
    echo "Image identity mismatch for $image" >&2
    exit 1
fi
echo "Verified $image ($platform)"
