#!/usr/bin/env bash
set -euo pipefail

output=${1:?pass an output directory}
if ! git diff --quiet HEAD --; then
  echo "Build the release from a clean checkout." >&2
  exit 1
fi
source_sha=$(git rev-parse HEAD)
bundle=$(mktemp -d)
trap 'rm -rf -- "$bundle"' EXIT

umask 022
mkdir -p "$bundle/dist/bin" "$output"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-buildid=' \
  -o "$bundle/dist/bin/comail-spaces-broker" ./cmd/comail-spaces-broker
printf '{"app":"space-host","source_sha":"%s"}\n' "$source_sha" > "$bundle/release.json"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$bundle" -cf - release.json dist \
  | gzip -n > "$output/release.tar.gz"
(cd "$output" && sha256sum release.tar.gz > release.sha256)
