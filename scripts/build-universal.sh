#!/usr/bin/env bash
# Build a universal (arm64 + x86_64) `sd` binary into dist/sd by building each slice
# natively and lipo-ing them together. A combined `swift build --arch a --arch b`
# routes through Xcode's xcbuild; building slices separately works under Command
# Line Tools too. The Secure Enclave exists on Apple Silicon AND T2 Intel Macs.
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/gen-version.sh
mkdir -p dist

# Some SwiftPM versions reuse the same --show-bin-path for successive architectures.
# Keep each finished slice until lipo has read both.
stage="$(mktemp -d "$PWD/dist/.slices.XXXXXXXX")"
trap 'rm -rf "$stage"' EXIT
unset SE_SSH_MOCK
slices=()
for arch in arm64 x86_64; do
  echo "== building $arch slice =="
  swift build -c release --arch "$arch" --product sd
  cp "$(swift build -c release --arch "$arch" --show-bin-path)/sd" "$stage/$arch"
  slices+=("$stage/$arch")
done

lipo -create -output dist/sd "${slices[@]}"
echo "== dist/sd =="
file dist/sd
lipo -info dist/sd
