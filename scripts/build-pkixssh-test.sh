#!/usr/bin/env bash
# Build the interoperability peer in .build. Nothing is installed on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
version=20.1
digest=b984412b33c033276ebbe35ed8a94aa902223e5ea353499fb67c57ced5b99457
base="$PWD/.build/interop"
dir="$base/pkixssh-$version"
if [[ -x "$dir/ssh" && -x "$dir/sshd" && -x "$dir/ssh-add" && -x "$dir/ssh-keygen" ]]; then
    exit 0
fi
mkdir -p "$base"
archive="$base/pkixssh-$version.tar.xz"
curl --fail --location --silent --show-error "https://roumenpetrov.info/secsh/src/pkixssh-$version.tar.xz" -o "$archive"
echo "$digest  $archive" | shasum -a 256 --check
tar -xf "$archive" -C "$base"
ssl="$(brew --prefix openssl@3)"
cd "$dir"
./configure --prefix="$base/prefix" --with-ssl-dir="$ssl"
make -j4 ssh sshd ssh-add ssh-keygen
