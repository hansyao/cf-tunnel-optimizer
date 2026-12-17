#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=target/aarch64-unknown-linux-musl/release
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
cp "$out"/{cf-tunnel-optimizer,cf-tunnel-probe} deploy/{install.sh,cf-tunnel-optimizer.service,guard.py} probe/endpoints.txt "$stage/"
(cd "$stage"; export LC_ALL=C; sha256sum ./* >SHA256SUMS; tar --mtime=@0 --owner=0 --group=0 --numeric-owner -czf - ./*) >"$out/cf-tunnel-optimizer.tar.gz"
sha256sum "$out/cf-tunnel-optimizer.tar.gz"