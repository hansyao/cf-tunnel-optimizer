#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=target/aarch64-unknown-linux-musl/release
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
cp "$out"/{cf-tunnel-optimizer,cf-tunnel-probe} deploy/{install.sh,cf-tunnel-optimizer.service,guard.py} probe/endpoints.txt "$stage/"
(cd "$stage"; sha256sum ./* >SHA256SUMS; tar -czf - ./*) >"$out/cf-tunnel-optimizer.tar.gz"
sha256sum "$out/cf-tunnel-optimizer.tar.gz"