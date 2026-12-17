#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
host=${PI_HOST:?set PI_HOST to the trusted SSH destination}
archive=${1:?archive required}
unit=${2:-cloudflared.service}
baseline=${3:-unknown}
[[ $archive == /* ]] || archive=$PWD/$archive
[[ -f $archive && $unit =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*\.service$ && $baseline =~ ^(auto|quic|http2|unknown)$ ]]
ssh_opts=(-T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10)
[[ -z ${PI_CONTROL:-} ]] || ssh_opts+=(-S "$PI_CONTROL")
remote(){ ssh "${ssh_opts[@]}" -- "$host" "$@"; }
sha=$(sha256sum "$archive" | cut -d' ' -f1)
remote "set -eu; expected=$sha; unit=$unit; baseline=$baseline;" '
    test "$(dpkg --print-architecture)" = arm64
    d=$(mktemp -d)
    trap '\''rm -rf -- "$d"'\'' EXIT
    cd "$d"
    cat >bundle.tar.gz
    echo "$expected  bundle.tar.gz" | sha256sum -c -
    tar --no-same-owner -xzf bundle.tar.gz
    sudo -n bash ./install.sh "$unit" "$baseline"
    systemctl is-active --quiet cf-tunnel-optimizer.service
' <"$archive"
echo "optimizer installed ($sha), existing tunnel untouched"