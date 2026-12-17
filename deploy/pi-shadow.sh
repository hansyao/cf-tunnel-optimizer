#!/bin/bash
# Deploy only the test connector. stdin is a single raw token, never in a tarball.
set +x
set -euo pipefail
cd "$(dirname "$0")"
host=${PI_HOST:?set PI_HOST to the trusted SSH destination}
opts=(-T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10)
[[ -z ${PI_CONTROL:-} ]] || opts+=(-S "$PI_CONTROL")
[[ ! -t 0 ]] || exit 2
token=$(cat)
[[ ${#token} -ge 70 && ${#token} -lt 4096 && $token != *$'\n'* ]] || exit 2
tar -czf - shadow.py cf-tunnel-shadow.service | ssh "${opts[@]}" -- "$host" '
    set -eu
    d=$(mktemp -d)
    trap '\''rm -rf -- "$d"'\'' EXIT
    cd "$d"
    tar --no-same-owner -xzf -
    sudo -n python3 -I ./shadow.py install
'
printf '%s\n' "$token" | ssh "${opts[@]}" -- "$host" 'sudo -n python3 -I /opt/cf-tunnel-shadow/shadow.py provision'