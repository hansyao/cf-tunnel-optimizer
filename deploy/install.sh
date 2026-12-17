#!/bin/bash
# Run from a trusted release directory on the target, not from the web UI.
set -euo pipefail
[[ $EUID == 0 && -d /run/systemd/system ]] || exit 1
[[ $(systemctl --version | awk 'NR==1 {print $2}') -ge 247 ]] || exit 1
base=/opt/cf-tunnel-optimizer
conf=/etc/cf-tunnel-optimizer
log=/var/log/cf-tunnel-optimizer
unit=cf-tunnel-optimizer.service
target=${1:-cloudflared.service}
baseline=${2:-unknown}
[[ $target =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*\.service$ && $baseline =~ ^(auto|quic|http2|unknown)$ ]] || exit 2
exec 9>/run/cf-tunnel-optimizer-install.lock
flock -n 9
install -d -m 0700 /run/cf-tunnel-optimizer-guard
exec 8>/run/cf-tunnel-optimizer-guard/lock
flock -n 8
exec 7>/run/cf-tunnel-shadow.lock
flock -n 7
[[ ! -e /run/cf-tunnel-rotation/operation.json ]] || { echo 'restore default shadow transport before upgrading' >&2; exit 1; }
[[ ! -e /run/cf-tunnel-optimizer-guard/active.json ]] || { echo 'active experiment' >&2; exit 1; }
sha256sum -c SHA256SUMS
optional=(cf-tunnel-{rotate,watch,probe}.{timer,service})
for name in "${optional[@]}"; do
    path=/etc/systemd/system/$name
    [[ ! -L $path && ( ! -e $path || ( -f $base/$name && -f $base/.managed ) ) ]] || exit 1
    if [[ -e $path ]]; then cmp -s "$base/$name" "$path" || exit 1; fi
done
if [[ ! -f $base/.managed ]]; then
    for path in "$base" "$log" "$conf" /etc/systemd/system/"$unit"; do
        [[ ! -e $path && ! -L $path ]] || { echo "refusing to adopt $path" >&2; exit 1; }
    done
    install -d -m 0755 "$base" "$log"
    install -d -m 0700 "$conf"
    install -m 0644 /dev/null "$log/experiments.jsonl"
    printf 'TARGET_UNIT=%s\nBASELINE=%s\n' "$target" "$baseline" >"$conf/monitor.env"
    printf '{"enabled":false,"allow_hosts":false,"unit":"%s","hostname":"example.invalid","origin_port":8080,"health_path":"/api/health"}\n' "$target" >"$conf/experiment.json"
    chmod 0600 "$conf"/*
    touch "$base/.managed"
fi
if [[ ! -e $conf/rotation.json ]]; then
    printf '{"enabled":false,"maintenance":false}\n' >"$conf/rotation.json"
    chmod 0600 "$conf/rotation.json"
fi
for name in cf-tunnel-optimizer cf-tunnel-probe; do
    install -m 0755 "$name" "$base/.$name.new"
    mv -T "$base/.$name.new" "$base/$name"
done
install -m 0755 guard.py edge-manager.py endpoints.txt rotate.py shadow.py "${optional[@]}" "$base/"
install -m 0644 "$unit" cf-tunnel-edge-manager.service "${optional[@]}" /etc/systemd/system/
if [[ ! -f $conf/manager.token ]]; then
    umask 077
    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' >"$conf/manager.token"
    chown root:quotasail "$conf/manager.token" 2>/dev/null || true
    chmod 0640 "$conf/manager.token"
fi
if id quotasail >/dev/null 2>&1; then
    chown root:quotasail "$conf" "$conf/manager.token"
    chmod 0750 "$conf"
    chmod 0640 "$conf/manager.token"
fi
systemctl daemon-reload
systemctl enable "$unit"
systemctl restart "$unit"
systemctl enable --now cf-tunnel-edge-manager.service
for _ in {1..15}; do
    if systemctl is-active --quiet "$unit" && curl --noproxy '*' --max-time 2 -fs http://127.0.0.1:20900/api/status | grep -q '"observed":'; then
        echo 'Monitor ready on 127.0.0.1:20900; verify /api/status for tunnel health.'
        exit 0
    fi
    sleep 1
done
echo 'Monitor failed readiness check; inspect its journal.' >&2
exit 1