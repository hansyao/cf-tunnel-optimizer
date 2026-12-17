#!/usr/bin/env python3
"""Root-only loopback manager for service-scoped Tunnel edge changes."""
import fcntl
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess as sp
import time

BASE = Path('/opt/cf-tunnel-optimizer')
CONF = Path('/etc/cf-tunnel-optimizer')
RUN = Path('/run/cf-tunnel-optimizer-edge')
ACTIVE = RUN / 'active.json'
LOCK = RUN / 'lock'
MANAGE_LOCK = Path('/run/lock/quotasail-manage.lock')
SYSTEM = Path('/run/systemd/system')
ENDPOINTS = BASE / 'endpoints.txt'
LOG = Path('/var/log/cf-tunnel-optimizer/edge-switch.jsonl')
COOLDOWN = 900


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args, timeout=30):
    p = sp.run(args, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, stdin=sp.DEVNULL,
               stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=timeout)
    require(p.returncode == 0, 'command failed')
    return p.stdout.strip()


def ctl(*args):
    return run('/usr/bin/systemctl', *args, timeout=90)


def target():
    values = dict(line.split('=', 1) for line in (CONF / 'monitor.env').read_text().splitlines() if '=' in line)
    unit = values.get('TARGET_UNIT', '')
    require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]*\.service', unit), 'invalid target service')
    return unit


def regions():
    return [line.split() for line in ENDPOINTS.read_text().splitlines()]


def drop(unit):
    return SYSTEM / (unit + '.d') / '90-cf-tunnel-optimizer-edge.conf'


def hosts_path():
    return RUN / 'hosts'


def write(path, value, mode=0o644):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    temp = path.with_name('.' + path.name + '.' + secrets.token_hex(6))
    temp.write_text(value)
    temp.chmod(mode)
    temp.replace(path)


def audit(event, state=None):
    LOG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    item = {'ts': int(time.time()), 'event': event}
    if state:
        item.update({k: state.get(k) for k in ('ips', 'previous_ips', 'score', 'samples')})
    with LOG.open('a') as f:
        f.write(json.dumps(item, separators=(',', ':')) + '\n')


def service_ok(unit, managed=False):
    fields = dict(line.split('=', 1) for line in ctl(
        'show', unit, '-p', 'Id', '-p', 'ActiveState', '-p', 'DynamicUser',
        '-p', 'DropInPaths', '-p', 'EnvironmentFiles', '-p', 'ExecStart').splitlines() if '=' in line)
    require(fields.get('Id') == unit and fields.get('DynamicUser') == 'yes' and fields.get('ActiveState') == 'active', 'unexpected Tunnel service')
    if managed:
        require(fields.get('DropInPaths') and not fields.get('EnvironmentFiles'), 'managed Tunnel override missing')
    else:
        require(not fields.get('DropInPaths') and not fields.get('EnvironmentFiles'), 'foreign Tunnel override')
    start = fields.get('ExecStart', '')
    require('path=/usr/bin/cloudflared ' in start and ' --metrics 127.0.0.1:20888 ' in start and
            ' run --token-file ' in start and not re.search(r' --(?:config|edge|region|protocol|post-quantum|pq)\b', start), 'unsafe Tunnel command')


def tunnel_status(unit, expected=None):
    service_ok(unit, managed=expected is not None)
    data = json.loads(run(str(BASE / 'cf-tunnel-optimizer'), 'status', '--metrics', '127.0.0.1:20888', '--unit', unit))
    edges = data.get('edges', [])
    require(data.get('observed') is True and data.get('ready', 0) >= 4 and len(edges) == data.get('ready'), 'Tunnel is not fully ready')
    if expected is not None:
        require(set(e.get('ip') for e in edges) == set(expected), 'edge IP set is not active')
    return data


def public_health():
    host = 'quotasail.oneplus-solution.com'
    for url in ('http://127.0.0.1:8088/api/health', 'https://' + host + '/api/health'):
        body = run('/usr/bin/curl', '-q', '--noproxy', '*', '--max-time', '8', '-fsS', '-H', 'Host: ' + host, url)
        require(json.loads(body).get('status') == 'ok', 'application health failed')


def candidate():
    body = run('/usr/bin/curl', '-q', '--noproxy', '*', '--max-time', '5', '-fsS', 'http://127.0.0.1:20900/api/candidates')
    out = json.loads(body).get('recommended')
    require(isinstance(out, dict), 'optimizer has no recommendation')
    ips = out.get('ips')
    rs = regions()
    require(isinstance(ips, list) and len(ips) == 4 and len(set(ips)) == 4 and
            sum(ip in rs[0] for ip in ips) == 2 and sum(ip in rs[1] for ip in ips) == 2, 'invalid edge recommendation')
    require(out.get('protocol') in ('quic', 'http2') and int(out.get('samples', 0)) >= 3 and 0 <= float(out.get('score', -1)) <= 100, 'insufficient edge evidence')
    return out


def hosts_for(ips):
    original = Path('/etc/hosts').read_text()
    require('v2.argotunnel.com' not in original.lower(), 'global hosts conflict')
    rows = [original.rstrip('\n')]
    for i, region in enumerate(regions(), 1):
        for ip in ips:
            if ip in region:
                rows.append(f'{ip} region{i}.v2.argotunnel.com')
    require(len(rows) == 5, 'two addresses per region required')
    return '\n'.join(rows) + '\n'


def rollback(state):
    managed = drop(state['unit'])
    if managed.exists():
        managed.unlink()
    hosts_path().unlink(missing_ok=True)
    ctl('daemon-reload')
    ctl('restart', state['unit'])
    end = time.monotonic() + 90
    while True:
        try:
            public_health(); tunnel_status(state['unit']); ACTIVE.unlink(missing_ok=True); return
        except Exception:
            if time.monotonic() >= end: raise
            time.sleep(3)


def apply(raw):
    unit = target(); approved = candidate(); ips = [str(x) for x in raw.get('ips', [])]
    require(ips == approved['ips'] and raw.get('protocol') == approved['protocol'] and float(raw.get('score', -1)) == float(approved['score']) and int(raw.get('samples', 0)) == int(approved['samples']), 'stale recommendation')
    require(not ACTIVE.exists(), 'another edge switch is active')
    old = tunnel_status(unit); previous = sorted(e.get('ip') for e in old['edges'])
    require(sorted(ips) != previous, 'candidate is already active')
    recent = RUN / 'last-switch'
    require(not recent.exists() or time.time() - recent.stat().st_mtime >= COOLDOWN, 'cooldown is active')
    state = {'unit': unit, 'ips': ips, 'previous_ips': previous, 'score': approved['score'], 'samples': approved['samples'], 'protocol': approved['protocol']}
    write(hosts_path(), hosts_for(ips)); write(ACTIVE, json.dumps(state), 0o600)
    write(drop(unit), f'# managed\n[Service]\nBindReadOnlyPaths={hosts_path()}:/etc/hosts\n')
    audit('begin', state)
    try:
        ctl('daemon-reload'); ctl('restart', unit); end = time.monotonic() + 90
        while True:
            try: public_health(); tunnel_status(unit, ips); break
            except Exception:
                if time.monotonic() >= end: raise
                time.sleep(3)
        write(recent, str(int(time.time())), 0o600); audit('active', state)
        return {'status': 'active', 'ips': ips, 'protocol': approved['protocol']}
    except BaseException:
        audit('rollback', state); rollback(state); raise


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_): pass

    def do_POST(self):
        token = (CONF / 'manager.token').read_text().strip()
        if self.headers.get('Authorization') != 'Bearer ' + token: self.send_error(401); return
        try:
            size = int(self.headers.get('Content-Length', '0')); require(size <= 8192, 'request too large')
            raw = json.loads(self.rfile.read(size) or b'{}')
            with MANAGE_LOCK.open('a') as manage_lock, LOCK.open('a') as lock:
                fcntl.flock(manage_lock, fcntl.LOCK_EX)
                fcntl.flock(lock, fcntl.LOCK_EX)
                if self.path == '/apply': result = apply(raw)
                elif self.path == '/rollback':
                    state = json.loads(ACTIVE.read_text()) if ACTIVE.exists() else None
                    if state: rollback(state); audit('restored', state)
                    result = {'status': 'restored' if state else 'unchanged'}
                else: raise RuntimeError('invalid endpoint')
            body = json.dumps(result, separators=(',', ':')).encode(); self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
        except Exception as exc: self.send_error(409, str(exc))


if __name__ == '__main__':
    require(os.geteuid() == 0, 'root required')
    RUN.mkdir(mode=0o700, exist_ok=True)
    HTTPServer(('127.0.0.1', 20901), Handler).serve_forever()