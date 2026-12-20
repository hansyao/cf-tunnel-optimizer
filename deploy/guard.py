"""Root-only, opt-in supervisor. The monitor never runs this code."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import subprocess as sp
import sys
import time

BASE = Path('/opt/cf-tunnel-optimizer')
POLICY = Path('/etc/cf-tunnel-optimizer/experiment.json')
RUN = Path('/run/cf-tunnel-optimizer-guard')
ACTIVE = RUN / 'active.json'
BACKUP = Path('/var/backups/cf-tunnel-optimizer')
LOG = Path('/var/log/cf-tunnel-optimizer/experiments.jsonl')
SYSTEM = Path('/run/systemd/system')
PROTOCOLS = ('auto', 'quic', 'http2')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args, timeout=12):
    p = sp.run(args, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=timeout,
               stdout=sp.PIPE, stderr=sp.DEVNULL, stdin=sp.DEVNULL, text=True)
    require(p.returncode == 0, f'{Path(args[0]).name} failed')
    return p.stdout.strip()


def ctl(*args):
    return run('/usr/bin/systemctl', *args, timeout=105)


def audit(s, event):
    item = {k: s[k] for k in ('protocol', 'minutes', 'id')}
    item.update(ts=int(time.time()), event=event)
    with LOG.open('a') as f:
        f.write(json.dumps(item) + '\n')


def write(path, content, mode=0o600):
    temp = path.with_name('.' + path.name + '.' + secrets.token_hex(6))
    with temp.open('x') as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    temp.chmod(mode)
    temp.replace(path)


def options(protocol, minutes, hosts, confirm):
    require(confirm == '--confirm-maintenance', 'maintenance acknowledgement required')
    require(protocol in PROTOCOLS and 5 <= int(minutes) <= 60, 'invalid protocol or duration')
    policy = json.loads(POLICY.read_text())
    require(policy['enabled'] is True, 'experiments disabled in root policy')
    require(re.fullmatch(r'[a-zA-Z0-9][\w-]*\.service', policy['unit']), 'invalid unit')
    require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', policy['hostname']), 'invalid hostname')
    require(type(policy['origin_port']) is int and 1 <= policy['origin_port'] <= 65535, 'bad port')
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]*', policy['health_path']), 'bad health path')
    ips = hosts.split(',') if hosts else []
    if ips:
        regions = (BASE / 'endpoints.txt').read_text().splitlines()
        require(policy.get('allow_hosts') is True and protocol != 'auto' and len(ips) == 4 and
                len(regions) == 2 and all(len(set(r.split()) & set(ips)) == 2 for r in regions),
                'hosts disabled or not two official addresses per region')
    return dict(policy, id=secrets.token_hex(8), minutes=int(minutes), protocol=protocol, ips=ips)


def drop(s):
    return SYSTEM / (s['unit'] + '.d') / '90-cf-tunnel-optimizer.conf'


def content(s):
    data = f"# managed: {s['id']}\n[Service]\nEnvironment=TUNNEL_TRANSPORT_PROTOCOL={s['protocol']}\n"
    if s['ips']:
        data += f'BindReadOnlyPaths={RUN}/hosts:/etc/hosts\n'
    return data


def overlay(ips):
    original = Path('/etc/hosts').read_text()
    require('v2.argotunnel.com' not in original.lower(), 'conflicting hosts mapping')
    lines = [original]
    for i, region in enumerate((BASE / 'endpoints.txt').read_text().splitlines(), 1):
        for ip in ips:
            if ip in region.split():
                lines.append(f'{ip} region{i}.v2.argotunnel.com')
    return '\n'.join(lines) + '\n'


def check_unit(s):
    unit = s['unit']
    ctl('is-active', '--quiet', unit)
    props = ctl('show', unit, '-p', 'ExecStart', '-p', 'DropInPaths', '-p', 'EnvironmentFiles',
                '-p', 'Environment', '-p', 'DynamicUser', '-p', 'Id')
    fields = dict(row.split('=', 1) for row in props.splitlines() if '=' in row)
    require(fields.get('Id') == unit and fields.get('DynamicUser') == 'yes', 'unexpected unit identity')
    require(not fields.get('DropInPaths') and not fields.get('EnvironmentFiles') and
            'TUNNEL_' not in fields.get('Environment', ''), 'conflicting service overrides')
    start = fields['ExecStart']
    require('path=/usr/bin/cloudflared ' in start and ' --metrics 127.0.0.1:20888 ' in start and
            ' run --token-file ' in start and not re.search(r' (?:--(?:config|protocol|post-quantum|pq|region|edge)|-p\b)', start),
            'requires a standard token-file service without transport overrides')
    require(not any(Path(d, 'config.' + ext).exists() for d in ('/etc/cloudflared', '/usr/local/etc/cloudflared')
                    for ext in ('yml', 'yaml')), 'local cloudflared configuration present')
    require(not drop(s).parent.is_symlink() and not os.path.lexists(drop(s)), 'drop-in conflict')


def status(s):
    return json.loads(run(str(BASE / 'cf-tunnel-optimizer'), 'status', '--metrics', '127.0.0.1:20888',
                          '--unit', s['unit']))


def require_idle(sample):
    value = sample.get('inflight')
    require(type(value) is int and 0 <= value < 2**64, 'inflight_gauge_missing')
    require(value == 0, f'active_traffic:{value}')


def healthy(s, target=False, idle=False):
    v = status(s)
    require(v['observed'] and v['ready'] >= 4 and len(v['edges']) == v['ready'] and
            v['protocol'] in ('quic', 'http2'), 'incomplete tunnel')
    if idle:
        require_idle(v)
    if target:
        require(s['protocol'] in ('auto', v['protocol']), 'wrong active protocol')
        require(not s['ips'] or all(e['ip'] in s['ips'] for e in v['edges']), 'hosts mapping ineffective')
    host, path = s['hostname'], s['health_path']
    for url in (f"http://127.0.0.1:{s['origin_port']}{path}", f'https://{host}{path}'):
        data = run('/usr/bin/curl', '-q', '--noproxy', '*', '--max-time', '5', '--max-filesize', '65536',
                   '-fsS', '-H', 'Host: ' + host, '-H', 'Cache-Control: no-cache', '-w', '\n%{http_code}', url)
        body, _, code = data.rpartition('\n')
        require(code == '200' and json.loads(body).get('status') == 'ok', 'application health failed')
    return v


def wait_ready(s, target):
    end = time.monotonic() + 60
    while True:
        try:
            healthy(s, target=target)
            return
        except (RuntimeError, ValueError, OSError, sp.SubprocessError):
            if time.monotonic() >= end:
                raise
            time.sleep(3)


def restore(s):
    # Never erase changes made by another operator; never overwrite the base unit.
    if os.path.lexists(drop(s)):
        require(not drop(s).is_symlink() and drop(s).read_text() == content(s), 'managed file changed; inspect manually')
        drop(s).unlink()
    ctl('daemon-reload')
    ctl('restart', s['unit'])
    (RUN / 'hosts').unlink(missing_ok=True)
    # The original transport is now running. Do not loop on restarts if the
    # public application itself is down, or the event log is unavailable.
    ACTIVE.unlink()
    try:
        wait_ready(s, False)
    except Exception:
        audit(s, 'restored_health_failed')
        raise
    audit(s, 'restored')


def stop_timer(timer):
    try:
        ctl('stop', timer + '.timer')
    except Exception:
        pass


def apply(s):
    require(not ACTIVE.exists(), 'another experiment is active')
    check_unit(s)
    hosts = overlay(s['ips']) if s['ips'] else None
    baseline = healthy(s, idle=True)
    stamp = f"{int(time.time())}-{s['id']}"
    BACKUP.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Only a previously absent runtime overlay can be changed. Save that
    # fact and the observed baseline, never a service environment or token.
    write(BACKUP / (stamp+'.json'), json.dumps(dict(previous_drop_in=None, unit=s['unit'], baseline=baseline)))
    audit(s, 'preflight')
    timer = 'cf-tunnel-revert-' + s['id']
    try:
        run('/usr/bin/systemd-run', '--quiet', '--unit=' + timer, '--on-active=' + str(s['minutes']) + 'min',
            '--timer-property=AccuracySec=1s', '--property=Restart=on-failure', '--property=RestartSec=30s',
            '/usr/bin/python3', '-I', str(BASE / 'guard.py'), 'expire', s['id'])
        ctl('is-active', '--quiet', timer + '.timer')
        check_unit(s)
        require_idle(status(s))
        if not drop(s).parent.exists():
            drop(s).parent.mkdir()
            drop(s).parent.chmod(0o755)
        if hosts:
            write(RUN / 'hosts', hosts, 0o644)
        write(ACTIVE, json.dumps(s))
        write(drop(s), content(s), 0o644)
        ctl('daemon-reload')
        ctl('restart', s['unit'])
        wait_ready(s, True)
        audit(s, 'active')
        run('/usr/bin/systemd-run', '--quiet', '--property=Restart=on-failure', '--property=RestartSec=30s',
            '--unit=cf-tunnel-watch-' + s['id'],
            '/usr/bin/python3', '-I', str(BASE / 'guard.py'), 'watch', s['id'])
    except BaseException:
        if ACTIVE.exists():
            # Keep the independent fallback armed until recovery has succeeded.
            # A failed restore leaves ACTIVE in place so expire can retry.
            restore(s)
        else:
            (RUN / 'hosts').unlink(missing_ok=True)
        stop_timer(timer)
        raise


def dispatch(args):
    action, *rest = args
    if action == 'apply-experimental':
        apply(options(*rest))
        return False
    require(action in ('rollback', 'reset', 'watch', 'expire'), 'unsupported action')
    if not ACTIVE.exists():
        return False
    s = json.loads(ACTIVE.read_text())
    if action in ('expire', 'watch') and rest != [s['id']]:
        return False  # stale timer after manual rollback
    if action == 'watch':
        try:
            healthy(s, target=True)
            return True
        except Exception:
            try:
                audit(s, 'unhealthy')
            finally:
                restore(s)
            return False
    restore(s)
    return False


def main():
    require(os.geteuid() == 0, 'root required')
    os.umask(0o077)
    RUN.mkdir(mode=0o700, exist_ok=True)
    while True:
        with (RUN / 'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not dispatch(sys.argv[1:]):
                return
        time.sleep(20)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Don't include untrusted process output, arguments or the environment.
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else 'guard failed: ' + type(exc).__name__)