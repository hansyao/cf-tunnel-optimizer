"""Fixed test connector only. An independent timer reaps unfinished leases."""
import fcntl
import json
import os
from pathlib import Path
import re
import sys
import time
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shadow as s

POLICY = Path('/etc/cf-tunnel-optimizer/rotation.json')
LOG = Path('/var/log/cf-tunnel-optimizer/rotation.json')
ACTIVE = s.RUN / 'operation.json'
ENV = s.RUN / 'protocol.env'
SWITCH = s.RUN / 'switching'
OVERRIDE = b'TUNNEL_TRANSPORT_PROTOCOL=quic\n'
WINDOW = 1800
LOCK = Path('/run/cf-tunnel-shadow.lock')


def now():
    return int(time.time())


def target(ts):
    # Reverse the order on alternate UTC days to avoid fixed half-hour bias.
    return ('http2', 'quic')[(ts // WINDOW + ts // 86400) % 2]


def read(path, default=None):
    return json.loads(path.read_text()) if path.exists() else default


def enabled():
    p = read(POLICY, {})
    return p.get('enabled') is True and p.get('maintenance') is True


def audit(event, protocol, elapsed=0):
    log = read(LOG, {'failures': 0, 'events': []})
    if event == 'failed':
        log['failures'] += 1
    elif event == 'ready' and protocol == s.DEFAULT:
        log['failures'] = 0
    ts = now()
    log['events'].insert(0, dict(ts=ts, event=event, protocol=protocol, seconds=elapsed))
    log['events'] = log['events'][:120]
    log.update(paused=log['failures'] >= 3, next_ts=(ts//WINDOW+1)*WINDOW,
               next_protocol=target((ts//WINDOW+1)*WINDOW))
    s.write(LOG, json.dumps(log).encode(), 0o644)


def approved():
    tid = s.identity((s.CONF/'tunnel.token').read_bytes())
    s.require((s.CONF/'approval').read_text() == str(tid), 'test route approval missing')
    return tid


def idle(tid):
    diag = s.get(20889, '/diag/tunnel')
    s.require(UUID(diag['tunnelID']) == tid, 'unexpected test identity')
    gauges = [line for line in s.get(20889, '/metrics').splitlines()
              if line.startswith('cloudflared_tunnel_concurrent_requests_per_tunnel')]
    s.require(gauges and all(re.fullmatch(r'cloudflared_tunnel_concurrent_requests_per_tunnel(?:\{[^}]*\})? 0(?:\.0+)?',
                                         line) for line in gauges), 'busy or missing request gauge')
    return diag


def healthy(tid, protocol):
    diag = idle(tid)
    ready = s.get(20889, '/ready')
    live = [c for c in diag['connections'] if c.get('isConnected') is True]
    s.require(ready['readyConnections'] == len(live) == 4 and ready['connectorId'] == diag['connectorID']
              and {c.get('index', 0) for c in live} == set(range(4)), 'incomplete connections')
    for c in live:
        actual = c.get('protocol', 0)  # HTTP/2 is the omitted zero in cloudflared JSON.
        s.require(actual == protocol or (type(actual) is int and actual == s.PROTOCOLS.index(protocol)),
                  'wrong registered protocol')


def wait_ready(tid, protocol):
    end = time.monotonic() + 90
    while True:
        try:
            healthy(tid, protocol)
            return
        except Exception:
            if time.monotonic() >= end:
                raise
            time.sleep(2)


def guard(tid, op, recovery=False):
    s.production(tid)
    props = s.managed()
    s.require(not ENV.is_symlink() and (not ENV.exists() or ENV.read_bytes() == OVERRIDE),
              'foreign transport override')
    if recovery and props['ActiveState'] == 'failed' and props['MainPID'] == '0':
        return
    s.require(props['ActiveState'] == 'active' and props['MainPID'] != '0', 'test service not active')
    if op.get('invocation'):
        s.require(props['InvocationID'] == op['invocation'], 'stale operation; inspect manually')
    idle(tid)


def persist(op):
    s.write(ACTIVE, json.dumps(op).encode())


def restart(tid, op, protocol):
    op.update(invocation=None, phase='switching' if protocol == 'quic' else 'restoring')
    persist(op)
    s.ctl('restart', s.UNIT)
    op['invocation'] = s.managed()['InvocationID']
    persist(op)
    wait_ready(tid, protocol)


def restore(tid, op, failed):
    guard(tid, op, recovery=True)
    if op['phase'] == 'preparing':
        # Both the first restart and its write-ahead record were skipped.
        ENV.unlink(missing_ok=True)
        SWITCH.unlink(missing_ok=True)
        ACTIVE.unlink()
        return
    s.write(SWITCH, b'1', 0o644)
    ENV.unlink(missing_ok=True)
    start = now()
    restart(tid, op, s.DEFAULT)
    SWITCH.unlink(missing_ok=True)
    audit('rollback' if failed else 'ready', s.DEFAULT, now()-start)
    ACTIVE.unlink()


def recover(tid, op, force=False):
    # A concurrent invocation never handles another run's snapshot.
    if op != read(ACTIVE):
        return
    failed = op['phase'] != 'running'
    if op['phase'] == 'restoring' and not ENV.exists():
        # A crash after restoring the default must not restart it a second time.
        props = s.managed()
        if props['ActiveState'] == 'active':
            healthy(tid, s.DEFAULT)
            SWITCH.unlink(missing_ok=True)
            audit('rollback', s.DEFAULT)
            ACTIVE.unlink()
            return
    if not failed and not force and now() < op['expires'] and enabled():
        try:
            healthy(tid, 'quic')
            return
        except Exception:
            failed = True
    if failed and not op.get('recorded_failure'):
        audit('failed', 'quic')
        op['recorded_failure'] = True
        persist(op)
    restore(tid, op, failed)


def dispatch(action):
    if Path('/run/cf-tunnel-optimizer-edge/pending.json').exists():
        return  # A shadow validation/restore owns the connector.
    op = read(ACTIVE)
    if action in ('watch', 'restore'):
        if op:
            recover(approved(), op, action == 'restore')
        return
    s.require(action in ('rotate', 'trial'), 'invalid action')
    tid = approved()
    ts = now()
    protocol = 'quic' if action == 'trial' else target(ts)
    if op:
        recover(tid, op, protocol == s.DEFAULT)
        return
    log = read(LOG, {})
    s.require(enabled() and not log.get('paused'), 'rotation disabled or paused')
    s.require(not os.path.lexists(ENV) and not SWITCH.exists(), 'unexpected runtime files')
    if protocol == s.DEFAULT:
        healthy(tid, protocol)
        audit('hold', protocol)
        return
    expires = ts+120 if action == 'trial' else (ts//WINDOW+1)*WINDOW
    s.require(expires-ts >= 120, 'late trigger')
    s.ctl('is-active', '--quiet', 'cf-tunnel-watch.timer')
    s.require(s.ctl('show', 'cf-tunnel-probe.service', '-p', 'ActiveState', '--value') in ('inactive','failed'),
              'probe still active')
    healthy(tid, s.DEFAULT)
    op = dict(expires=expires, phase='preparing', invocation=s.managed()['InvocationID'])
    guard(tid, op)
    audit('begin', protocol)
    persist(op)
    try:
        s.write(SWITCH, b'1', 0o644)
        s.write(ENV, OVERRIDE, 0o644)
        guard(tid, op)
        s.require(enabled(), 'policy changed')
        restart(tid, op, protocol)
        op['phase'] = 'running'
        persist(op)
        SWITCH.unlink()
        audit('ready', protocol, now()-ts)
    except BaseException:
        recover(tid, op, True)
        raise


def main():
    s.require(os.geteuid() == 0 and len(sys.argv) == 2, 'root and one action required')
    os.umask(0o077)
    with LOCK.open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if sys.argv[1] == 'watch':
                return  # A bounded switch owns the lock; retry on the next tick.
            raise
        s.RUN.mkdir(exist_ok=True)
        s.RUN.chmod(0o755)
        dispatch(sys.argv[1])


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else 'rotation deferred: ' + type(exc).__name__)