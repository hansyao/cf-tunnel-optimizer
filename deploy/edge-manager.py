"""Local oneshot. No listener, token, shell or browser-supplied target."""
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import socket
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard as g
import rotate as rotation
import shadow as shadow

PRIMARY = 'quotasail-tunnel.service'
APP = 'quotasail.service'
RUN = Path('/run/cf-tunnel-optimizer-edge')
POLICY = Path('/etc/cf-tunnel-optimizer/edge.json')
LOG = Path('/var/log/cf-tunnel-optimizer/edge-switch.jsonl')
MANAGE = Path('/run/lock/quotasail-manage.lock')
SOCKET = '/run/quotasail-maintenance/edge.sock'
require = g.require


def read(name, default=None):
    return rotation.read(RUN / name, default)


def save(name, data):
    g.write(RUN / name, json.dumps(data))


def audit(event, op):
    item = {k: op.get(k) for k in ('id', 'unit', 'ips', 'previous_ips', 'protocol', 'gain', 'ts')}
    item.update(event=event, at=rotation.now())
    with LOG.open('a') as out:
        out.write(json.dumps(item)+'\n')
        out.flush()
        os.fsync(out.fileno())


def lock(stack, path, mode='a'):
    f = stack.enter_context(path.open(mode))
    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)


def pid():
    return int(g.ctl('show', APP, '-p', 'MainPID', '--value'))


@contextmanager
def lease(action, key):
    with ExitStack() as stack:
        conn = stack.enter_context(socket.socket(socket.AF_UNIX))
        conn.settimeout(95)
        conn.connect(SOCKET)
        peer, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(uid == pwd.getpwnam('quotasail').pw_uid and peer == pid() > 0, 'unexpected application')
        stream = stack.enter_context(conn.makefile('rb', buffering=0))

        def exchange(send, expect):
            conn.sendall(f'{send} {key}\n'.encode())
            require(stream.readline(96) == f'{expect} {key}\n'.encode(), 'maintenance refused')

        exchange(action, 'drained')
        lock(stack, g.BASE / 'edge.lock', 'r')
        exchange('check', 'ready')
        deadline = time.monotonic()+540

        def live():
            require(time.monotonic() < deadline and pid() == peer and not select.select([conn], [], [], 0)[0],
                    'stale maintenance lease')
        live()
        yield live
        conn.sendall(f'done {key}\n'.encode())


def candidate(test=False):
    caps = shadow.get(20900, '/api/capabilities')
    require(caps['api_version'] == 2 and caps['target_unit'] == PRIMARY, 'wrong monitor')
    data = shadow.get(20900, '/api/shadow/candidates' if test else '/api/candidates')
    c = data['preview' if test else 'recommended']
    if c is None:
        return None
    regions = (g.BASE / 'endpoints.txt').read_text().splitlines()
    for ips in (c['ips'], c['previous_ips']):
        require(len(ips) == len(set(ips)) == 4 and len(regions) == 2 and
                all(len(set(r.split()) & set(ips)) == 2 for r in regions), 'unbalanced group')
    require(c['protocol'] in shadow.PROTOCOLS and 3 <= c['samples'] <= 5 and
            0 <= rotation.now()-c['ts'] <= 2700 and 0 <= c['score'] <= 100 and
            (test or 5 <= c['gain'] <= 100), 'invalid evidence')
    return c


def overlay(op):
    return RUN / ('hosts-'+op['id'])


def drop(unit):
    return g.SYSTEM / (unit+'.d') / '90-cf-tunnel-optimizer-edge.conf'


def content(op):
    return (f"# managed {op['id']}\n[Service]\nBindReadOnlyPaths={overlay(op)}:/etc/hosts\n"
            f"Environment=TUNNEL_TRANSPORT_PROTOCOL={op['protocol']}\n")


def check_files(unit, *allowed):
    path = drop(unit)
    require(not path.parent.is_symlink() and not path.is_symlink(), 'unsafe drop-in')
    actual = path.read_text() if path.exists() else None
    require(actual in [content(x) if x else None for x in allowed], 'foreign drop-in')
    for x in allowed:
        if x and (actual == content(x) or os.path.lexists(overlay(x))):
            require(not overlay(x).is_symlink() and hashlib.sha256(overlay(x).read_bytes()).hexdigest() == x['hash'],
                    'managed overlay changed')


def identity(unit, managed=False):
    props = dict(line.split('=', 1) for line in g.ctl('show', unit, '-p',
        'Id,InvocationID,DynamicUser,DropInPaths,NeedDaemonReload,ActiveState').splitlines())
    require(props['Id'] == unit and props['DynamicUser'] == 'yes' and props['ActiveState'] == 'active'
            and props['DropInPaths'] == (str(drop(unit)) if managed else '')
            and props['NeedDaemonReload'] == 'no' and props['InvocationID'], 'unexpected service or overrides')
    return props['InvocationID']


def inspect(unit, expected=None, idle=False):
    if unit == shadow.UNIT:
        tid = rotation.approved()
        shadow.production(tid)
        rotation.healthy(tid, expected['protocol'] if expected else shadow.DEFAULT)
        data = json.loads(g.run(str(g.BASE/'cf-tunnel-optimizer'), 'status', '--metrics',
                                '127.0.0.1:20889', '--unit', unit))
    else:
        require(unit == PRIMARY, 'unknown target')
        data = g.healthy(dict(unit=unit, hostname='quotasail.oneplus-solution.com', origin_port=8088,
                              health_path='/api/health'), idle=idle)
    require(data['observed'] and data['ready'] == len(data['edges']) == 4 and
            {e['index'] for e in data['edges']} == set(range(4)), 'invalid registrations')
    if expected:
        require(data['protocol'] == expected['protocol'] and
                {e['ip'] for e in data['edges']} == set(expected['ips']), 'mapping ineffective')
    return data


def wait(unit, target):
    end = time.monotonic()+65
    while True:
        try:
            invocation = identity(unit, bool(target))
            inspect(unit, target)
            time.sleep(3)
            inspect(unit, target)
            require(identity(unit, bool(target)) == invocation, 'service restarted')
            return invocation
        except Exception:
            if time.monotonic() >= end:
                raise
            time.sleep(2)


def set_mapping(unit, target, live):
    live()
    if target:
        path = drop(unit)
        if not path.parent.exists():
            path.parent.mkdir()
            path.parent.chmod(0o755)
        g.write(path, content(target), 0o644)
    else:
        drop(unit).unlink(missing_ok=True)
    g.ctl('daemon-reload')
    idle(unit)
    live()
    g.ctl('restart', unit)
    return wait(unit, target)


def finish(op, previous):
    if op['unit'] == PRIMARY:
        if previous:
            save('active.json', previous)
        else:
            (RUN/'active.json').unlink(missing_ok=True)
    else:
        rotation.SWITCH.unlink(missing_ok=True)
    (RUN/'pending.json').unlink()
    overlay(op).unlink(missing_ok=True)


def restore(op, previous, live):
    unit = op['unit']
    require(unit in (PRIMARY, shadow.UNIT), 'unexpected recovery unit')
    check_files(unit, previous, op)
    invocation = set_mapping(unit, previous, live)
    if previous:
        previous['invocation'] = invocation
    finish(op, previous)
    audit('restored', op)


def change(unit, c, previous, live, key):
    check_files(unit, previous)
    if unit == shadow.UNIT:
        shadow.managed()
    elif not previous:
        g.check_unit(dict(unit=PRIMARY))
    before = identity(unit, bool(previous))
    require(not previous or previous['invocation'] == before, 'stale invocation')
    baseline = inspect(unit, previous, idle=True)
    if unit == PRIMARY:
        require(c == candidate() and baseline['protocol'] == c['protocol'] and
                sorted(e['ip'] for e in baseline['edges']) == sorted(c['previous_ips']), 'stale candidate')
    text = g.overlay(c['ips'])
    op = dict(c, id=key, unit=unit, hash=hashlib.sha256(text.encode()).hexdigest())
    audit('begin', op)
    live()
    require(identity(unit, bool(previous)) == before, 'changed service')
    if unit == PRIMARY:
        require(g.status(op)['inflight'] == 0, 'traffic resumed')
    else:
        rotation.idle(rotation.approved())
    g.write(overlay(op), text, 0o644)
    save('pending.json', dict(operation=op, previous=previous))
    try:
        if unit == shadow.UNIT:
            shadow.RUN.mkdir(exist_ok=True)
            shadow.RUN.chmod(0o755)
            shadow.write(rotation.SWITCH, b'1', 0o644)
        op['invocation'] = set_mapping(unit, op, live)
        live()
        check_files(unit, op)
        audit('verified', op)
        if unit == PRIMARY:
            save('active.json', op)
            (RUN/'pending.json').unlink()
            if previous:
                overlay(previous).unlink(missing_ok=True)
            return
    except BaseException:
        if (RUN/'pending.json').exists():
            restore(op, previous, live)
        raise
    restore(op, previous, live)


def idle(unit):
    state = g.ctl('show', unit, '-p', 'ActiveState', '--value')
    if state == 'failed' and g.ctl('show', unit, '-p', 'MainPID', '--value') == '0':
        return
    require(state == 'active', 'transitional service')
    if unit == shadow.UNIT:
        tid = rotation.approved()
        shadow.production(tid)
        rotation.idle(tid)
    else:
        require(g.status(dict(unit=PRIMARY))['inflight'] == 0, 'missing gauge or active traffic')


def enabled():
    return rotation.read(POLICY, {}).get('enabled') is True


def shadow_trial(c):
    require(rotation.enabled() and not rotation.read(rotation.LOG, {}).get('paused'), 'shadow disabled')
    require(not rotation.ACTIVE.exists() and not rotation.ENV.exists() and not rotation.SWITCH.exists(),
            'shadow protocol window active')
    require(g.ctl('show', 'cf-tunnel-probe.service', '-p', 'ActiveState', '--value') in ('inactive','failed'),
            'probe active')
    require(c is not None, 'no shadow preview')
    change(shadow.UNIT, c, None, lambda: shadow.production(rotation.approved()), secrets.token_hex(16))


def dispatch(action):
    require(action in ('tick', 'shadow', 'rollback', 'recover'), 'unknown action')
    pending = read('pending.json')
    key = secrets.token_hex(16)
    if pending:
        op = pending['operation']
        require(action in ('tick','recover'), 'recovery required')
        idle(op['unit'])
        if op['unit'] == shadow.UNIT:
            restore(op, None, lambda: shadow.production(rotation.approved()))
        else:
            with lease('rollback', key) as live:
                restore(op, pending['previous'], live)
        return
    if action == 'recover':
        return
    if action == 'shadow':
        shadow_trial(candidate(test=True))
        return
    active = read('active.json')
    if active:
        check_files(PRIMARY, active)
        if action == 'tick' and enabled():
            try:
                inspect(PRIMARY, active)
            except Exception:
                action = 'rollback'
        if action == 'rollback' or not enabled():
            idle(PRIMARY)
            with lease('rollback', key) as live:
                audit('rollback', active)
                save('pending.json', dict(operation=active, previous=None))
                restore(active, None, live)
            return
    if action != 'tick' or not enabled():
        return
    if rotation.now()-read('last.json', 0) < 900:
        return
    c = candidate()
    if not c or c['ts'] == read('attempt.json'):
        return
    # Validate exactly this group, not the shadow's own recommendation. Wait
    # for the shadow to return to its default protocol before consuming a batch.
    if rotation.ACTIVE.exists() or rotation.ENV.exists() or rotation.SWITCH.exists():
        return
    save('attempt.json', c['ts'])
    shadow_trial(c)
    require(candidate() == c and enabled(), 'recommendation changed after trial')
    idle(PRIMARY)
    with lease('apply', key) as live:
        require(enabled(), 'policy withdrawn')
        save('last.json', rotation.now())
        change(PRIMARY, c, active, live, key)


def main(action):
    require(os.geteuid() == 0, 'root required')
    os.umask(0o077)
    RUN.mkdir(mode=0o700, exist_ok=True)
    g.RUN.mkdir(mode=0o700, exist_ok=True)
    with ExitStack() as stack:
        lock(stack, MANAGE)
        lock(stack, g.RUN/'lock')
        lock(stack, rotation.LOCK)
        require(not g.ACTIVE.exists(), 'experiment in progress')
        if action in ('tick','shadow'):
            g.ctl('is-active', '--quiet', 'cf-tunnel-edge-manager.timer')
        dispatch(action)


if __name__ == '__main__':
    try:
        main(sys.argv[1])
    except Exception as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else 'edge deferred: '+type(exc).__name__)