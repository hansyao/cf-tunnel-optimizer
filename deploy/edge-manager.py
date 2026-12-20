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
import subprocess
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


class TrafficError(RuntimeError):
    """Only bounded, non-sensitive reason codes cross the application socket."""


class ApplyOutcome(RuntimeError):
    def __init__(self, phase, reason):
        self.phase = phase
        self.reason = reason
        super().__init__(f'{phase}: {reason}')


def failure_code(exc):
    if isinstance(exc, TrafficError):
        return str(exc)
    if isinstance(exc, RuntimeError):
        if str(exc) in ('mapping ineffective', 'invalid registrations', 'incomplete tunnel',
                        'application health failed', 'curl failed', 'service restarted'):
            return 'verification_failed'
        if str(exc) == 'stale maintenance lease':
            return 'lease_lost'
    return 'switch_failed'


def inflight(data):
    value = data.get('inflight') if isinstance(data, dict) else None
    if type(value) is not int or not 0 <= value < 2**64:
        raise TrafficError('inflight_gauge_missing')
    return value


def wait_idle(live=None):
    # Before the lease, wait without blocking the business plane. Check again
    # immediately before restart. A busy sample resets the entire streak.
    zeros = last_busy = 0
    deadline = time.monotonic() + 20
    for attempt in range(7):
        if attempt:
            time.sleep(2)
        if live:
            live()
        if time.monotonic() >= deadline:
            raise TrafficError('inflight_check_failed')
        try:
            data = g.status(dict(unit=PRIMARY))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            raise TrafficError('inflight_check_failed') from exc
        count = inflight(data)
        if time.monotonic() >= deadline:
            raise TrafficError('inflight_check_failed')
        if count:
            zeros, last_busy = 0, count
        else:
            zeros += 1
            if zeros >= 3:
                return
    if count:
        raise TrafficError(f'active_traffic:{count}')
    raise TrafficError(f'unstable_traffic:{last_busy}')


def read(name, default=None):
    return rotation.read(RUN / name, default)


def save(name, data):
    g.write(RUN / name, json.dumps(data))


def audit(event, op, reason=None):
    item = {k: op.get(k) for k in ('id', 'unit', 'ips', 'previous_ips', 'protocol', 'gain', 'ts')}
    item.update(event=event, at=rotation.now())
    if reason:
        item['reason'] = reason
    with LOG.open('a') as out:
        out.write(json.dumps(item)+'\n')
        out.flush()
        os.fsync(out.fileno())


def lock(stack, path, mode='a'):
    f = stack.enter_context(path.open(mode))
    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)


def pid():
    return int(g.ctl('show', APP, '-p', 'MainPID', '--value'))


def application(stack, timeout):
    conn = stack.enter_context(socket.socket(socket.AF_UNIX))
    conn.settimeout(timeout)
    conn.connect(SOCKET)
    peer, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    require(uid == pwd.getpwnam('quotasail').pw_uid and peer == pid() > 0, 'unexpected application')
    return conn, peer


@contextmanager
def lease(action, key):
    with ExitStack() as stack:
        conn, peer = application(stack, 570)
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
        try:
            yield live
        except BaseException as exc:
            # A failed or interrupted operation stays fenced. Only an explicit
            # no-change or verified restore reply can end an unsuccessful apply.
            phase, reason = 'failed', failure_code(exc)
            if action == 'apply' and isinstance(exc, ApplyOutcome):
                live()
                phase, reason = exc.phase, exc.reason
            suffix = '' if phase == 'failed' and reason == 'switch_failed' else ' ' + reason
            try:
                conn.sendall(f'{phase} {key}{suffix}\n'.encode())
            except OSError:
                pass
            raise
        else:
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


def inspect(unit, expected=None):
    if unit == shadow.UNIT:
        tid = rotation.approved()
        shadow.production(tid)
        rotation.healthy(tid, expected['protocol'] if expected else shadow.DEFAULT)
        data = json.loads(g.run(str(g.BASE/'cf-tunnel-optimizer'), 'status', '--metrics',
                                '127.0.0.1:20889', '--unit', unit))
    else:
        require(unit == PRIMARY, 'unknown target')
        data = g.healthy(dict(unit=unit, hostname='quotasail.oneplus-solution.com', origin_port=8088,
                              health_path='/api/health'))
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


def set_mapping(unit, target, live, recovering=False):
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
    idle(unit, live=live, recovering=recovering)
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
    invocation = set_mapping(unit, previous, live, recovering=True)
    live()
    check_files(unit, previous)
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
    baseline = inspect(unit, previous)
    if unit == PRIMARY:
        # Reject an unknown baseline immediately. A positive sample can drain
        # during the mandatory stable window below, before the first write.
        try:
            inflight(baseline)
        except TrafficError as exc:
            raise ApplyOutcome('deferred', failure_code(exc)) from exc
        if (c != candidate() or baseline['protocol'] != c['protocol'] or
                sorted(e['ip'] for e in baseline['edges']) != sorted(c['previous_ips'])):
            raise ApplyOutcome('deferred', 'candidate_changed')
    text = g.overlay(c['ips'])
    op = dict(c, id=key, unit=unit, hash=hashlib.sha256(text.encode()).hexdigest())
    audit('begin', op)
    live()
    require(identity(unit, bool(previous)) == before, 'changed service')
    if unit == PRIMARY:
        try:
            wait_idle(live)
        except TrafficError as exc:
            raise ApplyOutcome('deferred', failure_code(exc)) from exc
        if not enabled():
            raise ApplyOutcome('deferred', 'policy_changed')
        live()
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
    except BaseException as exc:
        if (RUN/'pending.json').exists():
            restore(op, previous, live)
            if unit == PRIMARY:
                raise ApplyOutcome('restored', failure_code(exc)) from exc
        raise
    restore(op, previous, live)


def idle(unit, live=None, recovering=False):
    state = g.ctl('show', unit, '-p', 'ActiveState', '--value')
    if recovering and state == 'failed' and g.ctl('show', unit, '-p', 'MainPID', '--value') == '0':
        return
    require(state == 'active', 'transitional service')
    if unit == shadow.UNIT:
        tid = rotation.approved()
        shadow.production(tid)
        rotation.idle(tid)
    else:
        require(unit == PRIMARY, 'unknown target')
        wait_idle(live)


def enabled():
    return rotation.read(POLICY, {}).get('enabled') is True


def shadow_trial(c, production=False):
    # The explicit `shadow` command is a separately authorized test window and
    # still requires rotation.json. A production tick performs this same
    # isolated preview as part of its guarded apply path; requiring the test
    # rotation policy there made a confirmed application maintenance lease
    # impossible to use unless an unrelated test automation policy was enabled.
    require(production or rotation.enabled(), 'shadow disabled')
    require(not rotation.read(rotation.LOG, {}).get('paused'), 'shadow paused')
    require(not rotation.ACTIVE.exists() and not rotation.ENV.exists() and not rotation.SWITCH.exists(),
            'shadow protocol window active')
    require(g.ctl('show', 'cf-tunnel-probe.service', '-p', 'ActiveState', '--value') in ('inactive','failed'),
            'probe active')
    require(c is not None, 'no shadow preview')
    change(shadow.UNIT, c, None, lambda: shadow.production(rotation.approved()), secrets.token_hex(16))


def dispatch(action):
    require(action in ('tick', 'shadow', 'rollback', 'recover'), 'unknown action')
    pending = read('pending.json')
    require(pending or not os.path.lexists(RUN/'pending.json'), 'invalid recovery journal')
    key = secrets.token_hex(16)
    if pending:
        op = pending['operation']
        require(action in ('tick','recover'), 'recovery required')
        idle(op['unit'], recovering=True)
        if op['unit'] == shadow.UNIT:
            restore(op, None, lambda: shadow.production(rotation.approved()))
        else:
            with lease('rollback', key) as live:
                restore(op, pending['previous'], live)
        return
    if action == 'recover':
        # A lost acknowledgement can leave the app fenced after the journal
        # was cleared (or before it was written). Only an explicit operator
        # check may attest the current state, never an ordinary timer tick.
        active = read('active.json')
        require(active or not os.path.lexists(RUN/'active.json'), 'invalid active mapping')
        check_files(PRIMARY, active)
        if not active:
            g.check_unit(dict(unit=PRIMARY))
        idle(PRIMARY)
        with lease('recover', key) as live:
            invocation = wait(PRIMARY, active)
            require(not active or invocation == active['invocation'], 'stale invocation')
            idle(PRIMARY, live=live)
            check_files(PRIMARY, active)
            require(identity(PRIMARY, bool(active)) == invocation, 'changed service')
            live()
            audit('revalidated', dict(active or {}, id=key, unit=PRIMARY))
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
            idle(PRIMARY, recovering=True)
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
    shadow_trial(c, production=True)
    require(candidate() == c and enabled(), 'recommendation changed after trial')
    try:
        idle(PRIMARY)
    except TrafficError as exc:
        # Audit-only frame: no drain or database lease is requested.
        reason = failure_code(exc)
        audit('deferred', dict(c, id=key, unit=PRIMARY), reason)
        with ExitStack() as stack:
            conn, _ = application(stack, 5)
            conn.sendall(f'deferred {key} {reason}\n'.encode())
        print(f'edge deferred: {reason}')
        return
    require(candidate() == c and enabled(), 'recommendation changed during idle window')
    with lease('apply', key) as live:
        if not enabled():
            raise ApplyOutcome('deferred', 'policy_changed')
        save('last.json', rotation.now())
        try:
            change(PRIMARY, c, active, live, key)
        except ApplyOutcome as exc:
            audit('apply_' + exc.phase, dict(c, id=key, unit=PRIMARY), exc.reason)
            raise
        except Exception as exc:
            audit('failed', dict(c, id=key, unit=PRIMARY), failure_code(exc))
            raise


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
    except ApplyOutcome as exc:
        print(f'edge {exc}')
    except Exception as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else 'edge deferred: '+type(exc).__name__)