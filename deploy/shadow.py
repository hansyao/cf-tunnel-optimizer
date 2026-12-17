"""Install a fixed test unit, provision via stdin and bind approval to its ID."""
import base64
import fcntl
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
from uuid import UUID

BASE = Path('/opt/cf-tunnel-shadow')
CONF = Path('/etc/cf-tunnel-shadow')
UNIT = 'cf-tunnel-shadow.service'
FRAGMENT = Path('/etc/systemd/system') / UNIT
RUN = Path('/run/cf-tunnel-rotation')
DEFAULT = 'http2'
PROTOCOLS = ('http2', 'quic')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def ctl(*args):
    return sp.check_output(['/usr/bin/systemctl', *args], stdin=sp.DEVNULL,
                           text=True, timeout=55, stderr=sp.DEVNULL).strip()


def identity(raw):
    require(70 <= len(raw) < 4096, 'invalid credential length')
    data = json.loads(base64.b64decode(raw + b'=' * (-len(raw) % 4), altchars=b'-_', validate=True))
    require(all(isinstance(data[k], str) and data[k] for k in ('a', 's', 't')), 'invalid credential')
    return UUID(data['t'])


def get(port, path):
    c = HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        c.request('GET', path)
        response = c.getresponse()
        raw = response.read(2 << 20)
        require(response.status == 200 and len(raw) < 2 << 20, 'metrics unavailable')
        return raw.decode() if path == '/metrics' else json.loads(raw)
    finally:
        c.close()


def production(tid):
    ready = get(20888, '/ready')
    diag = get(20888, '/diag/tunnel')
    require(UUID(diag['tunnelID']) != tid, 'shared Tunnel ID refused')
    require(ready['readyConnections'] == 4 and ready['connectorId'] == diag['connectorID'] and
            sum(c.get('isConnected') is True for c in diag['connections']) == 4, 'primary not ready')


def preflight(tid):
    production(tid)
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', 20889))
    require(not any(Path(d, 'config.' + ext).exists() for d in ('/etc/cloudflared', '/usr/local/etc/cloudflared')
                    for ext in ('yml', 'yaml')), 'unexpected local configuration')


def write(path, data, mode=0o600):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(fd)
            os.fchmod(fd, mode)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def properties():
    keys = 'Id,ActiveState,FragmentPath,DropInPaths,DynamicUser,NeedDaemonReload,MainPID,InvocationID'
    output = ctl('show', UNIT, '-p', keys)
    return dict(row.split('=', 1) for row in output.splitlines() if '=' in row)


def managed():
    props = properties()
    require(props['Id'] == UNIT and props['FragmentPath'] == str(FRAGMENT) and not props['DropInPaths']
            and props['DynamicUser'] == 'yes' and props['NeedDaemonReload'] == 'no'
            and not FRAGMENT.is_symlink() and FRAGMENT.read_bytes() == (BASE / UNIT).read_bytes(),
            'unmanaged test service or overrides')
    return props


def install():
    props = properties()
    require(props['Id'] == UNIT and props['ActiveState'] == 'inactive' and not props['DropInPaths'],
            'test service conflict or already running')
    if not (BASE / '.managed').is_file():
        require(not props['FragmentPath'] and not any(os.path.lexists(p) for p in (BASE, CONF, FRAGMENT)),
                'refusing to adopt existing paths')
        BASE.mkdir(mode=0o755)
        BASE.chmod(0o755)
        CONF.mkdir(mode=0o700)
        (BASE / '.managed').touch()
    else:
        managed()
    unit = Path(__file__).with_name(UNIT).read_bytes()
    write(BASE / 'shadow.py', Path(__file__).read_bytes(), 0o644)
    write(BASE / UNIT, unit, 0o644)
    write(FRAGMENT, unit, 0o644)
    ctl('daemon-reload')
    managed()


def provision(raw):
    tid = identity(raw)
    preflight(tid)
    path = CONF / 'tunnel.token'
    if path.exists():
        require(identity(path.read_bytes()) == tid, 'cannot change a managed Tunnel identity')
    (CONF / 'approval').unlink(missing_ok=True)
    write(path, raw)
    print('Independent test credential installed. Service not started; verify remote routes first.')


def main(args):
    if args == ['connect', '127.0.0.1:20889']:
        creds = Path(os.environ['CREDENTIALS_DIRECTORY'])
        tid = identity((creds / 'tunnel').read_bytes())
        require((creds / 'approval').read_text() == str(tid), 'route approval missing')
        require(os.environ['TUNNEL_TRANSPORT_PROTOCOL'] in PROTOCOLS, 'invalid transport')
        preflight(tid)
        os.execl('/usr/bin/cloudflared', 'cloudflared', 'tunnel', '--no-autoupdate', '--edge-ip-version', '4',
                 '--metrics', args[1], 'run', '--token-file', str(creds / 'tunnel'))
    require(os.geteuid() == 0, 'root required')
    os.umask(0o077)
    with Path('/run/cf-tunnel-shadow.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not (RUN / 'operation.json').exists() and not (RUN / 'protocol.env').exists(), 'rotation pending')
        if args == ['install']:
            install()
            return
        require(managed()['ActiveState'] == 'inactive', 'test connector must be stopped')
        if args == ['provision']:
            provision(sys.stdin.buffer.read(4097).rstrip(b'\n'))
        elif args == ['approve', '--confirm-isolated-routes']:
            tid = identity((CONF / 'tunnel.token').read_bytes())
            preflight(tid)
            write(CONF / 'approval', str(tid).encode())
        else:
            raise RuntimeError('invalid action')


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else 'shadow refused: ' + type(exc).__name__)