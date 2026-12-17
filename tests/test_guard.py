import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from deploy import guard as g


class Guard(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        self.policy = dict(enabled=True, unit='test.service', hostname='example.invalid',
                           origin_port=8080, health_path='/api/health')
        paths = patch.multiple(g, BASE=Path(__file__).resolve().parents[1]/'probe', RUN=root,
                               ACTIVE=root/'active', SYSTEM=root, BACKUP=root/'backups',
                               LOG=root/'events', POLICY=root/'policy')
        paths.start()
        self.addCleanup(paths.stop)
        g.POLICY.write_text(json.dumps(self.policy))
        self.args = ['apply-experimental', 'http2', '15', '', '--confirm-maintenance']
        self.unit = ('Id=test.service\nDynamicUser=yes\nDropInPaths=\nEnvironmentFiles=\n'
                     'ExecStart=path=/usr/bin/cloudflared tunnel --metrics 127.0.0.1:20888 run --token-file /run/test')
        self.calls = []
        self.busy = False
        self.bad_health = False

        def fake(*args, **kwargs):
            self.calls.append(args)
            if args[0].endswith('/systemctl') and args[1]=='show':
                return self.unit
            if args[0].endswith('/cf-tunnel-optimizer'):
                return json.dumps(dict(observed=True, ready=4, inflight=int(self.busy),
                                       protocol='http2', edges=[{}]*4))
            if args[0].endswith('/curl'):
                return '{"status":"ok"}\n' + ('503' if self.bad_health else '200')
            return ''
        mock = patch.object(g, 'run', side_effect=fake)
        mock.start()
        self.addCleanup(mock.stop)

    def test_blocked_preflight(self):
        for edit in [dict(enabled=False), dict(enabled=True)]:
            g.POLICY.write_text(json.dumps(dict(self.policy, **edit)))
            self.busy = edit['enabled']
            with self.assertRaises(RuntimeError):
                g.dispatch(self.args)
        self.busy = False
        self.unit += ' --protocol quic'
        with self.assertRaises(RuntimeError):
            g.dispatch(self.args)
        self.assertFalse(g.ACTIVE.exists())
        self.assertFalse(any('restart' in x for x in self.calls))

    def test_timer_before_restart_and_idempotent_restore(self):
        g.dispatch(self.args)
        s = json.loads(g.ACTIVE.read_text())
        self.assertIn((str(g.BASE / 'cf-tunnel-optimizer'), 'status', '--metrics',
                       '127.0.0.1:20888', '--unit', 'test.service'), self.calls)
        self.assertIn('TRANSPORT_PROTOCOL=http2', g.drop(s).read_text())
        timer = next(i for i,x in enumerate(self.calls) if '--on-active=15min' in x)
        restart = next(i for i,x in enumerate(self.calls) if 'restart' in x)
        self.assertLess(timer, restart)
        self.assertTrue(list(g.BACKUP.glob('*.json')))
        g.dispatch(['expire','stale'])
        self.assertTrue(g.ACTIVE.exists())
        g.dispatch(['expire',s['id']])
        g.dispatch(['reset'])
        self.assertFalse(g.drop(s).exists())
        self.assertFalse(g.ACTIVE.exists())
        self.assertEqual(sum('restart' in x for x in self.calls), 2)

    def test_timer_failure_never_touches_the_unit(self):
        ctl = g.ctl

        def fail_timer(*args):
            if args[0] == 'is-active' and args[-1].endswith('.timer'):
                raise RuntimeError('timer unavailable')
            return ctl(*args)

        with patch.object(g, 'ctl', side_effect=fail_timer):
            with self.assertRaisesRegex(RuntimeError, 'timer unavailable'):
                g.dispatch(self.args)
        self.assertFalse(g.ACTIVE.exists())
        self.assertFalse(g.drop(self.policy).exists())
        self.assertFalse(any('restart' in x for x in self.calls))

    def test_restore_failure_keeps_independent_timer(self):
        with patch.object(g, 'wait_ready', side_effect=RuntimeError('wrong protocol')), \
             patch.object(g, 'restore', side_effect=RuntimeError('restart failed')):
            with self.assertRaisesRegex(RuntimeError, 'restart failed'):
                g.dispatch(self.args)
        self.assertTrue(g.ACTIVE.exists())
        self.assertFalse(any('stop' in x for x in self.calls))
        g.dispatch(['expire', json.loads(g.ACTIVE.read_text())['id']])
        self.assertFalse(g.ACTIVE.exists())

    def test_guard_failure_and_foreign_config(self):
        with patch.object(g, 'wait_ready', side_effect=[RuntimeError('wrong protocol'), None]):
            with self.assertRaises(RuntimeError):
                g.dispatch(self.args)
        self.assertFalse(g.ACTIVE.exists())
        g.dispatch(self.args)
        s = json.loads(g.ACTIVE.read_text())
        g.drop(s).write_text('foreign')
        with self.assertRaises(RuntimeError):
            g.dispatch(['rollback'])
        self.assertEqual(g.drop(s).read_text(), 'foreign')

    def test_watch_and_hosts(self):
        ips = '198.41.192.67,198.41.192.47,198.41.200.13,198.41.200.23'
        with self.assertRaises(RuntimeError):
            g.options('http2', 15, ips, '--confirm-maintenance')
        g.POLICY.write_text(json.dumps(dict(self.policy, allow_hosts=True)))
        s = g.options('http2', 15, ips, '--confirm-maintenance')
        self.assertIn('BindReadOnlyPaths=', g.content(s))
        with self.assertRaises(RuntimeError):
            g.options('http2', 15, '127.0.0.1', '--confirm-maintenance')
        g.dispatch(self.args)
        self.bad_health = True
        with patch.object(g, 'wait_ready'):
            g.dispatch(['watch',json.loads(g.ACTIVE.read_text())['id']])
        self.assertFalse(g.ACTIVE.exists())