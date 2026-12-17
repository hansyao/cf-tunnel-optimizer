import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from deploy import rotate as r


class Rotation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.protocol = 'http2'
        self.tid = uuid4()
        self.props = dict(ActiveState='active', MainPID='4', InvocationID='initial')
        self.calls = []
        self.fail = False
        self.gauge = 'cloudflared_tunnel_concurrent_requests_per_tunnel 0'
        self.ts = 1800
        self.policy = root/'policy'
        self.policy.write_text('{"enabled":true,"maintenance":true}')
        for p in (patch.multiple(r, ENV=root/'env', ACTIVE=root/'active', SWITCH=root/'switch',
                                 LOG=root/'log', POLICY=self.policy, now=lambda: self.ts,
                                 approved=lambda: self.tid),
                  patch.multiple(r.s, production=lambda tid: self.calls.append('check primary'),
                                 ctl=self.ctl, managed=lambda:self.props, get=self.get)):
            p.start()
            self.addCleanup(p.stop)

    def get(self, port, path):
        self.assertEqual(port, 20889)
        if path == '/metrics':
            return self.gauge
        if path == '/ready':
            return dict(readyConnections=4, connectorId='connected')
        return dict(tunnelID=str(self.tid), connectorID='connected', connections=[
            dict(index=i,isConnected=True,protocol=int(self.protocol=='quic')) for i in range(4)])

    def ctl(self, action, *args):
        self.calls.append((action,*args))
        if action == 'restart':
            self.assertEqual(args, ('cf-tunnel-shadow.service',))
            self.assertTrue(r.ACTIVE.exists() and r.SWITCH.exists())
            self.props['InvocationID'] = str(uuid4())
            if self.fail and r.ENV.exists():
                raise RuntimeError('bad restart')
            self.protocol = 'quic' if r.ENV.exists() else 'http2'
        return 'inactive'

    def test_timer_then_restart_then_expire(self):
        r.dispatch('rotate')
        self.assertEqual(self.protocol,'quic')
        self.assertEqual(self.calls[0], ('is-active','--quiet','cf-tunnel-watch.timer'))
        self.assertFalse(r.SWITCH.exists())
        r.dispatch('watch')
        self.assertTrue(r.ENV.exists())
        self.ts = 3600
        r.dispatch('watch')
        self.assertFalse(r.ACTIVE.exists() or r.ENV.exists())
        self.assertEqual(self.protocol, 'http2')
        self.assertNotEqual(r.target(1800), r.target(86400+1800))
        self.assertEqual(sum(x[0]=='restart' for x in self.calls),2)

    def test_fail_closed(self):
        for gauge in ('', self.gauge[:-1]+'1', self.gauge+'\n'+self.gauge[:-1]+'5'):
            with patch.object(self,'gauge',gauge), self.assertRaises(RuntimeError):
                r.dispatch('rotate')
        for obj, name in ((r.s,'production'),(r.s,'ctl')):
            with patch.object(obj,name,side_effect=RuntimeError), self.assertRaises(RuntimeError):
                r.dispatch('rotate')
        self.policy.write_text('{"enabled":true}')
        with self.assertRaises(RuntimeError):
            r.dispatch('rotate')
        self.assertFalse(r.ACTIVE.exists() or r.ENV.exists())
        self.assertFalse(any(x[0]=='restart' for x in self.calls))

    def test_four_real_quic_registrations_required(self):
        with self.assertRaisesRegex(RuntimeError, 'wrong registered'):
            r.healthy(self.tid, 'quic')
        self.protocol = 'quic'
        diag = self.get(20889, '/diag/tunnel')
        real_get = self.get
        with patch.object(r.s,'get',side_effect=lambda p,path:diag if path=='/diag/tunnel' else real_get(p,path)):
            r.healthy(self.tid, 'quic')
            del diag['connections'][3]['protocol']
            with self.assertRaisesRegex(RuntimeError, 'wrong registered'):
                r.healthy(self.tid, 'quic')
            diag['connections'].pop()
            with self.assertRaisesRegex(RuntimeError, 'incomplete'):
                r.healthy(self.tid, 'quic')

    def test_watch_skips_held_lock(self):
        with patch.object(r, 'LOCK', self.root/'lock'), patch.object(r.os,'geteuid',return_value=0), \
             patch.object(r.sys,'argv',['rotate.py','watch']), patch.object(r,'dispatch') as dispatch, \
             patch.object(r.os, 'umask'), r.LOCK.open('a') as f:
            r.fcntl.flock(f, r.fcntl.LOCK_EX)
            r.main()
            dispatch.assert_not_called()

    def test_failure_rolls_back_then_pauses(self):
        self.fail = True
        for i in range(3):
            with self.assertRaisesRegex(RuntimeError,'bad restart'):
                r.dispatch('rotate')
            self.assertEqual(self.protocol,'http2')
            self.assertFalse(r.ACTIVE.exists() or r.ENV.exists())
            self.assertEqual(r.read(r.LOG)['failures'], i+1)
        with self.assertRaisesRegex(RuntimeError,'paused'):
            r.dispatch('rotate')
        self.assertEqual(sum(x[0]=='restart' for x in self.calls),6)

    def test_stale_and_busy_restore(self):
        r.dispatch('trial')
        op = json.loads(r.ACTIVE.read_text())
        self.ts += 130
        r.recover(self.tid, dict(op, invocation='stale'))
        self.assertEqual(self.protocol,'quic')
        with patch.dict(self.props, InvocationID='foreign'), self.assertRaisesRegex(RuntimeError,'stale'):
            r.dispatch('watch')
        with patch.object(self,'gauge',''), self.assertRaisesRegex(RuntimeError,'busy'):
            r.dispatch('watch')
        r.ENV.write_text('foreign')
        with self.assertRaisesRegex(RuntimeError,'foreign'):
            r.dispatch('watch')
        self.assertEqual(self.protocol,'quic')
        r.ENV.write_bytes(r.OVERRIDE)
        r.dispatch('watch')
        self.assertEqual(self.protocol,'http2')

    def test_crash_cleanup_and_disabled_policy(self):
        r.dispatch('rotate')
        self.policy.write_text('{}')
        r.dispatch('watch')
        self.assertFalse(r.ACTIVE.exists())
        r.persist(dict(phase='preparing',invocation=self.props['InvocationID']))
        r.dispatch('watch')
        self.assertFalse(r.ACTIVE.exists())

    def test_timer_offsets(self):
        root = Path(r.__file__).parent
        self.assertIn('*:05,35:00 UTC',(root/'cf-tunnel-probe.timer').read_text())
        timer = (root/'cf-tunnel-rotate.timer').read_text()
        self.assertIn('*:00,30:00 UTC',timer)
        self.assertIn('Requires=cf-tunnel-watch.timer',timer)
        self.assertNotIn('Persistent=yes',timer)
        watch = (root/'cf-tunnel-watch.timer').read_text()
        self.assertIn('OnCalendar=*-*-* *:*:10,40 UTC', watch)