import importlib.util
import json
import os
import socket
import threading
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('edge_manager', root/'deploy/edge-manager.py')
edge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(edge)


class Edge(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name)
        self.ips = ['198.41.192.67','198.41.192.47','198.41.200.13','198.41.200.23']
        previous = ['198.41.192.7','198.41.192.77','198.41.200.33','198.41.200.43']
        self.c = dict(ips=self.ips, previous_ips=previous, protocol='http2', samples=3,
                      score=85, gain=12, ts=edge.rotation.now())
        self.calls = []
        for p in (patch.multiple(edge, RUN=path, LOG=path/'log', POLICY=path/'policy'),
                  patch.multiple(edge.g, BASE=root/'probe', SYSTEM=path),
                  patch.object(edge.g, 'check_unit'), patch.object(edge, 'idle'),
                  patch.object(edge, 'identity', return_value='invocation'),
                  patch.object(edge.g, 'ctl', side_effect=lambda *a: self.calls.append(a)),
                  patch.object(edge.g, 'status', return_value={'inflight':0}),
                  patch.object(edge, 'inspect',return_value=dict(protocol='http2', edges=[dict(ip=x) for x in previous])),
                  patch.object(edge, 'candidate',return_value=self.c)):
            p.start()
            self.addCleanup(p.stop)

    def change(self, live=lambda:None):
        edge.change(edge.PRIMARY, self.c, None, live, 'abcd')

    def test_off_cooldown_and_busy(self):
        edge.dispatch('tick')
        edge.POLICY.write_text('{"enabled":true}')
        edge.save('last.json',edge.rotation.now())
        edge.dispatch('tick')
        edge.g.status.return_value={'inflight':1}
        with self.assertRaises(RuntimeError):
            self.change()
        self.assertFalse(self.calls)

    def test_health_failure_and_failed_rollback_leave_recovery(self):
        with patch.object(edge,'wait',side_effect=[RuntimeError('health'),RuntimeError('restore')]):
            with self.assertRaisesRegex(RuntimeError,'restore'):
                self.change()
        self.assertTrue(edge.read('pending.json'))
        self.assertFalse(edge.drop(edge.PRIMARY).exists())
        with patch.object(edge,'wait',return_value='old'), patch.object(edge,'lease'):
            edge.dispatch('recover')
        self.assertIsNone(edge.read('pending.json'))
        self.assertEqual(json.loads(edge.LOG.read_text().splitlines()[-1])['event'],'restored')

    def test_live_lease_and_managed_content(self):
        with self.assertRaisesRegex(RuntimeError,'stale'):
            self.change(lambda: edge.require(False,'stale'))
        self.assertFalse(self.calls)
        with patch.object(edge,'wait',return_value='invocation'):
            self.change()
        op=edge.read('active.json')
        self.assertIn('BindReadOnlyPaths=',edge.drop(edge.PRIMARY).read_text())
        self.assertEqual(edge.overlay(op).read_text().count('v2.argotunnel.com'),4)
        edge.drop(edge.PRIMARY).write_text('foreign')
        with self.assertRaisesRegex(RuntimeError,'foreign'):
            edge.dispatch('rollback')
        self.assertEqual(edge.drop(edge.PRIMARY).read_text(),'foreign')

    def test_shadow_is_required_before_authorization(self):
        edge.POLICY.write_text('{"enabled":true}')
        with patch.object(edge,'shadow_trial',side_effect=RuntimeError('unhealthy')),patch.object(edge,'lease') as request:
            with self.assertRaises(RuntimeError):
                edge.dispatch('tick')
            request.assert_not_called()
        self.assertFalse(self.calls)

    def test_unix_lease_checks_application_uid_pid_and_exclusive_fence(self):
        path = str(edge.RUN/'lease.sock')
        (edge.RUN/'edge.lock').touch()
        with socket.socket(socket.AF_UNIX) as listener, patch.object(edge,'SOCKET',path), \
                patch.object(edge.g,'BASE',edge.RUN), patch.object(edge,'pid',return_value=os.getpid()) as pid, \
                patch.object(edge.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=os.getuid())) as account:
            listener.bind(path)
            listener.listen()
            listener.settimeout(3)
            messages = []
            def app():
                conn, _ = listener.accept()
                with conn, conn.makefile('rb') as stream:
                    conn.settimeout(3)
                    for reply in (b'drained key\n', b'ready key\n', None):
                        messages.append(stream.readline())
                        if reply:
                            conn.sendall(reply)
            t = threading.Thread(target=app)
            t.start()
            with edge.lease('apply','key') as live:
                live()
                with (edge.RUN/'edge.lock').open() as f, self.assertRaises(BlockingIOError):
                    edge.fcntl.flock(f, edge.fcntl.LOCK_SH | edge.fcntl.LOCK_NB)
                pid.return_value += 1
                with self.assertRaisesRegex(RuntimeError,'stale'):
                    live()
            t.join(4)
            self.assertEqual(messages,[b'apply key\n',b'check key\n',b'done key\n'])
            account.assert_called_once_with('quotasail')
            for uid, process in [(os.getuid()+1,os.getpid()),(os.getuid(),os.getpid()+1)]:
                pid.return_value = process
                account.return_value = SimpleNamespace(pw_uid=uid)
                with self.assertRaisesRegex(RuntimeError, 'unexpected application'), edge.lease('rollback','key'):
                    self.fail('unexpected grant')
                listener.accept()[0].close()