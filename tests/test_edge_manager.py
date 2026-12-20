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
real_idle = edge.idle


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
                  patch.object(edge.g, 'check_unit'), patch.object(edge, 'idle'), patch.object(edge.time, 'sleep'),
                  patch.object(edge, 'identity', return_value='invocation'),
                  patch.object(edge.g, 'ctl', side_effect=lambda *a: self.calls.append(a)),
                  patch.object(edge.g, 'status', return_value={'inflight':0}),
                  patch.object(edge, 'inspect',return_value=dict(inflight=0, protocol='http2', edges=[dict(ip=x) for x in previous])),
                  patch.object(edge, 'candidate',return_value=self.c)):
            p.start()
            self.addCleanup(p.stop)

    def change(self, live=lambda:None):
        with patch.object(edge, 'enabled', return_value=True):
            edge.change(edge.PRIMARY, self.c, None, live, 'abcd')

    def test_wait_requires_three_consecutive_zeros(self):
        edge.g.status.side_effect = [dict(inflight=n) for n in (0, 0, 1, 0, 0, 0)]
        edge.wait_idle()
        self.assertEqual(edge.g.status.call_count, 6)
        self.assertEqual(edge.time.sleep.call_args_list, [unittest.mock.call(2)] * 5)

    def test_wait_bounded_and_fails_closed(self):
        for values, reason in [([3]*7, 'active_traffic:3'), ([0,1,0,1,2,0,0], 'unstable_traffic:2')]:
            edge.g.status.side_effect = [dict(inflight=n) for n in values]
            with self.assertRaisesRegex(edge.TrafficError, reason):
                edge.wait_idle()
        edge.g.status.side_effect = None
        for data in [{}, {'inflight': None}, {'inflight': False}, {'inflight': -1}, {'inflight': '0'}]:
            edge.g.status.return_value = data
            with self.assertRaisesRegex(edge.TrafficError, 'inflight_gauge_missing'):
                edge.wait_idle()
        edge.g.status.side_effect = RuntimeError('untrusted process output')
        with self.assertRaisesRegex(edge.TrafficError, '^inflight_check_failed$'):
            edge.wait_idle()
        edge.g.status.side_effect = None
        edge.g.status.return_value = dict(inflight=0)
        with patch.object(edge.time, 'monotonic', side_effect=[0, 1, 21]), self.assertRaises(edge.TrafficError):
            edge.wait_idle()

    def test_preflight_deferred_does_not_drain(self):
        edge.POLICY.write_text('{"enabled":true}')
        edge.idle.side_effect = real_idle
        edge.g.ctl.side_effect = None
        edge.g.ctl.return_value = 'active'
        edge.g.status.return_value = dict(inflight=1)
        with patch.object(edge, 'shadow_trial'), patch.object(edge, 'lease') as request, \
                patch.object(edge, 'application', return_value=(unittest.mock.Mock(), 1)) as app:
            edge.dispatch('tick')
            request.assert_not_called()
            item = json.loads(edge.LOG.read_text())
            self.assertEqual(item['reason'], 'active_traffic:1')
            app.return_value[0].sendall.assert_called_once_with(f"deferred {item['id']} active_traffic:1\n".encode())
            self.assertIsNone(edge.read('pending.json'))

    def test_busy_before_write_is_deferred_not_restarted(self):
        edge.g.status.return_value = dict(inflight=2)
        with self.assertRaisesRegex(edge.ApplyOutcome, 'deferred: active_traffic:2'):
            self.change()
        self.assertFalse(edge.drop(edge.PRIMARY).exists())
        self.assertIsNone(edge.read('pending.json'))
        self.assertFalse(self.calls)

    def test_after_mapping_missing_gauge_must_restore_before_reply(self):
        edge.idle.side_effect = [edge.TrafficError('inflight_gauge_missing'), None]
        with patch.object(edge, 'wait', return_value='old'), \
                self.assertRaisesRegex(edge.ApplyOutcome, 'restored: inflight_gauge_missing'):
            self.change()
        self.assertEqual(self.calls.count(('restart', edge.PRIMARY)), 1)
        self.assertIsNone(edge.read('pending.json'))
        self.assertFalse(edge.drop(edge.PRIMARY).exists())

    def test_busy_recovery_remains_pending_and_does_not_restart(self):
        edge.idle.side_effect = edge.TrafficError('active_traffic:1')
        with self.assertRaisesRegex(edge.TrafficError, 'active_traffic:1'):
            self.change()
        self.assertIsNotNone(edge.read('pending.json'))
        self.assertNotIn(('restart', edge.PRIMARY), self.calls)

    def test_transient_request_after_reload_waits_for_quiet_before_restart(self):
        edge.idle.side_effect = real_idle
        def ctl(*args):
            self.calls.append(args)
            if args[0] == 'show':
                return 'active'
            if args[0] == 'restart':
                self.assertEqual(edge.g.status.call_count, 8)
        edge.g.ctl.side_effect = ctl
        edge.g.status.side_effect = [dict(inflight=n) for n in (0, 0, 0, 0, 1, 0, 0, 0)]
        with patch.object(edge, 'wait', return_value='new'):
            self.change()
        self.assertIsNotNone(edge.read('active.json'))
        self.assertIsNone(edge.read('pending.json'))
        self.assertEqual(self.calls.count(('restart', edge.PRIMARY)), 1)

    def test_failed_unit_exception_only_for_recovery_without_process(self):
        edge.g.ctl.side_effect = ['failed', 'failed', '0', 'failed', '42']
        with self.assertRaisesRegex(RuntimeError, 'transitional'):
            real_idle(edge.PRIMARY)
        real_idle(edge.PRIMARY, recovering=True)
        with self.assertRaisesRegex(RuntimeError, 'transitional'):
            real_idle(edge.PRIMARY, recovering=True)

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

    def test_explicit_recovery_without_journal_verifies_and_never_restarts(self):
        with patch.object(edge, 'lease') as request, patch.object(edge, 'wait', return_value='invocation') as verify:
            edge.dispatch('recover')
            request.assert_called_once_with('recover', unittest.mock.ANY)
            verify.assert_called_once_with(edge.PRIMARY, None)
            self.assertEqual(json.loads(edge.LOG.read_text())['event'], 'revalidated')
            verify.side_effect = RuntimeError('incomplete tunnel')
            with self.assertRaisesRegex(RuntimeError, 'incomplete tunnel'):
                edge.dispatch('recover')
            self.assertEqual(len(edge.LOG.read_text().splitlines()), 1)
        self.assertFalse(self.calls)

    def test_shadow_is_required_before_authorization(self):
        edge.POLICY.write_text('{"enabled":true}')
        with patch.object(edge,'shadow_trial',side_effect=RuntimeError('unhealthy')),patch.object(edge,'lease') as request:
            with self.assertRaises(RuntimeError):
                edge.dispatch('tick')
            request.assert_not_called()
        self.assertFalse(self.calls)

    def test_production_tick_runs_shadow_preview_without_rotation_policy(self):
        edge.POLICY.write_text('{"enabled":true}')
        with patch.object(edge, 'shadow_trial') as preview, \
                patch.object(edge, 'change') as change, patch.object(edge, 'lease') as request:
            request.return_value.__enter__.return_value = lambda: None
            edge.dispatch('tick')
            preview.assert_called_once_with(self.c, production=True)
            request.assert_called_once_with('apply', unittest.mock.ANY)
            change.assert_called_once_with(edge.PRIMARY, self.c, None, unittest.mock.ANY, unittest.mock.ANY)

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

    def test_unix_lease_reports_failed_root_operation(self):
        path = str(edge.RUN/'failed.sock')
        (edge.RUN/'edge.lock').touch()
        with socket.socket(socket.AF_UNIX) as listener, patch.object(edge, 'SOCKET', path), \
                patch.object(edge.g, 'BASE', edge.RUN), patch.object(edge, 'pid', return_value=os.getpid()), \
                patch.object(edge.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=os.getuid())):
            listener.bind(path)
            listener.listen()
            listener.settimeout(3)
            messages = []

            def app():
                conn, _ = listener.accept()
                with conn, conn.makefile('rb') as stream:
                    conn.settimeout(3)
                    for reply in (b'drained key\n', b'ready key\n'):
                        messages.append(stream.readline())
                        conn.sendall(reply)
                    messages.append(stream.readline())

            for exc, reply in [
                (RuntimeError('switch failed'), b'failed key\n'),
                (edge.TrafficError('active_traffic:3'), b'failed key active_traffic:3\n'),
                (edge.ApplyOutcome('restored', 'verification_failed'), b'restored key verification_failed\n'),
                (edge.ApplyOutcome('deferred', 'inflight_gauge_missing'), b'deferred key inflight_gauge_missing\n'),
            ]:
                messages.clear()
                t = threading.Thread(target=app)
                t.start()
                with self.assertRaises(type(exc)):
                    with edge.lease('apply', 'key') as live:
                        live()
                        raise exc
                t.join(4)
                self.assertEqual(messages, [b'apply key\n', b'check key\n', reply])