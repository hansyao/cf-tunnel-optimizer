import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

DEPLOY = Path(__file__).resolve().parents[1] / 'deploy'
sys.path.insert(0, str(DEPLOY))
import shadow as s


class Shadow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.tid = uuid4()
        self.token = base64.b64encode(json.dumps(dict(a='test', s=str(uuid4()), t=str(self.tid))).encode())
        self.props = dict(Id=s.UNIT, ActiveState='inactive', DropInPaths='', FragmentPath='',
                          DynamicUser='yes', NeedDaemonReload='no')
        m = patch.multiple(s, BASE=root/'base', CONF=root/'conf', FRAGMENT=root/s.UNIT,
                           properties=lambda: self.props, RUN=root/'run')
        m.start()
        self.addCleanup(m.stop)

    def test_install_and_provision(self):
        primary = s.BASE.parent/'primary.service'
        primary.write_bytes(b'unchanged')
        with patch.object(s, 'ctl', side_effect=lambda *_: self.props.update(FragmentPath=str(s.FRAGMENT))) as ctl:
            s.install()
            ctl.assert_called_once_with('daemon-reload')
            with patch.object(s, 'get', return_value={'tunnelID':str(self.tid)}), self.assertRaisesRegex(RuntimeError, 'shared'):
                s.provision(self.token)
            self.assertFalse((s.CONF/'tunnel.token').exists())
            with patch.object(s, 'preflight'):
                s.provision(self.token)
            self.assertFalse((s.CONF/'approval').exists())
            self.assertEqual((s.CONF/'tunnel.token').stat().st_mode & 0o777, 0o600)
            self.assertEqual(s.identity((s.CONF/'tunnel.token').read_bytes()), self.tid)
            self.assertNotIn('20888', s.FRAGMENT.read_text())
            self.assertIn('127.0.0.1:20889', s.FRAGMENT.read_text())
            self.props['DropInPaths'] = 'unexpected'
            with self.assertRaises(RuntimeError):
                s.install()
        self.assertEqual(primary.read_bytes(), b'unchanged')

    def test_refuse_unmanaged_or_alias(self):
        s.FRAGMENT.symlink_to(s.BASE.parent/'primary')
        with self.assertRaises(RuntimeError):
            s.install()
        s.FRAGMENT.unlink()
        self.props['Id'] = 'primary.service'
        with self.assertRaises(RuntimeError):
            s.install()