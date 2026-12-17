import json
import socket
import subprocess as sp
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

BIN = Path(__file__).resolve().parents[1] / 'target/debug/cf-tunnel-optimizer'


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        data = {
            '/ready': '{"readyConnections":1,"connectorId":"not-for-storage"}',
            '/diag/tunnel': '{"tunnelID":"not-for-storage","connections":[{"isConnected":true,"edgeAddress":"192.0.2.3"}]}',
            '/metrics': 'process_start_time_seconds 100.5\nquic_client_smoothed_rtt{conn_index="0"} 150\n'
                        'cloudflared_tunnel_server_locations{connection_id="0",edge_location="sjc02"} 1\n'
                        'cloudflared_tunnel_concurrent_requests_per_tunnel 0\n',
        }[self.path]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(data.encode())


class Monitor(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)

    def cli(self, *args):
        return json.loads(sp.check_output([BIN, *args], cwd=self.d, timeout=6))

    def test_plan_only(self):
        self.assertTrue(self.cli('plan', '--protocol', 'http2')['dry_run'])
        for cmd in ['apply-experimental --protocol http2', 'plan --protocol both',
                    'plan --protocol quic --minutes 0', 'benchmark --rounds 50',
                    'status --metrics 192.0.2.1:7844', 'serve --port 0',
                    'serve --shadow-metrics 127.0.0.1:20888','serve --shadow-metrics 0.0.0.0:20889']:
            self.assertNotEqual(sp.run([BIN, *cmd.split()], cwd=self.d, capture_output=True, timeout=3).returncode, 0)
        self.assertEqual(list(self.d.iterdir()), [])

    def test_status_history_and_loopback(self):
        server = HTTPServer(('127.0.0.1', 0), Fixture)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        metrics = ['--metrics', '127.0.0.1:' + str(server.server_port)]
        current = self.cli('status', *metrics)
        self.assertEqual(current['protocol'], 'http2')
        self.assertIsNone(current['edges'][0]['rtt_ms'])
        self.assertEqual(current['edges'][0]['pop'], 'sjc02')
        self.assertEqual(list(self.d.iterdir()), [])
        self.cli('record', *metrics)
        file = next((self.d/'state').glob('*.jsonl'))
        self.assertNotIn('not-for-storage', file.read_text())
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        with file.open('a') as f:
            f.write('{broken\n')
        report = self.cli('report', '--protocol', 'http2')
        self.assertIsNone(report['quic'])
        self.assertIsNone(report['http2']['p95_ms'])
        self.assertEqual(report['corrupt'], 1)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        shadow = HTTPServer(('127.0.0.1', 0), Fixture)
        self.addCleanup(shadow.server_close)
        threading.Thread(target=shadow.serve_forever, daemon=True).start()
        self.addCleanup(shadow.shutdown)
        p = sp.Popen([BIN, 'serve', '--port', str(port), *metrics, '--shadow-metrics',
                      '127.0.0.1:'+str(shadow.server_port)], cwd=self.d)
        self.addCleanup(p.wait, 4)
        self.addCleanup(p.terminate)

        def fetch(path, method='GET', headers=None):
            c = HTTPConnection('127.0.0.1', port, timeout=3)
            try:
                c.request(method, path, headers=headers or {})
                r = c.getresponse()
                return r.status, r.read()
            finally:
                c.close()
        for _ in range(60):
            try:
                if json.loads(fetch('/api/status')[1]) and json.loads(fetch('/api/shadow')[1]):
                    break
            except ConnectionRefusedError:
                pass
            time.sleep(.05)
        self.assertEqual(json.loads(fetch('/api/status')[1])['ready'], 1)
        self.assertEqual(json.loads(fetch('/api/status')[1])['role'],'production')
        self.assertEqual(json.loads(fetch('/api/shadow')[1])['role'],'test')
        caps = json.loads(fetch('/api/capabilities')[1])
        self.assertEqual((caps['version'], caps['api_version']), ('0.3.1', 2))
        for path in ('/api/candidates', '/api/shadow/candidates'):
            self.assertIsNone(json.loads(fetch(path)[1])['recommended'])
            self.assertEqual(fetch(path, 'POST')[0],405)
        sr = json.loads(fetch('/api/shadow/report?hours=24')[1])
        self.assertEqual(sr['scoring'],'link')
        self.assertEqual(sr['http2']['samples'],1)
        self.assertEqual(sr['corrupt'],0)
        self.assertTrue(next((self.d/'state/shadow').glob('samples-*.jsonl')).exists())
        self.assertIn('watch',json.loads(fetch('/api/automation')[1]))
        ts = int(time.time())
        d = self.d/'state/benchmarks'
        d.mkdir()
        row = dict(ip='198.41.192.67',protocol='http2',attempts=3,ok=2,total_ms=[110,300],alpn_ok=0)
        with (d/f'probes-{ts//86400}.jsonl').open('w') as f:
            for _ in range(2):
                f.write(json.dumps(dict(ts=ts,candidates=[row]))+'\n')
        report = json.loads(fetch('/api/probes?hours=24')[1])
        self.assertEqual(report['batches'],2)
        self.assertEqual(report['recent'][0][1][1],[3,2,0])
        self.assertEqual(report['candidates'][0]['ok'],4)
        self.assertEqual(report['candidates'][0]['alpn_ok'],0)
        self.assertIn(b'CF Tunnel Optimizer', fetch('/')[1])
        self.assertEqual(fetch('/api/apply', 'POST')[0], 405)
        self.assertEqual(fetch('/', headers={'Host':'outside.example'})[0], 403)
        self.assertEqual(fetch('/api/report?hours=30')[0], 400)
        r = json.loads(fetch('/api/report?hours=24')[1])
        self.assertEqual(r['http2']['samples'], 2)
        self.assertEqual(r['recommendation'], 'insufficient_data')
        self.assertNotEqual(sp.run([BIN, 'record', *metrics], cwd=self.d, capture_output=True).returncode, 0)

    def test_scoring_uses_intervals_not_lifetime_totals(self):
        state = self.d/'state'
        state.mkdir()
        end = int(time.time())
        for k, protocol in enumerate(('quic', 'http2')):
            for i in range(31):
                ts = end - 1860 + k*960 + i*30
                row = dict(ts=ts, observed=True, ready=1, start=k+1, requests=1500+i, errors=50,
                           registrations=4, bad_gateway=22, edges=[dict(index=0, ip='192.0.2.1',
                           protocol=protocol, rtt_ms=200-100*k)])
                with (state/f'samples-{ts//86400}.jsonl').open('a') as f:
                    f.write(json.dumps(row)+'\n')
        r = self.cli('report', '--compare', '--expected', '1')
        self.assertEqual(r['recommendation'], 'http2')
        self.assertEqual(r['http2']['requests'], 30)
        self.assertEqual(r['quic']['error_ratio'], 0)

    def test_link_only_and_warmup(self):
        state = self.d/'state/shadow'
        state.mkdir(parents=True)
        for i in range(33):
            ts = int(time.time())-960+i*30
            s = dict(ts=ts,role='test',observed=True,warmup=i<2,ready=1,start=1,requests=0,errors=0,
                     registrations=4,edges=[dict(index=0,ip='192.0.2.1',protocol='quic',rtt_ms=999 if i<2 else 100)])
            with (state/f'samples-{ts//86400}.jsonl').open('a') as f:
                f.write(json.dumps(s)+'\n')
        self.assertEqual(self.cli('report')['quic']['samples'],0)
        r = self.cli('report','--shadow','--expected','1')
        self.assertEqual(r['warmup'],2)
        self.assertEqual(r['quic']['score'],90)
        self.assertIsNone(r['quic']['error_ratio'])
        self.assertEqual(r['quic']['max_ms'],100)