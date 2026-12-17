import json
from pathlib import Path
import unittest
import subprocess
import tempfile
import time
from http.client import HTTPConnection
from http.server import HTTPServer, BaseHTTPRequestHandler
import socket
import threading

ROOT = Path(__file__).resolve().parents[1]
IPS = [line.split() for line in (ROOT/'probe/endpoints.txt').read_text().splitlines()]


class Metrics(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        connections = [dict(isConnected=True, index=i, protocol=1, edgeAddress=ip)
                       for i, ip in enumerate(IPS[0][:2]+IPS[1][:2])]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(dict(readyConnections=4, connections=connections)).encode())


class Candidates(unittest.TestCase):
    def test_live_group_and_fresh_same_protocol_evidence(self):
        with tempfile.TemporaryDirectory() as work, HTTPServer(('127.0.0.1', 0), Metrics) as metrics:
            threading.Thread(target=metrics.serve_forever, daemon=True).start()
            self.addCleanup(metrics.shutdown)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            proc = subprocess.Popen([ROOT/'target/debug/cf-tunnel-optimizer', 'serve', '--state', work,
                                     '--metrics', f'127.0.0.1:{metrics.server_port}', '--port', str(port)])
            self.addCleanup(proc.wait, 5)
            self.addCleanup(proc.terminate)
            now = int(time.time())
            def fetch(rows, ts=now):
                (Path(work)/'benchmark.json').write_text(json.dumps(dict(ts=ts, candidates=rows)))
                for _ in range(50):
                    try:
                        c = HTTPConnection('127.0.0.1', port, timeout=2)
                        c.request('GET', '/api/candidates')
                        data = json.load(c.getresponse())
                        if data['current']:
                            return data
                    except ConnectionRefusedError:
                        pass
                    time.sleep(.04)
                self.fail('monitor unavailable')
            rows = [dict(ip=ip, protocol='quic', attempts=3, ok=3, alpn_ok=3, total_ms=[400]*3)
                    for region in IPS for ip in region[:4]]
            self.assertIsNone(fetch(rows)['recommended'])
            for i in [2,3,6,7]:
                rows[i]['total_ms']=[320]*3
            self.assertIsNone(fetch(rows)['recommended'])
            for i in [2,3,6,7]:
                rows[i]['total_ms']=[300]*3
            data = fetch(rows+[dict(rows[0],protocol='http2',total_ms=[1]*3)])
            self.assertEqual(len(data['candidates']),9)
            self.assertEqual(data['recommended']['gain'],5)
            self.assertEqual(set(data['recommended']['ips']),set(IPS[0][2:4]+IPS[1][2:4]))
            for bad in [rows[1:],rows+[rows[0]],rows+[dict(rows[0],ip='127.0.0.1')]]:
                self.assertIsNone(fetch(bad)['recommended'])
            for ts in [now-2800,now+300]:
                self.assertIsNone(fetch(rows,ts)['recommended'])