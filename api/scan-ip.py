"""
Vercel serverless function — POST /api/scan/ip
Fetches VirusTotal IP address report.
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import json, requests
from http.server import BaseHTTPRequestHandler
from _shared import HEADERS, VT_BASE, CORS_HEADERS, normalize_domain_ip


class handler(BaseHTTPRequestHandler):

    def do_OPTIONS(self):
        self._send(200, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body   = json.loads(self.rfile.read(length) or b"{}") if length else {}
        ip     = body.get("ip", "").strip()

        if not ip:
            return self._send(400, {"error": "No IP provided"})

        try:
            resp = requests.get(f"{VT_BASE}/ip_addresses/{ip}", headers=HEADERS, timeout=25)
            if resp.status_code != 200:
                return self._send(resp.status_code, {"error": f"VT error {resp.status_code}"})
            self._send(200, normalize_domain_ip(resp.json(), ip, "ip"))
        except Exception as e:
            self._send(500, {"error": str(e)})

    def _send(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        for k, v in CORS_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass
