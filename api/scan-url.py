"""
Vercel serverless function — POST /api/scan/url
Submits a URL to VirusTotal and returns scan results.
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import json, base64, requests
from http.server import BaseHTTPRequestHandler
from _shared import HEADERS, VT_BASE, CORS_HEADERS, poll_analysis, normalize_domain_ip


class handler(BaseHTTPRequestHandler):

    def do_OPTIONS(self):
        self._send(200, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body   = json.loads(self.rfile.read(length) or b"{}") if length else {}
        url    = body.get("url", "").strip()

        if not url:
            return self._send(400, {"error": "No URL provided"})

        try:
            # Fast path: check VT cache first
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            cache  = requests.get(f"{VT_BASE}/urls/{url_id}", headers=HEADERS, timeout=15)
            if cache.status_code == 200:
                return self._send(200, normalize_domain_ip(cache.json(), url, "url"))

            # Slow path: submit for fresh scan
            resp = requests.post(
                f"{VT_BASE}/urls", headers=HEADERS, data={"url": url}, timeout=25
            )
            if resp.status_code not in (200, 201):
                return self._send(resp.status_code, {"error": f"VT submit error {resp.status_code}"})

            analysis_id = resp.json()["data"]["id"]
            result = poll_analysis(analysis_id)
            self._send(200, result)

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
