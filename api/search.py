"""
Vercel serverless function — POST /api/search
Routes query → domain, IP address, or file hash.
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import json, re, requests
from http.server import BaseHTTPRequestHandler
from _shared import HEADERS, VT_BASE, CORS_HEADERS, normalize_domain_ip, normalize_file_hash


class handler(BaseHTTPRequestHandler):

    def do_OPTIONS(self):
        self._send(200, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body   = json.loads(self.rfile.read(length) or b"{}") if length else {}
        query  = body.get("query", "").strip()

        if not query:
            return self._send(400, {"error": "No query provided"})

        ip_re   = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
        hash_re = re.compile(r"^[0-9a-fA-F]{32,64}$")

        try:
            if ip_re.match(query):
                r = requests.get(f"{VT_BASE}/ip_addresses/{query}", headers=HEADERS, timeout=25)
                if r.status_code != 200:
                    return self._send(r.status_code, {"error": f"VT error {r.status_code}"})
                return self._send(200, normalize_domain_ip(r.json(), query, "ip"))

            elif hash_re.match(query):
                r = requests.get(f"{VT_BASE}/files/{query}", headers=HEADERS, timeout=25)
                if r.status_code != 200:
                    return self._send(r.status_code, {"error": f"VT error {r.status_code}"})
                return self._send(200, normalize_file_hash(r.json(), query))

            else:
                r = requests.get(f"{VT_BASE}/domains/{query}", headers=HEADERS, timeout=25)
                if r.status_code != 200:
                    return self._send(r.status_code, {"error": f"VT error {r.status_code}"})
                return self._send(200, normalize_domain_ip(r.json(), query, "domain"))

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
        pass  # Silence default logging
