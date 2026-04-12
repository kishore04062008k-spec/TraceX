import json, requests, os
from http.server import BaseHTTPRequestHandler
import sys

# Add current dir to path for _shared import
sys.path.insert(0, os.path.dirname(__file__))
from _shared import HEADERS, VT_BASE, CORS_HEADERS, poll_analysis

class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        self.send_response(200)
        for k, v in CORS_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()

    def do_GET(self):
        # Extract ID from query string: /api/poll?id=...
        from urllib.parse import urlparse, parse_qs
        query = parse_qs(urlparse(self.path).query)
        analysis_id = query.get("id", [None])[0]

        if not analysis_id:
            return self._send(400, {"error": "No analysis ID provided"})

        try:
            # Poll VT for results (stays within Vercel timeout)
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
