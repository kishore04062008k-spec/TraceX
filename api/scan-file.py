"""
Vercel serverless function — POST /api/scan/file
Uploads a file to VirusTotal and returns scan results.
NOTE: Vercel limits request body to 4.5 MB on hobby plan.
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import json, hashlib, requests, cgi, io
from http.server import BaseHTTPRequestHandler
from _shared import HEADERS, VT_BASE, CORS_HEADERS, poll_analysis, normalize_file_hash


class handler(BaseHTTPRequestHandler):

    def do_OPTIONS(self):
        self._send(200, {})

    def do_POST(self):
        content_type = self.headers.get("Content-Type", "")
        content_length = int(self.headers.get("Content-Length", 0))

        if content_length > 32 * 1024 * 1024:
            return self._send(413, {"error": "File exceeds 32 MB limit for free API tier"})

        raw_body = self.rfile.read(content_length)

        try:
            # Parse multipart form data
            environ = {
                "REQUEST_METHOD": "POST",
                "CONTENT_TYPE": content_type,
                "CONTENT_LENGTH": str(content_length),
            }
            form = cgi.FieldStorage(
                fp=io.BytesIO(raw_body),
                environ=environ,
                keep_blank_values=True
            )

            if "file" not in form:
                return self._send(400, {"error": "No file provided"})

            file_item = form["file"]
            file_bytes = file_item.file.read()
            filename   = file_item.filename or "uploaded_file"

            # Fast path: check VT cache by SHA-256
            sha256 = hashlib.sha256(file_bytes).hexdigest()
            cache  = requests.get(f"{VT_BASE}/files/{sha256}", headers=HEADERS, timeout=15)
            if cache.status_code == 200:
                return self._send(200, normalize_file_hash(cache.json(), sha256))

            # Slow path: upload for fresh scan
            resp = requests.post(
                f"{VT_BASE}/files",
                headers=HEADERS,
                files={"file": (filename, file_bytes)},
                timeout=55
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
