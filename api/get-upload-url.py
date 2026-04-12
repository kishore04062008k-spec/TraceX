import json, requests, os
from http.server import BaseHTTPRequestHandler

VT_API_KEY = os.environ.get("VT_API_KEY") or "127ea499920daa8b84b81d90a3f44e4f37329f6fc39e1eef95d7440d8ffb638b"
VT_BASE    = "https://www.virustotal.com/api/v3"
HEADERS    = {"x-apikey": VT_API_KEY}

CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Content-Type": "application/json",
}

class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        self.send_response(200)
        for k, v in CORS_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()

    def do_GET(self):
        try:
            # Request a special upload URL from VirusTotal for files > 32MB
            resp = requests.get(f"{VT_BASE}/files/upload_url", headers=HEADERS, timeout=15)
            if resp.status_code != 200:
                return self._send(resp.status_code, {"error": f"VT error {resp.status_code}"})
            
            data = resp.json()
            upload_url = data.get("data")
            if not upload_url:
                return self._send(502, {"error": "VirusTotal did not return an upload URL"})

            self._send(200, {"upload_url": upload_url})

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
