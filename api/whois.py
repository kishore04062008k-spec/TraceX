import json, datetime, re
from http.server import BaseHTTPRequestHandler
import requests

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Content-Type": "application/json",
}

def get_root_domain(url):
    host = re.sub(r"https?://", "", url).split("/")[0].split("?")[0].split(":")[0]
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host

class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        self.send_response(200)
        for k, v in CORS_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        url = body.get("url", "").strip()
        
        if not url:
            return self._send(400, {"error": "No URL provided"})

        domain = get_root_domain(url)

        if not WHOIS_AVAILABLE:
            return self._send(200, {"domain": domain, "error": "whois not installed", "domain_age": "Unknown"})

        try:
            w = whois.whois(domain)
            creation = w.creation_date
            if isinstance(creation, list): creation = creation[0]
            expiry = w.expiration_date
            if isinstance(expiry, list): expiry = expiry[0]

            raw_status = w.status or []
            if isinstance(raw_status, str): raw_status = [raw_status]
            status_str = "Active" if raw_status else "Unknown"
            if any("expired" in s.lower() for s in raw_status): status_str = "Expired"

            age_str = "Unknown"
            if creation and isinstance(creation, datetime.datetime):
                now = datetime.datetime.utcnow()
                diff = now - creation.replace(tzinfo=None)
                years = diff.days // 365
                months = (diff.days % 365) // 30
                age_str = f"{years} Years, {months} Months" if years > 0 else f"{months} Months"

            self._send(200, {
                "domain": domain,
                "registrar": w.registrar or "Unknown",
                "creation_label": creation.strftime("%B %d, %Y") if creation else "Unknown",
                "domain_age": age_str,
                "status": status_str,
                "expiry_label": expiry.strftime("%B %d, %Y") if expiry and isinstance(expiry, datetime.datetime) else "Unknown",
            })
        except Exception as e:
            self._send(200, {"domain": domain, "error": str(e), "domain_age": "Unknown"})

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
