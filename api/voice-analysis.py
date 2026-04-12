"""
Vercel serverless function — POST /api/voice-analysis
Calls Gemini AI to generate a spoken security narration.
Falls back to local rule-based narration if Gemini is unavailable.
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import json, requests
from http.server import BaseHTTPRequestHandler
from _shared import CORS_HEADERS, GEMINI_KEY, GEMINI_MODELS, GEMINI_BASE


class handler(BaseHTTPRequestHandler):

    def do_OPTIONS(self):
        self._send(200, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        d      = json.loads(self.rfile.read(length) or b"{}") if length else {}

        subject         = d.get("subject", "unknown")
        kind            = d.get("kind", "url")
        malicious       = int(d.get("malicious",  0))
        suspicious      = int(d.get("suspicious", 0))
        harmless        = int(d.get("harmless",   0))
        undetected      = int(d.get("undetected", 0))
        total           = malicious + suspicious + harmless + undetected or 72
        detections      = malicious + suspicious
        flagged_engines = d.get("flagged_engines", [])

        # ── Build risk description ─────────────────────────────────────────────
        if detections == 0:
            risk_level = "clean and safe"
        elif detections <= 3:
            risk_level = f"low risk ({detections} suspicious detections)"
        elif detections <= 15:
            risk_level = f"medium risk ({detections} detections)"
        else:
            risk_level = f"HIGH RISK — {detections} out of {total} security engines flagged it as malicious"

        kind_label = {"url": "URL", "file": "file", "domain": "domain", "ip": "IP address"}.get(kind, "target")

        flagged_str  = ""
        threat_types = []
        if flagged_engines:
            top_flagged  = flagged_engines[:8]
            threat_types = list(dict.fromkeys(
                v.get("result", "") for v in top_flagged
                if v.get("result") and v.get("result").lower() not in ("malicious", "suspicious", "flagged", "")
            ))[:5]
            engine_names = ", ".join(v.get("name", "") for v in top_flagged[:4])
            if threat_types:
                flagged_str = (
                    f" Flagging engines include: {engine_names}."
                    f" Specific threat labels: {', '.join(threat_types)}."
                )
            else:
                flagged_str = f" Flagging engines include: {engine_names}."

        threat_context = ""
        if threat_types:
            threat_context = (
                f" The detected threat labels are: {', '.join(threat_types)}."
                f" For each label, briefly explain in plain English what that threat IS"
                f" and WHY it is dangerous to a non-technical user."
            )

        prompt = (
            f"You are TraceX, a friendly cybersecurity AI assistant."
            f" A user just scanned a {kind_label}: '{subject}'."
            f" Scan result: {risk_level}."
            f" Stats — Malicious: {malicious}, Suspicious: {suspicious},"
            f" Harmless: {harmless}, Undetected: {undetected}, Total engines: {total}."
            f"{flagged_str}{threat_context}\n"
            f"Give a spoken 3-5 sentence voice narration in plain English (no markdown, no bullet points)."
            f" Structure: (1) risk level and engine count, (2) what the threat IS in simple terms,"
            f" (3) what danger this poses, (4) clear recommendation — proceed or avoid."
            f" Be calm, direct, conversational, and human-sounding."
        )

        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.6, "maxOutputTokens": 350}
        }

        # ── Try Gemini models in order ─────────────────────────────────────────
        try:
            text = None
            for model in GEMINI_MODELS:
                url  = f"{GEMINI_BASE}/{model}:generateContent?key={GEMINI_KEY}"
                resp = requests.post(
                    url,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=20
                )
                if resp.status_code == 429:
                    continue  # quota hit — try next model
                if resp.status_code != 200:
                    continue
                text = (
                    resp.json()
                        .get("candidates", [{}])[0]
                        .get("content", {})
                        .get("parts", [{}])[0]
                        .get("text", "")
                        .strip()
                )
                if text:
                    break

            # ── Fallback: local rule-based narration ───────────────────────────
            if not text:
                threat_label_str = f" Detected threats: {', '.join(threat_types)}." if threat_types else ""
                if detections == 0:
                    text = (
                        f"TraceX has completed the scan of {subject}. "
                        f"All {total} security engines returned a clean result. "
                        f"This {kind_label} is safe to use."
                    )
                elif detections <= 3:
                    text = (
                        f"TraceX scanned {subject}. "
                        f"{detections} out of {total} engines flagged it as suspicious."
                        f"{threat_label_str}"
                        f" The risk is low, but proceed with caution."
                    )
                elif detections <= 15:
                    text = (
                        f"Warning. {subject} was flagged by {detections} out of {total} engines."
                        f"{threat_label_str}"
                        f" This {kind_label} carries a moderate risk. Avoid it if possible."
                    )
                else:
                    text = (
                        f"High risk alert. {subject} was flagged by {detections} out of {total} "
                        f"security engines as malicious."
                        f"{threat_label_str}"
                        f" Do not open or download from this {kind_label}. It is very likely harmful."
                    )

            self._send(200, {"speech": text})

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
