"""
TraceX — VirusTotal API Proxy Server
Runs on http://localhost:8080
Forwards scan requests to VirusTotal v3 API.
"""

from flask import Flask, request, jsonify, send_from_directory, make_response
from flask_cors import CORS
import requests
import base64
import hashlib
import os
import time
import re
import json
import socket
import datetime
try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

def get_geo_info(target):
    # Try to resolve target to IP if it's a domain/URL
    ip = target
    hostname = target
    
    # Strip protocol from URL
    if target.startswith("http"):
        # Match domain part: http://domain.com/path -> domain.com
        match = re.search(r"https?://([^/]+)", target)
        if match:
            hostname = match.group(1)
            ip = hostname
        
    # If not already an IP, resolve it
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        try:
            ip = socket.gethostbyname(hostname)
        except:
            return None
    
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        if resp.status_code == 200:
            return resp.json()
    except:
        pass
    return None

def get_root_domain(url):
    """Extract the registrable root domain from any URL or hostname.
    e.g. https://web.whatsapp.com/path -> whatsapp.com
    """
    # Strip protocol
    host = re.sub(r"https?://", "", url).split("/")[0].split("?")[0].split(":")[0]
    parts = host.split(".")
    # Return last two parts: root domain
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host

app = Flask(__name__, static_folder=".")
CORS(app)

# Allow uploads up to 400 MB
app.config['MAX_CONTENT_LENGTH'] = 400 * 1024 * 1024

# ─── SECURITY ENHANCEMENTS ───────────────────────────────────────────────────

VT_API_KEY  = os.environ.get("VT_API_KEY", "")
print(f"DEBUG: VT_API_KEY loaded: {VT_API_KEY[:4]}... (len: {len(VT_API_KEY)})")
VT_BASE     = "https://www.virustotal.com/api/v3"
HEADERS     = {"x-apikey": VT_API_KEY}

GEMINI_KEY  = os.environ.get("GEMINI_KEY", "")
GEMINI_MODELS = [
    "gemini-1.5-flash",
    "gemini-1.5-flash-8b",
    "gemini-pro",
]
GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

# 2. Basic Rate Limiting to prevent brute-force/abuse
RATE_LIMIT = {} # Simple in-memory: { ip: [timestamp1, timestamp2, ...] }
MAX_REQUESTS_PER_MINUTE = 20

@app.before_request
def rate_limit():
    ip = request.remote_addr
    now = time.time()
    
    # Cleanup old timestamps
    if ip not in RATE_LIMIT:
        RATE_LIMIT[ip] = []
    
    RATE_LIMIT[ip] = [t for t in RATE_LIMIT[ip] if now - t < 60]
    
    if len(RATE_LIMIT[ip]) >= MAX_REQUESTS_PER_MINUTE:
        return jsonify({"error": "Too many requests. Please slow down."}), 429
    
    # Track scan and search attempts
    if request.path.startswith("/api/scan") or request.path.startswith("/api/search"):
        RATE_LIMIT[ip].append(now)

# 3. Security Headers to protect against XSS, Clickjacking, and Sniffing
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    # Professional Content Security Policy
    csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://kit.fontawesome.com https://www.gstatic.com https://cdnjs.cloudflare.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://ka-f.fontawesome.com https://cdnjs.cloudflare.com; "
        "font-src 'self' https://fonts.gstatic.com https://ka-f.fontawesome.com https://cdnjs.cloudflare.com; "
        "img-src 'self' data: https:; "
        "connect-src 'self' https:; "
        "iframe-src https://www.openstreetmap.org;"
    )
    response.headers['Content-Security-Policy'] = csp
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response



# ─── WHOIS Lookup ─────────────────────────────────────────────────────────────
@app.route("/api/whois", methods=["POST"])
def whois_lookup():
    data = request.json or {}
    url  = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    domain = get_root_domain(url)

    if not WHOIS_AVAILABLE:
        return jsonify({"domain": domain, "error": "whois not installed", "domain_age": "Unknown"}), 200

    try:
        w = whois.whois(domain)

        # Creation date can be a list or a single datetime
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]

        # Expiration date
        expiry = w.expiration_date
        if isinstance(expiry, list):
            expiry = expiry[0]

        # Determine status
        raw_status = w.status or []
        if isinstance(raw_status, str):
            raw_status = [raw_status]
        status_str = "Active" if raw_status else "Unknown"
        if any("expired" in s.lower() for s in raw_status):
            status_str = "Expired"

        # Calculate age
        age_str = "Unknown"
        creation_ts = None
        if creation and isinstance(creation, datetime.datetime):
            creation_ts = int(creation.timestamp())
            now = datetime.datetime.utcnow()
            diff = now - creation.replace(tzinfo=None)
            years  = diff.days // 365
            months = (diff.days % 365) // 30
            age_str = f"{years} Years, {months} Months" if years > 0 else f"{months} Months"

        return jsonify({
            "domain":         domain,
            "registrar":      w.registrar or "Unknown",
            "creation_label": creation.strftime("%B %d, %Y") if creation else "Unknown",
            "domain_age":     age_str,
            "status":         status_str,
            "expiry_label":   expiry.strftime("%B %d, %Y") if expiry and isinstance(expiry, datetime.datetime) else "Unknown",
        })
    except Exception as e:
        return jsonify({"domain": domain, "error": str(e), "domain_age": "Unknown"}), 200

# ─── Serve frontend ──────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory(".", "index.html")

@app.route("/<path:filename>")
def static_files(filename):
    # Never intercept API routes
    if filename.startswith("api/"):
        from flask import abort
        abort(404)
    return send_from_directory(".", filename)

# ─── COLLECTIONS PERSISTENCE ──────────────────────────────────────────────────
COLLECTIONS_FILE = "collections.json"

def load_public_collections():
    if not os.path.exists(COLLECTIONS_FILE):
        return []
    try:
        with open(COLLECTIONS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        print(f"Error loading collections: {e}")
        return []

def save_public_collections(cols):
    try:
        with open(COLLECTIONS_FILE, 'w', encoding='utf-8') as f:
            json.dump(cols, f, indent=4)
    except Exception as e:
        print(f"Error saving collections: {e}")


@app.route("/api/collections", methods=["GET", "POST"])
def manage_collections():
    if request.method == "POST":
        data = request.json
        if not data:
            return jsonify({"error": "No data provided"}), 400
        
        # Ensure we have a UID (default to guest if not provided)
        if not data.get("uid"): data["uid"] = "guest"
        if "date" not in data: data["date"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if "id" not in data: data["id"] = int(time.time() * 1000)
            
        cols = load_public_collections()
        # Check for duplicates by ID
        if any(c.get("id") == data["id"] for c in cols):
            return jsonify({"status": "Already exists"}), 200
            
        cols.insert(0, data)
        save_public_collections(cols[:500]) # Keep last 500
        return jsonify({"status": "Success", "message": "Collection saved successfully!"}), 201
    else:
        try:
            uid = request.args.get("uid")
            all_cols = load_public_collections()
            
            # Privacy Filtering Logic:
            # - Always show 'public' collections
            # - Show 'private' collections ONLY if the UID matches
            # - If no UID provided, only show 'public'
            filtered = []
            for c in all_cols:
                if c.get("visibility") == "public":
                    filtered.append(c)
                elif uid and c.get("uid") == uid:
                    filtered.append(c)
                elif not uid and c.get("uid") == "guest" and c.get("visibility") == "private":
                    # Optionally allow guests to see their own 'private' ones if they have the same guest 'session'
                    # but usually guest is shared, so we might want to hide guest-private from others.
                    # For now, let's keep guest-private visible only if uid is not provided? 
                    # No, let's keep it simple: Private requires matching UID.
                    pass
            
            return jsonify(filtered)
        except Exception as e:
            print(f"Collections load error: {e}")
            return jsonify([])

@app.route("/api/collections/<int:col_id>", methods=["DELETE"])
def delete_collection(col_id):
    try:
        uid = request.args.get("uid")
        cols = load_public_collections()
        original_len = len(cols)
        
        # Security: Only allow deletion if UID matches (and handles id type mismatch)
        cols = [c for c in cols if not (str(c.get("id")) == str(col_id) and c.get("uid") == uid)]
        
        if len(cols) == original_len:
            return jsonify({"status": "error", "error": "Unauthorized or not found"}), 403
            
        save_public_collections(cols)
        return jsonify({"status": "success", "message": "Collection removed from global registry"})
    except Exception as e:
        print(f"Delete collection error: {e}")
        return jsonify({"error": str(e)}), 500

# ─── ROUTES ──────────────────────────────────────────────────────────────────
# ─── URL Scan ─────────────────────────────────────────────────────────────────
@app.route("/api/scan/url", methods=["POST"])
def scan_url():
    data = request.json
    url  = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    # ── FAST PATH: Check VT cache first using the URL identifier
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    cache_resp = requests.get(f"{VT_BASE}/urls/{url_id}", headers=HEADERS, timeout=15)
    if cache_resp.status_code == 200:
        result = _normalize_domain_ip(cache_resp.json(), url, "url")
        return jsonify(result)

    # ── SLOW PATH: Submit for fresh scan and poll
    resp = requests.post(f"{VT_BASE}/urls", headers=HEADERS, data={"url": url}, timeout=30)
    if resp.status_code not in (200, 201):
        return jsonify({"error": f"VT submit error {resp.status_code}", "detail": resp.text}), resp.status_code

    analysis_id = resp.json()["data"]["id"]
    res = _poll_analysis(analysis_id)
    if not isinstance(res, tuple):
        try:
            pdata = res.get_json()
            if pdata and isinstance(pdata, dict):
                pdata["query"] = url
                pdata["kind"] = "url"
            else:
                print(f"DEBUG: Scan result was not a dictionary: {pdata}")
        except Exception as e:
             print(f"DEBUG: Error in slow-path history save: {e}")
    return res


# ─── File Scan ────────────────────────────────────────────────────────────────
@app.route("/api/scan/file", methods=["POST"])
def scan_file():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    f = request.files["file"]
    content = f.read()
    file_size = len(content)

    if file_size > 400 * 1024 * 1024:
        return jsonify({"error": "File exceeds 400 MB limit"}), 413

    # ── FAST PATH: Check VT cache by SHA-256 (no upload needed if already known)
    sha256 = hashlib.sha256(content).hexdigest()
    cache_resp = requests.get(f"{VT_BASE}/files/{sha256}", headers=HEADERS, timeout=15)
    if cache_resp.status_code == 200:
        result = _normalize_file_hash(cache_resp.json(), sha256)
        return jsonify(result)

    # ── SLOW PATH: Upload to VirusTotal
    # Files > 32 MB require a special upload URL from VT
    THIRTY_TWO_MB = 32 * 1024 * 1024
    if file_size > THIRTY_TWO_MB:
        url_resp = requests.get(f"{VT_BASE}/files/upload_url", headers=HEADERS, timeout=15)
        if url_resp.status_code != 200:
            return jsonify({"error": f"Could not get VT large-file upload URL: {url_resp.status_code}"}), 502
        upload_url = url_resp.json().get("data", "")
        if not upload_url:
            return jsonify({"error": "VT returned empty upload URL for large file"}), 502
    else:
        upload_url = f"{VT_BASE}/files"

    # Upload timeout scales with file size: at least 120s, up to 600s for 400 MB
    upload_timeout = max(120, int(file_size / (1024 * 1024)))  # ~1s per MB

    resp = requests.post(
        upload_url,
        headers=HEADERS,
        files={"file": (f.filename, content)},
        timeout=upload_timeout
    )
    if resp.status_code not in (200, 201):
        return jsonify({"error": f"VT submit error {resp.status_code}"}), resp.status_code

    analysis_id = resp.json()["data"]["id"]
    res = _poll_analysis(analysis_id)
    if not isinstance(res, tuple):
        try:
            pdata = res.get_json()
            if pdata and isinstance(pdata, dict):
                pdata["query"] = f.filename
                pdata["kind"] = "file"
            else:
                 print(f"DEBUG: File scan result was not a dictionary: {pdata}")
        except Exception as e:
             print(f"DEBUG: Error in file-path history save: {e}")
    return res


# ─── Domain Report ────────────────────────────────────────────────────────────
@app.route("/api/scan/domain", methods=["POST"])
def scan_domain():
    data   = request.json
    domain = data.get("domain", "").strip()
    if not domain:
        return jsonify({"error": "No domain provided"}), 400

    resp = requests.get(f"{VT_BASE}/domains/{domain}", headers=HEADERS, timeout=30)
    if resp.status_code != 200:
        return jsonify({"error": f"VT error {resp.status_code}", "detail": resp.text}), resp.status_code

    result = _normalize_domain_ip(resp.json(), domain, "domain")
    return jsonify(result)


# ─── IP Report ────────────────────────────────────────────────────────────────
@app.route("/api/scan/ip", methods=["POST"])
def scan_ip():
    data = request.json
    ip   = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "No IP provided"}), 400

    resp = requests.get(f"{VT_BASE}/ip_addresses/{ip}", headers=HEADERS, timeout=30)
    if resp.status_code != 200:
        return jsonify({"error": f"VT error {resp.status_code}", "detail": resp.text}), resp.status_code

    result = _normalize_domain_ip(resp.json(), ip, "ip")
    return jsonify(result)


# ─── Generic Search ───────────────────────────────────────────────────────────
@app.route("/api/search", methods=["POST"])
def search():
    data  = request.json
    query = data.get("query", "").strip()
    if not query:
        return jsonify({"error": "No query provided"}), 400

    # Route to appropriate endpoint
    ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    hash_pattern = re.compile(r"^[0-9a-fA-F]{32,64}$")

    if ip_pattern.match(query):
        resp = requests.get(f"{VT_BASE}/ip_addresses/{query}", headers=HEADERS, timeout=30)
        if resp.status_code != 200:
            return jsonify({"error": f"VT error {resp.status_code}"}), resp.status_code
        result = _normalize_domain_ip(resp.json(), query, "ip")
        return jsonify(result)

    elif hash_pattern.match(query):
        resp = requests.get(f"{VT_BASE}/files/{query}", headers=HEADERS, timeout=30)
        if resp.status_code != 200:
            return jsonify({"error": f"VT error {resp.status_code}"}), resp.status_code
        result = _normalize_file_hash(resp.json(), query)
        return jsonify(result)

    else:
        # Treat as domain
        resp = requests.get(f"{VT_BASE}/domains/{query}", headers=HEADERS, timeout=30)
        if resp.status_code != 200:
            return jsonify({"error": f"VT error {resp.status_code}"}), resp.status_code
        result = _normalize_domain_ip(resp.json(), query, "domain")
        return jsonify(result)


# ─── Helpers ─────────────────────────────────────────────────────────────────
def _poll_analysis(analysis_id, max_polls=15, delay=0.5):
    """
    Highly optimized VT polling.
    - Reduced initial delay to 0.5s
    - Increased max polls to handle the faster frequency
    """
    last_result = None
    for i in range(max_polls):
        time.sleep(delay)
        try:
            resp = requests.get(f"{VT_BASE}/analyses/{analysis_id}", headers=HEADERS, timeout=10)
            if resp.status_code != 200:
                if last_result: return jsonify(_normalize_analysis(last_result))
                return jsonify({"error": f"Poll error {resp.status_code}"}), resp.status_code

            result = resp.json()
            last_result = result
            status = result.get("data", {}).get("attributes", {}).get("status", "")
            if status == "completed":
                return jsonify(_normalize_analysis(result))
            
            # Accelerate polling if we hit a certain threshold
            if i > 8: delay = 1.0 # Give VT a little more breathing room but stay fast
        except Exception as e:
            if last_result: return jsonify(_normalize_analysis(last_result))
            return jsonify({"error": str(e)}), 500

    if last_result:
        return jsonify(_normalize_analysis(last_result))
    return jsonify({"error": "Scan timed out — please try again."}), 504


def _normalize_analysis(raw):
    """Convert VT analysis response to a clean object for the frontend."""
    attrs   = raw.get("data", {}).get("attributes", {})
    stats   = attrs.get("stats", {})
    results = attrs.get("results", {})

    malicious   = stats.get("malicious", 0)
    suspicious  = stats.get("suspicious", 0)
    harmless    = stats.get("harmless", 0)
    undetected  = stats.get("undetected", 0)
    total       = malicious + suspicious + harmless + undetected

    vendors = []
    for name, res in results.items():
        cat = res.get("category", "undetected")
        vendors.append({
            "name":   name,
            "status": cat,               # malicious | suspicious | harmless | undetected
            "result": res.get("result") or "",
            "engine_version": res.get("engine_version") or ""
        })

    vendors.sort(key=lambda x: 0 if x["status"] == "malicious" else (1 if x["status"] == "suspicious" else 2))

    return {
        "detections": malicious + suspicious,
        "malicious":  malicious,
        "suspicious": suspicious,
        "harmless":   harmless,
        "undetected": undetected,
        "total":      total,
        "vendors":    vendors,
        "meta":       attrs.get("meta", {}),
        "status":     attrs.get("status", "Unknown") # Capture VT analysis status
    }


def _normalize_domain_ip(raw, query, kind):
    attrs   = raw.get("data", {}).get("attributes", {})
    stats   = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})

    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total = malicious + suspicious + harmless + undetected

    vendors = []
    for name, res in results.items():
        cat = res.get("category", "undetected")
        vendors.append({
            "name":   name,
            "status": cat,
            "result": res.get("result") or ""
        })
    vendors.sort(key=lambda x: 0 if x["status"] == "malicious" else (1 if x["status"] == "suspicious" else 2))

    meta = {}
    if kind == "domain":
        meta = {
            "registrar":     attrs.get("registrar") or "Unknown",
            "creation_date": attrs.get("creation_date") or attrs.get("whois_date") or attrs.get("whois_creation_date", ""),
            "status":        attrs.get("status", "Active"),
            "tags":          attrs.get("tags", []),
            "reputation":    attrs.get("reputation", 0),
            "categories":    attrs.get("categories", {}),
        }
    elif kind == "ip":
        meta = {
            "country":    attrs.get("country", "N/A"),
            "asn":        attrs.get("asn", "N/A"),
            "as_owner":   attrs.get("as_owner", "N/A"),
            "reputation": attrs.get("reputation", 0),
        }
    elif kind == "url":
        # Extra: Extract domain from URL for better whois context on frontend
        domain_match = re.search(r"https?://([^/]+)", query)
        domain_name = domain_match.group(1) if domain_match else query

        meta = {
            "domain_name":  domain_name,
            "final_url":    attrs.get("url", query),
            "title":        attrs.get("title", ""),
            "tags":         attrs.get("tags", []),
            "reputation":   attrs.get("reputation", 0),
            "http_response_code": attrs.get("last_http_response_code", 200),
            "creation_date": attrs.get("creation_date") or attrs.get("whois_date") or attrs.get("whois_creation_date", ""),
            "registrar":     attrs.get("registrar") or "Unknown",
            "status":        attrs.get("status", "Active")
        }

    return {
        "detections": malicious + suspicious,
        "malicious":  malicious,
        "suspicious": suspicious,
        "harmless":   harmless,
        "undetected": undetected,
        "total":      total,
        "vendors":    vendors,
        "meta":       meta,
        "query":      query,
        "kind":       kind,
        "geo":        get_geo_info(query)
    }


def _normalize_file_hash(raw, query):
    attrs   = raw.get("data", {}).get("attributes", {})
    stats   = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})

    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total = malicious + suspicious + harmless + undetected

    vendors = []
    for name, res in results.items():
        cat = res.get("category", "undetected")
        vendors.append({"name": name, "status": cat, "result": res.get("result") or ""})
    vendors.sort(key=lambda x: 0 if x["status"] == "malicious" else 1)

    meta = {
        "name":      attrs.get("meaningful_name", query),
        "type":      attrs.get("type_description", "Unknown"),
        "size":      attrs.get("size", 0),
        "md5":       attrs.get("md5", ""),
        "sha1":      attrs.get("sha1", ""),
        "sha256":    attrs.get("sha256", query),
        "magic":     attrs.get("magic", ""),
        "tags":      attrs.get("tags", []),
    }

    return {
        "detections": malicious + suspicious,
        "malicious":  malicious,
        "suspicious": suspicious,
        "harmless":   harmless,
        "undetected": undetected,
        "total":      total,
        "vendors":    vendors,
        "meta":       meta,
        "query":      query,
        "kind":       "file"
    }


# ─── Gemini AI Voice Analysis ──────────────────────────────────────────────────
@app.route("/api/voice-analysis", methods=["POST"])
def voice_analysis():
    d = request.json or {}
    subject         = d.get("subject", "unknown")
    kind            = d.get("kind", "url")
    malicious       = int(d.get("malicious",  0))
    suspicious      = int(d.get("suspicious", 0))
    harmless        = int(d.get("harmless",   0))
    undetected      = int(d.get("undetected", 0))
    total           = malicious + suspicious + harmless + undetected or 72
    detections      = malicious + suspicious
    flagged_engines = d.get("flagged_engines", [])

    # Build a short context string for Gemini
    if detections == 0:
        risk_level = "clean and safe"
    elif detections <= 3:
        risk_level = f"low risk ({detections} suspicious detections)"
    elif detections <= 15:
        risk_level = f"medium risk ({detections} detections)"
    else:
        risk_level = f"HIGH RISK — {detections} out of {total} security engines flagged it as malicious"

    kind_label = {"url": "URL", "file": "file", "domain": "domain", "ip": "IP address"}.get(kind, "target")
    
    flagged_str = ""
    threat_types = []
    if flagged_engines:
        top_flagged = flagged_engines[:8]  # use up to 8 for richer context
        # Extract unique threat/result labels (e.g. "Trojan.GenericKD", "Phishing")
        threat_types = list(dict.fromkeys(
            v.get('result', '') for v in top_flagged
            if v.get('result') and v.get('result').lower() not in ('malicious', 'suspicious', 'flagged', '')
        ))[:5]
        engine_names = ", ".join(v.get('name', '') for v in top_flagged[:4])
        if threat_types:
            flagged_str = (
                f" Flagging engines include: {engine_names}."
                f" Specific threat labels returned: {', '.join(threat_types)}."
            )
        else:
            flagged_str = f" Flagging engines include: {engine_names}."

    threat_context = ""
    if threat_types:
        threat_context = (
            f" The detected threat labels are: {', '.join(threat_types)}."
            f" For each threat label, briefly explain in plain English what that threat IS"
            f" and WHY it is dangerous to a non-technical user."
            f" For example: Phishing means the site pretends to be legitimate to steal passwords."
            f" Trojan means malicious software disguised as something safe."
            f" Ransomware means software that locks your files and demands payment."
            f" Use similar simple explanations for whatever threats are detected."
        )

    prompt = (
        f"You are TraceX, a friendly cybersecurity AI assistant."
        f" A user just scanned a {kind_label}: '{subject}'."
        f" Scan result: {risk_level}."
        f" Stats — Malicious: {malicious}, Suspicious: {suspicious},"
        f" Harmless: {harmless}, Undetected: {undetected}, Total engines: {total}."
        f"{flagged_str}"
        f"{threat_context}\n"
        f"Give a spoken 3-5 sentence voice narration in plain English (no markdown, no bullet points, no lists)."
        f" Structure it as: (1) state the risk level and number of engines that flagged it,"
        f" (2) explain what the detected threat type IS in simple terms a non-technical person understands,"
        f" (3) explain specifically what danger this poses to the user,"
        f" (4) give a clear recommendation — should they proceed or avoid."
        f" Be calm, direct, conversational, and human-sounding. Speak as if talking to a friend."
    )

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.6,
            "maxOutputTokens": 350
        }
    }

    try:
        text = None
        for model in GEMINI_MODELS:
            url = f"{GEMINI_BASE}/{model}:generateContent?key={GEMINI_KEY}"
            resp = requests.post(
                url,
                json    = payload,
                headers = {"Content-Type": "application/json"},
                timeout = 20
            )
            if resp.status_code == 429:
                continue   # quota hit — try next model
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

        # All models quota-exceeded — build local narration with threat details
        if not text:
            threat_label_str = f" Detected threat types: {', '.join(threat_types)}." if threat_types else ""
            if detections == 0:
                text = (f"TraceX has completed the scan of {subject}. "
                        f"All {total} security engines returned a clean result. "
                        f"This {kind_label} is safe to use.")
            elif detections <= 3:
                text = (f"TraceX scanned {subject}. "
                        f"{detections} out of {total} engines flagged it as suspicious."
                        f"{threat_label_str}"
                        f" The risk is low, but proceed with caution.")
            elif detections <= 15:
                text = (f"Warning. {subject} was flagged by {detections} out of {total} engines as dangerous."
                        f"{threat_label_str}"
                        f" This {kind_label} carries a moderate risk. Avoid it if possible.")
            else:
                text = (f"High risk alert. {subject} was flagged by {detections} out of {total} security engines "
                        f"as malicious."
                        f"{threat_label_str}"
                        f" Do not open or download from this {kind_label}. It is likely harmful.")

        return jsonify({"speech": text})

    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    print("=" * 60)
    print("  TraceX Server — http://localhost:8080")
    print("  VirusTotal + Gemini AI Voice ready")
    print("=" * 60)
    app.run(debug=False, host="0.0.0.0", port=8080)

