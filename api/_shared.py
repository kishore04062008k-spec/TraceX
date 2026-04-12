"""
Shared helpers for all TraceX Vercel API serverless functions.
"""

import json
import os
import sys
import time
import base64
import hashlib
import requests

VT_API_KEY = os.environ.get("VT_API_KEY") or "127ea499920daa8b84b81d90a3f44e4f37329f6fc39e1eef95d7440d8ffb638b"
VT_BASE    = "https://www.virustotal.com/api/v3"
HEADERS    = {"x-apikey": VT_API_KEY}

GEMINI_KEY    = "AIzaSyAWc4AXBQUqP3vLKxNLO2roUyjsArlKNDg"
GEMINI_MODELS = ["gemini-1.5-flash", "gemini-1.5-flash-8b", "gemini-pro"]
GEMINI_BASE   = "https://generativelanguage.googleapis.com/v1beta/models"

CORS_HEADERS = {
    "Access-Control-Allow-Origin":  "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Content-Type": "application/json",
}


def make_response(status_code, data):
    """Return a (status_code, headers, body) tuple for Vercel."""
    return status_code, CORS_HEADERS, json.dumps(data)


def parse_body(request):
    """Safely parse JSON body from a Vercel request object."""
    try:
        if hasattr(request, "json") and callable(request.json):
            return request.json() or {}
        if hasattr(request, "json") and isinstance(request.json, dict):
            return request.json
        raw = getattr(request, "body", b"") or b""
        if isinstance(raw, str):
            raw = raw.encode()
        return json.loads(raw) if raw else {}
    except Exception:
        return {}


# ── VirusTotal helpers ────────────────────────────────────────────────────────

def poll_analysis(analysis_id, max_polls=15, delay=0.5):
    """
    Optimized polling for Vercel. 
    Checks every 0.5s for up to 15 times (~7.5s total).
    Returns latest results even if not fully completed if near timeout.
    """
    last_result = None
    for i in range(max_polls):
        time.sleep(delay)
        try:
            resp = requests.get(
                f"{VT_BASE}/analyses/{analysis_id}", headers=HEADERS, timeout=10
            )
            if resp.status_code != 200:
                if last_result: return normalize_analysis(last_result)
                return {"error": f"Poll error {resp.status_code}"}

            result = resp.json()
            last_result = result
            status = result.get("data", {}).get("attributes", {}).get("status", "")
            
            if status == "completed":
                return normalize_analysis(result)
            
            # If we are in later stages, speed up but stay under total limit
            if i > 8: delay = 0.4 

        except Exception:
            if last_result: return normalize_analysis(last_result)
            break

    return normalize_analysis(last_result) if last_result else {"error": "Scan timed out."}


def normalize_analysis(raw):
    attrs   = raw.get("data", {}).get("attributes", {})
    stats   = attrs.get("stats", {})
    results = attrs.get("results", {})

    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total      = malicious + suspicious + harmless + undetected

    vendors = []
    for name, res in results.items():
        cat = res.get("category", "undetected")
        vendors.append({
            "name":           name,
            "status":         cat,
            "result":         res.get("result") or "",
            "engine_version": res.get("engine_version") or "",
        })
    vendors.sort(key=lambda x: 0 if x["status"] == "malicious" else (
        1 if x["status"] == "suspicious" else 2))

    return {
        "detections": malicious + suspicious,
        "malicious":  malicious,
        "suspicious": suspicious,
        "harmless":   harmless,
        "undetected": undetected,
        "total":      total,
        "vendors":    vendors,
        "meta":       attrs.get("meta", {}),
        "status":     attrs.get("status", "Unknown")
    }


def normalize_domain_ip(raw, query, kind):
    attrs   = raw.get("data", {}).get("attributes", {})
    stats   = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})

    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total      = malicious + suspicious + harmless + undetected

    vendors = []
    for name, res in results.items():
        cat = res.get("category", "undetected")
        vendors.append({"name": name, "status": cat, "result": res.get("result") or ""})
    vendors.sort(key=lambda x: 0 if x["status"] == "malicious" else (
        1 if x["status"] == "suspicious" else 2))

    meta = {}
    if kind == "domain":
        meta = {
            "registrar":     attrs.get("registrar", "N/A"),
            "creation_date": attrs.get("creation_date", ""),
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
        meta = {
            "final_url":          attrs.get("url", query),
            "title":              attrs.get("title", ""),
            "tags":               attrs.get("tags", []),
            "reputation":         attrs.get("reputation", 0),
            "http_response_code": attrs.get("last_http_response_code", 200),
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
    }


def normalize_file_hash(raw, query):
    attrs   = raw.get("data", {}).get("attributes", {})
    stats   = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})

    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total      = malicious + suspicious + harmless + undetected

    vendors = []
    for name, res in results.items():
        cat = res.get("category", "undetected")
        vendors.append({"name": name, "status": cat, "result": res.get("result") or ""})
    vendors.sort(key=lambda x: 0 if x["status"] == "malicious" else 1)

    meta = {
        "name":   attrs.get("meaningful_name", query),
        "type":   attrs.get("type_description", "Unknown"),
        "size":   attrs.get("size", 0),
        "md5":    attrs.get("md5", ""),
        "sha1":   attrs.get("sha1", ""),
        "sha256": attrs.get("sha256", query),
        "magic":  attrs.get("magic", ""),
        "tags":   attrs.get("tags", []),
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
        "kind":       "file",
    }
