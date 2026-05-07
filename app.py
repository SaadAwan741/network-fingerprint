
import os
import time
import uuid

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS

from capture import capture_packets
from extract import extract_features
from fingerprint import generate_fingerprint, compare_fingerprints
from classify import classify_traffic

# ── App Setup ────────────────────────────────────────────────────────────────

app = Flask(__name__)

# Allow all origins, all methods — required for browser fetch() with JSON body
CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=False)

PCAP_DIR = "pcap_files"
os.makedirs(PCAP_DIR, exist_ok=True)

MAX_PCAP_BYTES = 5 * 1024 * 1024  # 5 MB hard limit


# ── CORS on every response (including error handlers) ─────────────────────────

@app.after_request
def inject_cors_headers(response):
    """
    Ensure CORS + correct Content-Type headers are present on ALL responses,
    including Flask error responses that bypass Flask-CORS.
    """
    response.headers["Access-Control-Allow-Origin"]  = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    # Force JSON content-type when body looks like JSON (starts with { or [)
    if response.status_code in (400, 404, 405, 500):
        ct = response.headers.get("Content-Type", "")
        if "application/json" not in ct:
            response.headers["Content-Type"] = "application/json"
    return response


# ── Helpers ──────────────────────────────────────────────────────────────────

def validate_url(url: str) -> bool:
    """
    Re-validate URL on the backend (frontend also validates).
    Must be a proper http/https URL with a real hostname.
    """
    if not isinstance(url, str):
        return False
    url = url.strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        return False
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        host = parsed.hostname or ""
        # Must have a dot in the hostname (e.g. example.com)
        return bool(parsed.scheme and parsed.netloc and "." in host)
    except Exception:
        return False


def run_analysis(url: str, capture_id: str) -> dict:
    """
    Full pipeline for a single URL:
      1. Capture packets via Scapy
      2. Enforce pcap size limit
      3. Extract network features
      4. Classify traffic behaviour
      5. Build & return fingerprint dict
    """
    pcap_path = os.path.join(PCAP_DIR, f"{capture_id}.pcap")

    # ── Step 1: Packet capture ────────────────────────────────────────────
    capture_meta = capture_packets(url, duration=10, output_file=pcap_path)

    # ── Step 2: Size guard ────────────────────────────────────────────────
    if os.path.exists(pcap_path):
        size = os.path.getsize(pcap_path)
        if size > MAX_PCAP_BYTES:
            raise RuntimeError(
                f"Captured pcap is {size // 1024} KB — exceeds 5 MB limit. "
                "Try a simpler site or reduce capture duration."
            )

    # ── Step 3: Feature extraction ────────────────────────────────────────
    features = extract_features(pcap_path)

    # ── Step 4: Classification ────────────────────────────────────────────
    features_with_hint = dict(features)
    features_with_hint["_site_url"] = url          # weak domain hint
    behavior = classify_traffic(features_with_hint)

    # ── Step 5: Fingerprint assembly ──────────────────────────────────────
    fp = generate_fingerprint(url, features, behavior)
    fp["capture_meta"] = capture_meta

    return fp


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    """Serve the main SPA."""
    return render_template("index.html")


@app.route("/api/ping", methods=["GET"])
def ping():
    """Health-check — used by the frontend status indicator."""
    return jsonify({"status": "ok", "message": "Network Fingerprint API is running"})


@app.route("/api/analyze", methods=["POST", "OPTIONS"])
def analyze():
    """
    POST /api/analyze
    Body : { "url": "https://example.com" }
    Returns: complete network fingerprint JSON
    """
    # Handle CORS pre-flight
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"}), 200

    data = request.get_json(silent=True) or {}
    url  = str(data.get("url", "")).strip()

    if not validate_url(url):
        return jsonify({
            "error": "Invalid URL. Must start with http:// or https:// and contain a valid domain."
        }), 400

    capture_id = str(uuid.uuid4())[:8]

    try:
        t_start = time.time()
        fingerprint = run_analysis(url, capture_id)
        fingerprint["processing_time_sec"] = round(time.time() - t_start, 2)
        return jsonify(fingerprint)
    except Exception as exc:
        return jsonify({"error": f"Analysis failed: {exc}"}), 500


@app.route("/api/compare", methods=["POST", "OPTIONS"])
def compare():
    """
    POST /api/compare
    Body : { "url_a": "https://site1.com", "url_b": "https://site2.com" }
    Returns: comparison JSON (both fingerprints + diff table)
    """
    # Handle CORS pre-flight
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"}), 200

    data  = request.get_json(silent=True) or {}
    url_a = str(data.get("url_a") or data.get("url1") or "").strip()
    url_b = str(data.get("url_b") or data.get("url2") or "").strip()

    if not validate_url(url_a):
        return jsonify({"error": "Invalid URL A. Must start with http:// or https://"}), 400
    if not validate_url(url_b):
        return jsonify({"error": "Invalid URL B. Must start with http:// or https://"}), 400

    try:
        t_start = time.time()

        fp_a = run_analysis(url_a, str(uuid.uuid4())[:8])
        fp_b = run_analysis(url_b, str(uuid.uuid4())[:8])

        result = compare_fingerprints(fp_a, fp_b)

        # Attach the requested comparison summary at the top level
        result["comparison"] = {
            "total_bytes":       {"a": fp_a.get("total_bytes"),      "b": fp_b.get("total_bytes")},
            "unique_ips":        {"a": fp_a.get("unique_ip_count"),   "b": fp_b.get("unique_ip_count")},
            "mean_packet_size":  {"a": fp_a.get("mean_packet_size"),  "b": fp_b.get("mean_packet_size")},
            "behavior_labels":   {"a": fp_a.get("behavior_label"),    "b": fp_b.get("behavior_label")},
        }
        result["processing_time_sec"] = round(time.time() - t_start, 2)

        return jsonify(result)
    except Exception as exc:
        return jsonify({"error": f"Comparison failed: {exc}"}), 500


# ── Error Handlers (always return JSON, never HTML) ───────────────────────────

@app.errorhandler(400)
def bad_request(_e):
    return jsonify({"error": "Bad request"}), 400

@app.errorhandler(404)
def not_found(_e):
    return jsonify({"error": "Endpoint not found"}), 404

@app.errorhandler(405)
def method_not_allowed(_e):
    # Return JSON explicitly — some Flask versions bypass after_request for 405
    from flask import make_response
    import json
    resp = make_response(json.dumps({"error": "Method not allowed — use POST"}), 405)
    resp.headers["Content-Type"] = "application/json"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp

@app.errorhandler(500)
def internal_error(_e):
    # Include the underlying exception text when running in debug mode,
    # but keep response JSON consistently parseable by the frontend.
    try:
        from flask import current_app
        msg = str(_e)
        if current_app.debug and msg:
            return jsonify({"error": "Internal server error", "details": msg}), 500
    except Exception:
        pass
    return jsonify({"error": "Internal server error"}), 500


# ── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5001"))
    print("=" * 55)
    print("  Network Fingerprint Generator v2.0")
    print(f"  Running on http://127.0.0.1:{port}")
    print("  Run as Administrator / root for Scapy capture")
    print("=" * 55)
    app.run(debug=True, host="127.0.0.1", port=port)