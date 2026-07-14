"""
app.py
------
Flask application entry point for the AI-Based Phishing Detection System.
"""

import os
import html
import json
import sqlite3
import datetime
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    g,
    abort,
)
from prediction import validate_url, predict

# ── App Setup ─────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # 16 KB max request size
app.config["DATABASE"] = os.path.join(os.path.dirname(__file__), "scan_history.db")

VERSION = "1.0.0"

# ── Database Helpers ──────────────────────────────────────────────────────────

def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(
            app.config["DATABASE"],
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_db(exception=None):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables if they don't exist."""
    with app.app_context():
        db = get_db()
        db.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                url       TEXT    NOT NULL,
                prediction TEXT   NOT NULL,
                risk_score REAL   NOT NULL,
                confidence REAL   NOT NULL,
                threat_level TEXT NOT NULL,
                scanned_at TEXT   NOT NULL
            )
        """)
        db.commit()


def save_scan(url: str, result: dict):
    try:
        db = get_db()
        db.execute(
            """INSERT INTO scans (url, prediction, risk_score, confidence, threat_level, scanned_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                url,
                result["prediction"],
                result["risk_score"],
                result["confidence"],
                result["threat_level"],
                datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
        db.commit()
    except Exception:
        pass  # Non-critical; don't fail a scan because of DB issues


def get_recent_scans(limit: int = 10) -> list:
    try:
        db = get_db()
        rows = db.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]
    except Exception:
        return []


# ── Security Helpers ──────────────────────────────────────────────────────────

def sanitize_url(url: str) -> str:
    """Strip leading/trailing whitespace and limit length."""
    return url.strip()[:2048]


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    """Home page with URL input form."""
    recent = get_recent_scans(5)
    return render_template("index.html", recent_scans=recent, version=VERSION)


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    POST /api/analyze
    Body: JSON { "url": "https://example.com" }
    Returns: JSON prediction result
    """
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400

    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "")

    if not isinstance(raw_url, str):
        return jsonify({"error": "URL must be a string"}), 400

    url = sanitize_url(raw_url)

    # Validate
    valid, err_msg = validate_url(url)
    if not valid:
        return jsonify({"error": err_msg}), 422

    # Predict
    try:
        result = predict(url)
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 503
    except Exception as exc:
        app.logger.error("Prediction error: %s", exc, exc_info=True)
        return jsonify({"error": "An internal error occurred during analysis."}), 500

    # Persist to history
    save_scan(url, result)

    # Remove raw features dict (not needed by frontend)
    payload = {k: v for k, v in result.items() if k != "features"}
    return jsonify(payload), 200


@app.route("/api/history")
def history():
    """GET /api/history — Return recent scan history."""
    try:
        limit = min(int(request.args.get("limit", 10)), 50)
    except ValueError:
        limit = 10
    return jsonify(get_recent_scans(limit)), 200


@app.route("/api/stats")
def stats():
    """GET /api/stats — Aggregate statistics."""
    try:
        db = get_db()
        total = db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        phishing = db.execute(
            "SELECT COUNT(*) FROM scans WHERE prediction='Phishing'"
        ).fetchone()[0]
        legitimate = total - phishing
        return jsonify({
            "total_scans": total,
            "phishing_detected": phishing,
            "legitimate_detected": legitimate,
            "detection_rate": round((phishing / total * 100), 1) if total else 0,
        }), 200
    except Exception:
        return jsonify({"total_scans": 0, "phishing_detected": 0,
                        "legitimate_detected": 0, "detection_rate": 0}), 200


# ── Error Handlers ────────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Endpoint not found"}), 404
    return render_template("error.html", code=404,
                           message="Page not found.", version=VERSION), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"error": "Method not allowed"}), 405


@app.errorhandler(413)
def request_too_large(e):
    return jsonify({"error": "Request payload too large"}), 413


@app.errorhandler(500)
def server_error(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error"}), 500
    return render_template("error.html", code=500,
                           message="An unexpected error occurred.", version=VERSION), 500


# ── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
