"""
prediction.py
-------------
Loads the trained model.pkl and provides the prediction interface.
The model is loaded once at module import to avoid per-request overhead.
"""

import os
import re
import joblib
import numpy as np
from urllib.parse import urlparse

from feature_extractor import (
    FEATURE_NAMES,
    extract_all_features,
    features_to_vector,
    _is_ip_address,
    _count_subdomains,
    _suspicious_keyword_count,
    SUSPICIOUS_KEYWORDS,
)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")

# ── Model Loading ─────────────────────────────────────────────────────────────

_model_payload = None


def _load_model():
    global _model_payload
    if _model_payload is None:
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(
                f"model.pkl not found at {MODEL_PATH}. "
                "Run 'python train_model.py' first."
            )
        _model_payload = joblib.load(MODEL_PATH)
    return _model_payload


# ── URL Validation ────────────────────────────────────────────────────────────

def validate_url(url: str) -> tuple[bool, str]:
    """
    Validate that the URL is well-formed and uses http/https.
    Returns (is_valid, error_message).
    """
    url = url.strip()
    if not url:
        return False, "URL cannot be empty."

    if len(url) > 2048:
        return False, "URL exceeds maximum length (2048 characters)."

    if not re.match(r"^https?://", url, re.IGNORECASE):
        return False, "URL must start with http:// or https://"

    try:
        parsed = urlparse(url)
        if not parsed.netloc:
            return False, "URL is missing a valid domain."
        # Basic netloc sanity check
        if not re.match(r"^[a-zA-Z0-9.\-:\[\]@]+$", parsed.netloc):
            return False, "URL contains invalid characters in the domain."
    except Exception:
        return False, "URL could not be parsed. Please check the format."

    return True, ""


# ── Explainability ────────────────────────────────────────────────────────────

def build_reasons(features: dict, prediction: int, confidence: float) -> list[dict]:
    """
    Generate human-readable reasons explaining why the URL was flagged.
    Returns a list of dicts: {reason, severity, feature_value}.
    """
    reasons = []

    def add(reason, severity="high", value=None):
        reasons.append({"reason": reason, "severity": severity, "value": value})

    # High-confidence suspicious signals
    if features["has_ip_address"]:
        add("IP address used instead of a domain name", "high", "Yes")

    if features["has_at_sign"]:
        add("'@' symbol found in URL — often used to deceive browsers", "high", "Yes")

    if features["has_double_slash_redirect"]:
        add("Double slash ('//') redirect found in URL path", "high", "Yes")

    if features["is_shortened_url"]:
        add("URL shortening service detected — hides real destination", "high", "Yes")

    if features["has_port"]:
        add("Non-standard port number specified in URL", "medium", "Yes")

    # HTTPS
    if not features["has_https"]:
        add("Missing HTTPS — connection is not encrypted", "high", "No HTTPS")

    # Subdomains
    sub = features["subdomain_count"]
    if sub >= 4:
        add(f"Excessive subdomain nesting ({sub} levels)", "high", str(sub))
    elif sub >= 2:
        add(f"Multiple subdomains detected ({sub} levels)", "medium", str(sub))

    # URL length
    url_len = features["url_length"]
    if url_len > 150:
        add(f"Abnormally long URL ({url_len} characters)", "high", str(url_len))
    elif url_len > 100:
        add(f"Suspicious URL length ({url_len} characters)", "medium", str(url_len))

    # Suspicious keywords
    kw_count = features["suspicious_keyword_count"]
    if kw_count >= 3:
        add(f"{kw_count} suspicious keywords detected in URL", "high", str(kw_count))
    elif kw_count >= 1:
        add(f"Suspicious keyword(s) detected in URL ({kw_count})", "medium", str(kw_count))

    # URL entropy
    entropy = features["url_entropy"]
    if entropy > 4.5:
        add(f"High URL entropy ({entropy:.2f}) — randomized characters", "medium", f"{entropy:.2f}")

    # Content-based
    if features["has_iframe"]:
        add("Hidden iframe element detected on page", "high", "Yes")

    if features["has_meta_refresh"]:
        add("Meta refresh redirect found — auto-redirects to another page", "high", "Yes")

    if features["has_right_click_disabled"]:
        add("Right-click is disabled — common phishing tactic", "medium", "Yes")

    if features["has_popup"]:
        add("JavaScript popup/window.open detected", "medium", "Yes")

    ext_ratio = features["external_link_ratio"]
    if ext_ratio > 0.8:
        add(f"High proportion of external links ({ext_ratio*100:.0f}%)", "high", f"{ext_ratio*100:.0f}%")
    elif ext_ratio > 0.5:
        add(f"Majority of links are external ({ext_ratio*100:.0f}%)", "medium", f"{ext_ratio*100:.0f}%")

    redirect_count = features["redirect_count"]
    if redirect_count >= 3:
        add(f"Multiple HTTP redirects ({redirect_count})", "high", str(redirect_count))
    elif redirect_count >= 1:
        add(f"HTTP redirect(s) detected ({redirect_count})", "low", str(redirect_count))

    if features["fetch_success"] == -1:
        add("SSL/TLS certificate error — site may be using a fake certificate", "high", "SSL Error")

    if features["has_password_input"] and not features["has_https"]:
        add("Password input field found on an unencrypted (HTTP) page", "high", "Yes")

    hyphen = features["hyphen_count"]
    if hyphen >= 4:
        add(f"Many hyphens in URL ({hyphen}) — common in spoofed domains", "medium", str(hyphen))

    # Positive signals (for legitimate sites)
    if prediction == 0 and confidence > 0.75:
        if features["has_https"]:
            reasons.insert(0, {"reason": "Site uses HTTPS encryption", "severity": "safe", "value": "Yes"})
        if features["has_favicon"]:
            reasons.insert(1, {"reason": "Favicon present (expected for legitimate sites)", "severity": "safe", "value": "Yes"})
        if not features["suspicious_keyword_count"]:
            reasons.insert(2, {"reason": "No suspicious keywords detected in URL", "severity": "safe", "value": "None"})

    return reasons[:10]  # cap at 10 reasons


# ── Feature Display Mapping ───────────────────────────────────────────────────

def build_feature_display(features: dict) -> list[dict]:
    """
    Build a human-readable feature card list for the result UI.
    Returns list of {label, value, display, is_safe}.
    """
    def safe_display(val, safe_condition):
        return {"value": val, "is_safe": bool(safe_condition)}

    url_len = features["url_length"]
    sub = features["subdomain_count"]
    kw = features["suspicious_keyword_count"]
    ext_ratio = features["external_link_ratio"]
    entropy = features["url_entropy"]
    hyphens = features["hyphen_count"]

    return [
        {
            "label": "Protocol",
            "value": "HTTPS" if features["has_https"] else "HTTP",
            "is_safe": bool(features["has_https"]),
        },
        {
            "label": "IP Address in URL",
            "value": "Detected" if features["has_ip_address"] else "Not Found",
            "is_safe": not bool(features["has_ip_address"]),
        },
        {
            "label": "URL Length",
            "value": f"{url_len} chars",
            "is_safe": url_len <= 100,
        },
        {
            "label": "Subdomain Count",
            "value": f"{sub} level(s)",
            "is_safe": sub <= 1,
        },
        {
            "label": "Suspicious Keywords",
            "value": f"{kw} found" if kw else "None",
            "is_safe": kw == 0,
        },
        {
            "label": "@ Symbol in URL",
            "value": "Present" if features["has_at_sign"] else "Absent",
            "is_safe": not bool(features["has_at_sign"]),
        },
        {
            "label": "URL Shortener",
            "value": "Detected" if features["is_shortened_url"] else "Not Used",
            "is_safe": not bool(features["is_shortened_url"]),
        },
        {
            "label": "External Link Ratio",
            "value": f"{ext_ratio*100:.0f}%",
            "is_safe": ext_ratio < 0.5,
        },
        {
            "label": "iFrame Present",
            "value": "Yes" if features["has_iframe"] else "No",
            "is_safe": not bool(features["has_iframe"]),
        },
        {
            "label": "Meta Refresh Redirect",
            "value": "Detected" if features["has_meta_refresh"] else "Not Found",
            "is_safe": not bool(features["has_meta_refresh"]),
        },
        {
            "label": "URL Entropy Score",
            "value": f"{entropy:.2f}",
            "is_safe": entropy <= 4.0,
        },
        {
            "label": "HTTPS Login Form",
            "value": "Secure" if (features["has_login_form"] and features["has_https"]) else (
                "Insecure" if features["has_login_form"] else "N/A"
            ),
            "is_safe": not features["has_login_form"] or bool(features["has_https"]),
        },
    ]


# ── Main Prediction Interface ─────────────────────────────────────────────────

def predict(url: str) -> dict:
    """
    Full prediction pipeline for a URL.

    Returns:
        {
          "url": str,
          "prediction": "Phishing" | "Legitimate",
          "confidence": float (0–100),
          "risk_score": float (0–100),
          "label": int (1=phishing, 0=legitimate),
          "features": dict,
          "feature_display": list[dict],
          "reasons": list[dict],
          "threat_level": "Critical" | "High" | "Medium" | "Low" | "Safe",
          "fetch_success": bool,
        }
    """
    payload = _load_model()
    model = payload["model"]

    # Extract features
    features = extract_all_features(url)
    vector = np.array(features_to_vector(features)).reshape(1, -1)

    # Predict
    label = int(model.predict(vector)[0])
    proba = model.predict_proba(vector)[0]
    phishing_prob = float(proba[1])
    legit_prob = float(proba[0])

    confidence = round((phishing_prob if label == 1 else legit_prob) * 100, 1)
    risk_score = round(phishing_prob * 100, 1)

    # Threat level
    if risk_score >= 80:
        threat_level = "Critical"
    elif risk_score >= 60:
        threat_level = "High"
    elif risk_score >= 40:
        threat_level = "Medium"
    elif risk_score >= 20:
        threat_level = "Low"
    else:
        threat_level = "Safe"

    reasons = build_reasons(features, label, confidence / 100)
    feature_display = build_feature_display(features)

    return {
        "url": url,
        "prediction": "Phishing" if label == 1 else "Legitimate",
        "confidence": confidence,
        "risk_score": risk_score,
        "label": label,
        "features": features,
        "feature_display": feature_display,
        "reasons": reasons,
        "threat_level": threat_level,
        "fetch_success": features.get("fetch_success", 0) == 1,
    }
