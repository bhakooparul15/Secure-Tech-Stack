"""
feature_extractor.py
--------------------
Extracts URL-based and content-based features from a given website URL.
All features are numerical (int or float) suitable for ML model input.
"""

import re
import math
import socket
import requests
from urllib.parse import urlparse, parse_qs
from bs4 import BeautifulSoup


# ── Constants ────────────────────────────────────────────────────────────────

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update",
    "secure", "security", "account", "banking", "bank", "paypal", "ebay",
    "amazon", "apple", "microsoft", "google", "facebook", "instagram",
    "confirm", "password", "credential", "wallet", "crypto", "bitcoin",
    "urgent", "alert", "suspend", "suspended", "unusual", "unauthorized",
    "recover", "restore", "validate", "limited", "expire", "click", "free",
    "winner", "prize", "lottery", "hack", "phish",
]

SHORTENING_SERVICES = [
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd",
    "cli.gs", "yfrog.com", "migre.me", "ff.im", "tiny.cc", "url4.eu",
    "twit.ac", "su.pr", "twurl.nl", "snipurl.com", "short.to", "budurl.com",
    "ping.fm", "post.ly", "just.as", "bkite.com", "snipr.com",
]

REQUEST_TIMEOUT = 8  # seconds


# ── Helpers ───────────────────────────────────────────────────────────────────

def _is_ip_address(hostname: str) -> int:
    """Return 1 if hostname is an IPv4/IPv6 address, else 0."""
    try:
        socket.inet_aton(hostname)
        return 1
    except socket.error:
        pass
    # IPv6
    if hostname.startswith("[") and hostname.endswith("]"):
        return 1
    # Dotted-decimal that inet_aton missed
    parts = hostname.split(".")
    if len(parts) == 4:
        try:
            if all(0 <= int(p) <= 255 for p in parts):
                return 1
        except ValueError:
            pass
    return 0


def _entropy(s: str) -> float:
    """Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _count_subdomains(hostname: str) -> int:
    """Count the number of subdomains (parts beyond the registered domain)."""
    parts = hostname.split(".")
    # Anything beyond the last two parts (domain + TLD) is a subdomain
    return max(0, len(parts) - 2)


def _has_at_sign(url: str) -> int:
    return int("@" in url)


def _has_double_slash_redirect(url: str) -> int:
    """Check for '//' after the protocol part."""
    pos = url.find("//")
    if pos == -1:
        return 0
    # If there's another '//' after the first one (after the protocol)
    return int("//" in url[pos + 2:])


def _suspicious_keyword_count(url: str) -> int:
    url_lower = url.lower()
    return sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)


def _is_shortened_url(hostname: str) -> int:
    return int(any(svc in hostname for svc in SHORTENING_SERVICES))


# ── URL Feature Extraction ────────────────────────────────────────────────────

def extract_url_features(url: str) -> dict:
    """
    Extract purely URL-based features — no HTTP request required.
    Returns a dict mapping feature name → numeric value.
    """
    parsed = urlparse(url)
    hostname = parsed.netloc.lower().replace("www.", "")
    path = parsed.path or ""
    query = parsed.query or ""
    full_url = url.lower()

    features = {
        # Length-based
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        # Counts
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "underscore_count": url.count("_"),
        "slash_count": url.count("/"),
        "question_mark_count": url.count("?"),
        "equals_count": url.count("="),
        "at_count": url.count("@"),
        "ampersand_count": url.count("&"),
        "percent_count": url.count("%"),
        "digit_count": sum(c.isdigit() for c in url),
        "letter_count": sum(c.isalpha() for c in url),
        # Structural
        "has_https": int(parsed.scheme == "https"),
        "has_ip_address": _is_ip_address(hostname),
        "subdomain_count": _count_subdomains(hostname),
        "has_port": int(parsed.port is not None),
        "has_at_sign": _has_at_sign(url),
        "has_double_slash_redirect": _has_double_slash_redirect(url),
        "is_shortened_url": _is_shortened_url(hostname),
        # Entropy / complexity
        "url_entropy": round(_entropy(url), 4),
        "hostname_entropy": round(_entropy(hostname), 4),
        # Query parameters
        "num_query_params": len(parse_qs(query)),
        # Suspicious content
        "suspicious_keyword_count": _suspicious_keyword_count(url),
        "has_suspicious_keyword": int(_suspicious_keyword_count(url) > 0),
        # TLD flags
        "has_common_tld": int(
            any(hostname.endswith(tld) for tld in [".com", ".org", ".net", ".edu", ".gov"])
        ),
    }

    return features


# ── Content Feature Extraction ────────────────────────────────────────────────

def extract_content_features(url: str, timeout: int = REQUEST_TIMEOUT) -> dict:
    """
    Fetch the page and extract HTML/content-based features.
    Returns defaults (zeros) if the request fails.
    """
    defaults = {
        "has_form": 0,
        "has_password_input": 0,
        "has_hidden_input": 0,
        "num_external_links": 0,
        "num_internal_links": 0,
        "external_link_ratio": 0.0,
        "has_iframe": 0,
        "has_favicon": 0,
        "has_meta_refresh": 0,
        "has_right_click_disabled": 0,
        "has_popup": 0,
        "num_images": 0,
        "num_scripts": 0,
        "page_title_length": 0,
        "num_inputs": 0,
        "submit_count": 0,
        "fetch_success": 0,
        "redirect_count": 0,
        "has_login_form": 0,
    }

    try:
        session = requests.Session()
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        }
        response = session.get(url, timeout=timeout, headers=headers, allow_redirects=True)
        redirect_count = len(response.history)
        html = response.text
        soup = BeautifulSoup(html, "lxml")

        parsed = urlparse(url)
        base_domain = parsed.netloc.lower()

        # Links
        all_links = [a.get("href", "") for a in soup.find_all("a", href=True)]
        external_links = [
            lnk for lnk in all_links
            if lnk.startswith("http") and base_domain not in lnk.lower()
        ]
        internal_links = [
            lnk for lnk in all_links
            if not lnk.startswith("http") or base_domain in lnk.lower()
        ]
        total_links = len(all_links)
        ext_ratio = (
            round(len(external_links) / total_links, 4) if total_links > 0 else 0.0
        )

        # Forms
        forms = soup.find_all("form")
        inputs = soup.find_all("input")
        password_inputs = soup.find_all("input", {"type": "password"})
        hidden_inputs = soup.find_all("input", {"type": "hidden"})
        submit_inputs = soup.find_all("input", {"type": "submit"})
        submit_buttons = soup.find_all("button", {"type": "submit"})

        # Login-form heuristic
        has_login_form = int(
            bool(forms) and (bool(password_inputs) or any(
                kw in str(forms).lower() for kw in ["login", "signin", "sign in", "log in"]
            ))
        )

        # Meta refresh
        meta_refresh = soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)})

        # Favicon
        favicon = soup.find("link", rel=lambda r: r and "icon" in " ".join(r).lower())

        # Right-click
        page_src = html.lower()
        has_right_click = int(
            "oncontextmenu" in page_src and "return false" in page_src
        )

        # Popup
        has_popup = int("window.open" in page_src or "alert(" in page_src)

        title_tag = soup.find("title")
        title_length = len(title_tag.get_text()) if title_tag else 0

        defaults.update({
            "has_form": int(bool(forms)),
            "has_password_input": int(bool(password_inputs)),
            "has_hidden_input": int(bool(hidden_inputs)),
            "num_external_links": len(external_links),
            "num_internal_links": len(internal_links),
            "external_link_ratio": ext_ratio,
            "has_iframe": int(bool(soup.find("iframe"))),
            "has_favicon": int(bool(favicon)),
            "has_meta_refresh": int(bool(meta_refresh)),
            "has_right_click_disabled": has_right_click,
            "has_popup": has_popup,
            "num_images": len(soup.find_all("img")),
            "num_scripts": len(soup.find_all("script")),
            "page_title_length": title_length,
            "num_inputs": len(inputs),
            "submit_count": len(submit_inputs) + len(submit_buttons),
            "fetch_success": 1,
            "redirect_count": redirect_count,
            "has_login_form": has_login_form,
        })

    except requests.exceptions.SSLError:
        # SSL error is itself a suspicious signal
        defaults["fetch_success"] = -1  # distinguishable from timeout
    except Exception:
        pass  # defaults already set

    return defaults


# ── Combined Feature Vector ───────────────────────────────────────────────────

# Canonical feature order for the ML model — must match training.
FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "query_length",
    "dot_count", "hyphen_count", "underscore_count", "slash_count",
    "question_mark_count", "equals_count", "at_count", "ampersand_count",
    "percent_count", "digit_count", "letter_count",
    "has_https", "has_ip_address", "subdomain_count", "has_port",
    "has_at_sign", "has_double_slash_redirect", "is_shortened_url",
    "url_entropy", "hostname_entropy", "num_query_params",
    "suspicious_keyword_count", "has_suspicious_keyword", "has_common_tld",
    # content features
    "has_form", "has_password_input", "has_hidden_input",
    "num_external_links", "num_internal_links", "external_link_ratio",
    "has_iframe", "has_favicon", "has_meta_refresh",
    "has_right_click_disabled", "has_popup", "num_images", "num_scripts",
    "page_title_length", "num_inputs", "submit_count",
    "fetch_success", "redirect_count", "has_login_form",
]


def extract_all_features(url: str) -> dict:
    """
    Extract all features (URL-based + content-based) for a given URL.
    Returns an ordered dict matching FEATURE_NAMES.
    """
    url_feats = extract_url_features(url)
    content_feats = extract_content_features(url)
    combined = {**url_feats, **content_feats}
    return {name: combined.get(name, 0) for name in FEATURE_NAMES}


def features_to_vector(features: dict) -> list:
    """Return features as an ordered list for model input."""
    return [features[name] for name in FEATURE_NAMES]
