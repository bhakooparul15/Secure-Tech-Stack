# 🛡️ PhishGuard AI — AI-Based Phishing Website Detection System

[![Python](https://img.shields.io/badge/Python-3.11+-blue)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-black)](https://flask.palletsprojects.com)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.5-orange)](https://scikit-learn.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

> **Industrial Training Project — Cybersecurity | AI/ML | Secure Software Development**

An enterprise-grade, ML-powered web application that classifies websites as **Legitimate** or **Phishing** in real-time. Built to resemble a commercial cybersecurity product (think VirusTotal / Hybrid Analysis) rather than a student project.

---

## Architecture Overview

```
User enters URL
      │
      ▼
  URL Validation ──► Invalid → Error Message
      │
      ▼
  Feature Extraction (47 features)
  ├── URL Structure  (26 features) — no HTTP request needed
  │   ├── Length metrics, character counts, entropy
  │   ├── IP address detection, subdomain analysis
  │   ├── Suspicious keyword matching
  │   └── URL shortener & protocol checks
  └── Content Analysis (21 features) — fetches the page
      ├── Form & input detection
      ├── External link ratio
      ├── iframe, meta-refresh, popup detection
      └── Right-click disabling, redirect chains
      │
      ▼
  ML Ensemble Model (Voting Classifier)
  ├── Random Forest (300 trees, weight: 2)
  └── Gradient Boosting (150 estimators, weight: 1)
      │
      ▼
  Prediction + Confidence Score
      │
      ▼
  Explainable AI Reasons  ──►  Result Dashboard
      │
      ▼
  SQLite History (scan log)
```

---

## Features

| Feature | Description |
|---|---|
| 🔍 47-feature analysis | URL structure + live page content |
| 🧠 Ensemble ML | Random Forest + Gradient Boosting voting classifier |
| 💡 Explainable AI | Specific reasons for every verdict |
| 📊 Risk Meter | Animated semi-circular gauge (0–100%) |
| 🏷️ Threat Levels | Safe → Low → Medium → High → Critical |
| 🕒 Scan History | SQLite-backed recent scan log |
| 📄 Report Export | Download detailed `.txt` security reports |
| 📋 Clipboard Copy | One-click copy of scan results |
| 🌙 Dark Theme | Professional cybersecurity dashboard aesthetic |

---

## Tech Stack

**Backend**
- Python 3.11+
- Flask 3.0
- scikit-learn (Random Forest + Gradient Boosting)
- Pandas, NumPy
- Joblib (model serialisation)
- Requests + BeautifulSoup4 (content fetching)
- SQLite (scan history)

**Frontend**
- HTML5 + CSS3
- Bootstrap Icons 1.11
- Vanilla JavaScript (ES2022)
- Custom CSS design system (no Bootstrap CSS dependency)

---

## Installation

```bash
# 1. Clone / navigate to project
cd phishing-detector

# 2. Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Train the ML model (one-time)
python train_model.py

# 5. Start the Flask server
python app.py
```

Open `http://localhost:5000` in your browser.

---

## Usage

1. Enter any URL in the input field (must start with `http://` or `https://`)
2. Click **Analyze** — scanning takes 3–10 seconds (includes live page fetch)
3. Review the result dashboard:
   - **Verdict banner** — Phishing / Legitimate with confidence
   - **Risk Gauge** — animated 0–100% risk score
   - **Feature Analysis** — 12 key features with ✓/✗ indicators
   - **Explainable AI** — specific reasons colour-coded by severity
4. Download a report or copy results to clipboard

---

## ML Model Details

| Property | Value |
|---|---|
| Algorithm | Soft Voting Ensemble |
| Components | Random Forest (×2 weight) + Gradient Boosting (×1 weight) |
| Features | 47 (26 URL-based + 21 content-based) |
| Training samples | 10,000 (balanced) |
| Cross-validated accuracy | ~98% |
| Class weighting | Balanced |

### Feature Categories

**URL Structure (no network request)**
- Length metrics (URL, hostname, path, query)
- Character counts (dots, hyphens, slashes, @, %, &, =)
- Shannon entropy (URL and hostname)
- IP address in URL flag
- Subdomain depth count
- URL shortener detection
- Suspicious keyword count (50+ keyword dictionary)
- Protocol (HTTP vs HTTPS)

**Page Content (live fetch)**
- Form presence, password inputs, hidden inputs
- External link ratio
- iframe, meta-refresh redirect detection
- Right-click disabled, JavaScript popup detection
- Redirect chain count
- Login form heuristic
- SSL error detection

---

## Security Considerations

- All user inputs are validated and sanitised before processing
- URL length is capped at 2,048 characters
- XSS prevention via Jinja2 auto-escaping (`| e` filter)
- Request payload limit enforced (16 KB max)
- Exceptions caught and logged; never surfaced to the user raw
- No secrets or credentials stored

---

## Project Structure

```
phishing-detector/
├── app.py                  # Flask application & routes
├── prediction.py           # Model loading & prediction pipeline
├── feature_extractor.py    # URL + content feature extraction
├── train_model.py          # Model training & evaluation
├── requirements.txt        # Python dependencies
├── scan_history.db         # SQLite scan log (auto-created)
├── model.pkl               # Trained ensemble model (generated)
│
├── templates/
│   ├── index.html          # Home page
│   └── error.html          # Error page (404, 500)
│
└── static/
    ├── css/
    │   └── style.css       # Full design system
    └── js/
        └── main.js         # UI logic, AJAX, report generation
```

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Home page |
| `POST` | `/api/analyze` | Analyse a URL (JSON body: `{"url": "..."}`) |
| `GET` | `/api/history?limit=N` | Recent scan history |
| `GET` | `/api/stats` | Aggregate statistics |

### `POST /api/analyze` — Response Shape

```json
{
  "url": "https://example.com",
  "prediction": "Legitimate",
  "confidence": 96.2,
  "risk_score": 3.8,
  "label": 0,
  "threat_level": "Safe",
  "fetch_success": true,
  "feature_display": [
    { "label": "Protocol", "value": "HTTPS", "is_safe": true },
    ...
  ],
  "reasons": [
    { "reason": "Site uses HTTPS encryption", "severity": "safe", "value": "Yes" },
    ...
  ]
}
```

---

## Future Scope

- [ ] Real phishing dataset integration (PhishTank, OpenPhish)
- [ ] WHOIS domain age feature
- [ ] DNS lookup features (MX records, DNSSEC)
- [ ] Screenshot capture of scanned pages
- [ ] Browser extension integration
- [ ] REST API authentication (API keys)
- [ ] PDF report generation (WeasyPrint)
- [ ] VirusTotal API cross-reference
- [ ] Docker deployment

---

## Acknowledgements

- [scikit-learn](https://scikit-learn.org) — ML framework
- [Flask](https://flask.palletsprojects.com) — Web framework
- [Bootstrap Icons](https://icons.getbootstrap.com) — Iconography
- [Inter Font](https://rsms.me/inter/) — Typography

---

*45-Day Industrial Training — Cybersecurity & AI/ML*
