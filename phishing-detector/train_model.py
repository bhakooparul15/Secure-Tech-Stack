"""
train_model.py
--------------
Trains a Random Forest classifier on a synthetic phishing dataset
and saves the model to model.pkl.

Run this once:
    python train_model.py
"""

import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, accuracy_score
from feature_extractor import FEATURE_NAMES

# ── Reproducibility ───────────────────────────────────────────────────────────
RNG = np.random.default_rng(42)


def _rand(lo, hi, n):
    return RNG.uniform(lo, hi, n)


def _randint(lo, hi, n):
    return RNG.integers(lo, hi + 1, n)


def _bernoulli(p, n):
    return (RNG.random(n) < p).astype(int)


# ── Synthetic Data Generation ─────────────────────────────────────────────────

def generate_legitimate_samples(n: int) -> pd.DataFrame:
    """Generate synthetic feature rows for legitimate websites."""
    rows = []
    for _ in range(n):
        url_len = int(RNG.integers(15, 80))
        host_len = int(RNG.integers(6, 30))
        rows.append({
            "url_length": url_len,
            "hostname_length": host_len,
            "path_length": int(RNG.integers(0, 40)),
            "query_length": int(RNG.integers(0, 30)),
            "dot_count": int(RNG.integers(1, 4)),
            "hyphen_count": int(RNG.integers(0, 2)),
            "underscore_count": 0,
            "slash_count": int(RNG.integers(1, 5)),
            "question_mark_count": int(RNG.integers(0, 1)),
            "equals_count": int(RNG.integers(0, 2)),
            "at_count": 0,
            "ampersand_count": int(RNG.integers(0, 2)),
            "percent_count": 0,
            "digit_count": int(RNG.integers(0, 6)),
            "letter_count": int(RNG.integers(10, 60)),
            "has_https": int(RNG.random() > 0.1),
            "has_ip_address": 0,
            "subdomain_count": int(RNG.integers(0, 2)),
            "has_port": 0,
            "has_at_sign": 0,
            "has_double_slash_redirect": 0,
            "is_shortened_url": 0,
            "url_entropy": round(float(RNG.uniform(2.5, 4.0)), 4),
            "hostname_entropy": round(float(RNG.uniform(2.0, 3.5)), 4),
            "num_query_params": int(RNG.integers(0, 3)),
            "suspicious_keyword_count": 0,
            "has_suspicious_keyword": 0,
            "has_common_tld": int(RNG.random() > 0.2),
            "has_form": int(RNG.random() > 0.3),
            "has_password_input": int(RNG.random() > 0.8),
            "has_hidden_input": int(RNG.random() > 0.5),
            "num_external_links": int(RNG.integers(0, 30)),
            "num_internal_links": int(RNG.integers(5, 80)),
            "external_link_ratio": round(float(RNG.uniform(0.0, 0.4)), 4),
            "has_iframe": 0,
            "has_favicon": int(RNG.random() > 0.05),
            "has_meta_refresh": 0,
            "has_right_click_disabled": 0,
            "has_popup": 0,
            "num_images": int(RNG.integers(0, 40)),
            "num_scripts": int(RNG.integers(1, 20)),
            "page_title_length": int(RNG.integers(10, 80)),
            "num_inputs": int(RNG.integers(0, 10)),
            "submit_count": int(RNG.integers(0, 3)),
            "fetch_success": 1,
            "redirect_count": int(RNG.integers(0, 2)),
            "has_login_form": int(RNG.random() > 0.8),
            "label": 0,  # legitimate
        })
    return pd.DataFrame(rows)


def generate_phishing_samples(n: int) -> pd.DataFrame:
    """Generate synthetic feature rows for phishing websites."""
    rows = []
    for _ in range(n):
        url_len = int(RNG.integers(60, 200))
        host_len = int(RNG.integers(20, 60))
        kw_count = int(RNG.integers(1, 5))
        rows.append({
            "url_length": url_len,
            "hostname_length": host_len,
            "path_length": int(RNG.integers(20, 100)),
            "query_length": int(RNG.integers(10, 80)),
            "dot_count": int(RNG.integers(3, 10)),
            "hyphen_count": int(RNG.integers(1, 8)),
            "underscore_count": int(RNG.integers(0, 4)),
            "slash_count": int(RNG.integers(3, 10)),
            "question_mark_count": int(RNG.integers(0, 3)),
            "equals_count": int(RNG.integers(2, 8)),
            "at_count": int(RNG.random() > 0.7),
            "ampersand_count": int(RNG.integers(1, 6)),
            "percent_count": int(RNG.integers(0, 5)),
            "digit_count": int(RNG.integers(5, 20)),
            "letter_count": int(RNG.integers(30, 120)),
            "has_https": int(RNG.random() > 0.6),
            "has_ip_address": int(RNG.random() > 0.75),
            "subdomain_count": int(RNG.integers(2, 6)),
            "has_port": int(RNG.random() > 0.85),
            "has_at_sign": int(RNG.random() > 0.7),
            "has_double_slash_redirect": int(RNG.random() > 0.6),
            "is_shortened_url": int(RNG.random() > 0.7),
            "url_entropy": round(float(RNG.uniform(3.8, 5.5)), 4),
            "hostname_entropy": round(float(RNG.uniform(3.0, 5.0)), 4),
            "num_query_params": int(RNG.integers(2, 10)),
            "suspicious_keyword_count": kw_count,
            "has_suspicious_keyword": 1,
            "has_common_tld": int(RNG.random() > 0.6),
            "has_form": int(RNG.random() > 0.2),
            "has_password_input": int(RNG.random() > 0.4),
            "has_hidden_input": int(RNG.random() > 0.3),
            "num_external_links": int(RNG.integers(5, 60)),
            "num_internal_links": int(RNG.integers(0, 20)),
            "external_link_ratio": round(float(RNG.uniform(0.4, 1.0)), 4),
            "has_iframe": int(RNG.random() > 0.5),
            "has_favicon": int(RNG.random() > 0.6),
            "has_meta_refresh": int(RNG.random() > 0.6),
            "has_right_click_disabled": int(RNG.random() > 0.5),
            "has_popup": int(RNG.random() > 0.5),
            "num_images": int(RNG.integers(0, 20)),
            "num_scripts": int(RNG.integers(1, 15)),
            "page_title_length": int(RNG.integers(0, 40)),
            "num_inputs": int(RNG.integers(2, 15)),
            "submit_count": int(RNG.integers(1, 5)),
            "fetch_success": int(RNG.random() > 0.2),
            "redirect_count": int(RNG.integers(1, 5)),
            "has_login_form": int(RNG.random() > 0.3),
            "label": 1,  # phishing
        })
    return pd.DataFrame(rows)


# ── Main Training Pipeline ────────────────────────────────────────────────────

def train_and_save(model_path: str = "model.pkl", n_samples: int = 10000):
    print("=" * 60)
    print("  AI-Based Phishing Detection — Model Training")
    print("=" * 60)

    # 1. Generate dataset
    print(f"\n[1/5] Generating {n_samples} synthetic samples …")
    legit = generate_legitimate_samples(n_samples // 2)
    phish = generate_phishing_samples(n_samples // 2)
    df = pd.concat([legit, phish], ignore_index=True).sample(frac=1, random_state=42)

    print(f"      Legitimate: {len(legit)} | Phishing: {len(phish)}")

    X = df[FEATURE_NAMES].values
    y = df["label"].values

    # 2. Split
    print("[2/5] Splitting train/test (80/20) …")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # 3. Build ensemble
    print("[3/5] Training ensemble classifier …")
    rf = RandomForestClassifier(
        n_estimators=300,
        max_depth=20,
        min_samples_split=4,
        min_samples_leaf=2,
        max_features="sqrt",
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    gb = GradientBoostingClassifier(
        n_estimators=150,
        learning_rate=0.1,
        max_depth=6,
        random_state=42,
    )
    model = VotingClassifier(
        estimators=[("rf", rf), ("gb", gb)],
        voting="soft",
        weights=[2, 1],
    )
    model.fit(X_train, y_train)

    # 4. Evaluate
    print("[4/5] Evaluating on held-out test set …")
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    cv_scores = cross_val_score(model, X, y, cv=5, scoring="accuracy", n_jobs=-1)

    print(f"\n  Test Accuracy : {acc * 100:.2f}%")
    print(f"  CV Accuracy   : {cv_scores.mean() * 100:.2f}% ± {cv_scores.std() * 100:.2f}%")
    print("\n  Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

    # 5. Save
    print(f"[5/5] Saving model to '{model_path}' …")
    payload = {
        "model": model,
        "feature_names": FEATURE_NAMES,
        "version": "1.0.0",
        "accuracy": float(acc),
    }
    joblib.dump(payload, model_path, compress=3)
    print(f"\n  ✓ Model saved successfully → {model_path}")
    print("=" * 60)


if __name__ == "__main__":
    train_and_save()
