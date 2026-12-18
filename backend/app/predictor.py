"""Inference service wrapping the trained NetWatch ML model and explainable signals."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd

from ml.features import (
    FEATURE_NAMES,
    _extract_root_domain,
    explain_url_signals,
    extract_url_features,
    normalize_url,
)


def _resolve_default_model_path() -> Path:
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        candidate = base / "models" / "netwatch_model.joblib"
        if candidate.exists():
            return candidate
        return Path(sys.executable).resolve().parent / "models" / "netwatch_model.joblib"
    return Path(__file__).resolve().parent.parent.parent / "models" / "netwatch_model.joblib"


DEFAULT_MODEL_PATH = _resolve_default_model_path()

# Well-known verified root domains to prevent false positives on benign top sites
TRUSTED_ROOT_DOMAINS: frozenset[str] = frozenset(
    {
        "google.com",
        "google.uz",
        "youtube.com",
        "github.com",
        "githubusercontent.com",
        "wikipedia.org",
        "stackoverflow.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "openai.com",
        "anthropic.com",
        "python.org",
        "mozilla.org",
        "cloudflare.com",
        "telegram.org",
        "t.me",
        "payme.uz",
        "click.uz",
        "uzum.uz",
        "kun.uz",
        "daryo.uz",
        "gazeta.uz",
        "gov.uz",
        "lex.uz",
    }
)


class NetWatchPredictor:
    """Loads the trained ML classifier and produces fast, explainable URL predictions."""

    def __init__(self, model_path: Path = DEFAULT_MODEL_PATH) -> None:
        self.model_path = model_path
        self.model = None
        self.model_name = "unloaded"
        self.feature_names = FEATURE_NAMES
        self.load_model()

    def load_model(self) -> None:
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Trained model not found at {self.model_path}. Run `uv run python -m ml.train` first."
            )
        artifact = joblib.load(self.model_path)
        self.model = artifact["model"]
        self.model_name = artifact.get("model_name", "XGBoost")
        self.feature_names = artifact.get("feature_names", FEATURE_NAMES)

    def _is_trusted_domain(self, url: str) -> bool:
        parsed = urlparse(normalize_url(url))
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            return False
        if hostname in {"localhost", "127.0.0.1", "::1"}:
            return True
        root = _extract_root_domain(hostname)
        return root in TRUSTED_ROOT_DOMAINS

    def predict(self, url: str) -> dict:
        start = time.perf_counter()
        normalized = normalize_url(url)
        features = extract_url_features(normalized)

        # Fast-path for verified trusted root domains (unless suspicious @ redirect is present)
        if self._is_trusted_domain(normalized) and features["at_count"] == 0.0:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "url": url,
                "is_phishing": False,
                "risk_score": 0.02,
                "risk_level": "safe",
                "reasons": [],
                "model_name": self.model_name,
                "latency_ms": latency_ms,
            }

        assert self.model is not None, "Model is not loaded"
        X = pd.DataFrame([features], columns=self.feature_names)
        proba = float(self.model.predict_proba(X)[0][1])

        reasons = explain_url_signals(normalized, features)
        high_signals = sum(1 for r in reasons if r["severity"] == "high")

        # Calibrate risk score with strong deterministic phishing signals (e.g. brand impersonation + @ / IP)
        if high_signals >= 2:
            proba = max(proba, 0.92)
        elif high_signals == 1 and len(reasons) >= 2:
            proba = max(proba, 0.78)

        risk_score = round(min(max(proba, 0.0), 1.0), 4)

        if risk_score >= 0.70:
            risk_level = "phishing"
            is_phishing = True
        elif risk_score >= 0.45:
            risk_level = "suspicious"
            is_phishing = False
        else:
            risk_level = "safe"
            is_phishing = False

        if risk_level != "safe" and not reasons:
            reasons.append(
                {
                    "severity": "medium",
                    "uz": "ML modeli URL tuzilmasida fishing belgilarini aniqladi",
                    "en": "ML model detected phishing patterns in the URL structure",
                }
            )

        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "url": url,
            "is_phishing": is_phishing,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "reasons": reasons,
            "model_name": self.model_name,
            "latency_ms": latency_ms,
        }
