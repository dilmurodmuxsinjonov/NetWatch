"""Unit tests for NetWatch URL feature extraction and explainable signals."""

from ml.features import FEATURE_NAMES, explain_url_signals, extract_url_features


def test_feature_keys_complete():
    feats = extract_url_features("https://github.com/dilmurodmuxsinjonov/NetWatch")
    assert list(feats.keys()) == FEATURE_NAMES
    assert len(feats) == 28


def test_safe_url_features():
    feats = extract_url_features("https://www.google.com/search?q=netwatch")
    assert feats["has_https"] == 1.0
    assert feats["has_ip_address"] == 0.0
    assert feats["brand_in_subdomain"] == 0.0
    assert feats["suspicious_tld"] == 0.0


def test_phishing_url_features_and_signals():
    url = "http://192.168.1.45/paypal-secure-login/verify-account.xyz?user=test@evil"
    feats = extract_url_features(url)
    assert feats["has_https"] == 0.0
    assert feats["has_ip_address"] == 1.0
    assert feats["brand_in_subdomain"] == 1.0
    assert feats["at_count"] == 1.0
    assert feats["suspicious_keyword_count"] >= 4.0

    signals = explain_url_signals(url, feats)
    assert len(signals) >= 4
    assert all("uz" in s and "en" in s and "severity" in s for s in signals)


def test_uzbek_brand_impersonation_detected():
    url = "https://payme-uzcard-bonus.xyz/login/confirm"
    feats = extract_url_features(url)
    assert feats["brand_in_subdomain"] == 1.0
    assert feats["suspicious_tld"] == 1.0
    assert feats["suspicious_keyword_count"] >= 3.0
