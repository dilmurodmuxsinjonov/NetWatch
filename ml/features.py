"""URL lexical and structural feature extraction for NetWatch phishing detection.

Shared between offline ML training (ml/train.py) and real-time FastAPI inference
(backend/app/predictor.py) to guarantee zero training-serving skew.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "question_count",
    "equal_count",
    "at_count",
    "ampersand_count",
    "percent_count",
    "digit_count",
    "digit_ratio",
    "letter_ratio",
    "has_ip_address",
    "has_https",
    "subdomain_count",
    "has_port",
    "is_shortener",
    "has_punycode",
    "has_double_slash_redirect",
    "suspicious_tld",
    "suspicious_keyword_count",
    "url_entropy",
    "hostname_entropy",
    "brand_in_subdomain",
]

SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "mcaf.ee",
        "su.pr",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
        "rebrand.ly",
        "clck.ru",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "xyz",
        "top",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "pw",
        "cc",
        "buzz",
        "click",
        "loan",
        "work",
        "zip",
        "mov",
        "icu",
        "rest",
        "cfd",
        "sbs",
        "site",
        "online",
        "live",
        "shop",
        "club",
        "info",
        "biz",
    }
)

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "log-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "banking",
    "bank",
    "confirm",
    "password",
    "wallet",
    "billing",
    "suspend",
    "unlock",
    "auth",
    "recover",
    "webscr",
    "cmd=",
    "bonus",
    "prize",
    "urgent",
    "uzcard",
    "humo",
    "payme",
    "click-uz",
    "mygov",
)

TARGET_BRANDS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com"}),
    "google": frozenset({"google.com", "google.uz", "googleapis.com", "googleusercontent.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "microsoft": frozenset({"microsoft.com", "live.com", "office.com", "outlook.com"}),
    "amazon": frozenset({"amazon.com", "amazon.co.uk", "amazon.de"}),
    "facebook": frozenset({"facebook.com", "fb.com"}),
    "instagram": frozenset({"instagram.com"}),
    "telegram": frozenset({"telegram.org", "t.me"}),
    "netflix": frozenset({"netflix.com"}),
    "github": frozenset({"github.com", "githubusercontent.com"}),
    "binance": frozenset({"binance.com"}),
    "payme": frozenset({"payme.uz"}),
    "uzcard": frozenset({"uzcard.uz"}),
    "humo": frozenset({"humocard.uz"}),
    "click": frozenset({"click.uz"}),
}

_HEX_IP_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)


def normalize_url(url: str) -> str:
    """Ensure a URL string has a scheme and stripped whitespace."""
    cleaned = url.strip()
    if not cleaned:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"http://{cleaned}"
    return cleaned


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_ip_hostname(hostname: str) -> bool:
    if not hostname:
        return False
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    parts = clean.split(".")
    if len(parts) == 4 and all(_HEX_IP_RE.match(p) or p.isdigit() for p in parts):
        return True
    return False


def _extract_root_domain(hostname: str) -> str:
    parts = [p for p in hostname.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes (co.uk, com.uz, org.uk, etc.)
    if parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_url_features(url: str) -> dict[str, float]:
    """Extract 28 lexical and structural features from a raw URL string."""
    normalized = normalize_url(url)
    parsed = urlparse(normalized)

    full_url = normalized
    lower_url = full_url.lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    url_len = len(full_url)
    host_len = len(hostname)
    path_len = len(path)
    query_len = len(query)

    digit_count = sum(ch.isdigit() for ch in full_url)
    letter_count = sum(ch.isalpha() for ch in full_url)
    digit_ratio = digit_count / url_len if url_len > 0 else 0.0
    letter_ratio = letter_count / url_len if url_len > 0 else 0.0

    has_ip = 1.0 if _is_ip_hostname(hostname) else 0.0
    has_https = 1.0 if parsed.scheme.lower() == "https" else 0.0

    host_parts = [p for p in hostname.split(".") if p]
    subdomain_count = float(max(0, len(host_parts) - 2)) if not has_ip else 0.0

    try:
        has_port = 1.0 if parsed.port is not None else 0.0
    except ValueError:
        has_port = 1.0

    root_domain = _extract_root_domain(hostname)
    is_shortener = 1.0 if (hostname in SHORTENER_DOMAINS or root_domain in SHORTENER_DOMAINS) else 0.0
    has_punycode = 1.0 if "xn--" in hostname else 0.0

    after_scheme = full_url.split("://", 1)[1] if "://" in full_url else full_url
    has_double_slash_redirect = 1.0 if "//" in after_scheme else 0.0

    tld = host_parts[-1] if host_parts and not has_ip else ""
    suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0

    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)

    brand_in_subdomain = 0.0
    for brand, official_domains in TARGET_BRANDS.items():
        if brand in lower_url and root_domain not in official_domains:
            brand_in_subdomain = 1.0
            break

    return {
        "url_length": float(url_len),
        "hostname_length": float(host_len),
        "path_length": float(path_len),
        "query_length": float(query_len),
        "dot_count": float(full_url.count(".")),
        "hyphen_count": float(full_url.count("-")),
        "underscore_count": float(full_url.count("_")),
        "slash_count": float(full_url.count("/")),
        "question_count": float(full_url.count("?")),
        "equal_count": float(full_url.count("=")),
        "at_count": float(full_url.count("@")),
        "ampersand_count": float(full_url.count("&")),
        "percent_count": float(full_url.count("%")),
        "digit_count": float(digit_count),
        "digit_ratio": round(digit_ratio, 6),
        "letter_ratio": round(letter_ratio, 6),
        "has_ip_address": has_ip,
        "has_https": has_https,
        "subdomain_count": subdomain_count,
        "has_port": has_port,
        "is_shortener": is_shortener,
        "has_punycode": has_punycode,
        "has_double_slash_redirect": has_double_slash_redirect,
        "suspicious_tld": suspicious_tld,
        "suspicious_keyword_count": float(keyword_hits),
        "url_entropy": round(shannon_entropy(full_url), 6),
        "hostname_entropy": round(shannon_entropy(hostname), 6),
        "brand_in_subdomain": brand_in_subdomain,
    }


def extract_feature_vector(url: str) -> list[float]:
    """Return ordered feature vector matching FEATURE_NAMES."""
    feats = extract_url_features(url)
    return [feats[name] for name in FEATURE_NAMES]


def explain_url_signals(url: str, features: dict[str, float] | None = None) -> list[dict[str, str]]:
    """Generate human-readable bilingual (UZ/EN) risk signals for a URL."""
    feats = features if features is not None else extract_url_features(url)
    lower_url = normalize_url(url).lower()
    signals: list[dict[str, str]] = []

    if feats["has_ip_address"] >= 1.0:
        signals.append(
            {
                "severity": "high",
                "uz": "Domen nomi o'rniga to'g'ridan-to'g'ri IP manzil ishlatilgan",
                "en": "Uses a raw IP address instead of a domain name",
            }
        )

    if feats["brand_in_subdomain"] >= 1.0:
        signals.append(
            {
                "severity": "high",
                "uz": "Mashhur brend nomiga taqlid qilingan (rasmiy domen emas)",
                "en": "Impersonates a known brand outside its official domain",
            }
        )

    if feats["at_count"] >= 1.0:
        signals.append(
            {
                "severity": "high",
                "uz": "URL tarkibida '@' belgisi bor (haqiqiy manzilni yashirish usuli)",
                "en": "Contains '@' symbol, often used to obscure the true destination",
            }
        )

    if feats["has_punycode"] >= 1.0:
        signals.append(
            {
                "severity": "high",
                "uz": "Punycode (xn--) aniqlangan — soxta o'xshash harflar ishlatilgan bo'lishi mumkin",
                "en": "Contains Punycode (xn--), potential homograph spoofing attack",
            }
        )

    if feats["suspicious_tld"] >= 1.0:
        signals.append(
            {
                "severity": "medium",
                "uz": "Fishing saytlarida ko'p uchraydigan shubhali domen zonasi (TLD)",
                "en": "Uses a top-level domain (TLD) frequently abused in phishing",
            }
        )

    if feats["suspicious_keyword_count"] >= 1.0:
        matched = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url][:4]
        kw_str = ", ".join(matched)
        signals.append(
            {
                "severity": "medium",
                "uz": f"Shubhali kalit so'zlar aniqlandi: {kw_str}",
                "en": f"Suspicious phishing keywords detected: {kw_str}",
            }
        )

    if feats["has_https"] < 1.0:
        signals.append(
            {
                "severity": "medium",
                "uz": "Xavfsiz HTTPS shifrlash protokoli mavjud emas",
                "en": "Does not use HTTPS encryption",
            }
        )

    if feats["subdomain_count"] >= 3.0:
        signals.append(
            {
                "severity": "medium",
                "uz": f"Haddan tashqari ko'p subdomenlar ({int(feats['subdomain_count'])} ta)",
                "en": f"Excessive number of subdomains ({int(feats['subdomain_count'])})",
            }
        )

    if feats["url_length"] >= 85.0:
        signals.append(
            {
                "severity": "medium",
                "uz": f"URL noodatiy darajada uzun ({int(feats['url_length'])} belgi)",
                "en": f"Unusually long URL ({int(feats['url_length'])} characters)",
            }
        )

    if feats["is_shortener"] >= 1.0:
        signals.append(
            {
                "severity": "medium",
                "uz": "Qisqartirilgan havola (URL shortener) — yakuniy manzil yashirin",
                "en": "Uses a URL shortener that hides the final destination",
            }
        )

    if feats["has_double_slash_redirect"] >= 1.0:
        signals.append(
            {
                "severity": "medium",
                "uz": "URL yo'lida '//' orqali qayta yo'naltirish belgisi mavjud",
                "en": "Contains '//' redirect pattern inside the URL path",
            }
        )

    return signals
