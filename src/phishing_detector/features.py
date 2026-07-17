"""Lexical feature extraction from URLs.

The classifier never fetches the URL: every feature is computed from the
string itself, which keeps prediction fast and safe (no network contact
with a potentially malicious site).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

# Tokens that phishing pages abuse to look legitimate.
SUSPICIOUS_TOKENS = (
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "banking", "password", "wallet", "invoice", "alert",
    "suspend", "unlock", "webscr", "recover",
)

# Free/cheap TLDs that are heavily over-represented in phishing feeds.
SUSPICIOUS_TLDS = (
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov",
    "click", "link", "work", "rest", "icu",
)

IP_HOST = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_special_chars",
    "num_subdomains",
    "hostname_entropy",
    "has_ip_host",
    "has_https",
    "has_at_symbol",
    "has_punycode",
    "suspicious_token_count",
    "has_suspicious_tld",
]


def shannon_entropy(text: str) -> float:
    """Character-level entropy; random-looking hostnames score high."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(
        (count / total) * math.log2(count / total) for count in counts.values()
    )


def extract_features(url: str) -> dict[str, float]:
    """Turn a URL string into a fixed-order numeric feature dict."""
    # urlparse needs a scheme to locate the hostname.
    normalized = url if "://" in url else f"http://{url}"
    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""
    lower_url = url.lower()

    tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
    # Subdomain count: labels beyond registrable domain + TLD.
    num_subdomains = max(0, hostname.count(".") - 1) if hostname else 0

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(char.isdigit() for char in url),
        "num_special_chars": sum(url.count(c) for c in "@?=&%~#"),
        "num_subdomains": num_subdomains,
        "hostname_entropy": round(shannon_entropy(hostname), 4),
        "has_ip_host": int(bool(IP_HOST.match(hostname))),
        "has_https": int(parsed.scheme == "https"),
        "has_at_symbol": int("@" in url),
        "has_punycode": int("xn--" in hostname),
        "suspicious_token_count": sum(
            token in lower_url for token in SUSPICIOUS_TOKENS
        ),
        "has_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
    }
    return features


def features_vector(url: str) -> list[float]:
    """Feature values in the canonical FEATURE_NAMES order."""
    features = extract_features(url)
    return [features[name] for name in FEATURE_NAMES]
