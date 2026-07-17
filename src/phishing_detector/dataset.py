"""Synthetic labeled URL dataset generator.

Real projects should train on curated feeds (PhishTank, OpenPhish,
Tranco top sites). This generator produces a realistic *synthetic*
dataset so the whole pipeline is reproducible offline and the repo
never has to ship live malicious URLs.
"""

from __future__ import annotations

import csv
import random
import string
from pathlib import Path

LEGIT_DOMAINS = [
    "github.com", "wikipedia.org", "python.org", "stackoverflow.com",
    "mozilla.org", "nytimes.com", "bbc.co.uk", "harvard.edu",
    "arxiv.org", "medium.com", "reddit.com", "linkedin.com",
    "microsoft.com", "apple.com", "cloudflare.com", "docs.rs",
    "kernel.org", "gnu.org", "w3.org", "ietf.org",
]

LEGIT_PATHS = [
    "", "about", "blog/post-{n}", "docs/getting-started", "news",
    "articles/{n}", "wiki/Main_Page", "users/{n}/profile", "search",
    "products", "help/faq", "contact", "careers", "press/releases",
]

BRANDS = [
    "paypal", "amazon", "netflix", "apple", "microsoft", "google",
    "facebook", "instagram", "whatsapp", "bankofamerica", "chase",
    "coinbase", "binance", "dhl", "fedex",
]

PHISH_TOKENS = [
    "login", "verify", "secure", "account", "update", "confirm",
    "signin", "unlock", "alert", "billing", "recover", "webscr",
]

PHISH_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "icu", "click"]


def _random_string(rng: random.Random, length: int) -> str:
    return "".join(rng.choices(string.ascii_lowercase + string.digits, k=length))


def make_legit_url(rng: random.Random) -> str:
    domain = rng.choice(LEGIT_DOMAINS)
    path = rng.choice(LEGIT_PATHS).format(n=rng.randint(1, 9999))
    scheme = "https"
    if rng.random() < 0.25:
        domain = f"www.{domain}"
    return f"{scheme}://{domain}/{path}".rstrip("/")


def make_phishing_url(rng: random.Random) -> str:
    brand = rng.choice(BRANDS)
    token = rng.choice(PHISH_TOKENS)
    style = rng.random()

    if style < 0.25:
        # Brand as subdomain of a throwaway domain: paypal.login-xyz123.tk
        host = f"{brand}.{token}-{_random_string(rng, 6)}.{rng.choice(PHISH_TLDS)}"
        path = f"{token}/session={_random_string(rng, 12)}"
    elif style < 0.45:
        # Raw IP host with brand in the path.
        host = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        path = f"{brand}/{token}.php?id={_random_string(rng, 10)}"
    elif style < 0.65:
        # Typosquatting with hyphens: secure-paypal-account-update.xyz
        host = f"{token}-{brand}-{rng.choice(PHISH_TOKENS)}.{rng.choice(PHISH_TLDS)}"
        path = f"{_random_string(rng, 8)}?user={_random_string(rng, 8)}&token={_random_string(rng, 16)}"
    elif style < 0.85:
        # Random-looking host with long query (kit-generated).
        host = f"{_random_string(rng, 14)}.{rng.choice(PHISH_TLDS)}"
        path = (
            f"{brand}/{token}?{_random_string(rng, 6)}={_random_string(rng, 20)}"
            f"&redirect={brand}.com"
        )
    else:
        # @-trick: real-looking prefix, actual host after the @.
        host = f"{_random_string(rng, 10)}.{rng.choice(PHISH_TLDS)}"
        return f"http://{brand}.com@{host}/{token}"

    scheme = "http" if rng.random() < 0.7 else "https"
    return f"{scheme}://{host}/{path}"


def generate_dataset(
    n_samples: int = 2000, seed: int = 42
) -> list[tuple[str, int]]:
    """Return [(url, label)] with label 1 = phishing, 0 = legitimate."""
    rng = random.Random(seed)
    half = n_samples // 2
    rows = [(make_legit_url(rng), 0) for _ in range(half)]
    rows += [(make_phishing_url(rng), 1) for _ in range(n_samples - half)]
    rng.shuffle(rows)
    return rows


def write_csv(path: str | Path, n_samples: int = 2000, seed: int = 42) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["url", "label"])
        writer.writerows(generate_dataset(n_samples, seed))
    return path
