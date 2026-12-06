"""Lexical URL features computed from the HOSTNAME only (offline, no page download, no WHOIS).

`extract_host_features(url)` is the single definition used for training (Phase 3/4) and for
scanning (Phase 6), so a URL always gets the same numbers. It never raises: a URL that cannot
be parsed returns zeros with parse_error = 1.

What is deliberately NOT here: path, query, https and www. In PhiUSIIL those separate the
classes only because of how the data was collected (every legitimate URL is an
"https://www." homepage), so a model would learn the collection method instead of phishing.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

from app.services.features.hosts import is_ip, normalise_host, split_host

# host-v1 is the default again (2026-12-06). host-v2 counted only the dots before the public
# suffix, which made num_dots an exact copy of subdomain_count and brought the PhiUSIIL subdomain
# bias back into "without subdomain_count" models (runs #41/#42 were identical). host-v2 is still
# understood, so feature sets and runs built with it can be read, but nothing new uses it.
EXTRACTOR_VERSION = "host-v1"  # bump when a definition changes, so old feature sets are recognisable

# Words that credential-theft pages put in their host name. Counted as "how many different
# words appear", so 'secure-login-verify.com' scores 3.
SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "bank", "paypal",
    "confirm", "password", "wallet",
)

# Model inputs, in this exact order. `tld_risk` is added by the feature-set builder because it
# is LEARNED from the training split (see tld_risk.py); the rest depends only on the host.
FEATURE_NAMES = [
    "host_length", "num_dots", "num_hyphens", "num_digits", "digit_ratio", "subdomain_count",
    "has_ip_host", "tld_risk", "host_entropy", "longest_label_length", "suspicious_keyword_count",
    "is_punycode", "parse_error",
]
LEXICAL_FEATURES = [f for f in FEATURE_NAMES if f != "tld_risk"]

# Never allowed as URL model inputs: collection shortcuts (path, query, https, www, full length)
# and PhiUSIIL's precomputed columns (URLSimilarityIndex = 100 for every legitimate URL; most
# others are computed from the downloaded page).
FORBIDDEN_URL_INPUTS = {
    "url_length", "path_length", "query_length", "path_depth", "num_slashes", "num_question",
    "num_equals", "uses_https", "has_www", "URLLength", "URLSimilarityIndex", "IsHTTPS",
    "CharContinuationRate", "TLDLegitimateProb", "URLCharProb", "NoOfSubDomain", "LineOfCode",
    "HasTitle", "DomainTitleMatchScore", "URLTitleMatchScore", "HasFavicon", "NoOfExternalRef",
}

# Plain-language descriptions shown in the GUI (and usable in the defence).
FEATURE_DESCRIPTIONS = {
    "host_length": "Number of characters in the host name (after removing 'www.'). Long hosts can hide the real domain.",
    "num_dots": "Dots in the host. More dots = more levels, e.g. paypal.com.secure-check.ru.",
    "num_hyphens": "Hyphens in the host. Phishers glue words together: secure-paypal-login.com.",
    "num_digits": "Digits in the host. Random or look-alike names often contain numbers (paypa1).",
    "digit_ratio": "Digits divided by host length, so long and short hosts can be compared.",
    "subdomain_count": "Labels in front of the registered domain: a.b.example.com has 2. "
                       "Known bias: PhiUSIIL legitimate URLs are homepages, so they rarely have one.",
    "has_ip_host": "1 if the host is a raw IP address instead of a name.",
    "tld_risk": "Share of phishing among TRAINING hosts with the same ending (.com, .xyz, ...), "
                "smoothed towards the overall share so rare endings are not extreme.",
    "host_entropy": "Shannon entropy of the host's characters: how random it looks (bits per character).",
    "longest_label_length": "Length of the longest part between dots. Very long parts are often generated.",
    "suspicious_keyword_count": "How many of these words appear in the host: " + ", ".join(SUSPICIOUS_KEYWORDS) + ".",
    "is_punycode": "1 if the host contains 'xn--': international letters that can imitate a brand (pаypal with a Cyrillic а).",
    "parse_error": "1 if the text could not be read as a URL; all other features are then 0.",
}

IP_TLD, NO_TLD, INVALID_TLD = "<ip>", "<none>", "<invalid>"


def shannon_entropy(text: str) -> float:
    """Bits per character. 'aaaa' -> 0.0, 'abcd' -> 2.0."""
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def _empty(parse_error: int) -> dict[str, Any]:
    features: dict[str, Any] = {name: 0 for name in LEXICAL_FEATURES}
    features["digit_ratio"] = 0.0
    features["host_entropy"] = 0.0
    features["parse_error"] = parse_error
    features["tld"] = INVALID_TLD
    return features


SUPPORTED_EXTRACTORS = ("host-v1", "host-v2")


def extract_host_features(url: object, version: str = EXTRACTOR_VERSION) -> dict[str, Any]:
    """All lexical features of one URL (or bare host) plus its 'tld' (text, for the TLD risk).

    `version` must be the extractor the MODEL was trained with (stored in its metadata), so an
    older model keeps getting the numbers it learned from. host-v1: num_dots counts every dot in
    the host; host-v2: only the dots before the public suffix.
    """
    if version not in SUPPORTED_EXTRACTORS:
        raise ValueError(f"Unknown URL feature extractor '{version}'. Known: {', '.join(SUPPORTED_EXTRACTORS)}.")
    host = normalise_host(url)
    if host is None:
        return _empty(parse_error=1)
    ip_host = is_ip(host)
    subdomain, domain, suffix = split_host(host)
    digits = sum(ch.isdigit() for ch in host)
    labels = host.split(".")
    # Count dots only in the part before the public suffix. 'univsul.edu.iq' has 0 here,
    # not 2, because '.edu.iq' is the suffix. For an IP, split_host puts the whole IP in
    # 'domain', so its dots still count as before.
    registered_part = ".".join(part for part in (subdomain, domain) if part)
    return {
        "host_length": len(host),
        "num_dots": registered_part.count(".") if version == "host-v2" else host.count("."),
        "num_hyphens": host.count("-"),
        "num_digits": digits,
        "digit_ratio": round(digits / len(host), 6),
        "subdomain_count": len(subdomain.split(".")) if subdomain else 0,
        "has_ip_host": int(ip_host),
        "host_entropy": round(shannon_entropy(host), 6),
        "longest_label_length": max(len(label) for label in labels),
        "suspicious_keyword_count": sum(word in host for word in SUSPICIOUS_KEYWORDS),
        "is_punycode": int("xn--" in host),
        "parse_error": 0,
        "tld": IP_TLD if ip_host else (suffix or NO_TLD),
    }
