"""Unified URL-only feature extraction module for SafeWeb AI.

This module is the SINGLE source of truth for converting raw URL strings into
fixed-schema numeric feature vectors during BOTH model training and online
inference, eliminating training-serving skew and webpage-content data leakage.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Iterable
from urllib.parse import parse_qsl, unquote

import numpy as np
import pandas as pd

from src.features.config import (
    ACCOUNT_KEYWORDS,
    FEATURE_NAMES,
    LOGIN_KEYWORDS,
    REDIRECT_PARAM_KEYS,
    SECURITY_KEYWORDS,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    VERIFY_KEYWORDS,
)
from src.features.url_parser import ParsedURL, parse_url

_PERCENT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")
_STANDARD_EXCLUDED_SPECIALS = frozenset({".", "-", "_", "/"})


def shannon_entropy(text: str) -> float:
    """Compute Shannon character entropy in bits. Returns 0.0 for empty strings."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())
    return float(round(entropy, 6))


def _has_suspicious_redirect(raw_url: str, parsed: ParsedURL) -> int:
    """Detect suspicious redirect patterns inside a URL without network access."""
    # 1. Double slash '//' appearing after the initial scheme://
    scheme_sep = raw_url.find("://")
    after_scheme = raw_url[scheme_sep + 3 :] if scheme_sep != -1 else raw_url
    if "//" in after_scheme:
        return 1

    # 2. Embedded http:// or https:// inside path, query, or fragment (raw or decoded)
    tail_raw = f"{parsed.path}?{parsed.query}#{parsed.fragment}".lower()
    tail_decoded = unquote(tail_raw).lower()
    if (
        "http://" in tail_raw
        or "https://" in tail_raw
        or "http://" in tail_decoded
        or "https://" in tail_decoded
    ):
        return 1

    # 3. Known redirect query parameters carrying URL-like values
    if parsed.query:
        for key, val in parse_qsl(parsed.query, keep_blank_values=True):
            k_low = key.strip().lower()
            v_low = unquote(val.strip()).lower()
            if k_low in REDIRECT_PARAM_KEYS and v_low:
                if (
                    v_low.startswith(("http://", "https://", "//", "www."))
                    or ("." in v_low and "/" in v_low)
                ):
                    return 1

    return 0


def _build_keyword_search_text(raw_url: str, parsed: ParsedURL) -> str:
    """Build lowercased raw + percent-decoded URL body (excluding scheme) for keyword checks."""
    scheme_sep = raw_url.find("://")
    body_raw = raw_url[scheme_sep + 3 :] if scheme_sep != -1 else raw_url
    body_lower = body_raw.lower()
    body_decoded = unquote(body_lower)
    # Include both raw and decoded forms so percent-encoded keywords are detected
    if body_decoded != body_lower:
        return f"{body_lower} {body_decoded}"
    return body_lower


def extract_features_from_parsed(parsed: ParsedURL) -> dict[str, int | float]:
    """Extract the canonical 27 URL-only features from a ParsedURL object."""
    url_str = parsed.canonical_url

    # 5.1 URL Structure Features (11)
    url_length = len(url_str)
    hostname_length = len(parsed.hostname)
    domain_length = len(parsed.registered_domain)
    path_length = len(parsed.path)
    query_length = len(parsed.query)
    num_dots = url_str.count(".")
    num_hyphens = url_str.count("-")
    num_underscores = url_str.count("_")
    num_slashes = url_str.count("/")
    num_digits = sum(1 for ch in url_str if ch.isascii() and ch.isdigit())
    num_special_characters = sum(
        1 for ch in url_str if not ch.isalnum() and ch not in _STANDARD_EXCLUDED_SPECIALS
    )

    # 5.2 Domain Features (6)
    if parsed.has_ip_address or not parsed.subdomain:
        num_subdomains = 0
    else:
        num_subdomains = sum(1 for lbl in parsed.subdomain.split(".") if lbl)

    has_ip_address = 1 if parsed.has_ip_address else 0
    has_https = 1 if parsed.explicit_scheme == "https" else 0
    has_custom_port = 1 if parsed.has_custom_port else 0
    domain_entropy = shannon_entropy(parsed.hostname)

    final_tld = parsed.suffix.rsplit(".", 1)[-1].lower() if parsed.suffix else ""
    suspicious_tld_indicator = 1 if (final_tld and final_tld in SUSPICIOUS_TLDS) else 0

    # 5.3 Keyword Features (5)
    kw_text = _build_keyword_search_text(url_str, parsed)
    has_login_keyword = 1 if any(k in kw_text for k in LOGIN_KEYWORDS) else 0
    has_verify_keyword = 1 if any(k in kw_text for k in VERIFY_KEYWORDS) else 0
    has_account_keyword = 1 if any(k in kw_text for k in ACCOUNT_KEYWORDS) else 0
    has_security_keyword = 1 if any(k in kw_text for k in SECURITY_KEYWORDS) else 0
    suspicious_keyword_count = sum(1 for k in SUSPICIOUS_KEYWORDS if k in kw_text)

    # 5.4 Technical Features (5)
    has_at_symbol = 1 if "@" in url_str else 0
    has_encoded_characters = 1 if _PERCENT_ENCODED_RE.search(url_str) is not None else 0
    has_suspicious_redirect_pattern = _has_suspicious_redirect(url_str, parsed)
    url_entropy = shannon_entropy(url_str)
    has_punycode = 1 if parsed.has_punycode else 0

    return {
        "url_length": url_length,
        "hostname_length": hostname_length,
        "domain_length": domain_length,
        "path_length": path_length,
        "query_length": query_length,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_underscores": num_underscores,
        "num_slashes": num_slashes,
        "num_digits": num_digits,
        "num_special_characters": num_special_characters,
        "num_subdomains": num_subdomains,
        "has_ip_address": has_ip_address,
        "has_https": has_https,
        "has_custom_port": has_custom_port,
        "domain_entropy": domain_entropy,
        "suspicious_tld_indicator": suspicious_tld_indicator,
        "has_login_keyword": has_login_keyword,
        "has_verify_keyword": has_verify_keyword,
        "has_account_keyword": has_account_keyword,
        "has_security_keyword": has_security_keyword,
        "suspicious_keyword_count": suspicious_keyword_count,
        "has_at_symbol": has_at_symbol,
        "has_encoded_characters": has_encoded_characters,
        "has_suspicious_redirect_pattern": has_suspicious_redirect_pattern,
        "url_entropy": url_entropy,
        "has_punycode": has_punycode,
    }


def extract_url_features(url: str, strict: bool = False) -> dict[str, int | float]:
    """Extract the 27 canonical URL-only features from a single URL string."""
    parsed = parse_url(url, strict=strict)
    features = extract_features_from_parsed(parsed)
    validate_feature_dict(features)
    return features


def validate_feature_dict(features: dict[str, int | float]) -> None:
    """Validate that an extracted feature dictionary matches the canonical schema."""
    expected = set(FEATURE_NAMES)
    actual = set(features.keys())
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise ValueError(
            f"Feature schema mismatch. Missing={missing}, Extra={extra}"
        )
    for name in FEATURE_NAMES:
        val = features[name]
        if not isinstance(val, (int, float, np.number)) or math.isnan(float(val)) or math.isinf(float(val)):
            raise ValueError(f"Invalid numeric value for feature '{name}': {val!r}")


def features_to_vector(features: dict[str, int | float]) -> np.ndarray:
    """Convert validated feature dictionary into a 2D numpy array shape (1, n_features)."""
    validate_feature_dict(features)
    return np.array([[float(features[name]) for name in FEATURE_NAMES]], dtype=np.float64)


def extract_features_dataframe(urls: Iterable[str], strict: bool = False) -> pd.DataFrame:
    """Extract canonical feature DataFrame for a sequence of URLs."""
    rows = [extract_features_from_parsed(parse_url(u, strict=strict)) for u in urls]
    df = pd.DataFrame(rows, columns=list(FEATURE_NAMES))
    # Guarantee finite numeric dtypes
    for col in FEATURE_NAMES:
        df[col] = pd.to_numeric(df[col], errors="raise")
    return df
