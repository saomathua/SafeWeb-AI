"""Unit tests for unified URL feature extraction (`src/features/url_extractor.py`)."""

from __future__ import annotations

import math
import pytest

from src.features.config import FEATURE_NAMES, FEATURE_SPECIFICATIONS
from src.features.url_extractor import (
    extract_features_dataframe,
    extract_url_features,
    features_to_vector,
    shannon_entropy,
    validate_feature_dict,
)


def test_feature_spec_matches_canonical_feature_names() -> None:
    spec_names = tuple(item["name"] for item in FEATURE_SPECIFICATIONS)
    assert spec_names == FEATURE_NAMES
    assert len(FEATURE_NAMES) == 27
    assert len(set(FEATURE_NAMES)) == 27


def test_shannon_entropy_edge_cases() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaa") == 0.0
    assert math.isclose(shannon_entropy("ab"), 1.0, rel_tol=1e-6)
    assert math.isclose(shannon_entropy("abcd"), 2.0, rel_tol=1e-6)


def test_benign_url_feature_values() -> None:
    feats = extract_url_features("https://www.example.com/", strict=True)
    validate_feature_dict(feats)

    # Canonical URL: https://example.com
    assert feats["url_length"] == len("https://example.com")
    assert feats["hostname_length"] == len("example.com")
    assert feats["domain_length"] == len("example.com")
    assert feats["path_length"] == 0
    assert feats["query_length"] == 0
    assert feats["num_dots"] == 1
    assert feats["num_hyphens"] == 0
    assert feats["num_underscores"] == 0
    assert feats["num_slashes"] == 2
    assert feats["num_digits"] == 0
    assert feats["num_subdomains"] == 0
    assert feats["has_ip_address"] == 0
    assert feats["has_https"] == 1
    assert feats["has_custom_port"] == 0
    assert feats["suspicious_tld_indicator"] == 0
    assert feats["has_login_keyword"] == 0
    assert feats["has_verify_keyword"] == 0
    assert feats["has_account_keyword"] == 0
    assert feats["has_security_keyword"] == 0
    assert feats["suspicious_keyword_count"] == 0
    assert feats["has_at_symbol"] == 0
    assert feats["has_encoded_characters"] == 0
    assert feats["has_suspicious_redirect_pattern"] == 0
    assert feats["has_punycode"] == 0
    assert feats["domain_entropy"] > 0.0
    assert feats["url_entropy"] > 0.0


def test_phishing_indicators_extracted_accurately() -> None:
    url = (
        "http://bank.com@secure-login.verify.evil-wallet.xyz:8080/"
        "account_update/%63%6f%6e%66%69%72%6d?redirect=http://steal.tk&id=12345"
    )
    feats = extract_url_features(url, strict=True)
    validate_feature_dict(feats)

    assert feats["has_https"] == 0
    assert feats["has_custom_port"] == 1
    assert feats["suspicious_tld_indicator"] == 1
    assert feats["num_subdomains"] == 2  # secure-login, verify
    assert feats["has_at_symbol"] == 1
    assert feats["has_encoded_characters"] == 1
    assert feats["has_suspicious_redirect_pattern"] == 1
    assert feats["has_login_keyword"] == 1
    assert feats["has_verify_keyword"] == 1  # verify & percent-encoded confirm
    assert feats["has_account_keyword"] == 1  # account & wallet
    assert feats["has_security_keyword"] == 1  # secure & update
    assert feats["suspicious_keyword_count"] >= 6
    assert feats["num_hyphens"] >= 2
    assert feats["num_underscores"] >= 1
    assert feats["num_digits"] >= 9  # 8080 + 636f6e6669726d digits + 12345


def test_ip_and_punycode_features() -> None:
    f_ip = extract_url_features("http://192.168.0.10:8080/login", strict=True)
    assert f_ip["has_ip_address"] == 1
    assert f_ip["num_subdomains"] == 0
    assert f_ip["has_custom_port"] == 1
    assert f_ip["suspicious_tld_indicator"] == 0

    f_idn = extract_url_features("https://xn--80ak6aa92e.com/password", strict=True)
    assert f_idn["has_punycode"] == 1
    assert f_idn["has_security_keyword"] == 1


def test_double_slash_redirect_detection() -> None:
    f1 = extract_url_features("https://example.com//https://evil.xyz", strict=True)
    assert f1["has_suspicious_redirect_pattern"] == 1

    f2 = extract_url_features("https://example.com/normal/path?tab=1", strict=True)
    assert f2["has_suspicious_redirect_pattern"] == 0


def test_vector_and_dataframe_consistency() -> None:
    urls = [
        "https://www.google.com/",
        "http://192.168.1.1/login",
        "https://münchen.de/verify",
    ]
    df = extract_features_dataframe(urls, strict=True)
    assert list(df.columns) == list(FEATURE_NAMES)
    assert df.shape == (3, 27)
    assert not df.isna().any().any()

    vec0 = features_to_vector(extract_url_features(urls[0], strict=True))
    assert vec0.shape == (1, 27)
    assert list(vec0[0]) == [float(x) for x in df.iloc[0].tolist()]


def test_validate_feature_dict_catches_corruption() -> None:
    feats = extract_url_features("https://example.com", strict=True)
    bad_nan = dict(feats)
    bad_nan["url_entropy"] = float("nan")
    with pytest.raises(ValueError, match="Invalid numeric"):
        validate_feature_dict(bad_nan)

    bad_missing = dict(feats)
    del bad_missing["url_length"]
    with pytest.raises(ValueError, match="schema mismatch"):
        validate_feature_dict(bad_missing)
